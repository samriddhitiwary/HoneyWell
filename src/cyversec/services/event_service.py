import json
from datetime import datetime, timedelta
from typing import Dict, Any, List
from sqlalchemy import func
from sqlalchemy.orm import Session
from cyversec.storage.models import EventModel, AlertModel, EntityProfileModel, DriftEventModel
from cyversec.data_generation.schemas import EventScoringResponse
from cyversec.detection.inference_pipeline import InferencePipeline
from cyversec.drift.quarantine import process_quarantine_checks
from cyversec.drift.adaptive_profile import update_profile_statistics
from cyversec.drift.drift_monitor import monitor_profile_drift
import uuid

class EventService:
    def __init__(self, db: Session, compiled_peers: Dict[str, Dict[str, Any]] = None):
        self.db = db
        self.compiled_peers = compiled_peers or {}
        
    def process_and_score_event(self, raw_event: Dict[str, Any]) -> EventScoringResponse:
        """Saves, features, scores, evaluates rules, alerts, and handles baseline updates for a single log event."""
        # 1. Instantiate the pipeline and score
        pipeline = InferencePipeline(self.db, self.compiled_peers)
        score_resp = pipeline.score_single_event(raw_event)
        
        # 2. Persist raw event to SQLite database
        # Convert timestamp strings to datetimes if they are strings
        ts = raw_event["timestamp"]
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts)
            
        prev_ts = raw_event.get("previous_event_timestamp")
        if isinstance(prev_ts, str):
            prev_ts = datetime.fromisoformat(prev_ts)
            
        db_event = EventModel(
            event_id=raw_event["event_id"],
            session_id=raw_event.get("session_id"),
            entity_id=raw_event["entity_id"],
            entity_type=raw_event["entity_type"],
            role=raw_event.get("role"),
            department_or_group=raw_event.get("department_or_group"),
            timestamp=ts,
            source_ip=raw_event.get("source_ip"),
            country=raw_event.get("country"),
            city=raw_event.get("city"),
            latitude=raw_event.get("latitude"),
            longitude=raw_event.get("longitude"),
            resource_accessed=raw_event.get("resource_accessed"),
            resource_type=raw_event.get("resource_type"),
            resource_sensitivity=raw_event.get("resource_sensitivity"),
            action=raw_event.get("action"),
            auth_method=raw_event.get("auth_method"),
            auth_status=raw_event.get("auth_status"),
            failure_reason=raw_event.get("failure_reason"),
            session_duration_seconds=raw_event.get("session_duration_seconds"),
            bytes_transferred=raw_event.get("bytes_transferred"),
            command_sequence=raw_event.get("command_sequence"),
            device_id=raw_event.get("device_id"),
            device_fingerprint=raw_event.get("device_fingerprint"),
            os_or_firmware=raw_event.get("os_or_firmware"),
            mac_hash=raw_event.get("mac_hash"),
            protocol=raw_event.get("protocol"),
            previous_event_timestamp=prev_ts,
            risk_score=score_resp.risk_score
        )
        self.db.add(db_event)
        self.db.commit()
        
        # 3. If risk score triggers threshold (risk >= 30), generate and persist Alert
        if score_resp.anomaly_detected:
            alert_id = f"ALT-{uuid.uuid4().hex[:8].upper()}"
            db_alert = AlertModel(
                alert_id=alert_id,
                event_id=score_resp.event_id,
                entity_id=raw_event["entity_id"],
                entity_type=raw_event["entity_type"],
                timestamp=ts,
                anomaly_detected=score_resp.anomaly_detected,
                anomaly_score=score_resp.anomaly_score,
                risk_score=score_resp.risk_score,
                risk_level=score_resp.risk_level,
                attack_category=score_resp.attack_category,
                classification_confidence=score_resp.classification_confidence,
                alternative_categories=json.dumps([a.model_dump() for a in score_resp.alternative_categories]),
                engine_scores=json.dumps(score_resp.engine_scores.model_dump()),
                top_reasons=json.dumps(score_resp.top_reasons),
                historical_comparisons=json.dumps([c.model_dump() for c in score_resp.historical_comparisons]),
                sequence_context=json.dumps(score_resp.sequence_context.model_dump() if score_resp.sequence_context else {}),
                recommended_action=score_resp.recommended_action,
                profile_source=score_resp.profile_source,
                profile_confidence=score_resp.profile_confidence,
                model_version=score_resp.model_version,
                profile_version=score_resp.profile_version,
                feature_schema_version=score_resp.feature_schema_version,
                threshold_version=score_resp.threshold_version,
                degraded_mode=score_resp.degraded_mode,
                status="Open"
            )
            self.db.add(db_alert)
            self.db.commit()
            
        # 4. Safe baseline updates and quarantine evaluations (only for low-risk events)
        from cyversec.profiling.profile_store import ProfileStore
        store = ProfileStore(self.db)
        entity_profile = store.get_profile(raw_event["entity_id"])
        
        if entity_profile:
            # Check if this event qualifies for quarantine and updates
            # Retrieve thresholds
            thresholds = pipeline.thresholds
            
            # Map processed row features to dict
            row_dict = {
                "new_device_flag": 1.0 if score_resp.engine_scores.rules > 0.0 and "device" in str(score_resp.top_reasons).lower() else 0.0,
                "new_resource_flag": 1.0 if score_resp.engine_scores.rules > 0.0 and "resource" in str(score_resp.top_reasons).lower() else 0.0,
                "device_id": raw_event.get("device_id"),
                "device_fingerprint": raw_event.get("device_fingerprint"),
                "os_or_firmware": raw_event.get("os_or_firmware"),
                "mac_hash": raw_event.get("mac_hash"),
                "resource_accessed": raw_event.get("resource_accessed"),
                "resource_type": raw_event.get("resource_type"),
                "resource_sensitivity": raw_event.get("resource_sensitivity")
            }
            
            updated_profile = process_quarantine_checks(
                entity_profile=entity_profile,
                row=row_dict,
                risk_score=score_resp.risk_score,
                anomaly_detected=score_resp.anomaly_detected,
                rule_max_severity=score_resp.engine_scores.rules,
                thresholds=thresholds
            )
            
            # Update continuous statistics using EMA (if safe)
            # Safe boundary check
            update_thresh = thresholds.get("detection", {}).get("profile_update_threshold", 35)
            if score_resp.risk_score < update_thresh and not score_resp.anomaly_detected:
                event_row_meta = {
                    "hour_of_day": ts.hour,
                    "bytes_transferred": raw_event.get("bytes_transferred", 0.0),
                    "session_duration_seconds": raw_event.get("session_duration_seconds", 3600.0)
                }
                updated_profile = update_profile_statistics(
                    entity_profile=updated_profile,
                    row=event_row_meta,
                    alpha=thresholds.get("drift", {}).get("adaptive_learning_rate", 0.1)
                )
                
            # 5. Check for concept drift on the timeline
            # Fetch recent events for this user (last 50 events)
            recent_evts = self.db.query(EventModel).filter(
                EventModel.entity_id == raw_event["entity_id"]
            ).order_by(EventModel.timestamp.desc()).limit(50).all()
            
            recent_dicts = []
            for e in recent_evts:
                recent_dicts.append({
                    "timestamp": e.timestamp,
                    "resource_accessed": e.resource_accessed
                })
                
            drift_events = monitor_profile_drift(raw_event["entity_id"], recent_dicts, updated_profile)
            for d in drift_events:
                # Log drift event to database
                db_drift = DriftEventModel(
                    drift_id=f"DRF-{uuid.uuid4().hex[:8].upper()}",
                    entity_id=raw_event["entity_id"],
                    drift_metric=d["drift_metric"],
                    deviation_value=d["deviation_value"],
                    description=d["description"]
                )
                self.db.add(db_drift)
                
            # Commit all profile changes
            store.save_profile(
                entity_id=raw_event["entity_id"],
                entity_type=raw_event["entity_type"],
                profile_data=updated_profile,
                profile_confidence=updated_profile.get("profile_confidence", 0.95),
                profile_maturity=updated_profile.get("profile_maturity", "established"),
                version=updated_profile.get("version", "1.0.0")
            )
            self.db.commit()
            
        return score_resp
