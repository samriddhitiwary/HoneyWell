import os
import yaml
from pathlib import Path
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from typing import Dict, Any, List, Tuple, Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from cyversec.settings import settings
from cyversec.data_generation.schemas import EventScoringResponse, AlternativeCategory, EngineScores, HistoricalComparisonItem, SequenceContext
from cyversec.storage.models import EventModel
from cyversec.profiling.cold_start import resolve_profile_context
from cyversec.profiling.deviation_scores import compute_deviation_scores
from cyversec.preprocessing.pipeline import run_feature_pipeline
from cyversec.preprocessing.sequence_builder import (
    SEQUENCE_FEATURE_DIM,
    encode_event_vector,
    generate_sequence_context,
)
from cyversec.detection.rules import evaluate_rules
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.sequence_model import GRUDetector
from cyversec.detection.graph_detector import GraphAnomalyDetector
from cyversec.detection.anomaly_classifier import AnomalyClassifier
from cyversec.detection.risk_fusion import calculate_fused_risk
from cyversec.explainability.alert_explanation import get_alert_explanation

# Global model store cache
MODELS_CACHE = {
    "isolation_forest": None,
    "gru": None,
    "classifier": None,
    "graph": GraphAnomalyDetector()
}

def load_inference_models():
    """Attempts to load persisted models from models_store/. If missing, runs in degraded mode."""
    project_root = Path(__file__).resolve().parents[3] if "__file__" in globals() else Path(".")
    models_dir = project_root / "models_store"
    
    # 1. Isolation Forest
    if_path = models_dir / "isolation_forest.joblib"
    if if_path.exists():
        try:
            detector = IsolationForestDetector()
            detector.load(str(if_path))
            MODELS_CACHE["isolation_forest"] = detector
            print("Loaded Isolation Forest model.")
        except Exception as e:
            print(f"Failed to load Isolation Forest: {e}")
            
    # 2. GRU
    gru_path = models_dir / "gru_sequence.pth"
    if gru_path.exists():
        try:
            # Recreate same config as default
            config = settings.load_config_dict()
            gru_cfg = config.get("models", {}).get("gru", {})
            detector = GRUDetector(
                input_dim=SEQUENCE_FEATURE_DIM,
                hidden_dim=gru_cfg.get("hidden_dim", 16),
                num_layers=gru_cfg.get("num_layers", 1),
                device="cpu"
            )
            detector.load(str(gru_path))
            MODELS_CACHE["gru"] = detector
            print("Loaded GRU Sequence model.")
        except Exception as e:
            print(f"Failed to load GRU model: {e}")
            
    # 3. Classifier
    cls_path = models_dir / "anomaly_classifier.joblib"
    if cls_path.exists():
        try:
            classifier = AnomalyClassifier()
            classifier.load(str(cls_path))
            MODELS_CACHE["classifier"] = classifier
            print("Loaded Anomaly Classifier.")
        except Exception as e:
            print(f"Failed to load Anomaly Classifier: {e}")

class InferencePipeline:
    def __init__(self, db: Session, compiled_peers: Dict[str, Dict[str, Any]] = None):
        self.db = db
        self.compiled_peers = compiled_peers or {}
        self.thresholds = settings.load_thresholds_dict()
        project_root = Path(__file__).resolve().parents[3]
        weights_path = project_root / "config" / "selected_risk_weights.yaml"
        operating_path = project_root / "config" / "selected_operating_thresholds.yaml"
        self.risk_weights = None
        self.operating_mode = "balanced_soc_review"
        self.operating_threshold = 50.0
        if weights_path.exists():
            with open(weights_path, encoding="utf-8") as handle:
                self.risk_weights = yaml.safe_load(handle).get("weights")
        if operating_path.exists():
            with open(operating_path, encoding="utf-8") as handle:
                selected = yaml.safe_load(handle)
            # Offline scores are 0-1; live risk responses retain the documented 0-100 scale.
            self.operating_threshold = 100.0 * float(selected[self.operating_mode])
        
        # Make sure models cache is populated
        if MODELS_CACHE["classifier"] is None:
            load_inference_models()

    def score_single_event(self, raw_event: Dict[str, Any]) -> EventScoringResponse:
        """Scores a single incoming event in near real-time."""
        entity_id = raw_event["entity_id"]
        entity_type = raw_event["entity_type"]
        role = raw_event.get("role", "Unknown")
        dept = raw_event.get("department_or_group", "Unknown")
        
        # 1. Retrieve profile metadata or fallback (cold start check)
        from cyversec.profiling.profile_store import ProfileStore
        store = ProfileStore(self.db)
        entity_profile = store.get_profile(entity_id)
        
        resolved_profile, profile_meta = resolve_profile_context(
            entity_id=entity_id,
            entity_type=entity_type,
            role=role,
            department=dept,
            entity_profile=entity_profile,
            compiled_peers=self.compiled_peers
        )
        
        # 2. Enrich the event with historical timeline features
        
        # Fetch last event from DB
        last_evt = self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id
        ).order_by(EventModel.timestamp.desc()).first()
        
        raw_event_enriched = raw_event.copy()
        if last_evt:
            raw_event_enriched["previous_event_timestamp"] = last_evt.timestamp
            
        # Standardize the event using our pipeline preprocessor
        # We construct a single-row dataframe to run it through the feature scripts
        df_event = pd.DataFrame([raw_event_enriched])
        
        # We need to construct rolling metrics for the current event.
        # For real-time scoring, we fetch recent events in rolling windows from the database
        now_ts = pd.to_datetime(raw_event_enriched["timestamp"])
        
        # Fetch events in last 60m
        cutoff_60m = now_ts - timedelta(minutes=60)
        recent_count_60m = self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id,
            EventModel.timestamp >= cutoff_60m
        ).count()
        
        # Fetch failures in last 15m
        cutoff_15m = now_ts - timedelta(minutes=15)
        recent_failures_15m = self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id,
            EventModel.timestamp >= cutoff_15m,
            EventModel.auth_status == "failure"
        ).count()
        
        # Fetch cumulative bytes in last 24h
        cutoff_24h = now_ts - timedelta(hours=24)
        recent_bytes_24h = self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id,
            EventModel.timestamp >= cutoff_24h
        ).with_entities(func.sum(EventModel.bytes_transferred)).scalar() or 0.0
        
        # Fetch unique accounts per IP in last 5m
        cutoff_5m = now_ts - timedelta(minutes=5)
        src_ip = raw_event_enriched.get("source_ip")
        ip_entity_count = self.db.query(EventModel.entity_id).filter(
            EventModel.source_ip == src_ip,
            EventModel.timestamp >= cutoff_5m
        ).distinct().count()
        
        # Fetch IP failures in last 5m
        ip_failures_count = self.db.query(EventModel).filter(
            EventModel.source_ip == src_ip,
            EventModel.timestamp >= cutoff_5m,
            EventModel.auth_status == "failure"
        ).count()
        
        # Populate values in dataframe row
        df_event["entity_events_60m"] = float(recent_count_60m + 1)
        df_event["entity_events_5m"] = float(self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id,
            EventModel.timestamp >= cutoff_5m
        ).count() + 1)
        df_event["entity_failures_15m"] = float(recent_failures_15m + (1.0 if raw_event_enriched.get("auth_status") == "failure" else 0.0))
        df_event["entity_bytes_24h"] = float(recent_bytes_24h + float(raw_event_enriched.get("bytes_transferred", 0.0)))
        df_event["ip_entity_count_5m"] = float(max(1, ip_entity_count))
        df_event["ip_failures_5m"] = float(ip_failures_count + (1.0 if raw_event_enriched.get("auth_status") == "failure" else 0.0))
        df_event["entity_ip_count_60m"] = float(self.db.query(EventModel.source_ip).filter(
            EventModel.entity_id == entity_id,
            EventModel.timestamp >= cutoff_60m
        ).distinct().count() + 1)
        
        # Run features pipeline
        processed_df = run_feature_pipeline(
            df_event, {entity_id: resolved_profile}, verbose=False
        )
        processed_row = processed_df.iloc[0].to_dict()
        
        # 3. Evaluate Rule Engine
        rules_triggered, rule_max_severity, rule_reasons = evaluate_rules(processed_row, self.thresholds)
        
        # 4. Evaluate Unsupervised Models
        degraded_mode = False
        
        # Isolation Forest Score
        if_model = MODELS_CACHE["isolation_forest"]
        if if_model:
            try:
                iforest_score = float(
                    np.asarray(if_model.predict_score(processed_df)).reshape(-1)[0]
                )
            except Exception:
                iforest_score = np.nan
                degraded_mode = True
        else:
            iforest_score = np.nan
            degraded_mode = True
            
        # Graph Score
        graph_detector = MODELS_CACHE["graph"]
        graph_score = graph_detector.score_event(processed_row)
        
        # GRU Sequence Model Score
        gru_model = MODELS_CACHE["gru"]
        gru_score = np.nan
        
        # Build sequence of length 10
        # Fetch last 9 events from DB for this entity
        last_9_events = self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id
        ).order_by(EventModel.timestamp.desc()).limit(9).all()
        
        # Reverse to chronological order
        last_9_events.reverse()
        
        # Encode sequence
        seq_history = []
        for e in last_9_events:
            # Map DB model back to dict
            e_dict = {c.name: getattr(e, c.name) for c in e.__table__.columns}
            # Fill temp features
            e_dict["hour_sin"] = np.sin(2 * np.pi * e.timestamp.hour / 24.0)
            e_dict["hour_cos"] = np.cos(2 * np.pi * e.timestamp.hour / 24.0)
            # Encode
            seq_history.append(encode_event_vector(e_dict))
            
        # Append current event vector
        seq_history.append(encode_event_vector(processed_row))
        
        # Pad sequence to length 10 if necessary
        padding_needed = 10 - len(seq_history)
        seq_input = [
            np.zeros(SEQUENCE_FEATURE_DIM, dtype=np.float32)
            for _ in range(padding_needed)
        ] + seq_history
        seq_input_array = np.expand_dims(np.stack(seq_input), axis=0) # shape (1, 10, 10)
        
        if gru_model:
            try:
                gru_score = float(gru_model.predict_proba(seq_input_array)[0])
            except Exception:
                gru_score = np.nan
                degraded_mode = True
        else:
            gru_score = np.nan
            degraded_mode = True
            
        # 5. Base Statistical Deviation Score
        deviation_dict, historical_comparisons = compute_deviation_scores(processed_row, resolved_profile, self.thresholds)
        
        # Average statistical deviation
        avg_stat_dev = float(np.mean(list(deviation_dict.values()))) if deviation_dict else 0.0
        
        # 6. Evaluate Supervised Classifier
        classifier_model = MODELS_CACHE["classifier"]
        attack_category = "normal"
        classification_confidence = 1.0
        alternative_categories = []
        
        # Add model score outputs as inputs to classifier
        processed_df_class = processed_df.copy()
        processed_df_class["iforest_score"] = (
            0.0 if not np.isfinite(iforest_score) else iforest_score
        )
        processed_df_class["gru_score"] = (
            0.0 if not np.isfinite(gru_score) else gru_score
        )
        processed_df_class["graph_score"] = graph_score
        processed_df_class["rules_triggered"] = float(len(rules_triggered))
        
        if classifier_model:
            try:
                attack_category, classification_confidence, alternative_categories = classifier_model.predict(processed_df_class)
            except Exception:
                attack_category = "normal"
                classification_confidence = 0.5
                degraded_mode = True
        else:
            # Rule fallback
            if rule_max_severity > 0.0:
                # Use rule reason code
                attack_category = rule_reasons[0] if rule_reasons else "suspicious_unknown"
                classification_confidence = 0.60
            degraded_mode = True
            
        # 7. Unknown Anomaly check
        # High Isolation forest or statistical deviation with low classifier confidence
        if attack_category == "normal" and (
            (np.isfinite(iforest_score) and iforest_score > 0.60) or avg_stat_dev > 0.5
        ):
            attack_category = "suspicious_unknown"
            classification_confidence = 0.40
            
        # 8. Calibrated Risk Fusion
        # Modifiers dict
        modifiers = {
            "success_after_brute_force": "success_after_failure" in rule_reasons,
            "high_confidence_attack": attack_category != "normal" and classification_confidence > 0.70,
            "vpn_connection": raw_event_enriched.get("country") == "Russia" # Moscow IP indicator
        }
        
        risk_score, risk_level, engine_points = calculate_fused_risk(
            rule_severity=rule_max_severity,
            statistical_deviation=avg_stat_dev,
            isolation_forest_score=iforest_score,
            gru_sequence_score=gru_score,
            graph_score=graph_score,
            resource_sensitivity=processed_row.get("resource_sensitivity", 1.0),
            context_modifiers=modifiers,
            weights=self.risk_weights,
        )
        unavailable_engines = list(engine_points.get("unavailable_engines", []))
        degraded_mode = degraded_mode or bool(engine_points.get("degraded_mode"))
        
        # Format output
        top_reasons = [r["evidence"] for r in rules_triggered]
        if not top_reasons and risk_score >= self.operating_threshold:
            top_reasons = [f"Elevated unsupervised anomaly score: IForest={iforest_score:.2f}, GRU={gru_score:.2f}."]
        feature_influences = {}
        if risk_score >= self.operating_threshold and classifier_model:
            feature_influences = get_alert_explanation(
                processed_df_class,
                classifier_model.feature_names,
                classifier_model,
                attack_category,
                classifier_model.classes,
            )
            if feature_influences:
                top_features = ", ".join(list(feature_influences)[:3])
                top_reasons.append(f"Top local model influences: {top_features}.")
            
        # Sequence context mapping
        # Convert list of EventModels back to simplified dicts
        seq_list_dicts = []
        for e in last_9_events:
            seq_list_dicts.append({
                "action": e.action,
                "resource_type": e.resource_type
            })
        seq_list_dicts.append({
            "action": raw_event["action"],
            "resource_type": raw_event.get("resource_type")
        })
        seq_ctx = generate_sequence_context(seq_list_dicts, seq_length=10)
        
        # Determine recommended action
        rec_action = "Continue monitoring normal operations."
        if risk_level == "Medium":
            rec_action = "Inspect recent resource access trail and watch user location updates."
        elif risk_level == "High":
            rec_action = "Trigger MFA step-up authentication. Review device compliance metrics."
        elif risk_level in ["Very High", "Critical"]:
            rec_action = f"IMMEDIATE ACTION REQUIRED: Revoke active session tokens for {entity_id}. Quarantine source IP {raw_event_enriched.get('source_ip')}."

        # Format historical comparison objects
        formatted_comparisons = [
            HistoricalComparisonItem(
                feature=c["feature"],
                current_value=c["current_value"],
                historical_baseline=c["historical_baseline"],
                deviation_score=c["deviation_score"]
            )
            for c in historical_comparisons
        ]
        
        response = EventScoringResponse(
            event_id=raw_event["event_id"],
            anomaly_detected=(risk_score >= self.operating_threshold),
            anomaly_score=max(
                0.0 if not np.isfinite(iforest_score) else iforest_score,
                0.0 if not np.isfinite(gru_score) else gru_score,
                graph_score,
            ),
            risk_score=risk_score,
            risk_level=risk_level,
            attack_category=attack_category,
            classification_confidence=classification_confidence,
            alternative_categories=[AlternativeCategory(**a) for a in alternative_categories],
            engine_scores=EngineScores(**{
                "rules": float(rule_max_severity),
                "statistical": float(avg_stat_dev),
                "isolation_forest": float(0.0 if not np.isfinite(iforest_score) else iforest_score),
                "sequence": float(0.0 if not np.isfinite(gru_score) else gru_score),
                "graph": float(graph_score)
            }),
            top_reasons=top_reasons,
            historical_comparisons=formatted_comparisons,
            feature_influences=feature_influences,
            sequence_context=SequenceContext(**seq_ctx),
            recommended_action=rec_action,
            profile_source=profile_meta["profile_source"],
            profile_confidence=profile_meta["profile_confidence"],
            model_version="1.0.0",
            profile_version=resolved_profile.get("version", "1.0.0"),
            feature_schema_version="1.0",
            threshold_version="1.0",
            inference_timestamp=datetime.now(),
            degraded_mode=degraded_mode,
            unavailable_engines=unavailable_engines,
            operating_mode=self.operating_mode,
            operating_threshold=self.operating_threshold,
        )
        
        return response
