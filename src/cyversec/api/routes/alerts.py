from fastapi import APIRouter, Depends, HTTPException, Query
from typing import List, Optional

from cyversec.api.schemas import AlertStatusUpdateSchema
from cyversec.services.alert_service import AlertService
from cyversec.api.dependencies import get_alert_service

router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])

@router.get("")
def get_alerts(
    status: Optional[str] = Query(None, description="Open | Investigating | Closed"),
    min_risk: Optional[float] = Query(None, description="Minimum risk score"),
    entity_type: Optional[str] = Query(None, description="user | service_account | device"),
    attack_category: Optional[str] = Query(None, description="specific attack type"),
    limit: int = 100,
    offset: int = 0,
    service: AlertService = Depends(get_alert_service)
):
    """Retrieves alerts matching filter parameters."""
    alerts = service.get_alerts(
        status=status,
        min_risk=min_risk,
        entity_type=entity_type,
        attack_category=attack_category,
        limit=limit,
        offset=offset
    )
    
    # Map SQLAlchemy model to dict for output format JSON compatibility
    results = []
    import json
    for a in alerts:
        results.append({
            "alert_id": a.alert_id,
            "event_id": a.event_id,
            "entity_id": a.entity_id,
            "entity_type": a.entity_type,
            "timestamp": a.timestamp.isoformat(),
            "anomaly_detected": a.anomaly_detected,
            "anomaly_score": a.anomaly_score,
            "risk_score": a.risk_score,
            "risk_level": a.risk_level,
            "attack_category": a.attack_category,
            "classification_confidence": a.classification_confidence,
            "alternative_categories": json.loads(a.alternative_categories or "[]"),
            "engine_scores": json.loads(a.engine_scores or "{}"),
            "top_reasons": json.loads(a.top_reasons or "[]"),
            "historical_comparisons": json.loads(a.historical_comparisons or "[]"),
            "sequence_context": json.loads(a.sequence_context or "{}"),
            "recommended_action": a.recommended_action,
            "profile_source": a.profile_source,
            "profile_confidence": a.profile_confidence,
            "model_version": a.model_version,
            "profile_version": a.profile_version,
            "status": a.status,
            "analyst_feedback": a.analyst_feedback,
            "degraded_mode": a.degraded_mode
        })
    return results

@router.get("/{alert_id}")
def get_alert(
    alert_id: str,
    service: AlertService = Depends(get_alert_service)
):
    """Retrieves alert details by ID."""
    a = service.get_alert_by_id(alert_id)
    if not a:
        raise HTTPException(status_code=404, detail="Alert not found")
        
    import json
    return {
        "alert_id": a.alert_id,
        "event_id": a.event_id,
        "entity_id": a.entity_id,
        "entity_type": a.entity_type,
        "timestamp": a.timestamp.isoformat(),
        "anomaly_detected": a.anomaly_detected,
        "anomaly_score": a.anomaly_score,
        "risk_score": a.risk_score,
        "risk_level": a.risk_level,
        "attack_category": a.attack_category,
        "classification_confidence": a.classification_confidence,
        "alternative_categories": json.loads(a.alternative_categories or "[]"),
        "engine_scores": json.loads(a.engine_scores or "{}"),
        "top_reasons": json.loads(a.top_reasons or "[]"),
        "historical_comparisons": json.loads(a.historical_comparisons or "[]"),
        "sequence_context": json.loads(a.sequence_context or "{}"),
        "recommended_action": a.recommended_action,
        "profile_source": a.profile_source,
        "profile_confidence": a.profile_confidence,
        "model_version": a.model_version,
        "profile_version": a.profile_version,
        "status": a.status,
        "analyst_feedback": a.analyst_feedback,
        "degraded_mode": a.degraded_mode
    }

@router.patch("/{alert_id}/status")
def update_status(
    alert_id: str,
    payload: AlertStatusUpdateSchema,
    service: AlertService = Depends(get_alert_service)
):
    """Updates alert operational status and records analyst tags."""
    a = service.update_alert_status(alert_id, payload.status, payload.feedback)
    if not a:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"status": "success", "alert_id": alert_id, "new_status": a.status}
