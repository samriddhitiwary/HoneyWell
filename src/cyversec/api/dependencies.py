import json
from pathlib import Path
from sqlalchemy.orm import Session
from fastapi import Depends

from cyversec.storage.database import get_db
from cyversec.services.event_service import EventService
from cyversec.services.alert_service import AlertService
from cyversec.services.entity_service import EntityService
from cyversec.services.feedback_service import FeedbackService
from cyversec.services.metrics_service import MetricsService

# Global cache of compiled peer profiles
_COMPILED_PEERS = None

def get_compiled_peers() -> dict:
    """Load peer baselines learned from trusted training observations."""
    global _COMPILED_PEERS
    if _COMPILED_PEERS is not None:
        return _COMPILED_PEERS
        
    project_root = Path(__file__).resolve().parents[3]
    profiles_path = project_root / "data" / "processed" / "observed_peer_profiles.json"
    
    if not profiles_path.exists():
        return {}
        
    try:
        with open(profiles_path, "r") as f:
            profiles = json.load(f)
        _COMPILED_PEERS = profiles
        return _COMPILED_PEERS
    except Exception:
        return {}

def get_event_service(db: Session = Depends(get_db)) -> EventService:
    peers = get_compiled_peers()
    return EventService(db, peers)

def get_alert_service(db: Session = Depends(get_db)) -> AlertService:
    return AlertService(db)

def get_entity_service(db: Session = Depends(get_db)) -> EntityService:
    return EntityService(db)

def get_feedback_service(db: Session = Depends(get_db)) -> FeedbackService:
    return FeedbackService(db)

def get_metrics_service(db: Session = Depends(get_db)) -> MetricsService:
    return MetricsService(db)
