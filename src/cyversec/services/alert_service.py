from sqlalchemy.orm import Session
from cyversec.storage.models import AlertModel
from typing import List, Dict, Any, Optional

class AlertService:
    def __init__(self, db: Session):
        self.db = db
        
    def get_alerts(
        self,
        status: Optional[str] = None,
        min_risk: Optional[float] = None,
        entity_type: Optional[str] = None,
        attack_category: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[AlertModel]:
        """Retrieves alerts with filtering and pagination."""
        query = self.db.query(AlertModel)
        
        if status:
            query = query.filter(AlertModel.status == status)
        if min_risk is not None:
            query = query.filter(AlertModel.risk_score >= min_risk)
        if entity_type:
            query = query.filter(AlertModel.entity_type == entity_type)
        if attack_category:
            query = query.filter(AlertModel.attack_category == attack_category)
            
        # Order by highest risk first, then timestamp descending
        query = query.order_by(AlertModel.risk_score.desc(), AlertModel.timestamp.desc())
        
        return query.offset(offset).limit(limit).all()
        
    def get_alert_by_id(self, alert_id: str) -> Optional[AlertModel]:
        """Retrieves a single alert profile details by ID."""
        return self.db.query(AlertModel).filter(AlertModel.alert_id == alert_id).first()
        
    def update_alert_status(self, alert_id: str, status: str, feedback: Optional[str] = None) -> Optional[AlertModel]:
        """Updates alert operational investigation state."""
        alert = self.get_alert_by_id(alert_id)
        if not alert:
            return None
            
        alert.status = status
        if feedback:
            alert.analyst_feedback = feedback
            
        self.db.commit()
        return alert
