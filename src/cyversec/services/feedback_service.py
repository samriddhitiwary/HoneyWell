import json
import uuid
from sqlalchemy.orm import Session
from cyversec.storage.models import FeedbackModel, AlertModel, EventModel, EntityProfileModel
from cyversec.profiling.profile_store import ProfileStore
from typing import Dict, Any, List

class FeedbackService:
    def __init__(self, db: Session):
        self.db = db
        
    def submit_feedback(
        self,
        alert_id: str,
        category: str,
        notes: str,
        analyst_username: str = "admin"
    ) -> FeedbackModel:
        """Persists feedback and coordinates profile quarantine promotions if feedback is Expected Behaviour."""
        # 1. Persist feedback model
        fb_id = f"FBK-{uuid.uuid4().hex[:8].upper()}"
        db_fb = FeedbackModel(
            feedback_id=fb_id,
            alert_id=alert_id,
            category=category,
            notes=notes,
            analyst_username=analyst_username
        )
        self.db.add(db_fb)
        
        # 2. Update Alert status and feedback tag
        alert = self.db.query(AlertModel).filter(AlertModel.alert_id == alert_id).first()
        if alert:
            alert.status = "Closed"
            alert.analyst_feedback = category
            
            # 3. Action based on category
            if category == "Expected Behaviour":
                # Find event details
                evt = self.db.query(EventModel).filter(EventModel.event_id == alert.event_id).first()
                if evt:
                    store = ProfileStore(self.db)
                    profile = store.get_profile(evt.entity_id)
                    
                    if profile:
                        # Promote quarantined behaviors related to this event
                        q = profile.get("quarantine", {})
                        
                        # Accelerate device review by boosting observation count, but do not promote immediately
                        dev_id = evt.device_id
                        if dev_id and dev_id in q.get("devices", {}):
                            # Set count close to promotion (e.g., 9)
                            q["devices"][dev_id]["count"] = max(q["devices"][dev_id]["count"] + 3, 9)
                            print(f"Accelerated review of device {dev_id} via analyst feedback (boosted observation count).")
                            
                        # Accelerate resource review by boosting observation count, but do not promote immediately
                        res_name = evt.resource_accessed
                        if res_name and res_name in q.get("resources", {}):
                            q["resources"][res_name]["count"] = max(q["resources"][res_name]["count"] + 2, 4)
                            print(f"Accelerated review of resource {res_name} via analyst feedback (boosted observation count).")
                            
                        store.save_profile(
                            entity_id=evt.entity_id,
                            entity_type=evt.entity_type,
                            profile_data=profile,
                            profile_confidence=0.95,
                            profile_maturity="established",
                            version=profile.get("version", "1.0.0")
                        )
                        
        self.db.commit()
        return db_fb
        
    def get_feedbacks(self) -> List[FeedbackModel]:
        """Retrieves all feedback records."""
        return self.db.query(FeedbackModel).order_by(FeedbackModel.timestamp.desc()).all()
