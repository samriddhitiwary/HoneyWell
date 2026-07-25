import json
from datetime import datetime
from sqlalchemy.orm import Session
from cyversec.storage.models import EntityProfileModel
from typing import Dict, Any, Optional

class ProfileStore:
    def __init__(self, db: Session):
        self.db = db
        
    def get_profile(self, entity_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves profile dictionary from database for the entity."""
        db_profile = self.db.query(EntityProfileModel).filter(
            EntityProfileModel.entity_id == entity_id
        ).first()
        
        if not db_profile:
            return None
            
        try:
            profile_dict = json.loads(db_profile.profile_data)
            # Inject metadata from table
            profile_dict["profile_confidence"] = db_profile.profile_confidence
            profile_dict["profile_maturity"] = db_profile.profile_maturity
            profile_dict["version"] = db_profile.version
            return profile_dict
        except Exception:
            return None
            
    def save_profile(
        self,
        entity_id: str,
        entity_type: str,
        profile_data: Dict[str, Any],
        profile_confidence: float = 1.0,
        profile_maturity: str = "established",
        version: str = "1.0.0"
    ):
        """Creates or updates a profile record in the database."""
        db_profile = self.db.query(EntityProfileModel).filter(
            EntityProfileModel.entity_id == entity_id
        ).first()
        
        # Serialize profile data excluding raw parameters that can be fetched from DB
        serialized_data = json.dumps(profile_data, default=str)
        
        if db_profile:
            db_profile.profile_data = serialized_data
            db_profile.profile_confidence = profile_confidence
            db_profile.profile_maturity = profile_maturity
            db_profile.version = version
            db_profile.last_updated = datetime.now()
        else:
            db_profile = EntityProfileModel(
                entity_id=entity_id,
                entity_type=entity_type,
                profile_data=serialized_data,
                profile_confidence=profile_confidence,
                profile_maturity=profile_maturity,
                version=version
            )
            self.db.add(db_profile)
            
        self.db.commit()
