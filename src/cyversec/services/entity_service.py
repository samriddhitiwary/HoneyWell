from sqlalchemy.orm import Session
from cyversec.storage.models import EventModel, EntityProfileModel
from typing import List, Dict, Any, Optional
import json

class EntityService:
    def __init__(self, db: Session):
        self.db = db
        
    def get_entities(self, entity_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieves distinct entities and their details from profiles."""
        query = self.db.query(EntityProfileModel)
        if entity_type:
            query = query.filter(EntityProfileModel.entity_type == entity_type)
            
        profiles = query.all()
        results = []
        for p in profiles:
            try:
                p_data = json.loads(p.profile_data)
                results.append({
                    "entity_id": p.entity_id,
                    "entity_type": p.entity_type,
                    "profile_maturity": p.profile_maturity,
                    "profile_confidence": p.profile_confidence,
                    "last_updated": p.last_updated.isoformat() if p.last_updated else None,
                    "role": p_data.get("role", "Unknown"),
                    "department": p_data.get("department", "Unknown")
                })
            except Exception:
                continue
        return results

    def get_entity_profile(self, entity_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves parsed JSON profile of the entity."""
        db_profile = self.db.query(EntityProfileModel).filter(
            EntityProfileModel.entity_id == entity_id
        ).first()
        if not db_profile:
            return None
        try:
            return json.loads(db_profile.profile_data)
        except Exception:
            return None
            
    def get_entity_timeline(self, entity_id: str, limit: int = 50) -> List[EventModel]:
        """Retrieves chronological events log sequence for an entity."""
        return self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id
        ).order_by(EventModel.timestamp.desc()).limit(limit).all()
        
    def get_entity_relationships(self, entity_id: str) -> Dict[str, Any]:
        """
        Builds nodes and edges representing entity relationships (entity, source IPs, resources).
        Useful for relationship graph page.
        """
        # Fetch last 100 events to extract relationships
        events = self.db.query(EventModel).filter(
            EventModel.entity_id == entity_id
        ).order_by(EventModel.timestamp.desc()).limit(100).all()
        
        nodes = []
        edges = []
        
        # Add root entity node
        nodes.append({"id": entity_id, "label": entity_id, "type": "entity"})
        
        added_nodes = {entity_id}
        
        for e in events:
            # IPs
            ip = e.source_ip
            if ip and ip not in added_nodes:
                nodes.append({"id": ip, "label": ip, "type": "ip"})
                added_nodes.add(ip)
                edges.append({"source": entity_id, "target": ip, "label": "connected_from"})
                
            # Resources
            res = e.resource_accessed
            if res and res not in added_nodes:
                nodes.append({"id": res, "label": res, "type": "resource", "sensitivity": e.resource_sensitivity})
                added_nodes.add(res)
                edges.append({"source": entity_id, "target": res, "label": "accessed"})
                
            # Devices
            dev = e.device_id
            if dev and dev not in added_nodes:
                nodes.append({"id": dev, "label": dev, "type": "device"})
                added_nodes.add(dev)
                edges.append({"source": entity_id, "target": dev, "label": "used_device"})
                
        return {"nodes": nodes, "edges": edges}
