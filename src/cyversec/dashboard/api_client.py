import requests
import os
from typing import Dict, Any, List, Optional

class APIClient:
    def __init__(self):
        # Default to localhost if not specified in environment
        self.base_url = os.getenv("API_URL", "http://localhost:8000")
        
    def get_health(self) -> bool:
        try:
            r = requests.get(f"{self.base_url}/health", timeout=3)
            return r.status_code == 200
        except Exception:
            return False
            
    def get_overview_metrics(self) -> Dict[str, Any]:
        try:
            r = requests.get(f"{self.base_url}/api/v1/metrics/overview")
            return r.json() if r.status_code == 200 else {}
        except Exception:
            return {}
            
    def get_alerts(
        self,
        status: Optional[str] = None,
        min_risk: Optional[float] = None,
        entity_type: Optional[str] = None,
        attack_category: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        params = {}
        if status:
            params["status"] = status
        if min_risk is not None:
            params["min_risk"] = min_risk
        if entity_type:
            params["entity_type"] = entity_type
        if attack_category:
            params["attack_category"] = attack_category
            
        try:
            r = requests.get(f"{self.base_url}/api/v1/alerts", params=params)
            return r.json() if r.status_code == 200 else []
        except Exception:
            return []
            
    def get_alert_by_id(self, alert_id: str) -> Dict[str, Any]:
        try:
            r = requests.get(f"{self.base_url}/api/v1/alerts/{alert_id}")
            return r.json() if r.status_code == 200 else {}
        except Exception:
            return {}
            
    def update_alert_status(self, alert_id: str, status: str, feedback: Optional[str] = None) -> bool:
        try:
            payload = {"status": status}
            if feedback:
                payload["feedback"] = feedback
            r = requests.patch(f"{self.base_url}/api/v1/alerts/{alert_id}/status", json=payload)
            return r.status_code == 200
        except Exception:
            return False
            
    def get_entities(self, entity_type: Optional[str] = None) -> List[Dict[str, Any]]:
        params = {}
        if entity_type:
            params["entity_type"] = entity_type
        try:
            r = requests.get(f"{self.base_url}/api/v1/entities", params=params)
            return r.json() if r.status_code == 200 else []
        except Exception:
            return []
            
    def get_entity_profile(self, entity_id: str) -> Dict[str, Any]:
        try:
            r = requests.get(f"{self.base_url}/api/v1/entities/{entity_id}/profile")
            return r.json() if r.status_code == 200 else {}
        except Exception:
            return {}
            
    def get_entity_timeline(self, entity_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        try:
            r = requests.get(f"{self.base_url}/api/v1/entities/{entity_id}/timeline", params={"limit": limit})
            return r.json() if r.status_code == 200 else []
        except Exception:
            return []
            
    def get_entity_relationships(self, entity_id: str) -> Dict[str, Any]:
        try:
            r = requests.get(f"{self.base_url}/api/v1/entities/{entity_id}/relationships")
            return r.json() if r.status_code == 200 else {"nodes": [], "edges": []}
        except Exception:
            return {"nodes": [], "edges": []}
            
    def submit_feedback(self, alert_id: str, category: str, notes: str) -> bool:
        try:
            payload = {"alert_id": alert_id, "category": category, "notes": notes}
            r = requests.post(f"{self.base_url}/api/v1/feedback", json=payload)
            return r.status_code == 200
        except Exception:
            return False
            
    def get_feedbacks(self) -> List[Dict[str, Any]]:
        try:
            r = requests.get(f"{self.base_url}/api/v1/feedback")
            return r.json() if r.status_code == 200 else []
        except Exception:
            return []
            
    def run_scenario(self, scenario_name: str) -> Dict[str, Any]:
        try:
            r = requests.post(f"{self.base_url}/api/v1/demo/run-scenario/{scenario_name}")
            return r.json() if r.status_code == 200 else {}
        except Exception:
            return {}
            
    def reset_db(self) -> bool:
        try:
            r = requests.post(f"{self.base_url}/api/v1/demo/reset")
            return r.status_code == 200
        except Exception:
            return False
            
    def seed_db(self) -> bool:
        try:
            r = requests.post(f"{self.base_url}/api/v1/demo/seed")
            return r.status_code == 200
        except Exception:
            return False
