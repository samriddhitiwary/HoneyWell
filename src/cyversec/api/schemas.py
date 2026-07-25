from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any

class AlertStatusUpdateSchema(BaseModel):
    status: str = Field(..., description="Open | Investigating | Closed")
    feedback: Optional[str] = Field(None, description="Confirm Threat | False Positive | Expected Behaviour | Needs Investigation | Escalate")

class FeedbackCreateSchema(BaseModel):
    alert_id: str
    category: str = Field(..., description="Confirm Threat | False Positive | Expected Behaviour | Needs Investigation | Escalate")
    notes: Optional[str] = None
    analyst_username: str = "admin"

class DemoScenarioRequest(BaseModel):
    scenario: str = Field(..., description="brute_force | impossible_travel | lateral_movement | credential_stuffing | credential_misuse | device_spoofing | low_and_slow_exfiltration | insider_drift")
    entity_id: Optional[str] = None
