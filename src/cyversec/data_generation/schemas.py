from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional, List, Dict, Any

class RawEventSchema(BaseModel):
    event_id: str
    session_id: Optional[str] = None
    entity_id: str
    entity_type: str = Field(..., description="user | service_account | device")
    role: Optional[str] = None
    department_or_group: Optional[str] = None
    timestamp: datetime
    source_ip: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    resource_accessed: Optional[str] = None
    resource_type: Optional[str] = None
    resource_sensitivity: Optional[int] = None
    action: Optional[str] = None
    auth_method: Optional[str] = None
    auth_status: Optional[str] = Field(None, description="success | failure")
    failure_reason: Optional[str] = None
    session_duration_seconds: Optional[float] = None
    bytes_transferred: Optional[float] = None
    command_sequence: Optional[str] = None
    device_id: Optional[str] = None
    device_fingerprint: Optional[str] = None
    os_or_firmware: Optional[str] = None
    mac_hash: Optional[str] = None
    protocol: Optional[str] = None
    previous_event_timestamp: Optional[datetime] = None

class GroundTruthSchema(BaseModel):
    event_id: str
    label: bool = False
    anomaly_type: str = "normal"
    attack_campaign_id: Optional[str] = None

class AlternativeCategory(BaseModel):
    category: str
    confidence: float

class EngineScores(BaseModel):
    rules: float
    statistical: float
    isolation_forest: float
    sequence: float
    graph: float

class HistoricalComparisonItem(BaseModel):
    feature: str
    current_value: str
    historical_baseline: str
    deviation_score: float

class SequenceContext(BaseModel):
    sequence_length: int
    rare_transitions: int
    privileged_actions: int
    sequence_summary: List[str]

class EventScoringResponse(BaseModel):
    event_id: str
    anomaly_detected: bool
    anomaly_score: float
    risk_score: float
    risk_level: str
    attack_category: str
    classification_confidence: float
    alternative_categories: List[AlternativeCategory] = []
    engine_scores: EngineScores
    top_reasons: List[str] = []
    historical_comparisons: List[HistoricalComparisonItem] = []
    feature_influences: Dict[str, float] = {}
    sequence_context: Optional[SequenceContext] = None
    recommended_action: str
    profile_source: str
    profile_confidence: float
    model_version: str
    profile_version: str
    feature_schema_version: str
    threshold_version: str
    inference_timestamp: datetime
    degraded_mode: bool = False
    unavailable_engines: List[str] = []
    operating_mode: str = "balanced_soc_review"
    operating_threshold: float = 0.0
