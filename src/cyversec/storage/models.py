from sqlalchemy import Column, String, Float, Integer, Boolean, DateTime, Text, Index, ForeignKey
from sqlalchemy.sql import func
from cyversec.storage.database import Base

class EventModel(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(50), unique=True, index=True, nullable=False)
    session_id = Column(String(50), nullable=True)
    entity_id = Column(String(50), index=True, nullable=False)
    entity_type = Column(String(20), nullable=False)
    role = Column(String(50), nullable=True)
    department_or_group = Column(String(50), nullable=True)
    timestamp = Column(DateTime, index=True, nullable=False)
    source_ip = Column(String(45), nullable=True)
    country = Column(String(50), nullable=True)
    city = Column(String(50), nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    resource_accessed = Column(String(100), nullable=True)
    resource_type = Column(String(50), nullable=True)
    resource_sensitivity = Column(Integer, nullable=True)
    action = Column(String(50), nullable=True)
    auth_method = Column(String(50), nullable=True)
    auth_status = Column(String(20), nullable=True)
    failure_reason = Column(String(100), nullable=True)
    session_duration_seconds = Column(Float, nullable=True)
    bytes_transferred = Column(Float, nullable=True)
    command_sequence = Column(Text, nullable=True)  # Comma-separated or JSON
    device_id = Column(String(50), nullable=True)
    device_fingerprint = Column(String(100), nullable=True)
    os_or_firmware = Column(String(50), nullable=True)
    mac_hash = Column(String(64), nullable=True)
    protocol = Column(String(20), nullable=True)
    previous_event_timestamp = Column(DateTime, nullable=True)
    risk_score = Column(Float, index=True, nullable=True)

class AlertModel(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(50), unique=True, index=True, nullable=False)
    event_id = Column(String(50), ForeignKey("events.event_id"), nullable=False)
    entity_id = Column(String(50), index=True, nullable=False)
    entity_type = Column(String(20), nullable=False)
    timestamp = Column(DateTime, index=True, nullable=False)
    
    anomaly_detected = Column(Boolean, default=False, nullable=False)
    anomaly_score = Column(Float, nullable=True)
    risk_score = Column(Float, index=True, nullable=False)
    risk_level = Column(String(20), nullable=False)
    attack_category = Column(String(50), index=True, nullable=False)
    classification_confidence = Column(Float, nullable=True)
    
    # Store lists/objects as serialized text (JSON)
    alternative_categories = Column(Text, nullable=True)  # JSON list
    engine_scores = Column(Text, nullable=True)  # JSON dict
    top_reasons = Column(Text, nullable=True)  # JSON list
    historical_comparisons = Column(Text, nullable=True)  # JSON list
    sequence_context = Column(Text, nullable=True)  # JSON dict
    recommended_action = Column(Text, nullable=True)
    
    profile_source = Column(String(20), nullable=True)
    profile_confidence = Column(Float, nullable=True)
    model_version = Column(String(20), nullable=True)
    profile_version = Column(String(20), nullable=True)
    feature_schema_version = Column(String(20), nullable=True)
    threshold_version = Column(String(20), nullable=True)
    
    status = Column(String(20), index=True, default="Open", nullable=False)  # Open, Investigating, Closed
    analyst_feedback = Column(String(50), nullable=True)  # true positive, false positive, expected change, etc.
    degraded_mode = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, server_default=func.now())

class EntityProfileModel(Base):
    __tablename__ = "entity_profiles"

    id = Column(Integer, primary_key=True, index=True)
    entity_id = Column(String(50), unique=True, index=True, nullable=False)
    entity_type = Column(String(20), nullable=False)
    profile_data = Column(Text, nullable=False)  # Serialized JSON profile
    profile_confidence = Column(Float, default=1.0, nullable=False)
    profile_maturity = Column(String(20), default="new", nullable=False)  # new, probationary, established
    version = Column(String(20), default="1.0.0", nullable=False)
    last_updated = Column(DateTime, server_default=func.now(), onupdate=func.now())

class FeedbackModel(Base):
    __tablename__ = "feedback"

    id = Column(Integer, primary_key=True, index=True)
    feedback_id = Column(String(50), unique=True, index=True, nullable=False)
    alert_id = Column(String(50), ForeignKey("alerts.alert_id"), index=True, nullable=False)
    category = Column(String(50), nullable=False)  # Confirm Threat, False Positive, Expected Behaviour, etc.
    notes = Column(Text, nullable=True)
    analyst_username = Column(String(50), default="admin", nullable=False)
    timestamp = Column(DateTime, server_default=func.now())

class DriftEventModel(Base):
    __tablename__ = "drift_events"

    id = Column(Integer, primary_key=True, index=True)
    drift_id = Column(String(50), unique=True, index=True, nullable=False)
    entity_id = Column(String(50), index=True, nullable=False)
    drift_metric = Column(String(50), nullable=False)  # login_hours, locations, etc.
    deviation_value = Column(Float, nullable=False)
    description = Column(Text, nullable=True)
    timestamp = Column(DateTime, server_default=func.now())

# Multi-column indexes for query optimization
Index("idx_alert_risk_status", AlertModel.risk_score, AlertModel.status)
Index("idx_event_entity_time", EventModel.entity_id, EventModel.timestamp)
Index("idx_alert_entity_time", AlertModel.entity_id, AlertModel.timestamp)
