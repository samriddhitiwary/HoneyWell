import random
import uuid
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, Any, List

def generate_normal_event(
    entity_profile: Dict[str, Any],
    timestamp: datetime,
    previous_timestamp: datetime = None,
    session_id: str = None
) -> Dict[str, Any]:
    """Generates a single normal event matching the entity profile."""
    # Determine session ID
    if session_id is None:
        session_id = f"SESS-{uuid.uuid4().hex[:10].upper()}"
        
    # Geographic location selection from allowed locations
    loc = random.choice(entity_profile["allowed_locations"])
    
    # Device selection from trusted devices
    dev = random.choice(entity_profile["trusted_devices"])
    
    # Resource selection
    res = random.choice(entity_profile["allowed_resources"])
    
    # Action selection
    action = random.choice(entity_profile["typical_actions"])
    
    # Auth method selection
    auth_method = random.choice(entity_profile["allowed_auth_methods"])
    
    # Normal connection noise: occasional login failures (1.5% chance)
    auth_status = "success"
    failure_reason = None
    if action == "login" and random.random() < 0.015:
        auth_status = "failure"
        failure_reason = random.choice(["invalid_credentials", "mfa_timeout", "expired_password"])
        
    # Bytes transferred
    bytes_tf = float(np.random.normal(entity_profile["mean_bytes"], entity_profile["std_bytes"]))
    bytes_tf = max(0.0, bytes_tf)
    
    # Session duration
    session_dur = float(np.random.exponential(entity_profile["mean_duration"]))
    session_dur = max(0.0, session_dur)
    
    # Command sequence
    commands = []
    if entity_profile["entity_type"] == "user":
        commands = ["get_status", "fetch_metadata", "query_resource"]
    elif entity_profile["entity_type"] == "service_account":
        commands = ["pull_config", "sync_db", "run_backup"]
    else:
        commands = ["telemetry_ping", "push_metrics"]
        
    random.shuffle(commands)
    command_namespace = entity_profile.get("command_namespace")
    if command_namespace:
        commands = [f"{command_namespace}_{command}" for command in commands]
    cmd_sequence = ",".join(commands[:random.randint(1, 3)])
    
    # Protocol choice
    protocol = "HTTPS"
    if entity_profile["entity_type"] == "service_account":
        protocol = random.choice(["SSH", "HTTPS"])
    elif entity_profile["entity_type"] == "device":
        protocol = random.choice(["MQTT", "CoAP", "Modbus"])
        
    # Generate event ID
    event_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
    
    # Fake IP inside the subnet / class ranges
    base_ip = entity_profile.get(
        "source_ip_prefix",
        "192.168.1" if entity_profile["entity_type"] == "device" else "10.0.10",
    )
    source_ip = f"{base_ip}.{random.randint(2, 254)}"
    
    event = {
        "event_id": event_id,
        "session_id": session_id,
        "entity_id": entity_profile["entity_id"],
        "entity_type": entity_profile["entity_type"],
        "role": entity_profile["role"],
        "department_or_group": entity_profile["department"],
        "timestamp": timestamp,
        "source_ip": source_ip,
        "country": loc["country"],
        "city": loc["city"],
        "latitude": loc["lat"],
        "longitude": loc["lon"],
        "resource_accessed": res["name"],
        "resource_type": res["type"],
        "resource_sensitivity": res["sensitivity"],
        "action": action,
        "auth_method": auth_method,
        "auth_status": auth_status,
        "failure_reason": failure_reason,
        "session_duration_seconds": session_dur,
        "bytes_transferred": bytes_tf,
        "command_sequence": cmd_sequence,
        "device_id": dev["device_id"],
        "device_fingerprint": dev["fingerprint"],
        "os_or_firmware": dev["os"],
        "mac_hash": dev["mac_hash"],
        "protocol": protocol,
        "previous_event_timestamp": previous_timestamp,
    }
    return event

def generate_normal_timeline(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    duration_days: int
) -> List[Dict[str, Any]]:
    """Generates a timeline of normal events for an entity over duration_days."""
    events = []
    current_time = start_time
    end_time = start_time + timedelta(days=duration_days)
    
    # Calculate event interval based on frequency per day
    avg_events_per_day = entity_profile["access_frequency_per_day"]
    avg_interval_hours = 24.0 / avg_events_per_day
    
    previous_timestamp = None
    session_id = None
    session_event_count = 0
    max_session_events = random.randint(3, 8)
    
    while current_time < end_time:
        # Determine the hour of day based on the entity profile distribution (to simulate work shifts)
        # We sample a random interval and check if it lands inside the active window.
        # This keeps timestamps chronological while retaining normal distribution.
        interval_noise = np.random.exponential(avg_interval_hours)
        current_time += timedelta(hours=interval_noise)
        
        if current_time >= end_time:
            break
            
        hour = current_time.hour
        # Work hours probability filter
        mean_h = entity_profile["login_hour_mean"]
        std_h = entity_profile["login_hour_std"]
        
        # Calculate likelihood based on Gaussian distribution
        prob = np.exp(-((hour - mean_h) ** 2) / (2 * (std_h ** 2)))
        
        # Service accounts and devices run 24h, users have high time selectivity
        if entity_profile["entity_type"] == "user":
            # Weekend filter
            if current_time.weekday() >= 5:  # Saturday, Sunday
                prob *= 0.05  # Low weekend activity
            else:
                prob = max(prob, 0.01)
        else:
            prob = 1.0  # Devices and service accounts run continuously
            
        if random.random() > prob:
            continue  # Skip this time slot
            
        # Manage sessions
        if session_id is None or session_event_count >= max_session_events:
            session_id = f"SESS-{uuid.uuid4().hex[:10].upper()}"
            session_event_count = 0
            max_session_events = random.randint(3, 8)
            action = "login"
        else:
            action = None  # Random action
            
        evt = generate_normal_event(
            entity_profile=entity_profile,
            timestamp=current_time,
            previous_timestamp=previous_timestamp,
            session_id=session_id
        )
        if action:
            evt["action"] = action
            
        events.append(evt)
        previous_timestamp = current_time
        session_event_count += 1
        
    return events
