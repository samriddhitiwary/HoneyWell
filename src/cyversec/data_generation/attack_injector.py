import random
import uuid
from datetime import datetime, timedelta
from typing import Dict, Any, List

# Help determine haversine distance easily
def calculate_coordinate_offset(lat: float, lon: float, distance_km: float) -> tuple:
    """Calculates coordinate offset given latitude, longitude, and approximate distance in km."""
    # 1 degree of latitude is ~111km, longitude is ~111 * cos(lat)
    lat_offset = distance_km / 111.0
    lon_offset = distance_km / (111.0 * abs(0.5 if abs(lat) > 85 else abs(lat))) # rough approximation
    return lat + lat_offset, lon + lon_offset

def inject_brute_force(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    campaign_id: str
) -> List[Dict[str, Any]]:
    """Simulates brute force authentication on a single entity."""
    events = []
    current_time = start_time
    session_id = f"SESS-BF-{uuid.uuid4().hex[:8].upper()}"
    
    # 5 to 15 failed logins
    num_attempts = random.randint(6, 12)
    dev = random.choice(entity_profile["trusted_devices"])
    loc = random.choice(entity_profile["allowed_locations"])
    res = random.choice(entity_profile["allowed_resources"])
    attacker_ip = f"198.51.100.{random.randint(1, 254)}"  # External IP
    
    for i in range(num_attempts):
        current_time += timedelta(seconds=random.randint(2, 6))
        
        evt = {
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "session_id": session_id,
            "entity_id": entity_profile["entity_id"],
            "entity_type": entity_profile["entity_type"],
            "role": entity_profile["role"],
            "department_or_group": entity_profile["department"],
            "timestamp": current_time,
            "source_ip": attacker_ip,
            "country": loc["country"],
            "city": loc["city"],
            "latitude": loc["lat"],
            "longitude": loc["lon"],
            "resource_accessed": "active-directory-controller",
            "resource_type": "directory_service",
            "resource_sensitivity": 5,
            "action": "login",
            "auth_method": "password",
            "auth_status": "failure",
            "failure_reason": "invalid_credentials",
            "session_duration_seconds": 0.0,
            "bytes_transferred": 2048.0,
            "command_sequence": "login_attempt",
            "device_id": "DEV-UNKNOWN",
            "device_fingerprint": f"FP-BF-{random.getrandbits(16):04x}",
            "os_or_firmware": "Kali Linux",
            "mac_hash": "MAC-BF-UNKNOWN",
            "protocol": "HTTPS",
            "previous_event_timestamp": current_time - timedelta(seconds=5),
            # Labels (separated later)
            "label": True,
            "anomaly_type": "brute_force",
            "attack_campaign_id": campaign_id
        }
        events.append(evt)
        
    # Optional eventual success (50% chance)
    if random.random() < 0.5:
        current_time += timedelta(seconds=random.randint(5, 10))
        success_evt = events[-1].copy()
        success_evt.update({
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": current_time,
            "auth_status": "success",
            "failure_reason": None,
            "action": "read",
            "resource_accessed": res["name"],
            "resource_type": res["type"],
            "resource_sensitivity": res["sensitivity"],
            "session_duration_seconds": 300.0,
            "bytes_transferred": 15000.0,
            "command_sequence": "fetch_privileges,list_users"
        })
        events.append(success_evt)
        
    return events

def inject_impossible_travel(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    campaign_id: str,
    previous_event: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """Simulates impossible travel from the previous login's location."""
    session_id = f"SESS-IT-{uuid.uuid4().hex[:8].upper()}"
    
    # 45 minutes after previous event, but 5,000 km away
    time_gap_min = random.randint(15, 45)
    current_time = previous_event["timestamp"] + timedelta(minutes=time_gap_min)
    
    # We choose a distant location. If they are in Bengaluru, we place them in US Phoenix.
    # Bengaluru coordinates (12.9, 77.5) -> Phoenix (33.4, -112.0). Distance is ~14,000 km.
    # Travel velocity is ~18,000 km/h, which is physically impossible.
    from cyversec.data_generation.profiles import LOCATIONS
    current_loc = next((l for l in LOCATIONS if l["city"] != previous_event["city"]), LOCATIONS[0])
    
    dev = random.choice(entity_profile["trusted_devices"])
    res = random.choice(entity_profile["allowed_resources"])
    
    # VPN/Proxy indicator
    attacker_ip = f"45.223.10.{random.randint(1, 254)}"
    
    evt = {
        "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
        "session_id": session_id,
        "entity_id": entity_profile["entity_id"],
        "entity_type": entity_profile["entity_type"],
        "role": entity_profile["role"],
        "department_or_group": entity_profile["department"],
        "timestamp": current_time,
        "source_ip": attacker_ip,
        "country": current_loc["country"],
        "city": current_loc["city"],
        "latitude": current_loc["lat"],
        "longitude": current_loc["lon"],
        "resource_accessed": res["name"],
        "resource_type": res["type"],
        "resource_sensitivity": res["sensitivity"],
        "action": "login",
        "auth_method": "password",
        "auth_status": "success",
        "failure_reason": None,
        "session_duration_seconds": 600.0,
        "bytes_transferred": 25000.0,
        "command_sequence": "login_session",
        "device_id": dev["device_id"],
        "device_fingerprint": dev["fingerprint"],
        "os_or_firmware": dev["os"],
        "mac_hash": dev["mac_hash"],
        "protocol": "HTTPS",
        "previous_event_timestamp": previous_event["timestamp"],
        "label": True,
        "anomaly_type": "impossible_travel",
        "attack_campaign_id": campaign_id
    }
    
    return [evt]

def inject_credential_stuffing(
    entity_profiles: List[Dict[str, Any]],
    start_time: datetime,
    campaign_id: str
) -> List[Dict[str, Any]]:
    """Simulates credential stuffing attacks hitting multiple accounts from a single IP."""
    events = []
    current_time = start_time
    attacker_ip = f"185.220.101.{random.randint(1, 254)}"  # Tor Exit Node
    attacker_fingerprint = f"FP-STUFF-{random.getrandbits(16):04x}"
    
    # Hits 5-10 distinct accounts within a few minutes
    for profile in entity_profiles:
        current_time += timedelta(seconds=random.randint(5, 15))
        session_id = f"SESS-CS-{uuid.uuid4().hex[:8].upper()}"
        
        evt = {
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "session_id": session_id,
            "entity_id": profile["entity_id"],
            "entity_type": profile["entity_type"],
            "role": profile["role"],
            "department_or_group": profile["department"],
            "timestamp": current_time,
            "source_ip": attacker_ip,
            "country": "Germany",
            "city": "Frankfurt",
            "latitude": 50.1109,
            "longitude": 8.6821,
            "resource_accessed": "active-directory-controller",
            "resource_type": "directory_service",
            "resource_sensitivity": 5,
            "action": "login",
            "auth_method": "password",
            "auth_status": "failure",
            "failure_reason": "invalid_credentials",
            "session_duration_seconds": 0.0,
            "bytes_transferred": 1024.0,
            "command_sequence": "login_stuffing",
            "device_id": "DEV-UNKNOWN",
            "device_fingerprint": attacker_fingerprint,
            "os_or_firmware": "Firefox 120",
            "mac_hash": "MAC-STUFF-UNKNOWN",
            "protocol": "HTTPS",
            "previous_event_timestamp": current_time - timedelta(seconds=12),
            "label": True,
            "anomaly_type": "credential_stuffing",
            "attack_campaign_id": campaign_id
        }
        events.append(evt)
        
    return events

def inject_credential_misuse(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    campaign_id: str
) -> List[Dict[str, Any]]:
    """Simulates credential misuse: login during off-hours, from unusual location/device."""
    session_id = f"SESS-CM-{uuid.uuid4().hex[:8].upper()}"
    
    # Forces login at 02:30 AM
    current_time = datetime(start_time.year, start_time.month, start_time.day, 2, 30, random.randint(0, 59))
    if current_time < start_time:
        current_time += timedelta(days=1)
        
    # Unfamiliar location
    loc = {"country": "Russia", "city": "Moscow", "lat": 55.7558, "lon": 37.6173}
    
    # New device fingerprint
    fingerprint = f"FP-CM-{random.getrandbits(32):08x}"
    mac_hash = f"{random.getrandbits(256):064x}"
    
    # Sensitive resource access
    sensitive_res = {"name": "database-prod-customer-001", "type": "database", "sensitivity": 5}
    
    evt = {
        "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
        "session_id": session_id,
        "entity_id": entity_profile["entity_id"],
        "entity_type": entity_profile["entity_type"],
        "role": entity_profile["role"],
        "department_or_group": entity_profile["department"],
        "timestamp": current_time,
        "source_ip": f"95.105.24.{random.randint(1, 254)}",
        "country": loc["country"],
        "city": loc["city"],
        "latitude": loc["lat"],
        "longitude": loc["lon"],
        "resource_accessed": sensitive_res["name"],
        "resource_type": sensitive_res["type"],
        "resource_sensitivity": sensitive_res["sensitivity"],
        "action": "login",
        "auth_method": "password",
        "auth_status": "success",
        "failure_reason": None,
        "session_duration_seconds": 1800.0,
        "bytes_transferred": 500000.0,
        "command_sequence": "dump_table,download_export",
        "device_id": f"DEV-CM-{random.randint(100, 999)}",
        "device_fingerprint": fingerprint,
        "os_or_firmware": "macOS Mojave",
        "mac_hash": mac_hash,
        "protocol": "HTTPS",
        "previous_event_timestamp": current_time - timedelta(hours=10),
        "label": True,
        "anomaly_type": "credential_misuse",
        "attack_campaign_id": campaign_id
    }
    
    return [evt]

def inject_lateral_movement(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    campaign_id: str
) -> List[Dict[str, Any]]:
    """Simulates lateral movement: unusual resource transitions and breadth of sensitive resources."""
    events = []
    current_time = start_time
    session_id = f"SESS-LM-{uuid.uuid4().hex[:8].upper()}"
    
    dev = random.choice(entity_profile["trusted_devices"])
    loc = random.choice(entity_profile["allowed_locations"])
    
    target_pool = [
        ("ot-scada-hmi-005", "industrial_control", 5),
        ("payroll-system-007", "finance", 5),
        ("active-directory-controller-000", "directory_service", 5),
        ("aws-s3-backup-bucket-009", "cloud_storage", 4),
        ("database-prod-customer-001", "database", 5),
        ("jenkins-build-server-011", "ci_cd", 3),
        ("git-repo-main-000", "source_control", 4),
    ]
    target_count = random.randint(3, 7)
    targets = random.sample(target_pool, k=target_count)
    random.shuffle(targets)
    
    # First: Login
    evt = {
        "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
        "session_id": session_id,
        "entity_id": entity_profile["entity_id"],
        "entity_type": entity_profile["entity_type"],
        "role": entity_profile["role"],
        "department_or_group": entity_profile["department"],
        "timestamp": current_time,
        "source_ip": f"10.0.10.{random.randint(2, 254)}",
        "country": loc["country"],
        "city": loc["city"],
        "latitude": loc["lat"],
        "longitude": loc["lon"],
        "resource_accessed": "jira-board-003",
        "resource_type": "project_management",
        "resource_sensitivity": 1,
        "action": "login",
        "auth_method": "saml_sso",
        "auth_status": "success",
        "failure_reason": None,
        "session_duration_seconds": 120.0,
        "bytes_transferred": 2048.0,
        "command_sequence": "login_sso",
        "device_id": dev["device_id"],
        "device_fingerprint": dev["fingerprint"],
        "os_or_firmware": dev["os"],
        "mac_hash": dev["mac_hash"],
        "protocol": "HTTPS",
        "previous_event_timestamp": current_time - timedelta(hours=3),
        "label": True,
        "anomaly_type": "lateral_movement",
        "attack_campaign_id": campaign_id
    }
    events.append(evt)
    
    # Scan/access sensitive endpoints
    for name, rtype, sens in targets:
        current_time += timedelta(seconds=random.randint(10, 30))
        
        step_evt = evt.copy()
        step_evt.update({
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": current_time,
            "resource_accessed": name,
            "resource_type": rtype,
            "resource_sensitivity": sens,
            "action": random.choice(
                ["execute", "write"] if sens >= 4 else ["read", "write"]
            ),
            "command_sequence": ",".join(
                random.sample(
                    ["service_probe", "token_use", "remote_query", "privileged_action"],
                    k=random.randint(1, 3),
                )
            ),
            "bytes_transferred": random.uniform(50000, 200000),
            "previous_event_timestamp": events[-1]["timestamp"]
        })
        events.append(step_evt)
        
    return events

def inject_device_spoofing(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    campaign_id: str
) -> List[Dict[str, Any]]:
    """Simulates device spoofing: known device ID but mismatched fingerprint/OS/MAC."""
    session_id = f"SESS-DS-{uuid.uuid4().hex[:8].upper()}"
    current_time = start_time
    
    # Choose a trusted device ID but mismatch OS/Fingerprint/MAC
    trusted_dev = random.choice(entity_profile["trusted_devices"])
    loc = random.choice(entity_profile["allowed_locations"])
    res = random.choice(entity_profile["allowed_resources"])
    
    spoof_dimensions = set(
        random.sample(
            ["fingerprint", "os", "mac", "protocol", "location"],
            k=random.randint(2, 4),
        )
    )
    # At least one attribute remains peer-detectable for unseen entities.
    if not spoof_dimensions.intersection({"os", "protocol", "location"}):
        spoof_dimensions.add(random.choice(["os", "protocol", "location"]))
    spoof_location = (
        {"country": "Australia", "city": "Sydney", "lat": -33.8688, "lon": 151.2093}
        if "location" in spoof_dimensions
        else loc
    )
    normal_protocol = random.choice(["MQTT", "CoAP", "Modbus"])
    evt = {
        "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
        "session_id": session_id,
        "entity_id": entity_profile["entity_id"],
        "entity_type": entity_profile["entity_type"],
        "role": entity_profile["role"],
        "department_or_group": entity_profile["department"],
        "timestamp": current_time,
        "source_ip": f"192.168.1.{random.randint(2, 254)}",
        "country": spoof_location["country"],
        "city": spoof_location["city"],
        "latitude": spoof_location["lat"],
        "longitude": spoof_location["lon"],
        "resource_accessed": res["name"],
        "resource_type": res["type"],
        "resource_sensitivity": res["sensitivity"],
        "action": "login",
        "auth_method": "cert",
        "auth_status": "success",
        "failure_reason": None,
        "session_duration_seconds": 600.0,
        "bytes_transferred": 8000.0,
        "command_sequence": "register_sensor",
        # Spoofed parameters
        "device_id": trusted_dev["device_id"],
        "device_fingerprint": (
            f"FP-{random.getrandbits(32):08x}"
            if "fingerprint" in spoof_dimensions
            else trusted_dev["fingerprint"]
        ),
        "os_or_firmware": (
            random.choice(["FreeRTOS v8", "Embedded Linux 3.10", "Unknown Firmware"])
            if "os" in spoof_dimensions
            else trusted_dev["os"]
        ),
        "mac_hash": (
            f"{random.getrandbits(256):064x}"
            if "mac" in spoof_dimensions
            else trusted_dev["mac_hash"]
        ),
        "protocol": (
            random.choice(["HTTPS", "SSH"])
            if "protocol" in spoof_dimensions
            else normal_protocol
        ),
        "previous_event_timestamp": current_time - timedelta(hours=6),
        "label": True,
        "anomaly_type": "device_spoofing",
        "attack_campaign_id": campaign_id
    }
    
    return [evt]

def inject_low_slow_exfiltration(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    campaign_id: str
) -> List[Dict[str, Any]]:
    """Simulates low-and-slow exfiltration: small transfer bursts over days during off-hours."""
    events = []
    current_time = start_time
    dev = random.choice(entity_profile["trusted_devices"])
    loc = random.choice(entity_profile["allowed_locations"])
    
    transfer_days = random.randint(5, 6)
    # Keep the complete campaign inside its seven-day population window.
    # Six transfers at 30-hour intervals can cross the boundary depending on
    # the sampled start hour, which also makes campaign-level evaluation
    # inconsistent. 18/24-hour spacing retains the slow cadence while keeping
    # the maximum span to five days.
    interval_hours = random.choice([18, 24])
    base_hour = random.choice([0, 1, 2, 21, 22, 23])
    for d in range(transfer_days):
        current_time = (
            datetime(
                start_time.year,
                start_time.month,
                start_time.day,
                base_hour,
                random.randint(0, 59),
                random.randint(0, 59),
            )
            + timedelta(hours=d * interval_hours)
        )
        session_id = f"SESS-EX-{uuid.uuid4().hex[:8].upper()}"
        
        evt = {
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "session_id": session_id,
            "entity_id": entity_profile["entity_id"],
            "entity_type": entity_profile["entity_type"],
            "role": entity_profile["role"],
            "department_or_group": entity_profile["department"],
            "timestamp": current_time,
            "source_ip": f"10.0.10.{random.randint(2, 254)}",
            "country": loc["country"],
            "city": loc["city"],
            "latitude": loc["lat"],
            "longitude": loc["lon"],
            "resource_accessed": "aws-s3-backup-bucket-009",
            "resource_type": "cloud_storage",
            "resource_sensitivity": 4,
            "action": "read",
            "auth_method": "saml_sso",
            "auth_status": "success",
            "failure_reason": None,
            "session_duration_seconds": 120.0,
            "bytes_transferred": random.uniform(3000000.0, 12000000.0),
            "command_sequence": random.choice(
                ["download_part", "archive_read", "sync_chunk", "export_segment"]
            ),
            "device_id": dev["device_id"],
            "device_fingerprint": dev["fingerprint"],
            "os_or_firmware": dev["os"],
            "mac_hash": dev["mac_hash"],
            "protocol": "HTTPS",
            "previous_event_timestamp": current_time - timedelta(days=1),
            "label": True,
            "anomaly_type": "low_and_slow_exfiltration",
            "attack_campaign_id": campaign_id
        }
        events.append(evt)
        
    return events

def inject_insider_drift(
    entity_profile: Dict[str, Any],
    start_time: datetime,
    campaign_id: str
) -> List[Dict[str, Any]]:
    """Simulates insider drift: gradual behavioral modifications. Labeled as ambiguous."""
    events = []
    current_time = start_time
    dev = random.choice(entity_profile["trusted_devices"])
    loc = random.choice(entity_profile["allowed_locations"])
    
    # 5 events showing gradual shift in working hours and resources accessed
    for i in range(5):
        current_time += timedelta(days=1)
        # Shift hour gradually to off-hours (from 5 PM to 9 PM, 10 PM, etc.)
        drift_hour = 17 + i
        current_time = datetime(current_time.year, current_time.month, current_time.day, drift_hour, 15, random.randint(0, 59))
        session_id = f"SESS-DR-{uuid.uuid4().hex[:8].upper()}"
        
        evt = {
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "session_id": session_id,
            "entity_id": entity_profile["entity_id"],
            "entity_type": entity_profile["entity_type"],
            "role": entity_profile["role"],
            "department_or_group": entity_profile["department"],
            "timestamp": current_time,
            "source_ip": f"10.0.10.{random.randint(2, 254)}",
            "country": loc["country"],
            "city": loc["city"],
            "latitude": loc["lat"],
            "longitude": loc["lon"],
            # Accessing higher sensitivity resources
            "resource_accessed": "payroll-system-007" if i > 2 else "confluence-wiki-004",
            "resource_type": "finance" if i > 2 else "documentation",
            "resource_sensitivity": 5 if i > 2 else 1,
            "action": "read",
            "auth_method": "saml_sso",
            "auth_status": "success",
            "failure_reason": None,
            "session_duration_seconds": 1800.0,
            "bytes_transferred": float(50000 * (i + 1)),
            "command_sequence": "query_records",
            "device_id": dev["device_id"],
            "device_fingerprint": dev["fingerprint"],
            "os_or_firmware": dev["os"],
            "mac_hash": dev["mac_hash"],
            "protocol": "HTTPS",
            "previous_event_timestamp": current_time - timedelta(days=1),
            # Labeled as ambiguous, NOT an attack type
            "label": False,
            "anomaly_type": "insider_drift",
            "attack_campaign_id": campaign_id
        }
        events.append(evt)
        
    return events
