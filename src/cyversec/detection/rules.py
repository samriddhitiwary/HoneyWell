from typing import Dict, Any, List, Tuple

def evaluate_rules(
    row: Dict[str, Any],
    thresholds: Dict[str, Any]
) -> Tuple[List[Dict[str, Any]], float, List[str]]:
    """
    Evaluates all security rules against the feature-engineered event.
    Returns:
        triggered: List of triggered rule dictionaries (name, severity, evidence, reason_code)
        max_severity_score: Normalized maximum severity (0.0 to 1.0)
        reason_codes: List of triggered reason code strings
    """
    triggered = []
    reason_codes = []
    
    # 1. Impossible Travel
    velocity = row.get("geo_velocity_kmh", 0.0)
    max_speed = thresholds.get("rules", {}).get("impossible_travel", {}).get("max_plausible_speed_kmh", 900.0)
    if velocity > max_speed:
        evidence = f"Geographic velocity of {velocity:.1f} km/h exceeds plausible travel threshold of {max_speed} km/h."
        triggered.append({
            "name": "Impossible Travel",
            "severity": "Critical",
            "severity_score": 1.0,
            "evidence": evidence,
            "reason_code": "impossible_travel"
        })
        reason_codes.append("impossible_travel")

    # 2. Brute Force Burst
    ip_failures = row.get("ip_failures_5m", 0)
    failures_thresh = thresholds.get("rules", {}).get("brute_force", {}).get("failures_threshold", 5)
    if ip_failures >= failures_thresh:
        evidence = f"Source IP {row.get('source_ip')} generated {int(ip_failures)} failed logins in the last 5 minutes."
        triggered.append({
            "name": "Brute Force Burst",
            "severity": "High",
            "severity_score": 0.8,
            "evidence": evidence,
            "reason_code": "brute_force"
        })
        reason_codes.append("brute_force")

    # 3. Success after repeated failures
    success_after_failure_thresh = thresholds.get("rules", {}).get("brute_force", {}).get("consecutive_failures_before_success", 3)
    auth_success = row.get("auth_success_flag", 0.0)
    entity_failures_15m = row.get("entity_failures_15m", 0)
    if auth_success == 1.0 and entity_failures_15m >= success_after_failure_thresh:
        evidence = f"Entity successfully authenticated after {int(entity_failures_15m)} failures within the last 15 minutes."
        triggered.append({
            "name": "Success After Repeated Failures",
            "severity": "High",
            "severity_score": 0.8,
            "evidence": evidence,
            "reason_code": "success_after_failure"
        })
        reason_codes.append("success_after_failure")

    # 4. Credential Stuffing Fan-out
    stuffing_accounts_thresh = thresholds.get("rules", {}).get("credential_stuffing", {}).get("distinct_accounts_threshold", 5)
    stuffing_failures_thresh = thresholds.get("rules", {}).get("credential_stuffing", {}).get("failed_attempts_threshold", 10)
    ip_entities = row.get("ip_entity_count_5m", 0)
    if ip_entities >= stuffing_accounts_thresh and ip_failures >= stuffing_failures_thresh:
        evidence = f"Source IP {row.get('source_ip')} targeted {int(ip_entities)} accounts with {int(ip_failures)} failures in 5m."
        triggered.append({
            "name": "Credential Stuffing",
            "severity": "Critical",
            "severity_score": 1.0,
            "evidence": evidence,
            "reason_code": "credential_stuffing"
        })
        reason_codes.append("credential_stuffing")

    # 5. Device Spoofing Indicators
    fp_mismatch = row.get("device_fingerprint_mismatch", 0.0)
    os_mismatch = row.get("os_mismatch_flag", 0.0)
    mac_mismatch = row.get("mac_mismatch_flag", 0.0)
    protocol_mismatch = row.get("protocol_mismatch_flag", 0.0)
    device_disagreement = row.get("device_attribute_disagreement_count", 0.0)
    profile_confidence = float(row.get("profile_confidence", 0.0))
    reliable_device_baseline = profile_confidence >= 0.8 or device_disagreement >= 2.0
    
    if fp_mismatch == 1.0 and reliable_device_baseline:
        triggered.append({
            "name": "Device Fingerprint Mismatch",
            "severity": "Medium",
            "severity_score": 0.5,
            "evidence": f"Device {row.get('device_id')} reported a mismatched fingerprint signature.",
            "reason_code": "device_fingerprint_mismatch"
        })
        reason_codes.append("device_fingerprint_mismatch")
        
    if os_mismatch == 1.0 and reliable_device_baseline:
        triggered.append({
            "name": "Device OS Mismatch",
            "severity": "Medium",
            "severity_score": 0.5,
            "evidence": f"Device {row.get('device_id')} reported a mismatched OS/firmware version.",
            "reason_code": "device_os_mismatch"
        })
        reason_codes.append("device_os_mismatch")
        
    if mac_mismatch == 1.0 and reliable_device_baseline:
        triggered.append({
            "name": "Device MAC Hash Mismatch",
            "severity": "Medium",
            "severity_score": 0.5,
            "evidence": f"Device {row.get('device_id')} connected from an unrecognized MAC hardware address.",
            "reason_code": "device_mac_mismatch"
        })
        reason_codes.append("device_mac_mismatch")
    if protocol_mismatch == 1.0 and reliable_device_baseline:
        triggered.append({
            "name": "Device Protocol Mismatch",
            "severity": "Medium",
            "severity_score": 0.5,
            "evidence": f"Device {row.get('device_id')} used an unexpected protocol.",
            "reason_code": "device_protocol_mismatch"
        })
        reason_codes.append("device_protocol_mismatch")
    if device_disagreement >= 2.0:
        triggered.append({
            "name": "Multi-Attribute Device Spoofing",
            "severity": "High",
            "severity_score": 0.8,
            "evidence": f"Device presented {int(device_disagreement)} inconsistent attributes.",
            "reason_code": "device_spoofing"
        })
        reason_codes.append("device_spoofing")

    # Peer-relative location novelty is a contextual signal, not proof of
    # impossible travel. Trigger only for a very large distance from all
    # observed profile locations; the lower severity keeps VPN/new-travel
    # events from overpowering stronger evidence.
    nearest_profile_location_km = float(
        row.get("nearest_profile_location_km", 0.0)
    )
    if (
        row.get("location_novelty_flag", 0.0) == 1.0
        and nearest_profile_location_km >= 3000.0
    ):
        triggered.append({
            "name": "Peer-Relative Location Anomaly",
            "severity": "Medium",
            "severity_score": 0.5,
            "evidence": (
                f"Location is {nearest_profile_location_km:.0f} km from the "
                "nearest observed profile location."
            ),
            "reason_code": "location_novelty",
        })
        reason_codes.append("location_novelty")

    # 6. Lateral Movement Resource scanning
    lm_res_thresh = thresholds.get("rules", {}).get("lateral_movement", {}).get("resource_count_threshold", 6)
    entity_events_5m = row.get("entity_events_5m", 0)
    distinct_resources_5m = row.get("distinct_resources_5m", 0)
    new_res = row.get("new_resource_flag", 0.0)
    res_sens = row.get("resource_sensitivity", 1.0)
    
    # If user touches new sensitive resources and accesses many resources in short window
    if (
        new_res == 1.0
        and res_sens >= 4
        and (
            entity_events_5m >= lm_res_thresh
            or distinct_resources_5m >= max(3, lm_res_thresh - 2)
        )
    ):
        evidence = f"Entity rapidly accessed {int(entity_events_5m)} resources, targeting new sensitive resource {row.get('resource_accessed')}."
        triggered.append({
            "name": "Lateral Movement Activity",
            "severity": "High",
            "severity_score": 0.8,
            "evidence": evidence,
            "reason_code": "lateral_movement"
        })
        reason_codes.append("lateral_movement")

    # 7. Low-and-Slow Cumulative exfiltration
    exfil_bytes_thresh = thresholds.get("rules", {}).get("low_and_slow_exfiltration", {}).get("cumulative_bytes_threshold", 100000000)
    entity_bytes_24h = row.get("entity_bytes_24h", 0.0)
    off_hours = row.get("off_hours_flag", 0.0)
    
    if entity_bytes_24h >= exfil_bytes_thresh and off_hours == 1.0:
        evidence = f"Entity transferred cumulative {entity_bytes_24h/1000000:.1f} MB over last 24h during off-hours."
        triggered.append({
            "name": "Low and Slow Exfiltration",
            "severity": "High",
            "severity_score": 0.8,
            "evidence": evidence,
            "reason_code": "low_and_slow_exfiltration"
        })
        reason_codes.append("low_and_slow_exfiltration")

    # Determine max severity score
    max_severity = 0.0
    if triggered:
        max_severity = max(r["severity_score"] for r in triggered)
        
    return triggered, max_severity, reason_codes
