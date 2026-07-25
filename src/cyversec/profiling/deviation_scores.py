import numpy as np
from typing import Dict, Any, List, Tuple

def compute_deviation_scores(
    row: Dict[str, Any],
    profile: Dict[str, Any],
    thresholds: Dict[str, Any]
) -> Tuple[Dict[str, float], List[Dict[str, Any]]]:
    """
    Computes deviation scores between the event and profile baselines.
    Returns:
        scores: Dict of normalized deviation scores [0.0 - 1.0]
        comparisons: List of human-readable comparison details for explanations
    """
    scores = {}
    comparisons = []
    
    # 1. Time deviation
    hour = int(row.get("hour_of_day", 12))
    mean_h = profile.get("login_hour_mean", 12.0)
    std_h = profile.get("login_hour_std", 3.0)
    
    # Cyclical hour distance
    dist = abs(hour - mean_h)
    dist = min(dist, 24.0 - dist)
    
    time_dev = min(1.0, dist / max(1.0, 2.0 * std_h))
    scores["time_deviation"] = float(time_dev)
    
    if time_dev > 0.6:
        # Convert hour to human readable format (e.g. 02:14)
        comparisons.append({
            "feature": "login_hour",
            "current_value": f"{hour:02d}:00",
            "historical_baseline": f"Mean {int(mean_h):02d}:00 (Std {std_h:.1f}h)",
            "deviation_score": float(time_dev)
        })

    # 2. Geo deviation
    city = row.get("city", "unknown")
    country = row.get("country", "unknown")
    allowed_cities = {loc["city"] for loc in profile.get("allowed_locations", [])}
    
    # Check geo velocity (from row)
    velocity = row.get("geo_velocity_kmh", 0.0)
    max_speed = thresholds.get("rules", {}).get("impossible_travel", {}).get("max_plausible_speed_kmh", 900.0)
    
    geo_dev = 0.0
    if city not in allowed_cities:
        geo_dev = 0.5
    if velocity > max_speed:
        geo_dev = 1.0
        
    scores["geo_deviation"] = float(geo_dev)
    
    if geo_dev > 0.0:
        comparisons.append({
            "feature": "login_location",
            "current_value": f"{city}, {country} (Velocity: {velocity:.1f} km/h)",
            "historical_baseline": f"Trusted cities: {', '.join(allowed_cities)}",
            "deviation_score": float(geo_dev)
        })

    # 3. Auth deviation
    auth_status = str(row.get("auth_status")).lower()
    auth_method = row.get("auth_method")
    allowed_methods = profile.get("allowed_auth_methods", [])
    
    auth_dev = 0.0
    if auth_status == "failure":
        auth_dev = 0.8
    if auth_method not in allowed_methods:
        auth_dev = max(auth_dev, 0.6)
        
    scores["auth_deviation"] = float(auth_dev)
    
    if auth_dev > 0.0:
        comparisons.append({
            "feature": "auth_context",
            "current_value": f"Status: {auth_status}, Method: {auth_method}",
            "historical_baseline": f"Expected methods: {', '.join(allowed_methods)}",
            "deviation_score": float(auth_dev)
        })

    # 4. Device deviation
    new_dev = row.get("new_device_flag", 0.0)
    fp_mismatch = row.get("device_fingerprint_mismatch", 0.0)
    os_mismatch = row.get("os_mismatch_flag", 0.0)
    mac_mismatch = row.get("mac_mismatch_flag", 0.0)
    
    dev_dev = max(new_dev, fp_mismatch, os_mismatch, mac_mismatch)
    scores["device_deviation"] = float(dev_dev)
    
    if dev_dev > 0.0:
        comparisons.append({
            "feature": "device_fingerprint",
            "current_value": f"Device ID: {row.get('device_id')} (OS Mismatch: {os_mismatch}, MAC Mismatch: {mac_mismatch})",
            "historical_baseline": "Registered device attributes match",
            "deviation_score": float(dev_dev)
        })

    # 5. Resource deviation
    new_res = row.get("new_resource_flag", 0.0)
    scores["resource_deviation"] = float(new_res)
    
    if new_res > 0.0:
        allowed_res = {r["name"] for r in profile.get("allowed_resources", [])}
        comparisons.append({
            "feature": "resource_accessed",
            "current_value": str(row.get("resource_accessed")),
            "historical_baseline": f"Trusted profile resources (Count: {len(allowed_res)})",
            "deviation_score": float(new_res)
        })
        
    # 6. Frequency deviation (rolling window event counts compared to access_frequency_per_day)
    rolling_60m = row.get("entity_events_60m", 1.0)
    allowed_freq = profile.get("access_frequency_per_day", 10.0)
    # Expected events per hour = allowed_freq / 24.
    expected_per_hour = allowed_freq / 24.0
    
    freq_dev = 0.0
    # Flag if the rolling count is 5x times normal expected rate
    if rolling_60m > max(5.0, 5.0 * expected_per_hour):
        freq_dev = min(1.0, (rolling_60m - expected_per_hour) / max(1.0, 10.0 * expected_per_hour))
        
    scores["frequency_deviation"] = float(freq_dev)
    if freq_dev > 0.3:
        comparisons.append({
            "feature": "access_frequency",
            "current_value": f"{rolling_60m} events in last 60m",
            "historical_baseline": f"Expected median: {expected_per_hour:.1f} events/hour",
            "deviation_score": float(freq_dev)
        })

    # 7. Session duration deviation
    dur_dev_score = min(1.0, row.get("session_duration_deviation", 0.0) / 5.0)
    scores["session_deviation"] = float(dur_dev_score)
    if dur_dev_score > 0.5:
        comparisons.append({
            "feature": "session_duration",
            "current_value": f"{row.get('session_duration_seconds'):.1f} sec",
            "historical_baseline": f"Mean duration: {profile.get('mean_duration', 3600):.1f} sec",
            "deviation_score": float(dur_dev_score)
        })

    # 8. Bytes deviation
    bytes_dev_score = min(1.0, row.get("bytes_transferred_deviation", 0.0) / 5.0)
    scores["transfer_deviation"] = float(bytes_dev_score)
    if bytes_dev_score > 0.5:
        comparisons.append({
            "feature": "bytes_transferred",
            "current_value": f"{row.get('bytes_transferred'):,.0f} bytes",
            "historical_baseline": f"Mean bytes: {profile.get('mean_bytes', 100000):,.0f} bytes",
            "deviation_score": float(bytes_dev_score)
        })
        
    # 9. Graph deviation
    new_edge = row.get("graph_new_edge_flag", 0.0)
    scores["graph_deviation"] = float(new_edge)
    if new_edge > 0.0:
        comparisons.append({
            "feature": "network_graph_relationship",
            "current_value": f"New connection: {row.get('entity_id')} -> {row.get('resource_accessed')}",
            "historical_baseline": "Normal edge footprint",
            "deviation_score": float(new_edge)
        })

    # 10. Sequence deviation (from building transitions)
    # We can flag sequence deviation based on presence of rare transitions
    seq_dev = 0.0
    rare_t = row.get("entity_events_5m", 1.0) # default fallback
    # Let's check command sequence length
    cmds = str(row.get("command_sequence", "")).split(",")
    if len(cmds) > 3:
        seq_dev = 0.5
        
    scores["sequence_deviation"] = float(seq_dev)

    return scores, comparisons
