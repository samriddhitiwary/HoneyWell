from typing import Dict, Any

def update_profile_statistics(
    entity_profile: Dict[str, Any],
    row: Dict[str, Any],
    alpha: float = 0.1
) -> Dict[str, Any]:
    """
    Adapts the profile baseline statistics (hours, bytes, duration) using exponential moving averages (EMA).
    This runs only for safe, verified events (preventing baseline poisoning).
    """
    profile = entity_profile.copy()
    
    # 1. Update login hour mean
    hour = float(row.get("hour_of_day", 12.0))
    old_hour_mean = profile.get("login_hour_mean", 12.0)
    
    # Account for 24h wraps in running hours average
    diff = hour - old_hour_mean
    if diff > 12.0:
        diff -= 24.0
    elif diff < -12.0:
        diff += 24.0
        
    new_hour_mean = (old_hour_mean + alpha * diff) % 24.0
    profile["login_hour_mean"] = float(new_hour_mean)
    
    # 2. Update bytes transferred mean
    bytes_tf = float(row.get("bytes_transferred", 0.0))
    old_bytes_mean = profile.get("mean_bytes", 100000.0)
    profile["mean_bytes"] = float((1.0 - alpha) * old_bytes_mean + alpha * bytes_tf)
    
    # 3. Update session duration mean
    duration = float(row.get("session_duration_seconds", 3600.0))
    old_duration_mean = profile.get("mean_duration", 3600.0)
    profile["mean_duration"] = float((1.0 - alpha) * old_duration_mean + alpha * duration)
    
    # Update profile maturity
    profile["profile_maturity"] = "established"
    
    return profile
