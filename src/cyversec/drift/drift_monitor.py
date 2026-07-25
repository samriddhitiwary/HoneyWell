import numpy as np
from datetime import datetime
from typing import Dict, Any, List, Tuple

def monitor_profile_drift(
    entity_id: str,
    recent_events: List[Dict[str, Any]],
    entity_profile: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """
    Compares recent short-term activity statistics against the entity profile baseline to detect concept drift.
    Returns a list of detected drift occurrences.
    """
    drifts = []
    
    if len(recent_events) < 20:
        return drifts # Insufficient history for drift analysis
        
    # 1. Login hours shift check
    recent_hours = [pd.to_datetime(e["timestamp"]).hour for e in recent_events] if "pd" in globals() else [datetime.fromisoformat(e["timestamp"]).hour if isinstance(e["timestamp"], str) else e["timestamp"].hour for e in recent_events]
    recent_hour_mean = float(np.mean(recent_hours))
    
    baseline_hour_mean = entity_profile.get("login_hour_mean", 12.0)
    baseline_hour_std = entity_profile.get("login_hour_std", 3.0)
    
    hour_shift = abs(recent_hour_mean - baseline_hour_mean)
    hour_shift = min(hour_shift, 24.0 - hour_shift)
    
    # If mean shifts by more than 2x standard deviations, flag drift
    if hour_shift > max(3.0, 2.0 * baseline_hour_std):
        drifts.append({
            "entity_id": entity_id,
            "drift_metric": "login_hours",
            "deviation_value": hour_shift,
            "description": f"Login hours shifted by {hour_shift:.1f} hours (Baseline: {baseline_hour_mean:.1f}, Recent: {recent_hour_mean:.1f})."
        })
        
    # 2. Resource breadth shift check
    # Check if the number of unique resources accessed per week has increased significantly
    recent_resources = {e["resource_accessed"] for e in recent_events}
    allowed_resources = {r["name"] for r in entity_profile.get("allowed_resources", [])}
    
    # Calculate Jaccard similarity or count new resources
    new_res_count = len(recent_resources - allowed_resources)
    if new_res_count >= 5:
        drifts.append({
            "entity_id": entity_id,
            "drift_metric": "resource_distribution",
            "deviation_value": float(new_res_count),
            "description": f"Entity accessed {new_res_count} new resources outside typical baseline profiles."
        })
        
    return drifts
