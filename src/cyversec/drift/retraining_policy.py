from typing import List, Dict, Any

def check_retraining_trigger(
    drift_events_count: int,
    total_new_scored_events: int,
    drift_threshold_ratio: float = 0.05
) -> bool:
    """
    Determines if model retraining is warranted.
    Triggered when:
        1. Accumulation of drift events exceeds 5% of all scored events.
        2. Scored event count exceeds 10,000 events since last train.
    """
    if total_new_scored_events >= 10000:
        return True
        
    if total_new_scored_events > 100:
        ratio = float(drift_events_count) / float(total_new_scored_events)
        if ratio >= drift_threshold_ratio:
            return True
            
    return False
