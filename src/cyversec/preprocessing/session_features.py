import numpy as np
import pandas as pd
from typing import Dict, Any

def extract_session_features(
    df: pd.DataFrame,
    entity_profiles: Dict[str, Any]
) -> pd.DataFrame:
    """Computes session duration and bytes deviation scores against entity baseline statistics."""
    df = df.copy()
    
    duration_deviations = []
    bytes_deviations = []
    
    for _, row in df.iterrows():
        entity_id = row["entity_id"]
        dur = row["session_duration_seconds"]
        bytes_tf = row["bytes_transferred"]
        
        profile = entity_profiles.get(entity_id)
        if not profile:
            duration_deviations.append(0.0)
            bytes_deviations.append(0.0)
            continue
            
        mean_dur = profile.get("mean_duration", 3600.0)
        mean_bytes = profile.get("mean_bytes", 100000.0)
        std_bytes = profile.get("std_bytes", 30000.0)
        
        # Relative ratio or Z-score for duration (exponential distribution assumption)
        # dur_dev = dur / mean_dur, capped at high value
        dur_dev = dur / max(1.0, mean_dur)
        duration_deviations.append(min(10.0, dur_dev))
        
        # Z-score for bytes transferred
        bytes_dev = (bytes_tf - mean_bytes) / max(1.0, std_bytes)
        bytes_deviations.append(min(10.0, max(0.0, bytes_dev)))
        
    df["session_duration_deviation"] = duration_deviations
    df["bytes_transferred_deviation"] = bytes_deviations
    
    return df
