import numpy as np
import pandas as pd
from typing import Dict, Any

def extract_temporal_features(df: pd.DataFrame, thresholds: Dict[str, Any]) -> pd.DataFrame:
    """Computes temporal features from event timestamps."""
    df = df.copy()
    timestamps = pd.to_datetime(df["timestamp"])
    
    # 1. Hour and cyclical hour
    df["hour_of_day"] = timestamps.dt.hour
    df["hour_sin"] = np.sin(2 * np.pi * df["hour_of_day"] / 24.0)
    df["hour_cos"] = np.cos(2 * np.pi * df["hour_of_day"] / 24.0)
    
    # 2. Weekday and cyclical weekday
    df["day_of_week"] = timestamps.dt.dayofweek
    df["day_sin"] = np.sin(2 * np.pi * df["day_of_week"] / 7.0)
    df["day_cos"] = np.cos(2 * np.pi * df["day_of_week"] / 7.0)
    
    # 3. Weekend indicator
    df["weekend_flag"] = (df["day_of_week"] >= 5).astype(float)
    
    # 4. Off-hours indicator
    off_start = thresholds.get("rules", {}).get("credential_misuse", {}).get("off_hours_start", 20)
    off_end = thresholds.get("rules", {}).get("credential_misuse", {}).get("off_hours_end", 6)
    
    # Check if hour is in off-hours range
    df["off_hours_flag"] = ((df["hour_of_day"] >= off_start) | (df["hour_of_day"] < off_end)).astype(float)
    
    # 5. Time since previous event
    if "previous_event_timestamp" in df.columns:
        prev_ts = pd.to_datetime(df["previous_event_timestamp"])
        # Calculate time diff in seconds, handle NaT by putting 0.0 or a default high value (e.g. -1.0)
        time_diff = (timestamps - prev_ts).dt.total_seconds()
        df["time_since_previous_event"] = time_diff.fillna(-1.0)
    else:
        df["time_since_previous_event"] = -1.0
        
    return df
