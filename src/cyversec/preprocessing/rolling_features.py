import pandas as pd
from typing import Dict, Any

def extract_rolling_features(df: pd.DataFrame, thresholds: Dict[str, Any]) -> pd.DataFrame:
    """Computes rolling counts of events, bytes, and failures for each entity."""
    df = df.copy()
    
    # Store indices
    df["temp_idx"] = range(len(df))
    df = df.sort_values("timestamp")
    
    # Convert index to unique datetime index to prevent duplicate index alignment errors
    import numpy as np
    timestamps = pd.to_datetime(df["timestamp"])
    df.index = timestamps + pd.to_timedelta(np.arange(len(df)), unit="us")
    
    # 1. Rolling event count
    df["entity_events_5m"] = df.groupby("entity_id")["auth_failed_flag"].rolling("5min", closed="right").count().reset_index(level=0, drop=True)
    df["entity_events_15m"] = df.groupby("entity_id")["auth_failed_flag"].rolling("15min", closed="right").count().reset_index(level=0, drop=True)
    df["entity_events_60m"] = df.groupby("entity_id")["auth_failed_flag"].rolling("60min", closed="right").count().reset_index(level=0, drop=True)
    
    # 2. Rolling cumulative bytes
    df["entity_bytes_60m"] = df.groupby("entity_id")["bytes_transferred"].rolling("60min", closed="right").sum().reset_index(level=0, drop=True)
    df["entity_bytes_24h"] = df.groupby("entity_id")["bytes_transferred"].rolling("24h", closed="right").sum().reset_index(level=0, drop=True)
    df["entity_bytes_3d"] = df.groupby("entity_id")["bytes_transferred"].rolling("3D", closed="right").sum().reset_index(level=0, drop=True)
    df["entity_bytes_7d"] = df.groupby("entity_id")["bytes_transferred"].rolling("7D", closed="right").sum().reset_index(level=0, drop=True)
    df["entity_offhours_ratio_7d"] = (
        df.groupby("entity_id")["off_hours_flag"]
        .rolling("7D", closed="right")
        .mean()
        .reset_index(level=0, drop=True)
    )
    
    # 3. Rolling failure counts
    df["entity_failures_15m"] = df.groupby("entity_id")["auth_failed_flag"].rolling("15min", closed="right").sum().reset_index(level=0, drop=True)
    
    # Reset index and sort back to original order
    df.index = range(len(df))
    df = df.sort_values("temp_idx").drop(columns=["temp_idx"])
    
    # Fill rolling values
    fill_cols = [
        "entity_events_5m", "entity_events_15m", "entity_events_60m",
        "entity_bytes_60m", "entity_bytes_24h", "entity_failures_15m"
        ,"entity_bytes_3d", "entity_bytes_7d", "entity_offhours_ratio_7d"
    ]
    for col in fill_cols:
        df[col] = df[col].fillna(0.0)
    df["transfer_volume_ratio_24h_to_7d"] = (
        df["entity_bytes_24h"]
        / (df["entity_bytes_7d"] / 7.0).clip(lower=1.0)
    ).clip(upper=20.0)
    df["auth_burstiness"] = (
        df["entity_events_5m"]
        / (df["entity_events_60m"] / 12.0).clip(lower=1.0)
    ).clip(upper=20.0)
        
    return df
