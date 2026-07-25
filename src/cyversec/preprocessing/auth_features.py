import pandas as pd
import numpy as np
from typing import Dict, Any

def extract_auth_features(df: pd.DataFrame, thresholds: Dict[str, Any]) -> pd.DataFrame:
    """Extracts authentication-status and source-IP/network features."""
    df = df.copy()
    
    # 1. Basic flags
    df["auth_failed_flag"] = (df["auth_status"] == "failure").astype(float)
    df["auth_success_flag"] = (df["auth_status"] == "success").astype(float)
    
    # Ensure sorted order for rolling aggregations
    df["temp_idx"] = range(len(df))
    df = df.sort_values("timestamp")
    
    # Convert timestamp to unique DatetimeIndex to prevent duplicate index alignment errors
    timestamps = pd.to_datetime(df["timestamp"])
    df.index = timestamps + pd.to_timedelta(np.arange(len(df)), unit="us")
    
    # Map target columns to integer category codes to support rolling.nunique() in all pandas versions
    df["entity_id_code"] = df["entity_id"].astype("category").cat.codes
    df["source_ip_code"] = df["source_ip"].astype("category").cat.codes
    
    # 2. Source IP Fan-out (number of unique accounts attempted from this IP in rolling windows)
    # We use closed='right' to only include past events up to the current event timestamp
    df["ip_entity_count_5m"] = df.groupby("source_ip")["entity_id_code"].rolling("5min", closed="right").nunique().reset_index(level=0, drop=True)
    df["ip_entity_count_15m"] = df.groupby("source_ip")["entity_id_code"].rolling("15min", closed="right").nunique().reset_index(level=0, drop=True)
    df["ip_entity_count_60m"] = df.groupby("source_ip")["entity_id_code"].rolling("60min", closed="right").nunique().reset_index(level=0, drop=True)
    
    # 3. Source IP Failure counts in rolling windows
    df["ip_failures_5m"] = df.groupby("source_ip")["auth_failed_flag"].rolling("5min", closed="right").sum().reset_index(level=0, drop=True)
    df["ip_failures_15m"] = df.groupby("source_ip")["auth_failed_flag"].rolling("15min", closed="right").sum().reset_index(level=0, drop=True)
    
    # 4. Entity IP Fan-in (number of unique source IPs used by this entity in rolling windows)
    df["entity_ip_count_60m"] = df.groupby("entity_id")["source_ip_code"].rolling("60min", closed="right").nunique().reset_index(level=0, drop=True)
    
    # 5. Shared device fingerprint across many entities
    df["fingerprint_entity_count_60m"] = df.groupby("device_fingerprint")["entity_id_code"].rolling("60min", closed="right").nunique().reset_index(level=0, drop=True)
    
    # Clean up temporary code columns
    df = df.drop(columns=["entity_id_code", "source_ip_code"])
    
    # Clean up index and sort back to original order
    df.index = range(len(df))
    df = df.sort_values("temp_idx").drop(columns=["temp_idx"])
    
    # Fill NaN values from rolling aggregations
    rolling_cols = [
        "ip_entity_count_5m", "ip_entity_count_15m", "ip_entity_count_60m",
        "ip_failures_5m", "ip_failures_15m", "entity_ip_count_60m",
        "fingerprint_entity_count_60m"
    ]
    for col in rolling_cols:
        df[col] = df[col].fillna(1.0 if "count" in col else 0.0)
        
    return df
