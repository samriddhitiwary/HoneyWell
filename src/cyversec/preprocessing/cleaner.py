import pandas as pd

def clean_events(df: pd.DataFrame) -> pd.DataFrame:
    """Standardizes types, handles missing values, and prepares the dataframe for feature engineering."""
    df = df.copy()
    
    # Standardize types
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    if "previous_event_timestamp" in df.columns:
        df["previous_event_timestamp"] = pd.to_datetime(df["previous_event_timestamp"])
        
    # Standardize numeric columns
    numeric_cols = ["latitude", "longitude", "resource_sensitivity", "session_duration_seconds", "bytes_transferred"]
    for col in numeric_cols:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
            
    # Standardize categoricals
    cat_cols = ["entity_type", "action", "auth_method", "auth_status", "protocol"]
    for col in cat_cols:
        if col in df.columns:
            df[col] = df[col].astype(str).str.lower().fillna("unknown")
            
    # Fill remaining string columns
    str_cols = ["session_id", "source_ip", "country", "city", "resource_accessed", "resource_type",
                "failure_reason", "command_sequence", "device_id", "device_fingerprint", "os_or_firmware", "mac_hash"]
    for col in str_cols:
        if col in df.columns:
            df[col] = df[col].fillna("unknown")
            
    return df
