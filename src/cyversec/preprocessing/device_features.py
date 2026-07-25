import pandas as pd
from typing import Dict, Any

def extract_device_features(df: pd.DataFrame, entity_profiles: Dict[str, Any]) -> pd.DataFrame:
    """Computes device mismatch features by comparing events against entity profiles."""
    df = df.copy()
    
    new_device_flags = []
    fp_mismatch_flags = []
    os_mismatch_flags = []
    mac_mismatch_flags = []
    
    for _, row in df.iterrows():
        entity_id = row["entity_id"]
        dev_id = row["device_id"]
        fp = row["device_fingerprint"]
        os_ver = row["os_or_firmware"]
        mac = row["mac_hash"]
        
        profile = entity_profiles.get(entity_id)
        if not profile or not profile.get("trusted_devices"):
            # Brand-new user / cold start
            new_device_flags.append(1.0)
            fp_mismatch_flags.append(0.0)
            os_mismatch_flags.append(0.0)
            mac_mismatch_flags.append(0.0)
            continue
            
        trusted_devs = profile["trusted_devices"]
        # Find device by ID
        matched_dev = next((d for d in trusted_devs if d["device_id"] == dev_id), None)
        
        if matched_dev is None:
            # Device ID is new for this user
            new_device_flags.append(1.0)
            fp_mismatch_flags.append(0.0)
            os_mismatch_flags.append(0.0)
            mac_mismatch_flags.append(0.0)
        else:
            new_device_flags.append(0.0)
            # Check fingerprint mismatch
            fp_mismatch_flags.append(float(matched_dev.get("fingerprint") != fp))
            # Check OS mismatch
            os_mismatch_flags.append(float(matched_dev.get("os") != os_ver))
            # Check MAC mismatch
            mac_mismatch_flags.append(float(matched_dev.get("mac_hash") != mac))
            
    df["new_device_flag"] = new_device_flags
    df["device_fingerprint_mismatch"] = fp_mismatch_flags
    df["os_mismatch_flag"] = os_mismatch_flags
    df["mac_mismatch_flag"] = mac_mismatch_flags
    
    return df
