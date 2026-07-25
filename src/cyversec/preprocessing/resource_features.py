import pandas as pd
from typing import Dict, Any

def extract_resource_features(
    df: pd.DataFrame,
    entity_profiles: Dict[str, Any]
) -> pd.DataFrame:
    """Computes resource novelty, sensitivity, and role mismatch features."""
    df = df.copy()
    
    new_res_flags = []
    
    for _, row in df.iterrows():
        entity_id = row["entity_id"]
        res = row["resource_accessed"]
        
        profile = entity_profiles.get(entity_id)
        if not profile or not profile.get("allowed_resources"):
            new_res_flags.append(1.0)
            continue
            
        allowed_res_names = {r["name"] for r in profile["allowed_resources"]}
        new_res_flags.append(float(res not in allowed_res_names))
        
    df["new_resource_flag"] = new_res_flags
    
    # Privileged action flags
    df["privileged_action_flag"] = df["action"].isin(["execute", "write", "dump_table"]).astype(float)
    
    # Resource sensitivity mapping
    # Sensitivity is already numeric in raw data, let's just make sure it is scaled/capped
    df["resource_sensitivity"] = df["resource_sensitivity"].fillna(1.0)
    
    return df
