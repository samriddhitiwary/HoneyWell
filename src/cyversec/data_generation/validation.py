import os
import pandas as pd
from pathlib import Path
from typing import Dict, Any

def validate_generated_data() -> Dict[str, Any]:
    """Runs data quality validation checks on the raw and ground-truth generated files."""
    project_root = Path(__file__).resolve().parents[3]
    raw_file = project_root / "data" / "raw" / "raw_events.csv"
    gt_file = project_root / "data" / "ground_truth" / "event_labels.csv"
    
    results = {
        "raw_events_exists": raw_file.exists(),
        "event_labels_exists": gt_file.exists(),
        "validation_passed": True,
        "errors": []
    }
    
    if not results["raw_events_exists"] or not results["event_labels_exists"]:
        results["validation_passed"] = False
        results["errors"].append("Missing raw_events.csv or event_labels.csv file")
        return results
        
    df_raw = pd.read_csv(raw_file)
    df_gt = pd.read_csv(gt_file)
    
    # 1. Schema completeness check
    required_raw_cols = [
        "event_id", "session_id", "entity_id", "entity_type", "role", "department_or_group",
        "timestamp", "source_ip", "country", "city", "latitude", "longitude",
        "resource_accessed", "resource_type", "resource_sensitivity", "action",
        "auth_method", "auth_status", "failure_reason", "session_duration_seconds",
        "bytes_transferred", "command_sequence", "device_id", "device_fingerprint",
        "os_or_firmware", "mac_hash", "protocol", "previous_event_timestamp", "split"
    ]
    
    missing_raw = [col for col in required_raw_cols if col not in df_raw.columns]
    if missing_raw:
        results["validation_passed"] = False
        results["errors"].append(f"Missing columns in raw_events: {missing_raw}")
        
    # 2. Check that raw events do NOT contain ground truth label columns (prevent leak)
    leakage_cols = ["label", "anomaly_type", "attack_campaign_id"]
    leaked = [col for col in leakage_cols if col in df_raw.columns]
    if leaked:
        results["validation_passed"] = False
        results["errors"].append(f"LABEL LEAKAGE ERROR: Ground truth columns {leaked} found in raw_events.csv!")

    # 3. Row count check
    if len(df_raw) != len(df_gt):
        results["validation_passed"] = False
        results["errors"].append(f"Length mismatch: raw={len(df_raw)}, ground_truth={len(df_gt)}")
        
    # 4. Check unique event IDs
    if df_raw["event_id"].duplicated().any():
        results["validation_passed"] = False
        results["errors"].append("Duplicate event IDs found in raw_events")
        
    # 5. Timestamp validation
    try:
        timestamps = pd.to_datetime(df_raw["timestamp"])
        if not timestamps.is_monotonic_increasing:
            # We sort them during generation, but just in case
            results["validation_passed"] = False
            results["errors"].append("Timestamps are not chronologically sorted")
    except Exception as e:
        results["validation_passed"] = False
        results["errors"].append(f"Failed to validate timestamps: {str(e)}")
        
    # 6. Latitude/Longitude check
    lat_ok = df_raw["latitude"].between(-90.0, 90.0).all()
    lon_ok = df_raw["longitude"].between(-180.0, 180.0).all()
    if not (lat_ok and lon_ok):
        results["validation_passed"] = False
        results["errors"].append("Invalid coordinates found (lat must be [-90, 90], lon [-180, 180])")
        
    # 7. Check disjoint campaign splits
    train_camps = set(df_gt[df_raw["split"] == "train"]["attack_campaign_id"].dropna())
    val_camps = set(df_gt[df_raw["split"] == "val"]["attack_campaign_id"].dropna())
    test_camps = set(df_gt[df_raw["split"] == "test"]["attack_campaign_id"].dropna())
    
    if not train_camps.isdisjoint(val_camps):
        results["validation_passed"] = False
        results["errors"].append("Campaign overlap between train and val splits!")
    if not train_camps.isdisjoint(test_camps):
        results["validation_passed"] = False
        results["errors"].append("Campaign overlap between train and test splits!")
    if not val_camps.isdisjoint(test_camps):
        results["validation_passed"] = False
        results["errors"].append("Campaign overlap between val and test splits!")
        
    print(f"Data quality validation complete. Status: {'SUCCESS' if results['validation_passed'] else 'FAILED'}")
    if results["errors"]:
        print(f"Validation errors: {results['errors']}")
        
    return results

if __name__ == "__main__":
    validate_generated_data()
