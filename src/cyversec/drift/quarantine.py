import json
from datetime import datetime, timedelta
from typing import Dict, Any, List

def process_quarantine_checks(
    entity_profile: Dict[str, Any],
    row: Dict[str, Any],
    risk_score: float,
    anomaly_detected: bool,
    rule_max_severity: float,
    thresholds: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Evaluates new behaviors for quarantine.
    If behavior is safe and repeated, it updates the profile structure.
    """
    profile = entity_profile.copy()
    
    # 1. Baseline Poisoning check: high risk events never update baselines
    update_thresh = thresholds.get("detection", {}).get("profile_update_threshold", 35)
    if risk_score >= update_thresh or anomaly_detected or rule_max_severity >= 0.8:
        return profile  # No baseline updates
        
    # Ensure quarantine metadata exists
    if "quarantine" not in profile:
        profile["quarantine"] = {"devices": {}, "resources": {}, "locations": {}}
        
    now = datetime.now()
    
    # Check New Device
    if row.get("new_device_flag", 0.0) == 1.0:
        dev_id = row.get("device_id")
        fp = row.get("device_fingerprint")
        os_ver = row.get("os_or_firmware")
        mac = row.get("mac_hash")
        
        if dev_id and dev_id != "unknown" and dev_id != "DEV-UNKNOWN":
            q_devs = profile["quarantine"]["devices"]
            if dev_id not in q_devs:
                q_devs[dev_id] = {
                    "device_id": dev_id,
                    "fingerprint": fp,
                    "os": os_ver,
                    "mac_hash": mac,
                    "count": 1,
                    "first_seen": now.isoformat(),
                    "last_seen": now.isoformat()
                }
            else:
                q_devs[dev_id]["count"] += 1
                q_devs[dev_id]["last_seen"] = now.isoformat()
                
            # Promotion Check: if count >= 10 and observed over 2 days, promote to trusted
            first_seen = datetime.fromisoformat(q_devs[dev_id]["first_seen"])
            if q_devs[dev_id]["count"] >= 10 and (now - first_seen) >= timedelta(days=2):
                # Promote to trusted devices
                if "trusted_devices" not in profile:
                    profile["trusted_devices"] = []
                # Remove from quarantine
                dev_data = q_devs.pop(dev_id)
                profile["trusted_devices"].append({
                    "device_id": dev_data["device_id"],
                    "fingerprint": dev_data["fingerprint"],
                    "os": dev_data["os"],
                    "mac_hash": dev_data["mac_hash"]
                })
                print(f"Promoted device {dev_id} to trusted profile for {profile['entity_id']}.")

    # Check New Resource
    if row.get("new_resource_flag", 0.0) == 1.0:
        res_name = row.get("resource_accessed")
        res_type = row.get("resource_type")
        res_sens = row.get("resource_sensitivity", 1)
        
        if res_name and res_name != "unknown":
            q_res = profile["quarantine"]["resources"]
            if res_name not in q_res:
                q_res[res_name] = {
                    "name": res_name,
                    "type": res_type,
                    "sensitivity": res_sens,
                    "count": 1,
                    "first_seen": now.isoformat(),
                    "last_seen": now.isoformat()
                }
            else:
                q_res[res_name]["count"] += 1
                q_res[res_name]["last_seen"] = now.isoformat()
                
            # Promotion Check: if count >= 5
            if q_res[res_name]["count"] >= 5:
                if "allowed_resources" not in profile:
                    profile["allowed_resources"] = []
                res_data = q_res.pop(res_name)
                profile["allowed_resources"].append({
                    "name": res_data["name"],
                    "type": res_data["type"],
                    "sensitivity": res_data["sensitivity"]
                })
                print(f"Promoted resource {res_name} to allowed list for {profile['entity_id']}.")
                
    return profile
