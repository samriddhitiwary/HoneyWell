import numpy as np
from typing import Dict, Any, List, Optional

def compile_peer_profiles(entity_profiles: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Compiles peer group baselines by grouping entity profiles by role or department."""
    peer_groups = {}
    
    # Group profiles by role or department
    # For edge devices, group by role ("Edge Sensor")
    for entity_id, p in entity_profiles.items():
        role = p.get("role", "Unknown")
        dept = p.get("department", "Unknown")
        
        # Unique key for peer group
        group_key = f"{dept}_{role}"
        
        if group_key not in peer_groups:
            peer_groups[group_key] = {
                "role": role,
                "department": dept,
                "login_hours": [],
                "bytes": [],
                "durations": [],
                "frequencies": [],
                "resources": set(),
                "locations": []
            }
            
        group = peer_groups[group_key]
        group["login_hours"].append(p.get("login_hour_mean", 12.0))
        group["bytes"].append(p.get("mean_bytes", 100000.0))
        group["durations"].append(p.get("mean_duration", 3600.0))
        group["frequencies"].append(p.get("access_frequency_per_day", 10.0))
        
        for r in p.get("allowed_resources", []):
            group["resources"].add(r["name"])
            
        for loc in p.get("allowed_locations", []):
            if loc not in group["locations"]:
                group["locations"].append(loc)
                
    # Finalize stats (mean and std)
    compiled_peers = {}
    for gkey, g in peer_groups.items():
        compiled_peers[gkey] = {
            "role": g["role"],
            "department": g["department"],
            "login_hour_mean": float(np.mean(g["login_hours"])) if g["login_hours"] else 12.0,
            "login_hour_std": float(np.std(g["login_hours"])) if len(g["login_hours"]) > 1 else 3.0,
            "mean_bytes": float(np.mean(g["bytes"])) if g["bytes"] else 100000.0,
            "mean_duration": float(np.mean(g["durations"])) if g["durations"] else 3600.0,
            "access_frequency_per_day": float(np.mean(g["frequencies"])) if g["frequencies"] else 10.0,
            "allowed_resources": [{"name": rname} for rname in g["resources"]],
            "allowed_locations": g["locations"]
        }
        
    return compiled_peers

def get_peer_profile(
    role: str,
    department: str,
    compiled_peers: Dict[str, Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """Fetches compiled peer profile matching the department and role."""
    key = f"{department}_{role}"
    return compiled_peers.get(key)
