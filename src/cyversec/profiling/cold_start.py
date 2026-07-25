from typing import Dict, Any, Tuple
from cyversec.profiling.global_profile import get_global_baseline
from cyversec.profiling.peer_profiles import get_peer_profile

def resolve_profile_context(
    entity_id: str,
    entity_type: str,
    role: str,
    department: str,
    entity_profile: Dict[str, Any] = None,
    compiled_peers: Dict[str, Dict[str, Any]] = None
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Resolves the profile to use for anomaly detection scoring.
    Returns:
        resolved_profile: Dict
        metadata: Dict (profile_source, profile_maturity, profile_confidence, cold_start_applied)
    """
    if entity_profile:
        # Entity-level profile exists and is active
        metadata = {
            "profile_source": "entity",
            "profile_maturity": entity_profile.get("profile_maturity", "established"),
            "profile_confidence": entity_profile.get("profile_confidence", 0.95),
            "cold_start_applied": False
        }
        return entity_profile, metadata
        
    # Cold start resolution
    # 1. Try peer group fallback
    if compiled_peers:
        peer_prof = get_peer_profile(role, department, compiled_peers)
        if peer_prof:
            metadata = {
                "profile_source": "peer",
                "profile_maturity": "new",
                "profile_confidence": 0.50,
                "cold_start_applied": True
            }
            return peer_prof, metadata
            
    # 2. Try global baseline fallback
    global_prof = get_global_baseline(entity_type)
    metadata = {
        "profile_source": "global",
        "profile_maturity": "new",
        "profile_confidence": 0.20,
        "cold_start_applied": True
    }
    return global_prof, metadata
