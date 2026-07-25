from typing import List

def get_recommended_action(
    attack_category: str,
    risk_level: str,
    resource_sensitivity: int,
    reasons: List[str]
) -> str:
    """Generates decision-support recommendations for SOC analysts."""
    if risk_level == "Low":
        return "No action required. Normal behavioral pattern observed."
        
    if attack_category == "brute_force":
        return (
            "1. Block the attacking source IP range at the perimeter firewall.\n"
            "2. Enforce an account lockout policy on the targeted user credential.\n"
            "3. Request the user complete an out-of-band security registration update."
        )
        
    if attack_category == "impossible_travel":
        return (
            "1. Revoke the active session tokens immediately.\n"
            "2. Trigger an immediate MFA step-up challenge.\n"
            "3. Notify the user to verify if they are utilizing an enterprise VPN or proxy."
        )
        
    if attack_category == "credential_stuffing":
        return (
            "1. Place the source IP address in the high-threat blocker list.\n"
            "2. Initiate password reset flows for all targeted user accounts.\n"
            "3. Inspect global directory logs for successful logins from the same source IP."
        )
        
    if attack_category == "credential_misuse":
        return (
            "1. Pause session activity and contact the entity owner to verify authorization.\n"
            "2. Investigate why access was initiated outside business hours.\n"
            "3. Restrict administrative resource permissions until validated."
        )
        
    if attack_category == "lateral_movement":
        return (
            "1. Isolate the compromised source host/device from the corporate network segmentation.\n"
            "2. Audit active credential permissions on the accessed sensitive databases/HMIs.\n"
            "3. Check for concurrent command terminal executions (e.g. system scans)."
        )
        
    if attack_category == "device_spoofing":
        return (
            "1. Revoke connection certificates/credentials associated with this Device ID.\n"
            "2. Verify client MAC hash and physical firmware status at the field site.\n"
            "3. Reject telemetry data from this endpoint until verified."
        )
        
    if attack_category == "low_and_slow_exfiltration":
        return (
            "1. Cap the bytes transfer rate limits on the target cloud storage repository.\n"
            "2. Review backup scheduling policies to align with corporate profiles.\n"
            "3. Inspect transfer logs for sensitive data classifications (PII/IP)."
        )
        
    if attack_category == "suspicious_unknown":
        return (
            "1. Review the historical timeline for this entity to identify anomalous trends.\n"
            "2. Verify if the user has transitioned roles, departments, or geographical locations.\n"
            "3. Monitor subsequent session actions closely."
        )
        
    # Default fallback
    if risk_level in ["High", "Very High", "Critical"]:
        return "Initiate incident response procedures. Isolate the entity and revoke directory credentials."
        
    return "Inspect recent event sequence details. Review device fingerprint state."
