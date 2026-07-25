import numpy as np
from typing import Dict, Any, Tuple

def calculate_fused_risk(
    rule_severity: float,
    statistical_deviation: float,
    isolation_forest_score: float,
    gru_sequence_score: float,
    graph_score: float,
    resource_sensitivity: float,
    context_modifiers: Dict[str, float] = None,
    weights: Dict[str, float] = None,
) -> Tuple[float, str, Dict[str, Any]]:
    """
    Fuses multiple detection engine scores into a single 0-100 risk score.
    Formula:
        Base Risk = 0.20 * Rules + 0.20 * Statistical + 0.20 * Isolation Forest + 0.20 * GRU + 0.10 * Graph + 0.10 * Sensitivity
    Returns:
        final_risk: float [0.0 - 100.0]
        risk_level: str (Low, Medium, High, Very High, Critical)
        contributions: Dict of risk points contributed by each engine (sums to final_risk before modifiers)
    """
    configured_weights = weights or {
        "rules": 0.20,
        "statistical": 0.20,
        "isolation_forest": 0.20,
        "sequence": 0.20,
        "graph": 0.10,
        "resource_criticality": 0.10,
    }
    raw_values = {
        "rules": rule_severity,
        "statistical": statistical_deviation,
        "isolation_forest": isolation_forest_score,
        "sequence": gru_sequence_score,
        "graph": graph_score,
        "resource_criticality": resource_sensitivity,
    }
    unavailable = [
        name
        for name, value in raw_values.items()
        if value is None or not np.isfinite(float(value))
    ]
    active_weight_total = sum(
        float(weight)
        for name, weight in configured_weights.items()
        if name not in unavailable
    )
    if active_weight_total <= 0:
        active_weight_total = 1.0
    active_weights = {
        name: (
            float(weight) / active_weight_total if name not in unavailable else 0.0
        )
        for name, weight in configured_weights.items()
    }
    normalized_values = {
        name: float(np.clip(value, 0.0, 1.0))
        for name, value in raw_values.items()
        if name != "resource_criticality" and name not in unavailable
    }
    if "resource_criticality" not in unavailable:
        normalized_values["resource_criticality"] = float(
            np.clip((float(resource_sensitivity) - 1.0) / 4.0, 0.0, 1.0)
        )
    contributions = {
        name: active_weights.get(name, 0.0) * normalized_values.get(name, 0.0) * 100.0
        for name in configured_weights
    }
    rule_val = normalized_values.get("rules", 0.0)
    
    # 2. Bounded Contextual Modifiers
    modifier_sum = 0.0
    if context_modifiers:
        # Recognized corporate VPN: Reduce impossible-travel rules contribution if flagged
        if context_modifiers.get("corporate_vpn", False):
            # If rules triggered impossible travel (severity = 1.0)
            if rule_val >= 0.8:
                contributions["rules"] = max(0.0, contributions["rules"] - 10.0)
                
        # Unknown commercial proxy or anonymizer increases contextual risk by +5 points
        if context_modifiers.get("commercial_proxy", False):
            modifier_sum += 5.0
            
        # Success following brute force attempts: +15 points
        if context_modifiers.get("success_after_brute_force", False):
            modifier_sum += 15.0
            
        # High confidence attack classifier match: +10 points
        if context_modifiers.get("high_confidence_attack", False):
            modifier_sum += 10.0
            
    base_risk = sum(contributions.values())
    final_risk = float(np.clip(base_risk + modifier_sum, 0.0, 100.0))
    
    # Determine risk bands
    if final_risk < 30.0:
        risk_level = "Low"
    elif final_risk < 50.0:
        risk_level = "Medium"
    elif final_risk < 70.0:
        risk_level = "High"
    elif final_risk < 85.0:
        risk_level = "Very High"
    else:
        risk_level = "Critical"
        
    contributions = {name: float(value) for name, value in contributions.items()}
    contributions["degraded_mode"] = bool(unavailable)
    contributions["unavailable_engines"] = unavailable
    contributions["active_weight_total_before_renormalization"] = float(
        sum(configured_weights.get(name, 0.0) for name in configured_weights if name not in unavailable)
    )
    
    return final_risk, risk_level, contributions
