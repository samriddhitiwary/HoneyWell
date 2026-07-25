from typing import Dict, Any, List

def format_comparison_narrative(comparisons: List[Dict[str, Any]]) -> List[str]:
    """Generates simple narrative bullet points comparing current activity to historical baseline profiles."""
    narratives = []
    for c in comparisons:
        feat = c.get("feature", "behavior")
        curr = c.get("current_value", "unknown")
        base = c.get("historical_baseline", "unknown")
        
        narratives.append(f"Behavioral shift in {feat}: observed '{curr}' (historical baseline: '{base}').")
        
    return narratives
