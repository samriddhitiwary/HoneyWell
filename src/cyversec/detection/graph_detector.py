import numpy as np
import pandas as pd
from typing import Dict, Any

class GraphAnomalyDetector:
    def __init__(self):
        """Stateless scorer; graph state is supplied through causal features."""
        
    def score_event(self, row: Dict[str, Any]) -> float:
        """
        Heuristically scores network connection anomalies.
        Returns:
            score: Bounded anomaly score [0.0 - 1.0]
        """
        new_edge = float(row.get("graph_new_edge_flag", 0.0))
        ent_deg = float(row.get("graph_entity_degree", 0.0))
        res_deg = float(row.get("graph_resource_degree", 0.0))
        res_sens = float(row.get("resource_sensitivity", 1.0))
        breadth = float(row.get("distinct_resources_5m", 1.0))
        
        score = 0.0
        
        if new_edge == 1.0:
            # 1. Base score for new connection edge
            score += 0.4
            
            # 2. Add weight if target resource is highly sensitive (4-5)
            if res_sens >= 4:
                score += 0.3
                
            # 3. Add weight if resource is rarely accessed by others (low degree)
            if res_deg <= 2.0:
                score += 0.2
        else:
            # Existing edge, but check if there's massive volume anomaly (e.g. lateral scan)
            # If degree is very high and it's accessing a lot of things rapidly
            rolling_60m = float(row.get("entity_events_60m", 0.0))
            if rolling_60m > 15.0:
                score += 0.2
        if breadth >= 4 and res_sens >= 4:
            score += min(0.4, 0.1 * (breadth - 3))
                
        return float(np.clip(score, 0.0, 1.0))
