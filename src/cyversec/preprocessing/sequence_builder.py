import torch
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Tuple

# Mapping actions to index
ACTION_MAP = {"login": 0, "read": 1, "write": 2, "execute": 3, "logout": 4}
SEQUENCE_FEATURE_DIM = 21

def encode_event_vector(row: Dict[str, Any]) -> np.ndarray:
    """Encode a causal event vector for the GRU."""
    action_idx = ACTION_MAP.get(str(row.get("action")).lower(), 1)
    action_one_hot = [1.0 if action_idx == index else 0.0 for index in range(5)]
    auth_failed = 1.0 if str(row.get("auth_status")).lower() == "failure" else 0.0
    hour_sin = row.get("hour_sin", 0.0)
    hour_cos = row.get("hour_cos", 0.0)
    device_disagreement = min(
        1.0, float(row.get("device_attribute_disagreement_count", 0.0)) / 2.0
    )
    protocol_mismatch = row.get("protocol_mismatch_flag", 0.0)
    location_novelty = min(
        1.0,
        float(row.get("nearest_profile_location_km", 0.0)) / 5000.0,
    )
    new_res = row.get("new_resource_flag", 0.0)
    breadth = min(1.0, float(row.get("distinct_resources_5m", 1.0)) / 6.0)
    sens = row.get("resource_sensitivity", 1.0) / 5.0
    bytes_dev = min(1.0, row.get("bytes_transferred_deviation", 0.0) / 10.0)
    dur_dev = min(1.0, row.get("session_duration_deviation", 0.0) / 10.0)
    geo = min(1.0, np.log1p(max(0.0, row.get("geo_velocity_kmh", 0.0))) / np.log1p(10000.0))
    burst = min(1.0, float(row.get("auth_burstiness", 0.0)) / 10.0)
    entropy = min(1.0, float(row.get("action_entropy_7d", 0.0)) / np.log2(5.0))
    rare_transition = row.get("rare_transition_score", 0.0)
    offhours_ratio = row.get("entity_offhours_ratio_7d", 0.0)
    vec = np.array([
        *action_one_hot,
        float(auth_failed),
        float(hour_sin),
        float(hour_cos),
        float(device_disagreement),
        float(protocol_mismatch),
        float(location_novelty),
        float(new_res),
        float(breadth),
        float(sens),
        float(bytes_dev),
        float(dur_dev),
        float(geo),
        float(burst),
        float(entropy),
        float(rare_transition),
        float(offhours_ratio),
    ], dtype=np.float32)
    assert len(vec) == SEQUENCE_FEATURE_DIM
    return vec

def build_entity_sequences(
    df: pd.DataFrame,
    seq_length: int = 10
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Builds sequence inputs for GRU training from a sorted dataframe.
    Returns:
        X: array of shape (N, seq_length, 10)
        y: labels array of shape (N,)
    """
    # Sort events
    df_sorted = df.sort_values("timestamp").copy()
    
    X_list = []
    y_list = []
    event_ids = []
    
    # Pre-encode all rows to vectors
    encoded_vectors = []
    for _, row in df_sorted.iterrows():
        encoded_vectors.append(encode_event_vector(row.to_dict()))
        
    df_sorted["encoded_vector"] = encoded_vectors
    
    # Group by entity to construct temporal sequences
    for entity_id, group in df_sorted.groupby("entity_id"):
        group_vectors = list(group["encoded_vector"])
        group_labels = list(group["label"] if "label" in group.columns else [False]*len(group))
        group_event_ids = list(group["event_id"])
        
        for i in range(len(group_vectors)):
            # Build sequence of length seq_length up to index i
            seq = []
            start_idx = max(0, i - seq_length + 1)
            
            # Fill with padding vectors if history is shorter than seq_length
            padding_needed = seq_length - (i - start_idx + 1)
            for _ in range(padding_needed):
                seq.append(np.zeros(SEQUENCE_FEATURE_DIM, dtype=np.float32))
                
            for j in range(start_idx, i + 1):
                seq.append(group_vectors[j])
                
            X_list.append(np.stack(seq))
            y_list.append(1.0 if group_labels[i] else 0.0)
            event_ids.append(group_event_ids[i])
            
    return np.array(X_list, dtype=np.float32), np.array(y_list, dtype=np.float32), event_ids

def generate_sequence_context(entity_events: List[Dict[str, Any]], seq_length: int = 10) -> Dict[str, Any]:
    """Generates the explainability sequence_context object for inference responses."""
    history = entity_events[-seq_length:] if len(entity_events) > 0 else []
    
    length = len(history)
    privileged_actions = 0
    rare_transitions = 0
    sequence_summary = []
    
    prev_action = None
    for evt in history:
        act = str(evt.get("action", "")).lower()
        res_type = str(evt.get("resource_type", "")).lower()
        
        sequence_summary.append(act)
        
        # Count privileged actions
        if act in ["execute", "write", "dump_table"] or res_type in ["industrial_control", "directory_service"]:
            privileged_actions += 1
            
        # Count rare transitions (e.g. login immediately followed by execute or dump_table)
        if prev_action == "login" and act in ["execute", "write"]:
            rare_transitions += 1
            
        prev_action = act
        
    return {
        "sequence_length": length,
        "rare_transitions": rare_transitions,
        "privileged_actions": privileged_actions,
        "sequence_summary": sequence_summary
    }
