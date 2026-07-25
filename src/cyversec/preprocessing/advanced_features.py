"""Causal breadth, transition, and entropy features."""

from collections import Counter, deque
from math import log2

import numpy as np
import pandas as pd


def _entropy(counter):
    total = sum(counter.values())
    if total <= 1:
        return 0.0
    return float(-sum((count / total) * log2(count / total) for count in counter.values()))


def extract_advanced_features(df: pd.DataFrame) -> pd.DataFrame:
    output = df.copy()
    histories = {}
    results = {}
    for index, row in output.sort_values(["timestamp", "event_id"], kind="stable").iterrows():
        entity = row["entity_id"]
        timestamp = pd.Timestamp(row["timestamp"])
        state = histories.setdefault(
            entity,
            {"events": deque(), "actions": Counter(), "transitions": Counter(), "last_action": None},
        )
        while state["events"] and timestamp - state["events"][0][0] > pd.Timedelta(days=7):
            state["events"].popleft()
        resources_5m = {
            resource for ts, resource, _, _ in state["events"]
            if timestamp - ts <= pd.Timedelta(minutes=5)
        }
        resources_60m = {
            resource for ts, resource, _, _ in state["events"]
            if timestamp - ts <= pd.Timedelta(minutes=60)
        }
        resource_types_60m = {
            resource_type for ts, _, resource_type, _ in state["events"]
            if timestamp - ts <= pd.Timedelta(minutes=60)
        }
        previous_action = state["last_action"]
        transition_count = sum(state["transitions"].values())
        transition = (previous_action, row["action"])
        transition_probability = (
            state["transitions"][transition] / transition_count
            if previous_action is not None and transition_count
            else 1.0
        )
        results[index] = {
            "distinct_resources_5m": float(len(resources_5m | {row["resource_accessed"]})),
            "distinct_resources_60m": float(len(resources_60m | {row["resource_accessed"]})),
            "distinct_resource_types_60m": float(
                len(resource_types_60m | {row["resource_type"]})
            ),
            "resource_breadth_growth_60m": float(row["resource_accessed"] not in resources_60m),
            "action_entropy_7d": _entropy(state["actions"]),
            "rare_transition_score": float(1.0 - transition_probability),
        }
        if previous_action is not None:
            state["transitions"][transition] += 1
        state["actions"][row["action"]] += 1
        state["last_action"] = row["action"]
        state["events"].append(
            (timestamp, row["resource_accessed"], row["resource_type"], row["action"])
        )
    for column in next(iter(results.values())).keys() if results else []:
        output[column] = [results[index][column] for index in output.index]
    output["graph_degree_growth"] = output["graph_entity_degree"].astype(float)
    return output
