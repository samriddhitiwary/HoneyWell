import pandas as pd

from cyversec.preprocessing.graph_features import extract_graph_features
from cyversec.profiling.observed_profiles import resolve_observed_profile


def _event(event_id, timestamp, resource):
    return {
        "event_id": event_id,
        "timestamp": pd.Timestamp(timestamp),
        "entity_id": "E1",
        "entity_type": "user",
        "resource_accessed": resource,
        "resource_type": "server",
    }


def test_graph_updates_after_not_before_current_event():
    frame = pd.DataFrame(
        [
            _event("A", "2026-01-01 00:00:00", "R1"),
            _event("B", "2026-01-01 00:01:00", "R1"),
        ]
    )
    featured = extract_graph_features(frame, {}, update_event_ids={"A", "B"})
    assert featured["graph_new_edge_flag"].tolist() == [1.0, 0.0]
    assert featured["graph_entity_degree"].tolist() == [0.0, 1.0]


def test_future_event_cannot_change_earlier_graph_feature():
    first = pd.DataFrame([_event("A", "2026-01-01 00:00:00", "R1")])
    extended = pd.DataFrame(
        [
            _event("A", "2026-01-01 00:00:00", "R1"),
            _event("B", "2026-01-01 00:01:00", "R2"),
        ]
    )
    left = extract_graph_features(first, {}, update_event_ids={"A"})
    right = extract_graph_features(extended, {}, update_event_ids={"A", "B"})
    assert left.loc[0, "graph_new_edge_flag"] == right.loc[0, "graph_new_edge_flag"]
    assert left.loc[0, "graph_entity_degree"] == right.loc[0, "graph_entity_degree"]


def test_unseen_entity_uses_peer_then_global_fallback():
    peer = {"Ops_Engineer": {"mean_bytes": 100.0}}
    profile, metadata = resolve_observed_profile(
        "UNSEEN", "user", "Engineer", "Ops", {}, peer, {}
    )
    assert profile["mean_bytes"] == 100.0
    assert metadata == {
        "profile_source": "peer",
        "profile_maturity": "new",
        "profile_confidence": 0.5,
        "cold_start_applied": True,
    }
    _, global_metadata = resolve_observed_profile(
        "UNSEEN", "user", "Missing", "Missing", {}, {}, {"user": {"mean_bytes": 50.0}}
    )
    assert global_metadata["profile_source"] == "global"
    assert global_metadata["cold_start_applied"] is True
