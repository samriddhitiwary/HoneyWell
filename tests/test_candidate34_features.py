from __future__ import annotations

import pandas as pd

from cyversec.candidate34.features import (
    CANDIDATE34_FEATURE_COLUMNS,
    add_candidate34_features,
)


def _events() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "event_id": "e1",
                "timestamp": "2026-01-01T00:00:00",
                "entity_id": "u1",
                "session_id": "s1",
                "latitude": 0.0,
                "longitude": 0.0,
                "country": "A",
                "device_id": "d1",
                "source_ip": "10.1.1.1",
                "resource_accessed": "r1",
                "resource_sensitivity": 1,
                "protocol": "HTTPS",
                "command_sequence": "read",
                "action": "login",
                "auth_status": "success",
                "session_duration_seconds": 3600,
                "entity_type": "user",
                "department_or_group": "engineering",
            },
            {
                "event_id": "e2",
                "timestamp": "2026-01-01T00:30:00",
                "entity_id": "u1",
                "session_id": "s2",
                "latitude": 40.0,
                "longitude": 100.0,
                "country": "B",
                "device_id": "d2",
                "source_ip": "198.51.100.7",
                "resource_accessed": "r2",
                "resource_sensitivity": 5,
                "protocol": "SSH",
                "command_sequence": "service_probe,token_use",
                "action": "execute",
                "auth_status": "success",
                "session_duration_seconds": 100,
                "entity_type": "user",
                "department_or_group": "engineering",
            },
        ]
    )


def test_candidate34_features_are_causal_under_future_append():
    first = _events().iloc[:1].copy()
    initial = add_candidate34_features(first)
    extended = add_candidate34_features(_events())
    for column in CANDIDATE34_FEATURE_COLUMNS:
        assert initial.loc[0, column] == extended.loc[0, column]


def test_candidate34_corroborates_impossible_travel_and_lateral_movement():
    result = add_candidate34_features(_events())
    suspicious = result.iloc[1]
    assert suspicious["trusted_location_velocity_kmh"] > 900
    assert suspicious["impossible_travel_corroboration_count"] >= 3
    assert suspicious["impossible_travel_score_c34"] > 0
    assert suspicious["new_privileged_resource_edge"] == 1
    assert suspicious["administrative_protocol_flag"] == 1
    assert suspicious["host_traversal_command_flag"] == 1
    assert suspicious["lateral_movement_score_c34"] > 0


def test_candidate34_asn_continuity_uses_network_prefix():
    events = _events()
    events.loc[1, ["latitude", "longitude", "country", "device_id"]] = [
        0.0,
        0.0,
        "A",
        "d1",
    ]
    events.loc[0, "source_ip"] = "10.10.20.4"
    events.loc[1, "source_ip"] = "10.10.20.211"
    result = add_candidate34_features(events)
    assert result.loc[1, "source_asn_continuity_flag"] == 1
    assert result.loc[1, "source_asn_changed_flag"] == 0
