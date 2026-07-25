"""Causal entity, peer, and global behavioral comparison features."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, Iterable, Optional

import numpy as np
import pandas as pd

from cyversec.profiling.observed_profiles import (
    MIN_PERSONAL_EVENTS,
    resolve_observed_profile,
)


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius_km = 6371.0
    phi1, phi2 = np.radians([lat1, lat2])
    delta_phi = np.radians(lat2 - lat1)
    delta_lambda = np.radians(lon2 - lon1)
    value = (
        np.sin(delta_phi / 2.0) ** 2
        + np.cos(phi1) * np.cos(phi2) * np.sin(delta_lambda / 2.0) ** 2
    )
    return float(2.0 * radius_km * np.arcsin(np.sqrt(value)))


def _empty_state(row: pd.Series) -> Dict[str, Any]:
    return {
        "entity_id": str(row["entity_id"]),
        "entity_type": str(row["entity_type"]),
        "role": str(row["role"]),
        "department": str(row["department_or_group"]),
        "count": 0,
        "sum_hour": 0.0,
        "sum_hour_sq": 0.0,
        "sum_bytes": 0.0,
        "sum_bytes_sq": 0.0,
        "sum_duration": 0.0,
        "first_timestamp": None,
        "last_timestamp": None,
        "auth_methods": set(),
        "protocols": set(),
        "actions": set(),
        "devices": {},
        "resources": {},
        "locations": {},
    }


def _state_profile(state: Dict[str, Any]) -> Dict[str, Any]:
    count = state["count"]
    hour_mean = state["sum_hour"] / max(1, count)
    hour_var = max(0.0, state["sum_hour_sq"] / max(1, count) - hour_mean**2)
    byte_mean = state["sum_bytes"] / max(1, count)
    byte_var = max(0.0, state["sum_bytes_sq"] / max(1, count) - byte_mean**2)
    span_days = max(
        1.0,
        (state["last_timestamp"] - state["first_timestamp"]).total_seconds() / 86400.0
        if count > 1
        else 1.0,
    )
    return {
        "entity_id": state["entity_id"],
        "entity_type": state["entity_type"],
        "role": state["role"],
        "department": state["department"],
        "observation_count": count,
        "login_hour_mean": float(hour_mean),
        "login_hour_std": float(max(np.sqrt(hour_var), 1.0)),
        "mean_bytes": float(byte_mean),
        "std_bytes": float(max(np.sqrt(byte_var), 1.0)),
        "mean_duration": float(state["sum_duration"] / max(1, count)),
        "access_frequency_per_day": float(count / span_days),
        "allowed_auth_methods": sorted(state["auth_methods"]),
        "allowed_protocols": sorted(state["protocols"]),
        "typical_actions": sorted(state["actions"]),
        "trusted_devices": list(state["devices"].values()),
        "allowed_resources": list(state["resources"].values()),
        "allowed_locations": list(state["locations"].values()),
    }


def _update_state(state: Dict[str, Any], row: pd.Series) -> None:
    timestamp = pd.Timestamp(row["timestamp"])
    hour = timestamp.hour + timestamp.minute / 60.0
    byte_count = float(row["bytes_transferred"])
    state["count"] += 1
    state["sum_hour"] += hour
    state["sum_hour_sq"] += hour**2
    state["sum_bytes"] += byte_count
    state["sum_bytes_sq"] += byte_count**2
    state["sum_duration"] += float(row["session_duration_seconds"])
    state["first_timestamp"] = state["first_timestamp"] or timestamp
    state["last_timestamp"] = timestamp
    state["auth_methods"].add(str(row["auth_method"]))
    state["protocols"].add(str(row["protocol"]))
    state["actions"].add(str(row["action"]))
    state["devices"][str(row["device_id"])] = {
        "device_id": str(row["device_id"]),
        "fingerprint": str(row["device_fingerprint"]),
        "os": str(row["os_or_firmware"]),
        "mac_hash": str(row["mac_hash"]),
    }
    state["resources"][str(row["resource_accessed"])] = {
        "name": str(row["resource_accessed"]),
        "type": str(row["resource_type"]),
        "sensitivity": float(row["resource_sensitivity"]),
    }
    state["locations"][(str(row["country"]), str(row["city"]))] = {
        "country": str(row["country"]),
        "city": str(row["city"]),
        "lat": float(row["latitude"]),
        "lon": float(row["longitude"]),
    }


def extract_causal_behavior_features(
    df: pd.DataFrame,
    entity_profiles: Optional[Dict[str, Dict[str, Any]]] = None,
    peer_profiles: Optional[Dict[str, Dict[str, Any]]] = None,
    global_profiles: Optional[Dict[str, Dict[str, Any]]] = None,
    update_event_ids: Optional[Iterable[str]] = None,
) -> pd.DataFrame:
    """Compare each event with only frozen or strictly preceding trusted history."""
    output = df.copy()
    entity_profiles = entity_profiles or {}
    peer_profiles = peer_profiles or {}
    global_profiles = global_profiles or {}
    allowed_updates = set(update_event_ids or [])
    states: Dict[str, Dict[str, Any]] = {}
    values: Dict[Any, Dict[str, Any]] = {}

    for index, row in output.sort_values(["timestamp", "event_id"], kind="stable").iterrows():
        entity_id = str(row["entity_id"])
        state = states.get(entity_id)
        if state and state["count"] > 0:
            profile = _state_profile(state)
            mature = state["count"] >= MIN_PERSONAL_EVENTS
            metadata = {
                "profile_source": "entity" if mature else "probationary",
                "profile_maturity": "established" if mature else "probationary",
                "profile_confidence": float(min(0.95, state["count"] / MIN_PERSONAL_EVENTS)),
                "cold_start_applied": not mature,
            }
        else:
            profile, metadata = resolve_observed_profile(
                entity_id,
                str(row["entity_type"]),
                str(row["role"]),
                str(row["department_or_group"]),
                entity_profiles,
                peer_profiles,
                global_profiles,
            )

        fallback_source = metadata["profile_source"] in {"peer", "global"}
        trusted_devices = profile.get("trusted_devices", [])
        matched = next(
            (device for device in trusted_devices if device.get("device_id") == row["device_id"]),
            None,
        )
        # An unseen ID is expected during cold start; peer/global comparison should
        # assess device class attributes rather than treating every ID as malicious.
        peer_os_values = {device.get("os") for device in trusted_devices}
        allowed_locations = profile.get("allowed_locations", [])
        location_pairs = {
            (str(location.get("country")), str(location.get("city")))
            for location in allowed_locations
        }
        if allowed_locations:
            nearest_location_km = min(
                _haversine_km(
                    float(row["latitude"]),
                    float(row["longitude"]),
                    float(location.get("lat", row["latitude"])),
                    float(location.get("lon", row["longitude"])),
                )
                for location in allowed_locations
            )
        else:
            nearest_location_km = 0.0
        new_device = float(
            matched is None
            and not fallback_source
        )
        allowed_resources = {r.get("name") for r in profile.get("allowed_resources", [])}
        allowed_resource_types = {r.get("type") for r in profile.get("allowed_resources", [])}
        mean_duration = float(profile.get("mean_duration", row["session_duration_seconds"] or 1.0))
        mean_bytes = float(profile.get("mean_bytes", row["bytes_transferred"]))
        std_bytes = float(max(profile.get("std_bytes", max(abs(mean_bytes) * 0.25, 1.0)), 1.0))
        values[index] = {
            "new_device_flag": new_device,
            "device_fingerprint_mismatch": float(
                matched is not None and matched.get("fingerprint") != row["device_fingerprint"]
            ),
            "os_mismatch_flag": float(
                (matched is not None and matched.get("os") != row["os_or_firmware"])
                or (
                    fallback_source
                    and bool(peer_os_values)
                    and row["os_or_firmware"] not in peer_os_values
                )
            ),
            "mac_mismatch_flag": float(
                matched is not None and matched.get("mac_hash") != row["mac_hash"]
            ),
            "new_resource_flag": float(
                row["resource_accessed"] not in allowed_resources
                and (
                    not fallback_source
                    or row["resource_type"] not in allowed_resource_types
                )
            ),
            "protocol_mismatch_flag": float(
                bool(profile.get("allowed_protocols"))
                and row["protocol"] not in set(profile.get("allowed_protocols", []))
            ),
            "location_novelty_flag": float(
                bool(location_pairs)
                and (str(row["country"]), str(row["city"])) not in location_pairs
            ),
            "nearest_profile_location_km": float(nearest_location_km),
            "session_duration_deviation": float(
                min(10.0, float(row["session_duration_seconds"]) / max(1.0, mean_duration))
            ),
            "bytes_transferred_deviation": float(
                min(10.0, max(0.0, (float(row["bytes_transferred"]) - mean_bytes) / std_bytes))
            ),
            **metadata,
        }

        if row["event_id"] in allowed_updates:
            state = states.setdefault(entity_id, _empty_state(row))
            _update_state(state, row)

    for column in next(iter(values.values())).keys() if values else []:
        output[column] = [values[index][column] for index in output.index]
    output["privileged_action_flag"] = output["action"].isin(
        ["execute", "write", "dump_table"]
    ).astype(float)
    output["device_attribute_disagreement_count"] = output[
        [
            "device_fingerprint_mismatch",
            "os_mismatch_flag",
            "mac_mismatch_flag",
            "protocol_mismatch_flag",
        ]
    ].sum(axis=1)
    output["confidence_adjusted_novelty"] = output["profile_confidence"] * (
        output["new_device_flag"]
        + output["new_resource_flag"]
        + output["device_attribute_disagreement_count"]
    ) / 3.0
    output["resource_sensitivity"] = output["resource_sensitivity"].fillna(1.0)
    return output
