"""Behavioral profiles learned from trusted observations, never generator intent."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterable, Optional, Set, Tuple

import numpy as np
import pandas as pd


MIN_PERSONAL_EVENTS = 10


def _profile_from_frame(entity_id: str, frame: pd.DataFrame) -> Dict[str, Any]:
    timestamps = pd.to_datetime(frame["timestamp"])
    observed_days = max(1.0, (timestamps.max() - timestamps.min()).total_seconds() / 86400.0)
    hours = timestamps.dt.hour + timestamps.dt.minute / 60.0
    devices = (
        frame[
            ["device_id", "device_fingerprint", "os_or_firmware", "mac_hash"]
        ]
        .drop_duplicates("device_id")
        .rename(
            columns={
                "device_fingerprint": "fingerprint",
                "os_or_firmware": "os",
            }
        )
        .to_dict("records")
    )
    resources = (
        frame[["resource_accessed", "resource_type", "resource_sensitivity"]]
        .drop_duplicates("resource_accessed")
        .rename(
            columns={
                "resource_accessed": "name",
                "resource_type": "type",
                "resource_sensitivity": "sensitivity",
            }
        )
        .to_dict("records")
    )
    locations = (
        frame[["country", "city", "latitude", "longitude"]]
        .drop_duplicates(["country", "city"])
        .rename(columns={"latitude": "lat", "longitude": "lon"})
        .to_dict("records")
    )
    count = int(len(frame))
    return {
        "entity_id": entity_id,
        "entity_type": str(frame["entity_type"].iloc[0]),
        "role": str(frame["role"].iloc[0]),
        "department": str(frame["department_or_group"].iloc[0]),
        "observation_count": count,
        "login_hour_mean": float(hours.mean()),
        "login_hour_std": float(max(hours.std(ddof=0), 1.0)),
        "mean_bytes": float(frame["bytes_transferred"].mean()),
        "std_bytes": float(max(frame["bytes_transferred"].std(ddof=0), 1.0)),
        "mean_duration": float(frame["session_duration_seconds"].mean()),
        "access_frequency_per_day": float(count / observed_days),
        "allowed_auth_methods": sorted(frame["auth_method"].astype(str).unique().tolist()),
        "allowed_protocols": sorted(frame["protocol"].astype(str).unique().tolist()),
        "typical_actions": sorted(frame["action"].astype(str).unique().tolist()),
        "trusted_devices": devices,
        "allowed_resources": resources,
        "allowed_locations": locations,
        "profile_maturity": "established" if count >= MIN_PERSONAL_EVENTS else "probationary",
        "profile_confidence": float(min(0.95, count / MIN_PERSONAL_EVENTS)),
        "profile_source": "observed_training",
    }


def learn_observed_profiles(
    events: pd.DataFrame, trusted_event_ids: Optional[Iterable[str]] = None
) -> Dict[str, Dict[str, Any]]:
    """Aggregate profiles from an explicit trusted-event allow-list."""
    frame = events.copy()
    if trusted_event_ids is not None:
        trusted = set(trusted_event_ids)
        frame = frame[frame["event_id"].isin(trusted)]
    if frame.empty:
        return {}
    return {
        str(entity_id): _profile_from_frame(str(entity_id), group)
        for entity_id, group in frame.groupby("entity_id", sort=True)
    }


def compile_observed_peer_profiles(
    profiles: Dict[str, Dict[str, Any]]
) -> Dict[str, Dict[str, Any]]:
    """Combine observed entity profiles into role/department peer baselines."""
    groups: Dict[str, list] = {}
    for profile in profiles.values():
        key = f"{profile.get('department', 'Unknown')}_{profile.get('role', 'Unknown')}"
        groups.setdefault(key, []).append(profile)
    compiled: Dict[str, Dict[str, Any]] = {}
    for key, members in groups.items():
        resource_map: Dict[str, Dict[str, Any]] = {}
        location_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
        devices = []
        for member in members:
            for resource in member.get("allowed_resources", []):
                resource_map[resource["name"]] = resource
            for location in member.get("allowed_locations", []):
                location_map[(location["country"], location["city"])] = location
            devices.extend(member.get("trusted_devices", []))
        compiled[key] = {
            "entity_type": members[0].get("entity_type", "user"),
            "role": members[0].get("role", "Unknown"),
            "department": members[0].get("department", "Unknown"),
            "login_hour_mean": float(np.mean([p["login_hour_mean"] for p in members])),
            "login_hour_std": float(max(np.mean([p["login_hour_std"] for p in members]), 1.0)),
            "mean_bytes": float(np.mean([p["mean_bytes"] for p in members])),
            "std_bytes": float(max(np.mean([p["std_bytes"] for p in members]), 1.0)),
            "mean_duration": float(np.mean([p["mean_duration"] for p in members])),
            "access_frequency_per_day": float(
                np.mean([p["access_frequency_per_day"] for p in members])
            ),
            "allowed_auth_methods": sorted(
                {method for p in members for method in p.get("allowed_auth_methods", [])}
            ),
            "allowed_protocols": sorted(
                {protocol for p in members for protocol in p.get("allowed_protocols", [])}
            ),
            "typical_actions": sorted(
                {action for p in members for action in p.get("typical_actions", [])}
            ),
            "trusted_devices": devices,
            "allowed_resources": list(resource_map.values()),
            "allowed_locations": list(location_map.values()),
            "profile_source": "observed_peer",
        }
    return compiled


def compile_observed_global_profiles(
    events: pd.DataFrame, trusted_event_ids: Iterable[str]
) -> Dict[str, Dict[str, Any]]:
    """Learn entity-type global fallbacks from trusted training observations."""
    trusted = events[events["event_id"].isin(set(trusted_event_ids))]
    result: Dict[str, Dict[str, Any]] = {}
    for entity_type, group in trusted.groupby("entity_type", sort=True):
        profile = _profile_from_frame(f"GLOBAL-{entity_type}", group)
        profile["profile_source"] = "observed_global"
        result[str(entity_type)] = profile
    return result


def resolve_observed_profile(
    entity_id: str,
    entity_type: str,
    role: str,
    department: str,
    entity_profiles: Dict[str, Dict[str, Any]],
    peer_profiles: Dict[str, Dict[str, Any]],
    global_profiles: Dict[str, Dict[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    if entity_id in entity_profiles:
        profile = entity_profiles[entity_id]
        return profile, {
            "profile_source": "entity",
            "profile_maturity": profile.get("profile_maturity", "established"),
            "profile_confidence": float(profile.get("profile_confidence", 0.95)),
            "cold_start_applied": False,
        }
    peer = peer_profiles.get(f"{department}_{role}")
    if peer:
        return peer, {
            "profile_source": "peer",
            "profile_maturity": "new",
            "profile_confidence": 0.5,
            "cold_start_applied": True,
        }
    global_profile = global_profiles.get(entity_type, {})
    return global_profile, {
        "profile_source": "global",
        "profile_maturity": "new",
        "profile_confidence": 0.2 if global_profile else 0.0,
        "cold_start_applied": True,
    }


def resolve_profiles_for_events(
    events: pd.DataFrame,
    entity_profiles: Dict[str, Dict[str, Any]],
    peer_profiles: Dict[str, Dict[str, Any]],
    global_profiles: Dict[str, Dict[str, Any]],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    resolved: Dict[str, Dict[str, Any]] = {}
    metadata: Dict[str, Dict[str, Any]] = {}
    for entity_id, group in events.groupby("entity_id", sort=False):
        row = group.iloc[0]
        resolved[str(entity_id)], metadata[str(entity_id)] = resolve_observed_profile(
            str(entity_id),
            str(row["entity_type"]),
            str(row["role"]),
            str(row["department_or_group"]),
            entity_profiles,
            peer_profiles,
            global_profiles,
        )
    return resolved, metadata
