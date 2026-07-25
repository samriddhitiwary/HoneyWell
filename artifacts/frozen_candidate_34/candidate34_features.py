"""Strictly causal Candidate 34 geography and traversal features."""

from __future__ import annotations

import hashlib
import ipaddress
import math
from collections import Counter, defaultdict, deque
from typing import Any

import numpy as np
import pandas as pd


CANDIDATE34_CONTEXT_COLUMNS = [
    "vpn_or_proxy_indicator",
    "corporate_vpn_egress",
    "known_office_location",
    "remote_work_context",
    "approved_device_change",
    "approved_maintenance_window",
    "scheduled_transfer",
    "disaster_recovery_context",
    "admin_activity_context",
    "legitimate_travel_context",
    "temporary_access_approval",
    "source_asn",
]

CANDIDATE34_FEATURE_COLUMNS = [
    "trusted_location_distance_km",
    "trusted_location_elapsed_hours",
    "trusted_location_velocity_kmh",
    "concurrent_session_distance_km",
    "overlapping_session_flag",
    "country_transition_rarity",
    "location_transition_frequency",
    "same_device_travel_flag",
    "changed_device_travel_flag",
    "source_asn_changed_flag",
    "source_asn_continuity_flag",
    "public_source_ip_flag",
    "impossible_travel_corroboration_count",
    "travel_plausibility_score",
    "impossible_travel_score_c34",
    "new_device_geo_inconsistency",
    "distinct_resources_10m_c34",
    "distinct_resources_1h_c34",
    "distinct_resources_24h_c34",
    "resource_breadth_growth_10m_c34",
    "new_privileged_resource_edge",
    "graph_neighbor_expansion_c34",
    "resource_sensitivity_progression",
    "administrative_protocol_flag",
    "privilege_escalation_command_flag",
    "host_traversal_command_flag",
    "internal_source_ip_flag",
    "source_ip_resource_fanout_1h",
    "source_ip_entity_fanout_1h",
    "auth_anomaly_then_resource_breadth",
    "peer_relative_resource_breadth",
    "lateral_movement_score_c34",
    "legitimate_admin_context_score",
    "legitimate_geo_context_score",
]


def _numeric(row: pd.Series, column: str, default: float = 0.0) -> float:
    try:
        value = float(row.get(column, default))
        return value if math.isfinite(value) else default
    except (TypeError, ValueError):
        return default


def _haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius = 6371.0088
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    value = (
        math.sin(dphi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    )
    return 2.0 * radius * math.asin(math.sqrt(min(1.0, value)))


def _asn(row: pd.Series) -> int:
    source_ip = str(row.get("source_ip", "unknown"))
    try:
        address = ipaddress.ip_address(source_ip)
        prefix = 24 if address.version == 4 else 48
        network = str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
    except ValueError:
        network = source_ip
    digest = hashlib.sha256(network.encode("utf-8")).hexdigest()
    return 64512 + int(digest[:4], 16) % 1024


def _is_internal_ip(value: Any) -> bool:
    try:
        return bool(ipaddress.ip_address(str(value)).is_private)
    except ValueError:
        return False


def _context_defaults(frame: pd.DataFrame) -> pd.DataFrame:
    result = frame.copy()
    for column in CANDIDATE34_CONTEXT_COLUMNS:
        if column not in result:
            result[column] = 0
    for column in CANDIDATE34_CONTEXT_COLUMNS:
        if column == "source_asn":
            result[column] = (
                pd.to_numeric(result[column], errors="coerce")
                .fillna(0)
                .astype("int64")
            )
        else:
            result[column] = (
                pd.to_numeric(result[column], errors="coerce")
                .fillna(0.0)
                .astype("float64")
            )
    return result


def add_candidate34_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Add Candidate 34 signals using current and strictly prior rows only."""
    if frame.empty:
        result = _context_defaults(frame)
        for column in CANDIDATE34_FEATURE_COLUMNS:
            result[column] = pd.Series(dtype=float)
        return result

    result = _context_defaults(frame)
    result["_c34_original_order"] = np.arange(len(result))
    result["timestamp"] = pd.to_datetime(result["timestamp"])
    result = result.sort_values(["timestamp", "event_id"], kind="stable").reset_index(
        drop=True
    )

    entity_history: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    source_history: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    active_sessions: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    last_trusted: dict[str, dict[str, Any]] = {}
    seen_resources: dict[str, set[str]] = defaultdict(set)
    seen_privileged_edges: set[tuple[str, str]] = set()
    transition_counts: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
    transition_totals: Counter[str] = Counter()
    peer_breadth_sum: Counter[tuple[str, str]] = Counter()
    peer_breadth_count: Counter[tuple[str, str]] = Counter()

    output: dict[str, list[float]] = {
        column: [] for column in CANDIDATE34_FEATURE_COLUMNS
    }

    for _, row in result.iterrows():
        timestamp = pd.Timestamp(row["timestamp"])
        entity = str(row.get("entity_id", "unknown"))
        resource = str(row.get("resource_accessed", "unknown"))
        source_ip = str(row.get("source_ip", "unknown"))
        session = str(row.get("session_id", "unknown"))
        country = str(row.get("country", "unknown"))
        device = str(row.get("device_id", "unknown"))
        latitude = _numeric(row, "latitude")
        longitude = _numeric(row, "longitude")
        sensitivity = _numeric(row, "resource_sensitivity")
        current_asn = _asn(row)
        command = str(row.get("command_sequence", "")).lower()
        protocol = str(row.get("protocol", "")).lower()
        action = str(row.get("action", "")).lower()
        auth_status = str(row.get("auth_status", "")).lower()

        history = entity_history[entity]
        while history and history[0]["timestamp"] < timestamp - pd.Timedelta(hours=24):
            history.popleft()
        recent_10m = [
            item for item in history
            if item["timestamp"] >= timestamp - pd.Timedelta(minutes=10)
        ]
        recent_1h = [
            item for item in history
            if item["timestamp"] >= timestamp - pd.Timedelta(hours=1)
        ]

        resources_10m = {item["resource"] for item in recent_10m}
        resources_1h = {item["resource"] for item in recent_1h}
        resources_24h = {item["resource"] for item in history}
        distinct_10m = float(len(resources_10m | {resource}))
        distinct_1h = float(len(resources_1h | {resource}))
        distinct_24h = float(len(resources_24h | {resource}))
        breadth_growth = max(0.0, distinct_10m - float(len(resources_10m)))

        previous = last_trusted.get(entity)
        if previous is None:
            distance = 0.0
            elapsed_hours = 0.0
            velocity = 0.0
            same_device = 0.0
            changed_device = 0.0
            asn_changed = 0.0
            asn_continuity = 0.0
            transition_rarity = 0.0
            transition_frequency = 0.0
        else:
            distance = _haversine(
                previous["latitude"],
                previous["longitude"],
                latitude,
                longitude,
            )
            elapsed_hours = max(
                0.0,
                (timestamp - previous["timestamp"]).total_seconds() / 3600.0,
            )
            velocity = distance / max(elapsed_hours, 1.0 / 3600.0)
            same_device = float(device == previous["device"] and distance >= 500.0)
            changed_device = float(device != previous["device"] and distance >= 500.0)
            asn_changed = float(current_asn != previous["asn"])
            asn_continuity = float(current_asn == previous["asn"])
            transition = (previous["country"], country)
            prior_count = transition_counts[entity][transition]
            transition_rarity = 1.0 / (1.0 + prior_count)
            transition_frequency = prior_count / max(1, transition_totals[entity])

        concurrent_distances = []
        sessions = active_sessions[entity]
        for key in list(sessions):
            if sessions[key]["end"] < timestamp:
                del sessions[key]
        for key, active in sessions.items():
            if key != session:
                concurrent_distances.append(
                    _haversine(
                        active["latitude"],
                        active["longitude"],
                        latitude,
                        longitude,
                    )
                )
        concurrent_distance = max(concurrent_distances, default=0.0)
        overlapping = float(bool(concurrent_distances))

        public_ip = float(not _is_internal_ip(source_ip))
        velocity_signal = float(velocity >= 900.0 and distance >= 500.0)
        concurrent_signal = float(concurrent_distance >= 500.0)
        corroboration = (
            velocity_signal
            + concurrent_signal
            + changed_device
            + asn_changed
            + public_ip
        )
        legitimate_geo = min(
            1.0,
            _numeric(row, "corporate_vpn_egress")
            + _numeric(row, "known_office_location")
            + _numeric(row, "remote_work_context")
            + _numeric(row, "legitimate_travel_context"),
        )
        proxy_only = min(
            1.0,
            _numeric(row, "vpn_or_proxy_indicator")
            * (1.0 - _numeric(row, "corporate_vpn_egress")),
        )
        speed_score = min(1.0, max(0.0, (velocity - 500.0) / 2500.0))
        travel_plausibility = speed_score * (1.0 - 0.85 * legitimate_geo)
        travel_score = (
            speed_score
            * min(1.0, 0.35 + 0.18 * corroboration)
            * (1.0 - 0.75 * legitimate_geo)
            * (1.0 - 0.25 * proxy_only)
        )
        new_device_geo = float(
            changed_device > 0 and distance >= 500.0 and legitimate_geo == 0
        )

        new_privileged_edge = float(
            sensitivity >= 4.0 and (entity, resource) not in seen_privileged_edges
        )
        neighbor_expansion = float(resource not in seen_resources[entity])
        recent_max_sensitivity = max(
            [item["sensitivity"] for item in recent_1h], default=sensitivity
        )
        sensitivity_progression = max(0.0, sensitivity - recent_max_sensitivity)
        admin_protocol = float(
            protocol in {"ssh", "rdp", "winrm", "smb", "telnet"}
        )
        privilege_command = float(
            any(
                token in command
                for token in (
                    "privileged",
                    "token_use",
                    "sudo",
                    "escalat",
                    "fetch_privileges",
                )
            )
        )
        traversal_command = float(
            any(
                token in command
                for token in (
                    "remote",
                    "service_probe",
                    "host",
                    "psexec",
                    "wmic",
                    "ssh",
                    "token_use",
                )
            )
        )
        internal_ip = float(_is_internal_ip(source_ip))

        source_events = source_history[source_ip]
        while (
            source_events
            and source_events[0]["timestamp"] < timestamp - pd.Timedelta(hours=1)
        ):
            source_events.popleft()
        source_resource_fanout = float(
            len({item["resource"] for item in source_events} | {resource})
        )
        source_entity_fanout = float(
            len({item["entity"] for item in source_events} | {entity})
        )
        recent_auth_failures = sum(item["auth_failure"] for item in recent_1h)
        auth_then_breadth = float(recent_auth_failures > 0) * distinct_1h

        peer_key = (
            str(row.get("entity_type", "unknown")),
            str(row.get("department_or_group", "unknown")),
        )
        peer_mean = peer_breadth_sum[peer_key] / max(
            1, peer_breadth_count[peer_key]
        )
        peer_relative_breadth = distinct_1h / max(1.0, peer_mean)
        legitimate_admin = min(
            1.0,
            _numeric(row, "admin_activity_context")
            + _numeric(row, "approved_maintenance_window")
            + _numeric(row, "temporary_access_approval")
            + _numeric(row, "disaster_recovery_context"),
        )
        lateral_raw = (
            0.16 * min(1.0, distinct_10m / 5.0)
            + 0.13 * min(1.0, distinct_1h / 8.0)
            + 0.10 * new_privileged_edge
            + 0.10 * neighbor_expansion
            + 0.10 * min(1.0, sensitivity_progression / 3.0)
            + 0.10 * admin_protocol
            + 0.10 * privilege_command
            + 0.08 * traversal_command
            + 0.07 * min(1.0, source_resource_fanout / 6.0)
            + 0.06 * min(1.0, auth_then_breadth / 6.0)
        )
        lateral_score = lateral_raw * (1.0 - 0.80 * legitimate_admin)

        values = {
            "trusted_location_distance_km": distance,
            "trusted_location_elapsed_hours": elapsed_hours,
            "trusted_location_velocity_kmh": velocity,
            "concurrent_session_distance_km": concurrent_distance,
            "overlapping_session_flag": overlapping,
            "country_transition_rarity": transition_rarity,
            "location_transition_frequency": transition_frequency,
            "same_device_travel_flag": same_device,
            "changed_device_travel_flag": changed_device,
            "source_asn_changed_flag": asn_changed,
            "source_asn_continuity_flag": asn_continuity,
            "public_source_ip_flag": public_ip,
            "impossible_travel_corroboration_count": corroboration,
            "travel_plausibility_score": travel_plausibility,
            "impossible_travel_score_c34": travel_score,
            "new_device_geo_inconsistency": new_device_geo,
            "distinct_resources_10m_c34": distinct_10m,
            "distinct_resources_1h_c34": distinct_1h,
            "distinct_resources_24h_c34": distinct_24h,
            "resource_breadth_growth_10m_c34": breadth_growth,
            "new_privileged_resource_edge": new_privileged_edge,
            "graph_neighbor_expansion_c34": neighbor_expansion,
            "resource_sensitivity_progression": sensitivity_progression,
            "administrative_protocol_flag": admin_protocol,
            "privilege_escalation_command_flag": privilege_command,
            "host_traversal_command_flag": traversal_command,
            "internal_source_ip_flag": internal_ip,
            "source_ip_resource_fanout_1h": source_resource_fanout,
            "source_ip_entity_fanout_1h": source_entity_fanout,
            "auth_anomaly_then_resource_breadth": auth_then_breadth,
            "peer_relative_resource_breadth": peer_relative_breadth,
            "lateral_movement_score_c34": lateral_score,
            "legitimate_admin_context_score": legitimate_admin,
            "legitimate_geo_context_score": legitimate_geo,
        }
        for column in CANDIDATE34_FEATURE_COLUMNS:
            output[column].append(float(values[column]))

        # Update state only after the current row has been featurized.
        duration = max(0.0, _numeric(row, "session_duration_seconds"))
        sessions[session] = {
            "end": timestamp + pd.Timedelta(seconds=duration),
            "latitude": latitude,
            "longitude": longitude,
        }
        auth_failure = int(auth_status == "failure")
        history.append(
            {
                "timestamp": timestamp,
                "resource": resource,
                "sensitivity": sensitivity,
                "auth_failure": auth_failure,
            }
        )
        source_events.append(
            {"timestamp": timestamp, "resource": resource, "entity": entity}
        )
        seen_resources[entity].add(resource)
        if sensitivity >= 4.0:
            seen_privileged_edges.add((entity, resource))
        if previous is not None:
            transition = (previous["country"], country)
            transition_counts[entity][transition] += 1
            transition_totals[entity] += 1
        should_trust = (
            auth_status == "success"
            and (
                previous is None
                or velocity < 900.0
                or legitimate_geo > 0
            )
        )
        if should_trust:
            last_trusted[entity] = {
                "timestamp": timestamp,
                "latitude": latitude,
                "longitude": longitude,
                "country": country,
                "device": device,
                "asn": current_asn,
            }
        peer_breadth_sum[peer_key] += distinct_1h
        peer_breadth_count[peer_key] += 1

    for column, values in output.items():
        result[column] = values
    result = result.sort_values("_c34_original_order", kind="stable").drop(
        columns="_c34_original_order"
    )
    result = result.reset_index(drop=True)
    numeric = result.select_dtypes(include=[np.number]).columns
    result[numeric] = (
        result[numeric].replace([np.inf, -np.inf], 0.0).fillna(0.0)
    )
    return result
