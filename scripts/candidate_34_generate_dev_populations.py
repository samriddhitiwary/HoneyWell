"""Generate Candidate 34 development-only populations.

The existing HLD is deliberately never opened by this script. All outputs live
under artifacts/candidate_34 and use population-specific namespaces, seeds,
identifiers, network pools, resources, commands, and campaign IDs.
"""

from __future__ import annotations

import hashlib
import json
import random
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

import numpy as np
import pandas as pd

from cyversec.data_generation import generator
from cyversec.data_generation.profiles import LOCATIONS


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "artifacts" / "candidate_34"
DATA_OUT = OUT / "dev_populations"

BASE_POPULATIONS = {
    "CHR": ROOT / "data" / "raw" / "raw_events.csv",
    "VLD": ROOT / "data" / "raw" / "validation_events.csv",
    "CLD": ROOT / "data" / "raw" / "cold_start_events.csv",
}

DEV_SPECS: dict[str, dict[str, Any]] = {
    "DEV-A": {
        "seed": 3401,
        "start": datetime(2026, 9, 1),
        "ip_octet": 141,
        "users": 34,
        "services": 8,
        "devices": 22,
        "resources": 22,
        "campaign_overrides": {},
        "scenario_multiplier": 1,
    },
    "DEV-B": {
        "seed": 3402,
        "start": datetime(2026, 9, 15),
        "ip_octet": 142,
        "users": 32,
        "services": 7,
        "devices": 20,
        "resources": 22,
        "campaign_overrides": {"impossible_travel": 40, "lateral_movement": 6},
        "scenario_multiplier": 2,
    },
    "DEV-C": {
        "seed": 3403,
        "start": datetime(2026, 10, 1),
        "ip_octet": 143,
        "users": 32,
        "services": 10,
        "devices": 20,
        "resources": 26,
        "campaign_overrides": {"lateral_movement": 20},
        "scenario_multiplier": 2,
    },
    "DEV-D": {
        "seed": 3404,
        "start": datetime(2026, 10, 15),
        "ip_octet": 144,
        "users": 38,
        "services": 10,
        "devices": 26,
        "resources": 24,
        "campaign_overrides": {},
        "scenario_multiplier": 2,
    },
    "DEV-E": {
        "seed": 3405,
        "start": datetime(2026, 11, 1),
        "ip_octet": 145,
        "users": 44,
        "services": 12,
        "devices": 28,
        "resources": 28,
        "campaign_overrides": {
            "impossible_travel": 25,
            "lateral_movement": 10,
        },
        "scenario_multiplier": 3,
    },
}

CONTEXT_DEFAULTS: dict[str, Any] = {
    "vpn_or_proxy_indicator": 0.0,
    "corporate_vpn_egress": 0.0,
    "known_office_location": 0.0,
    "remote_work_context": 0.0,
    "approved_device_change": 0.0,
    "approved_maintenance_window": 0.0,
    "scheduled_transfer": 0.0,
    "disaster_recovery_context": 0.0,
    "admin_activity_context": 0.0,
    "legitimate_travel_context": 0.0,
    "temporary_access_approval": 0.0,
    "source_asn": 0,
}

SCENARIOS = (
    "corporate_vpn",
    "commercial_proxy",
    "legitimate_travel",
    "remote_work",
    "device_replacement",
    "operating_system_update",
    "firmware_upgrade",
    "new_office_location",
    "temporary_resource_access",
    "administrator_multi_server",
    "scheduled_large_transfer",
    "service_account_expansion",
    "disaster_recovery",
)


class DeterministicUUID:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)

    def __call__(self) -> uuid.UUID:
        return uuid.UUID(int=self.rng.getrandbits(128))


@contextmanager
def deterministic_uuid(seed: int) -> Iterator[None]:
    original = uuid.uuid4
    uuid.uuid4 = DeterministicUUID(seed)  # type: ignore[method-assign]
    try:
        yield
    finally:
        uuid.uuid4 = original  # type: ignore[method-assign]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_record(path: Path) -> dict[str, Any]:
    return {"bytes": path.stat().st_size, "sha256": sha256(path)}


def is_sentinel(value: str) -> bool:
    normalized = str(value).strip().upper()
    return (
        not normalized
        or normalized in {"NAN", "NONE", "NULL", "UNKNOWN", "N/A", "NA"}
        or normalized.endswith("-UNKNOWN")
        or normalized.startswith("UNKNOWN-")
    )


def context_columns(frame: pd.DataFrame) -> pd.DataFrame:
    result = frame.copy()
    for column, value in CONTEXT_DEFAULTS.items():
        result[column] = value
    result["source_asn"] = result["source_ip"].astype(str).map(
        lambda value: 64512 + int(
            hashlib.sha256(value.encode("utf-8")).hexdigest()[:4], 16
        ) % 1024
    )
    return result


def select_rows(
    frame: pd.DataFrame,
    available: set[int],
    count: int,
    rng: np.random.Generator,
    *,
    entity_type: str | None = None,
    role_contains: str | None = None,
) -> list[int]:
    candidates = frame.index[
        frame.index.isin(available)
        & frame["label"].eq(False)
        & frame["anomaly_type"].isin(["normal", "insider_drift"])
    ]
    if entity_type is not None:
        candidates = candidates[frame.loc[candidates, "entity_type"].eq(entity_type)]
    if role_contains is not None:
        candidates = candidates[
            frame.loc[candidates, "role"]
            .astype(str)
            .str.contains(role_contains, case=False, na=False)
        ]
    if len(candidates) < count:
        candidates = frame.index[
            frame.index.isin(available)
            & frame["label"].eq(False)
            & frame["anomaly_type"].isin(["normal", "insider_drift"])
        ]
    chosen = rng.choice(candidates.to_numpy(), size=min(count, len(candidates)), replace=False)
    rows = [int(value) for value in chosen]
    available.difference_update(rows)
    return rows


def apply_hard_normals(
    frame: pd.DataFrame,
    namespace: str,
    seed: int,
    multiplier: int,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    result = context_columns(frame)
    rng = np.random.default_rng(seed + 70000)
    available = set(
        result.index[
            result["label"].eq(False)
            & result["anomaly_type"].isin(["normal", "insider_drift"])
        ]
    )
    metadata: list[dict[str, Any]] = []
    base_count = 12 * multiplier
    geo_count = 18 * multiplier if namespace == "DEV-B" else base_count
    lateral_count = 18 * multiplier if namespace == "DEV-C" else base_count
    precision_count = 20 * multiplier if namespace == "DEV-E" else base_count

    def mark(rows: list[int], scenario: str) -> None:
        for index in rows:
            metadata.append(
                {
                    "event_id": result.at[index, "event_id"],
                    "hard_normal_scenario": scenario,
                }
            )

    rows = select_rows(result, available, geo_count, rng)
    result.loc[rows, ["vpn_or_proxy_indicator", "corporate_vpn_egress"]] = 1.0
    result.loc[rows, "source_ip"] = [
        f"100.{DEV_SPECS[namespace]['ip_octet']}.10.{2 + (i % 240)}"
        for i in range(len(rows))
    ]
    mark(rows, "corporate_vpn")

    rows = select_rows(result, available, geo_count, rng)
    result.loc[rows, "vpn_or_proxy_indicator"] = 1.0
    result.loc[rows, "source_ip"] = [
        f"198.22.{DEV_SPECS[namespace]['ip_octet']}.{2 + (i % 240)}"
        for i in range(len(rows))
    ]
    mark(rows, "commercial_proxy")

    rows = select_rows(result, available, geo_count, rng, entity_type="user")
    for offset, index in enumerate(rows):
        loc = LOCATIONS[(offset + 2) % len(LOCATIONS)]
        result.loc[index, ["country", "city", "latitude", "longitude"]] = [
            loc["country"],
            loc["city"],
            loc["lat"],
            loc["lon"],
        ]
        timestamp = pd.Timestamp(result.at[index, "timestamp"])
        result.at[index, "previous_event_timestamp"] = timestamp - timedelta(hours=16)
    result.loc[rows, "legitimate_travel_context"] = 1.0
    mark(rows, "legitimate_travel")

    rows = select_rows(result, available, geo_count, rng, entity_type="user")
    result.loc[rows, ["remote_work_context", "vpn_or_proxy_indicator"]] = 1.0
    result.loc[rows, "source_ip"] = [
        f"172.{DEV_SPECS[namespace]['ip_octet']}.20.{2 + (i % 240)}"
        for i in range(len(rows))
    ]
    mark(rows, "remote_work")

    rows = select_rows(result, available, precision_count, rng)
    for offset, index in enumerate(rows):
        suffix = f"{namespace}-{offset:05d}"
        result.at[index, "device_id"] = f"{namespace}-REPLACEMENT-{suffix}"
        result.at[index, "device_fingerprint"] = f"FP-{namespace}-REPLACEMENT-{suffix}"
        result.at[index, "mac_hash"] = hashlib.sha256(
            f"{namespace}-replacement-{offset}".encode("utf-8")
        ).hexdigest()
    result.loc[rows, ["approved_device_change", "approved_maintenance_window"]] = 1.0
    mark(rows, "device_replacement")

    rows = select_rows(result, available, precision_count, rng)
    result.loc[rows, "os_or_firmware"] = "Windows 12 approved rollout"
    result.loc[rows, "approved_maintenance_window"] = 1.0
    mark(rows, "operating_system_update")

    rows = select_rows(result, available, precision_count, rng, entity_type="device")
    result.loc[rows, "os_or_firmware"] = "Firmware 10.4 approved"
    result.loc[rows, "approved_maintenance_window"] = 1.0
    mark(rows, "firmware_upgrade")

    rows = select_rows(result, available, geo_count, rng)
    office = {"country": "India", "city": f"{namespace}-NewOffice", "lat": 19.076, "lon": 72.8777}
    result.loc[rows, ["country", "city", "latitude", "longitude"]] = [
        office["country"],
        office["city"],
        office["lat"],
        office["lon"],
    ]
    result.loc[rows, "known_office_location"] = 1.0
    mark(rows, "new_office_location")

    rows = select_rows(result, available, precision_count, rng)
    result.loc[rows, "resource_accessed"] = [
        f"{namespace.lower()}-temporary-approved-{i:04d}" for i in range(len(rows))
    ]
    result.loc[rows, "temporary_access_approval"] = 1.0
    mark(rows, "temporary_resource_access")

    rows = select_rows(result, available, lateral_count, rng, role_contains="admin")
    result.loc[rows, "admin_activity_context"] = 1.0
    result.loc[rows, "protocol"] = "SSH"
    result.loc[rows, "resource_sensitivity"] = 4
    mark(rows, "administrator_multi_server")

    rows = select_rows(result, available, precision_count, rng)
    result.loc[rows, "scheduled_transfer"] = 1.0
    result.loc[rows, "bytes_transferred"] = rng.uniform(50_000_000, 250_000_000, len(rows))
    mark(rows, "scheduled_large_transfer")

    rows = select_rows(result, available, lateral_count, rng, entity_type="service_account")
    result.loc[rows, ["admin_activity_context", "temporary_access_approval"]] = 1.0
    result.loc[rows, "resource_accessed"] = [
        f"{namespace.lower()}-approved-service-expansion-{i:04d}"
        for i in range(len(rows))
    ]
    mark(rows, "service_account_expansion")

    rows = select_rows(result, available, lateral_count, rng)
    result.loc[
        rows,
        ["disaster_recovery_context", "admin_activity_context", "scheduled_transfer"],
    ] = 1.0
    result.loc[rows, "resource_sensitivity"] = 5
    result.loc[rows, "bytes_transferred"] = rng.uniform(75_000_000, 350_000_000, len(rows))
    mark(rows, "disaster_recovery")

    metadata_frame = pd.DataFrame(metadata).sort_values(
        ["hard_normal_scenario", "event_id"]
    )
    return result, metadata_frame


def campaign_diversity(frame: pd.DataFrame) -> pd.DataFrame:
    attacks = frame.loc[
        frame["label"].eq(True) & frame["attack_campaign_id"].notna()
    ].copy()
    rows: list[dict[str, Any]] = []
    for campaign, subset in attacks.groupby("attack_campaign_id"):
        timestamps = pd.to_datetime(subset["timestamp"])
        rows.append(
            {
                "campaign_id": campaign,
                "anomaly_type": str(subset["anomaly_type"].iloc[0]),
                "event_count": len(subset),
                "entity_count": subset["entity_id"].nunique(),
                "entity_type_count": subset["entity_type"].nunique(),
                "source_ip_count": subset["source_ip"].nunique(),
                "device_count": subset["device_id"].nunique(),
                "resource_count": subset["resource_accessed"].nunique(),
                "command_sequence_count": subset["command_sequence"].nunique(),
                "stage_count": subset["action"].nunique(),
                "duration_seconds": float(
                    (timestamps.max() - timestamps.min()).total_seconds()
                ),
                "start_hour": int(timestamps.min().hour),
                "mean_bytes": float(subset["bytes_transferred"].mean()),
                "max_resource_sensitivity": int(
                    subset["resource_sensitivity"].max()
                ),
            }
        )
    return pd.DataFrame(rows).sort_values(["anomaly_type", "campaign_id"])


def write_population(
    namespace: str,
    frame: pd.DataFrame,
    profiles: dict[str, Any],
    campaigns: list[dict[str, Any]],
    hard_normal_metadata: pd.DataFrame,
) -> dict[str, Any]:
    directory = DATA_OUT / namespace.lower().replace("-", "_")
    directory.mkdir(parents=True, exist_ok=True)
    raw_columns = [
        column
        for column in frame.columns
        if column not in {"label", "anomaly_type", "attack_campaign_id"}
    ]
    labels = frame[
        ["event_id", "label", "anomaly_type", "attack_campaign_id"]
    ].copy()
    raw_path = directory / "raw_events.csv"
    labels_path = directory / "labels.csv"
    profiles_path = directory / "profiles.json"
    stats_path = directory / "stats.json"
    hard_normals_path = directory / "hard_normal_metadata.csv"
    diversity_path = directory / "campaign_diversity.csv"
    frame[raw_columns].to_csv(raw_path, index=False)
    labels.to_csv(labels_path, index=False)
    profiles_path.write_text(
        json.dumps(profiles, default=str, indent=2), encoding="utf-8"
    )
    hard_normal_metadata.to_csv(hard_normals_path, index=False)
    diversity = campaign_diversity(frame)
    diversity.to_csv(diversity_path, index=False)
    stats = {
        "namespace": namespace,
        "seed": DEV_SPECS[namespace]["seed"],
        "event_count": len(frame),
        "normal_count": int((~frame["label"].astype(bool)).sum()),
        "malicious_count": int(frame["label"].astype(bool).sum()),
        "hard_normal_count": len(hard_normal_metadata),
        "per_class_event_count": {
            str(key): int(value)
            for key, value in frame["anomaly_type"].value_counts().items()
        },
        "campaign_count": int(diversity["campaign_id"].nunique()),
        "per_class_campaign_count": {
            str(key): int(value)
            for key, value in diversity["anomaly_type"].value_counts().items()
        },
        "campaigns": campaigns,
    }
    stats_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")
    paths = [
        raw_path,
        labels_path,
        profiles_path,
        stats_path,
        hard_normals_path,
        diversity_path,
    ]
    return {
        "stats": stats,
        "files": {
            str(path.relative_to(ROOT)).replace("\\", "/"): file_record(path)
            for path in paths
        },
    }


def generate_one(namespace: str, spec: dict[str, Any]) -> dict[str, Any]:
    octet = spec["ip_octet"]
    generator.POPULATION_IPS[namespace] = {
        "user": f"10.{octet}.10",
        "service_account": f"10.{octet}.20",
        "device": f"10.{octet}.30",
        "attack": f"198.21.{octet}",
    }
    original_plan = dict(generator.BALANCED_CAMPAIGN_PLAN)
    generator.BALANCED_CAMPAIGN_PLAN.update(spec["campaign_overrides"])
    try:
        with deterministic_uuid(spec["seed"] + 90000):
            frame, profiles, campaigns = generator.generate_population_dataset(
                namespace=namespace,
                seed=spec["seed"],
                start_time=spec["start"],
                duration_days=7,
                num_users=spec["users"],
                num_service_accounts=spec["services"],
                num_devices=spec["devices"],
                num_resources=spec["resources"],
                split_names=["development"],
            )
    finally:
        generator.BALANCED_CAMPAIGN_PLAN.clear()
        generator.BALANCED_CAMPAIGN_PLAN.update(original_plan)
    frame, metadata = apply_hard_normals(
        frame, namespace, spec["seed"], spec["scenario_multiplier"]
    )
    return write_population(namespace, frame, profiles, campaigns, metadata)


def identity_integrity(population_results: dict[str, Any]) -> dict[str, Any]:
    columns = [
        "event_id",
        "session_id",
        "entity_id",
        "device_id",
        "device_fingerprint",
        "source_ip",
        "resource_accessed",
        "command_sequence",
    ]
    reference_frames = {
        name: pd.read_csv(path, usecols=columns)
        for name, path in BASE_POPULATIONS.items()
    }
    dev_frames = {}
    for namespace in population_results:
        path = DATA_OUT / namespace.lower().replace("-", "_") / "raw_events.csv"
        dev_frames[namespace] = pd.read_csv(path, usecols=columns)

    overlap_rows = []
    comparisons: list[tuple[str, str]] = []
    for dev_name in dev_frames:
        comparisons.extend((dev_name, base_name) for base_name in reference_frames)
    dev_names = list(dev_frames)
    for index, left in enumerate(dev_names):
        comparisons.extend((left, right) for right in dev_names[index + 1 :])
    all_frames = {**reference_frames, **dev_frames}
    for left, right in comparisons:
        for column in columns:
            shared = (
                set(all_frames[left][column].dropna().astype(str))
                & set(all_frames[right][column].dropna().astype(str))
            )
            true_identifiers = {value for value in shared if not is_sentinel(value)}
            overlap_rows.append(
                {
                    "left": left,
                    "right": right,
                    "column": column,
                    "overlap_count": len(true_identifiers),
                    "ignored_sentinel_count": len(shared - true_identifiers),
                }
            )
    overlap_frame = pd.DataFrame(overlap_rows)
    overlap_path = OUT / "dev_identifier_overlap.csv"
    overlap_frame.to_csv(overlap_path, index=False)

    checks = {}
    for namespace, frame in dev_frames.items():
        directory = DATA_OUT / namespace.lower().replace("-", "_")
        labels = pd.read_csv(directory / "labels.csv")
        checks[namespace] = {
            "event_ids_unique": bool(frame["event_id"].astype(str).is_unique),
            "label_event_ids_unique": bool(labels["event_id"].astype(str).is_unique),
            "raw_label_event_ids_match": (
                set(frame["event_id"].astype(str))
                == set(labels["event_id"].astype(str))
            ),
            "labels_absent_from_raw": not bool(
                {"label", "anomaly_type", "attack_campaign_id"}.intersection(
                    frame.columns
                )
            ),
            "campaign_ids_namespaced": bool(
                labels.loc[
                    labels["attack_campaign_id"].notna(), "attack_campaign_id"
                ]
                .astype(str)
                .str.startswith(f"CAMP-{namespace}-")
                .all()
            ),
        }
    passed = (
        overlap_frame["overlap_count"].eq(0).all()
        and all(all(values.values()) for values in checks.values())
    )
    return {
        "status": "PASS" if passed else "FAIL",
        "existing_hld_opened": False,
        "population_checks": checks,
        "maximum_true_identifier_overlap": int(
            overlap_frame["overlap_count"].max()
        ),
        "overlap_evidence": str(overlap_path.relative_to(ROOT)).replace("\\", "/"),
        "overlap_evidence_hash": file_record(overlap_path),
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    results = {}
    for namespace, spec in DEV_SPECS.items():
        print(f"Generating {namespace} with seed {spec['seed']}...")
        results[namespace] = generate_one(namespace, spec)
    integrity = identity_integrity(results)
    manifest = {
        "candidate": 34,
        "purpose": "development-only populations; not final holdouts",
        "existing_hld_opened": False,
        "population_specs": {
            name: {
                **{
                    key: value
                    for key, value in spec.items()
                    if key != "start"
                },
                "start": spec["start"].isoformat(),
            }
            for name, spec in DEV_SPECS.items()
        },
        "populations": results,
        "integrity": integrity,
    }
    manifest_path = OUT / "dev_population_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": integrity["status"],
                "manifest": str(manifest_path.relative_to(ROOT)).replace("\\", "/"),
                "populations": {
                    name: result["stats"] for name, result in results.items()
                },
                "integrity": integrity,
            },
            indent=2,
        )
    )
    if integrity["status"] != "PASS":
        raise RuntimeError("Candidate 34 DEV population integrity failed.")


if __name__ == "__main__":
    main()
