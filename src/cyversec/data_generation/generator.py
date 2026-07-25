import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

import numpy as np
import pandas as pd

from cyversec.data_generation.attack_injector import (
    inject_brute_force,
    inject_credential_misuse,
    inject_credential_stuffing,
    inject_device_spoofing,
    inject_impossible_travel,
    inject_insider_drift,
    inject_lateral_movement,
    inject_low_slow_exfiltration,
)
from cyversec.data_generation.normal_generator import generate_normal_timeline
from cyversec.data_generation.profiles import generate_entity_profiles
from cyversec.settings import settings


MALICIOUS_TYPES = [
    "brute_force",
    "impossible_travel",
    "credential_stuffing",
    "credential_misuse",
    "lateral_movement",
    "device_spoofing",
    "low_and_slow_exfiltration",
]

# Counts yield at least 20 events and at least three campaigns for every category.
BALANCED_CAMPAIGN_PLAN = {
    "brute_force": 3,
    "impossible_travel": 20,
    "credential_stuffing": 4,
    "credential_misuse": 20,
    "lateral_movement": 4,
    "device_spoofing": 20,
    "low_and_slow_exfiltration": 4,
    "insider_drift": 4,
}

POPULATION_IPS = {
    "CHR": {
        "user": "10.40.10",
        "service_account": "10.40.20",
        "device": "10.40.30",
        "attack": "198.18.40",
    },
    "HLD": {
        "user": "10.80.10",
        "service_account": "10.80.20",
        "device": "10.80.30",
        "attack": "198.19.80",
    },
    "VLD": {
        "user": "10.100.10",
        "service_account": "10.100.20",
        "device": "10.100.30",
        "attack": "198.20.100",
    },
    "CLD": {
        "user": "10.120.10",
        "service_account": "10.120.20",
        "device": "10.120.30",
        "attack": "203.0.113",
    },
    "DRF": {
        "user": "172.20.10",
        "service_account": "172.20.20",
        "device": "172.20.30",
        "attack": "192.0.2",
    },
}


def _population_profiles(
    namespace: str,
    seed: int,
    num_users: int,
    num_service_accounts: int,
    num_devices: int,
    num_resources: int,
) -> Dict[str, Dict[str, Any]]:
    pools = POPULATION_IPS[namespace]
    return generate_entity_profiles(
        num_users=num_users,
        num_service_accounts=num_service_accounts,
        num_devices=num_devices,
        num_resources=num_resources,
        seed=seed,
        namespace=namespace,
        resource_namespace=namespace,
        source_ip_prefixes={
            "user": pools["user"],
            "service_account": pools["service_account"],
            "device": pools["device"],
        },
    )


def _normal_events(
    profiles: Dict[str, Dict[str, Any]], start_time: datetime, duration_days: int
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for profile in profiles.values():
        events.extend(generate_normal_timeline(profile, start_time, duration_days))
    events.sort(key=lambda event: event["timestamp"])
    return [
        {
            **event,
            "label": False,
            "anomaly_type": "normal",
            "attack_campaign_id": None,
        }
        for event in events
    ]


def _namespace_attack_events(
    events: Iterable[Dict[str, Any]], namespace: str, campaign_index: int
) -> List[Dict[str, Any]]:
    """Remove cross-population identifiers without exposing labels as model features."""
    ns_lower = namespace.lower()
    attack_ip = f"{POPULATION_IPS[namespace]['attack']}.{2 + (campaign_index % 240)}"
    namespaced: List[Dict[str, Any]] = []
    for event in events:
        updated = dict(event)
        updated["source_ip"] = attack_ip
        resource = str(updated.get("resource_accessed", "unknown"))
        if not resource.startswith(f"{ns_lower}-"):
            updated["resource_accessed"] = f"{ns_lower}-{resource}"
        device_id = str(updated.get("device_id", "DEV-UNKNOWN"))
        if not device_id.startswith(f"{namespace}-"):
            updated["device_id"] = f"{namespace}-{device_id}"
        fingerprint = str(updated.get("device_fingerprint", "FP-UNKNOWN"))
        if not fingerprint.startswith(f"FP-{namespace}-"):
            updated["device_fingerprint"] = f"FP-{namespace}-{fingerprint.removeprefix('FP-')}"
        command = str(updated.get("command_sequence", "unknown"))
        updated["command_sequence"] = ",".join(
            f"{ns_lower}_{token.strip()}" for token in command.split(",") if token.strip()
        )
        namespaced.append(updated)
    return namespaced


def _inject_campaign(
    attack_type: str,
    profiles: Dict[str, Dict[str, Any]],
    normal_events: List[Dict[str, Any]],
    start_time: datetime,
    campaign_id: str,
) -> List[Dict[str, Any]]:
    users = [p for p in profiles.values() if p["entity_type"] == "user"]
    services = [p for p in profiles.values() if p["entity_type"] == "service_account"]
    devices = [p for p in profiles.values() if p["entity_type"] == "device"]

    if attack_type == "brute_force":
        return inject_brute_force(random.choice(users + services), start_time, campaign_id)
    if attack_type == "impossible_travel":
        target = random.choice(users)
        candidates = [
            event
            for event in normal_events
            if event["entity_id"] == target["entity_id"] and event["timestamp"] < start_time
        ]
        if candidates:
            prior_event = dict(candidates[-1])
        else:
            location = random.choice(target["allowed_locations"])
            prior_event = {
                "city": location["city"],
                "country": location["country"],
                "latitude": location["lat"],
                "longitude": location["lon"],
            }
        # The injector derives its timestamp from the supplied prior event. Anchor that
        # prior inside the requested campaign window so a sparse entity cannot pull the
        # new campaign backward across a split boundary.
        prior_event["timestamp"] = start_time - timedelta(minutes=1)
        return inject_impossible_travel(target, start_time, campaign_id, prior_event)
    if attack_type == "credential_stuffing":
        targets = random.sample(users, k=min(len(users), random.randint(5, 8)))
        return inject_credential_stuffing(targets, start_time, campaign_id)
    if attack_type == "credential_misuse":
        return inject_credential_misuse(random.choice(users), start_time, campaign_id)
    if attack_type == "lateral_movement":
        return inject_lateral_movement(random.choice(users + services), start_time, campaign_id)
    if attack_type == "device_spoofing":
        return inject_device_spoofing(random.choice(devices), start_time, campaign_id)
    if attack_type == "low_and_slow_exfiltration":
        return inject_low_slow_exfiltration(
            random.choice(users + services), start_time, campaign_id
        )
    if attack_type == "insider_drift":
        return inject_insider_drift(random.choice(users), start_time, campaign_id)
    raise ValueError(f"Unsupported attack type: {attack_type}")


def _campaigns_for_window(
    namespace: str,
    split_name: str,
    window_start: datetime,
    profiles: Dict[str, Dict[str, Any]],
    normal_events: List[Dict[str, Any]],
    counter_start: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    events: List[Dict[str, Any]] = []
    campaign_metadata: List[Dict[str, Any]] = []
    counter = counter_start
    for attack_type, campaign_count in BALANCED_CAMPAIGN_PLAN.items():
        for _ in range(campaign_count):
            campaign_id = f"CAMP-{namespace}-{split_name.upper()}-{counter:04d}"
            # All long-running injectors finish inside the seven-day split window.
            campaign_start = window_start + timedelta(
                hours=random.uniform(2.0, 18.0), minutes=random.uniform(0.0, 50.0)
            )
            campaign_events = _inject_campaign(
                attack_type, profiles, normal_events, campaign_start, campaign_id
            )
            campaign_events = _namespace_attack_events(campaign_events, namespace, counter)
            if campaign_events:
                events.extend(campaign_events)
                campaign_metadata.append(
                    {
                        "campaign_id": campaign_id,
                        "split": split_name,
                        "anomaly_type": attack_type,
                        "event_count": len(campaign_events),
                        "start_time": min(e["timestamp"] for e in campaign_events).isoformat(),
                        "end_time": max(e["timestamp"] for e in campaign_events).isoformat(),
                    }
                )
            counter += 1
    return events, campaign_metadata, counter


def generate_population_dataset(
    namespace: str,
    seed: int,
    start_time: datetime,
    duration_days: int,
    num_users: int = 30,
    num_service_accounts: int = 6,
    num_devices: int = 20,
    num_resources: int = 16,
    split_names: List[str] = None,
) -> Tuple[pd.DataFrame, Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """Generate a namespaced population with campaigns contained in seven-day windows."""
    namespace = namespace.upper()
    if namespace not in POPULATION_IPS:
        raise ValueError(f"Unknown population namespace: {namespace}")
    random.seed(seed)
    np.random.seed(seed)

    profiles = _population_profiles(
        namespace,
        seed,
        num_users,
        num_service_accounts,
        num_devices,
        num_resources,
    )
    normal = _normal_events(profiles, start_time, duration_days)

    split_names = split_names or ["holdout"]
    window_days = duration_days // len(split_names)
    if window_days < 7:
        raise ValueError("Each generated campaign window must span at least seven days")

    attacks: List[Dict[str, Any]] = []
    campaign_metadata: List[Dict[str, Any]] = []
    campaign_counter = 1
    boundaries = [
        start_time + timedelta(days=window_days * index)
        for index in range(len(split_names) + 1)
    ]
    for index, split_name in enumerate(split_names):
        split_attacks, split_campaigns, campaign_counter = _campaigns_for_window(
            namespace,
            split_name,
            boundaries[index],
            profiles,
            normal,
            campaign_counter,
        )
        attacks.extend(split_attacks)
        campaign_metadata.extend(split_campaigns)

    all_events = normal + attacks
    all_events.sort(key=lambda event: event["timestamp"])
    # Random 32-bit IDs become collision-prone at larger event volumes. Assign
    # deterministic population-scoped IDs after final chronological ordering.
    for event_index, event in enumerate(all_events, start=1):
        event["event_id"] = f"EVT-{namespace}-{event_index:09d}"
    dataframe = pd.DataFrame(all_events)

    def assign_split(timestamp: datetime) -> str:
        for index, split_name in enumerate(split_names[:-1]):
            if timestamp < boundaries[index + 1]:
                return split_name
        return split_names[-1]

    dataframe["split"] = [assign_split(ts) for ts in dataframe["timestamp"]]

    for campaign in campaign_metadata:
        campaign_rows = dataframe[dataframe["attack_campaign_id"] == campaign["campaign_id"]]
        if set(campaign_rows["split"]) != {campaign["split"]}:
            raise AssertionError(f"Campaign escaped its window: {campaign['campaign_id']}")

    for left, right in zip(split_names, split_names[1:]):
        left_max = dataframe[dataframe["split"] == left]["timestamp"].max()
        right_min = dataframe[dataframe["split"] == right]["timestamp"].min()
        if not left_max < right_min:
            raise AssertionError(f"Temporal boundary is not strict: {left} -> {right}")

    return dataframe, profiles, campaign_metadata


def _save_dataset(
    dataframe: pd.DataFrame,
    profiles: Dict[str, Dict[str, Any]],
    campaigns: List[Dict[str, Any]],
    raw_filename: str,
    labels_filename: str,
    profiles_filename: str,
    stats_filename: str,
) -> Dict[str, Any]:
    project_root = Path(__file__).resolve().parents[3]
    raw_dir = project_root / "data" / "raw"
    gt_dir = project_root / "data" / "ground_truth"
    raw_dir.mkdir(parents=True, exist_ok=True)
    gt_dir.mkdir(parents=True, exist_ok=True)

    label_columns = ["event_id", "label", "anomaly_type", "attack_campaign_id"]
    feature_columns = [
        column
        for column in dataframe.columns
        if column not in ["label", "anomaly_type", "attack_campaign_id"]
    ]
    dataframe[feature_columns].to_csv(raw_dir / raw_filename, index=False)
    dataframe[label_columns].to_csv(gt_dir / labels_filename, index=False)
    with open(raw_dir / profiles_filename, "w", encoding="utf-8") as handle:
        json.dump(profiles, handle, default=str, indent=2)

    stats = {
        "total_event_count": int(len(dataframe)),
        "normal_event_count": int((dataframe["anomaly_type"] == "normal").sum()),
        "anomalous_event_count": int(dataframe["label"].sum()),
        "insider_drift_event_count": int(
            (dataframe["anomaly_type"] == "insider_drift").sum()
        ),
        "anomaly_rate": float(dataframe["label"].mean()),
        "split_counts": dataframe["split"].value_counts().to_dict(),
        "per_class_counts": dataframe["anomaly_type"].value_counts().to_dict(),
        "campaigns_injected": len(campaigns),
        "malicious_campaigns": sum(
            campaign["anomaly_type"] != "insider_drift" for campaign in campaigns
        ),
        "campaign_list": campaigns,
    }
    with open(raw_dir / stats_filename, "w", encoding="utf-8") as handle:
        json.dump(stats, handle, indent=2)
    return stats


def run_data_generation(config_override: Dict[str, Any] = None) -> Dict[str, Any]:
    """Generate the causal chronological training/validation/test population."""
    config = settings.load_config_dict()
    generation = dict(config.get("data_generation", {}))
    if config_override and config_override.get("data_generation"):
        generation.update(config_override["data_generation"])

    dataframe, profiles, campaigns = generate_population_dataset(
        namespace="CHR",
        seed=int(generation.get("random_seed", 42)),
        start_time=datetime(2026, 7, 1),
        duration_days=21,
        num_users=int(generation.get("num_users", 30)),
        num_service_accounts=int(generation.get("num_service_accounts", 6)),
        num_devices=int(generation.get("num_edge_devices", 20)),
        num_resources=max(16, int(generation.get("num_resources", 16))),
        split_names=["train", "val", "test"],
    )
    stats = _save_dataset(
        dataframe,
        profiles,
        campaigns,
        "raw_events.csv",
        "event_labels.csv",
        "entity_profiles.json",
        "dataset_stats.json",
    )
    print(json.dumps(stats, indent=2))
    return stats


if __name__ == "__main__":
    run_data_generation()
