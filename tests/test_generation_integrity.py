from datetime import datetime

from cyversec.data_generation.generator import (
    MALICIOUS_TYPES,
    generate_population_dataset,
)


def _values(frame, column):
    return set(frame[column].dropna().astype(str))


def test_strict_temporal_boundaries_and_campaign_isolation():
    frame, _, _ = generate_population_dataset(
        namespace="CHR",
        seed=101,
        start_time=datetime(2026, 1, 1),
        duration_days=21,
        num_users=8,
        num_service_accounts=2,
        num_devices=3,
        num_resources=16,
        split_names=["train", "val", "test"],
    )

    train = frame[frame["split"] == "train"]
    validation = frame[frame["split"] == "val"]
    test = frame[frame["split"] == "test"]
    assert train["timestamp"].max() < validation["timestamp"].min()
    assert validation["timestamp"].max() < test["timestamp"].min()

    campaign_splits = (
        frame.dropna(subset=["attack_campaign_id"])
        .groupby("attack_campaign_id")["split"]
        .nunique()
    )
    assert campaign_splits.max() == 1

    for split_name in ["train", "val", "test"]:
        support = frame[frame["split"] == split_name]["anomaly_type"].value_counts()
        for category in MALICIOUS_TYPES:
            assert support.get(category, 0) >= 20


def test_holdout_population_identifier_disjointness():
    chronological, _, _ = generate_population_dataset(
        namespace="CHR",
        seed=202,
        start_time=datetime(2026, 1, 1),
        duration_days=21,
        num_users=8,
        num_service_accounts=2,
        num_devices=3,
        num_resources=16,
        split_names=["train", "val", "test"],
    )
    holdout, _, _ = generate_population_dataset(
        namespace="HLD",
        seed=303,
        start_time=datetime(2026, 2, 1),
        duration_days=7,
        num_users=8,
        num_service_accounts=2,
        num_devices=3,
        num_resources=16,
        split_names=["holdout"],
    )

    for column in [
        "entity_id",
        "attack_campaign_id",
        "device_id",
        "device_fingerprint",
        "source_ip",
        "resource_accessed",
        "command_sequence",
    ]:
        assert _values(chronological, column).isdisjoint(_values(holdout, column)), column
