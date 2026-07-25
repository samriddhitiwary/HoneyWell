import json
from datetime import datetime
from pathlib import Path

from cyversec.data_generation.generator import (
    _save_dataset,
    generate_population_dataset,
)
from cyversec.preprocessing.pipeline import run_feature_pipeline


def run_holdout_generation():
    """Generate a namespaced independent holdout population."""
    dataframe, profiles, campaigns = generate_population_dataset(
        namespace="HLD",
        seed=999,
        start_time=datetime(2026, 8, 1),
        duration_days=7,
        num_users=30,
        num_service_accounts=6,
        num_devices=20,
        num_resources=18,
        split_names=["holdout"],
    )
    stats = _save_dataset(
        dataframe,
        profiles,
        campaigns,
        "holdout_events.csv",
        "holdout_labels.csv",
        "holdout_profiles.json",
        "holdout_stats.json",
    )

    project_root = Path(__file__).resolve().parents[1]
    processed_dir = project_root / "data" / "processed"
    with open(processed_dir / "observed_entity_profiles.json", encoding="utf-8") as handle:
        observed_profiles = json.load(handle)
    with open(processed_dir / "observed_peer_profiles.json", encoding="utf-8") as handle:
        peer_profiles = json.load(handle)
    with open(processed_dir / "observed_global_profiles.json", encoding="utf-8") as handle:
        global_profiles = json.load(handle)
    raw_features = dataframe.drop(
        columns=["label", "anomaly_type", "attack_campaign_id"]
    )
    # Deliberately do not pass hidden HLD generator profiles into feature engineering.
    processed = run_feature_pipeline(
        raw_features,
        entity_profiles=observed_profiles,
        peer_profiles=peer_profiles,
        global_profiles=global_profiles,
    )
    processed.to_parquet(
        project_root / "data" / "processed" / "holdout_features.parquet", index=False
    )
    print(json.dumps(stats, indent=2))
    return stats


if __name__ == "__main__":
    run_holdout_generation()
