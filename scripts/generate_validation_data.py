"""Generate the identity-disjoint population reserved for model selection."""

import json
from datetime import datetime
from pathlib import Path

from cyversec.data_generation.generator import _save_dataset, generate_population_dataset
from cyversec.preprocessing.pipeline import run_feature_pipeline


def run_validation_generation():
    frame, hidden_profiles, campaigns = generate_population_dataset(
        namespace="VLD",
        seed=777,
        start_time=datetime(2026, 7, 24),
        duration_days=7,
        num_users=30,
        num_service_accounts=6,
        num_devices=20,
        num_resources=18,
        split_names=["validation"],
    )
    stats = _save_dataset(
        frame,
        hidden_profiles,
        campaigns,
        "validation_events.csv",
        "validation_labels.csv",
        "validation_profiles.json",
        "validation_stats.json",
    )
    root = Path(__file__).resolve().parents[1]
    processed = root / "data/processed"
    with open(processed / "observed_entity_profiles.json", encoding="utf-8") as handle:
        entity_profiles = json.load(handle)
    with open(processed / "observed_peer_profiles.json", encoding="utf-8") as handle:
        peer_profiles = json.load(handle)
    with open(processed / "observed_global_profiles.json", encoding="utf-8") as handle:
        global_profiles = json.load(handle)
    features = run_feature_pipeline(
        frame.drop(columns=["label", "anomaly_type", "attack_campaign_id"]),
        entity_profiles=entity_profiles,
        peer_profiles=peer_profiles,
        global_profiles=global_profiles,
    )
    features.to_parquet(processed / "validation_features.parquet", index=False)
    print(json.dumps({key: value for key, value in stats.items() if key != "campaign_list"}, indent=2))


if __name__ == "__main__":
    run_validation_generation()
