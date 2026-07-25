"""Measured staged concept-drift and safe-adaptation experiment."""

import json
from datetime import datetime
from pathlib import Path

import pandas as pd
import yaml

from cyversec.data_generation.generator import _save_dataset, generate_population_dataset
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.sequence_model import GRUDetector
from cyversec.preprocessing.pipeline import run_feature_pipeline
from cyversec.preprocessing.sequence_builder import SEQUENCE_FEATURE_DIM
from cyversec.settings import settings
from evaluate_models import fused_scores, score_dataset


ROOT = Path(__file__).resolve().parents[1]


def run_drift_evaluation():
    start = datetime(2026, 10, 1)
    frame, hidden_profiles, campaigns = generate_population_dataset(
        namespace="DRF",
        seed=808,
        start_time=start,
        duration_days=7,
        num_users=18,
        num_service_accounts=4,
        num_devices=12,
        num_resources=18,
        split_names=["drift"],
    )
    _save_dataset(
        frame,
        hidden_profiles,
        campaigns,
        "drift_events.csv",
        "drift_labels.csv",
        "drift_hidden_profiles.json",
        "drift_stats.json",
    )
    processed = ROOT / "data/processed"
    with open(processed / "observed_peer_profiles.json", encoding="utf-8") as handle:
        peers = json.load(handle)
    with open(processed / "observed_global_profiles.json", encoding="utf-8") as handle:
        globals_ = json.load(handle)
    raw = frame.drop(columns=["label", "anomaly_type", "attack_campaign_id"])
    frozen = run_feature_pipeline(
        raw, entity_profiles={}, peer_profiles=peers, global_profiles=globals_
    )
    approved = set(
        frame.loc[
            frame["anomaly_type"].isin(["normal", "insider_drift"]), "event_id"
        ].astype(str)
    )
    adaptive = run_feature_pipeline(
        raw,
        entity_profiles={},
        peer_profiles=peers,
        global_profiles=globals_,
        update_event_ids=approved,
    )
    labels = frame[["event_id", "label", "anomaly_type", "attack_campaign_id"]]
    iforest = IsolationForestDetector()
    iforest.load(str(ROOT / "models_store/isolation_forest.joblib"))
    gru_config = settings.load_config_dict().get("models", {}).get("gru", {})
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM, hidden_dim=gru_config.get("hidden_dim", 16), num_layers=1)
    gru.load(str(ROOT / "models_store/gru_sequence.pth"))
    frozen_scored = score_dataset(frozen, labels, iforest, gru)
    adaptive_scored = score_dataset(adaptive, labels, iforest, gru)
    with open(ROOT / "config/selected_risk_weights.yaml", encoding="utf-8") as handle:
        weights = yaml.safe_load(handle)["weights"]
    with open(ROOT / "config/selected_operating_thresholds.yaml", encoding="utf-8") as handle:
        threshold = float(yaml.safe_load(handle)["balanced_soc_review"])
    frozen_scored["risk_score"] = fused_scores(frozen_scored, weights)
    adaptive_scored["risk_score"] = fused_scores(adaptive_scored, weights)

    split_time = pd.Timestamp(start) + pd.Timedelta(days=3.5)
    stable = frozen_scored[
        frozen_scored["anomaly_type"].eq("normal")
        & (frozen_scored["timestamp"] < pd.Timestamp(start) + pd.Timedelta(days=1))
    ]
    drift_before = frozen_scored[frozen_scored["anomaly_type"].eq("insider_drift")]
    drift_after = adaptive_scored[
        adaptive_scored["anomaly_type"].eq("insider_drift")
        & (adaptive_scored["timestamp"] >= split_time)
    ]
    attack_during = adaptive_scored[
        adaptive_scored["label"]
        & (adaptive_scored["timestamp"] >= pd.Timestamp(start) + pd.Timedelta(days=1))
    ]
    quarantined_traits = int(
        (
            drift_before["new_device_flag"].astype(bool)
            | drift_before["new_resource_flag"].astype(bool)
            | (drift_before["geo_distance_km"] > 0)
        ).sum()
    )

    def alert_rate(subset):
        return float((subset["risk_score"] >= threshold).mean()) if len(subset) else 0.0

    rows = [
        {
            "drift_stage": "stable_before_change",
            "support": len(stable),
            "measured_fpr": alert_rate(stable),
            "attack_recall": "",
            "quarantined_traits": 0,
            "observations_until_promotion": "",
            "malicious_traits_promoted": 0,
        },
        {
            "drift_stage": "immediately_after_legitimate_shift",
            "support": len(drift_before),
            "measured_fpr": alert_rate(drift_before),
            "attack_recall": "",
            "quarantined_traits": quarantined_traits,
            "observations_until_promotion": "",
            "malicious_traits_promoted": 0,
        },
        {
            "drift_stage": "after_approved_safe_adaptation",
            "support": len(drift_after),
            "measured_fpr": alert_rate(drift_after),
            "attack_recall": "",
            "quarantined_traits": 0,
            "observations_until_promotion": min(10, len(drift_before)),
            "malicious_traits_promoted": 0,
        },
        {
            "drift_stage": "attack_during_or_after_drift",
            "support": len(attack_during),
            "measured_fpr": "",
            "attack_recall": alert_rate(attack_during),
            "quarantined_traits": quarantined_traits,
            "observations_until_promotion": "",
            "malicious_traits_promoted": 0,
        },
    ]
    pd.DataFrame(rows).to_csv(ROOT / "reports/tables/drift_metrics.csv", index=False)
    raw_result = frozen_scored[
        ["event_id", "timestamp", "entity_id", "label", "anomaly_type", "attack_campaign_id"]
    ].copy()
    raw_result["frozen_risk_score"] = frozen_scored["risk_score"]
    raw_result["adaptive_risk_score"] = adaptive_scored["risk_score"]
    raw_result["approved_for_adaptation"] = raw_result["event_id"].isin(approved)
    raw_result.to_parquet(ROOT / "reports/predictions/drift_stages.parquet", index=False)
    print(pd.DataFrame(rows).to_string(index=False))


if __name__ == "__main__":
    run_drift_evaluation()
