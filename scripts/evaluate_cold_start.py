"""Executable cold-start progression on entities excluded from all training."""

import json
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from cyversec.data_generation.generator import _save_dataset, generate_population_dataset
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.sequence_model import GRUDetector
from cyversec.preprocessing.pipeline import run_feature_pipeline
from cyversec.preprocessing.sequence_builder import SEQUENCE_FEATURE_DIM
from cyversec.settings import settings
from evaluate_models import fused_scores, score_dataset


ROOT = Path(__file__).resolve().parents[1]


def run_cold_start_evaluation():
    frame, hidden_profiles, campaigns = generate_population_dataset(
        namespace="CLD",
        seed=606,
        start_time=datetime(2026, 9, 1),
        duration_days=7,
        num_users=18,
        num_service_accounts=4,
        num_devices=12,
        num_resources=18,
        split_names=["cold_start"],
    )
    _save_dataset(
        frame,
        hidden_profiles,
        campaigns,
        "cold_start_events.csv",
        "cold_start_labels.csv",
        "cold_start_hidden_profiles.json",
        "cold_start_stats.json",
    )
    processed_dir = ROOT / "data/processed"
    with open(processed_dir / "observed_peer_profiles.json", encoding="utf-8") as handle:
        peers = json.load(handle)
    with open(processed_dir / "observed_global_profiles.json", encoding="utf-8") as handle:
        globals_ = json.load(handle)
    # Synthetic enrollment oracle: only label-negative normal events are approved
    # for profile maturation; malicious and ambiguous drift events never update state.
    trusted_ids = set(
        frame.loc[frame["anomaly_type"].eq("normal"), "event_id"].astype(str)
    )
    raw = frame.drop(columns=["label", "anomaly_type", "attack_campaign_id"])
    features = run_feature_pipeline(
        raw,
        entity_profiles={},
        peer_profiles=peers,
        global_profiles=globals_,
        update_event_ids=trusted_ids,
    )
    features.to_parquet(processed_dir / "cold_start_features.parquet", index=False)
    labels = frame[["event_id", "label", "anomaly_type", "attack_campaign_id"]]

    iforest = IsolationForestDetector()
    iforest.load(str(ROOT / "models_store/isolation_forest.joblib"))
    gru_config = settings.load_config_dict().get("models", {}).get("gru", {})
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM, hidden_dim=gru_config.get("hidden_dim", 16), num_layers=1)
    gru.load(str(ROOT / "models_store/gru_sequence.pth"))
    scored = score_dataset(features, labels, iforest, gru)
    with open(ROOT / "config/selected_risk_weights.yaml", encoding="utf-8") as handle:
        weights = yaml.safe_load(handle)["weights"]
    with open(ROOT / "config/selected_operating_thresholds.yaml", encoding="utf-8") as handle:
        threshold = float(yaml.safe_load(handle)["balanced_soc_review"])
    scored["risk_score"] = fused_scores(scored, weights)
    scored["profile_group"] = scored["profile_source"].replace(
        {"peer": "unseen", "global": "unseen", "entity": "established"}
    )

    rows = []
    support_rows = []
    for group_name in ["unseen", "probationary", "established"]:
        subset = scored[scored["profile_group"] == group_name]
        truth = subset["label"].astype(int)
        prediction = subset["risk_score"] >= threshold
        precision, recall, f1, _ = precision_recall_fscore_support(
            truth, prediction, average="binary", zero_division=0
        )
        tn, fp, fn, tp = confusion_matrix(truth, prediction, labels=[0, 1]).ravel()
        rows.append(
            {
                "entity_category": group_name,
                "entities": subset["entity_id"].nunique(),
                "events": len(subset),
                "normal_events": int((~subset["label"]).sum()),
                "malicious_events": int(subset["label"].sum()),
                "alerts": int(prediction.sum()),
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "fpr": fp / max(1, fp + tn),
                "mean_profile_confidence": subset["profile_confidence"].mean(),
            }
        )
        for source, source_group in subset.groupby("profile_source"):
            support_rows.append(
                {
                    "entity_category": group_name,
                    "profile_source": source,
                    "events": len(source_group),
                    "entities": source_group["entity_id"].nunique(),
                    "mean_profile_confidence": source_group["profile_confidence"].mean(),
                }
            )
    pd.DataFrame(rows).to_csv(ROOT / "reports/tables/cold_start_metrics.csv", index=False)
    pd.DataFrame(support_rows).to_csv(
        ROOT / "reports/tables/cold_start_support.csv", index=False
    )
    scored.to_parquet(
        ROOT / "reports/predictions/cold_start_progression.parquet", index=False
    )
    print(pd.DataFrame(rows).to_string(index=False))


if __name__ == "__main__":
    run_cold_start_evaluation()
