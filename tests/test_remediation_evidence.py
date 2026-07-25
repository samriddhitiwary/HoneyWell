from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from cyversec.detection.risk_fusion import calculate_fused_risk


ROOT = Path(__file__).resolve().parents[1]


def test_generated_event_ids_are_unique():
    for filename in ["raw_events.csv", "validation_events.csv", "holdout_events.csv"]:
        frame = pd.read_csv(ROOT / "data/raw" / filename)
        assert frame["event_id"].is_unique


def test_machine_readable_disjointness_evidence_passes():
    evidence = pd.read_csv(ROOT / "reports/tables/dataset_disjointness.csv")
    assert evidence["passed"].astype(str).str.lower().eq("true").all()
    exact_checks = evidence[evidence["check"].str.contains("overlap")].query(
        "check != 'resource_type_semantic_overlap'"
    )
    assert exact_checks["overlap_count"].eq(0).all()


def test_processed_features_exclude_ground_truth():
    for filename in [
        "events_features.parquet",
        "validation_features.parquet",
        "holdout_features.parquet",
    ]:
        columns = pd.read_parquet(ROOT / "data/processed" / filename).columns
        assert {"label", "anomaly_type", "attack_campaign_id"}.isdisjoint(columns)


def test_holdout_uses_only_cold_start_fallbacks():
    frame = pd.read_parquet(ROOT / "data/processed/holdout_features.parquet")
    assert set(frame["profile_source"]).issubset({"peer", "global"})
    assert frame["cold_start_applied"].astype(bool).all()
    assert frame["profile_confidence"].between(0.0, 1.0).all()


def test_missing_engine_is_renormalized_and_reported():
    complete, _, _ = calculate_fused_risk(
        0.5, 0.5, 0.5, 0.5, 0.5, 1.0
    )
    degraded, _, metadata = calculate_fused_risk(
        0.5, 0.5, np.nan, 0.5, 0.5, 1.0
    )
    assert complete == 45.0
    assert degraded > 35.0  # greater than zero-filling without renormalization
    assert metadata["degraded_mode"] is True
    assert metadata["unavailable_engines"] == ["isolation_forest"]


def test_calibrated_classifier_and_gru_metadata_persist():
    classifier = joblib.load(ROOT / "models_store/anomaly_classifier.joblib")
    assert classifier["calibration_source"] == "validation_split"
    assert classifier["calibration_method"] == "sigmoid"
    assert classifier["calibrated_model"] is not classifier["base_model"]
    history = pd.read_csv(ROOT / "models_store/gru_training_history.csv")
    assert {"train_loss", "validation_loss"}.issubset(history.columns)
    assert np.isfinite(history[["train_loss", "validation_loss"]]).all().all()


def test_all_required_ablation_predictions_are_persisted():
    names = [
        "rules_only",
        "statistical_only",
        "isolation_forest_only",
        "gru_only",
        "rules_plus_isolation_forest",
        "hybrid_without_graph",
        "full_hybrid",
    ]
    for name in names:
        frame = pd.read_parquet(
            ROOT / f"reports/predictions/ablation_{name}.parquet"
        )
        assert {"event_id", "score", "threshold", "prediction"}.issubset(frame.columns)
        assert len(frame) > 0


def test_campaign_recall_uses_ground_truth_campaign_ids():
    holdout = pd.read_parquet(ROOT / "reports/predictions/holdout_full_hybrid.parquet")
    budget = pd.read_csv(ROOT / "reports/tables/alert_budget_metrics.csv")
    eligible = holdout.loc[holdout["label"], "attack_campaign_id"].nunique()
    assert budget["eligible_malicious_campaigns"].eq(eligible).all()
    assert np.allclose(
        budget["true_campaign_recall"],
        budget["malicious_campaigns_surfaced"] / eligible,
    )
