"""Reproduce candidate 33 from frozen artifacts without fitting or tuning."""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
import torch
from sklearn.metrics import average_precision_score, roc_auc_score

from cyversec.detection.graph_detector import GraphAnomalyDetector
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.rules import evaluate_rules
from cyversec.detection.sequence_model import GRUDetector
from cyversec.preprocessing.sequence_builder import (
    SEQUENCE_FEATURE_DIM,
    build_entity_sequences,
)
from cyversec.settings import settings


ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "artifacts/frozen_candidate_33"

EXPECTED = {
    "VLD": {
        "precision": 0.75,
        "recall": 0.9074074074074074,
        "f1": 0.8212290502793296,
        "pr_auc": 0.8741069404758617,
        "roc_auc": 0.9879535373318252,
        "fpr": 0.005021520803443328,
        "campaign_recall": 0.88,
        "top1_precision": 0.97,
        "top1_recall": 0.5987654320987654,
        "minimum_malicious_class_recall": 0.70,
    },
    "CLD": {
        "precision": 0.9215686274509803,
        "recall": 0.9096774193548387,
        "f1": 0.9155844155844156,
        "pr_auc": 0.9402826177983401,
        "roc_auc": 0.9954609509083032,
        "fpr": 0.002039775624681285,
        "campaign_recall": 0.92,
    },
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_labels(path: Path) -> pd.DataFrame:
    labels = pd.read_csv(path)
    labels["label"] = labels["label"].astype(str).str.lower().eq("true")
    return labels


def load_assets():
    iforest = IsolationForestDetector()
    iforest.load(str(FROZEN / "isolation_forest.joblib"))
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM)
    gru.load(str(FROZEN / "gru_sequence.pth"))
    classifier = joblib.load(FROZEN / "anomaly_classifier.joblib")
    with (FROZEN / "gru_config.json").open(encoding="utf-8") as handle:
        gru_config = json.load(handle)
    with (FROZEN / "fusion_config.json").open(encoding="utf-8") as handle:
        fusion_config = json.load(handle)
    return iforest, gru, classifier, gru_config, fusion_config


def score_population(
    feature_path: Path,
    label_path: Path,
    assets,
) -> pd.DataFrame:
    iforest, gru, classifier, gru_config, fusion = assets
    frame = pd.read_parquet(feature_path).merge(
        load_labels(label_path), on="event_id", validate="one_to_one"
    )
    threshold_config = settings.load_thresholds_dict()
    records = frame.to_dict("records")
    rule_results = [evaluate_rules(row, threshold_config) for row in records]
    frame["rules_score"] = [float(result[1]) for result in rule_results]
    frame["rules_triggered"] = [float(len(result[0])) for result in rule_results]
    frame["iforest_score"] = np.clip(iforest.predict_score(frame), 0.0, 1.0)
    sequences, _, event_ids = build_entity_sequences(
        frame, seq_length=int(gru_config["sequence_length"])
    )
    frame["gru_score"] = frame["event_id"].map(
        dict(zip(event_ids, gru.predict_proba(sequences)))
    ).fillna(0.0)
    graph = GraphAnomalyDetector()
    frame["graph_score"] = [
        float(np.clip(graph.score_event(row), 0.0, 1.0)) for row in records
    ]
    deviation_columns = [
        column for column in frame.columns
        if "deviation" in column and pd.api.types.is_numeric_dtype(frame[column])
    ]
    mean_deviation = frame[deviation_columns].mean(axis=1)
    frame["stat_score"] = np.clip(
        1.0 - np.exp(-mean_deviation / 3.0), 0.0, 1.0
    )
    frame["sensitivity_score"] = np.clip(
        (frame["resource_sensitivity"].astype(float) - 1.0) / 4.0, 0.0, 1.0
    )
    classifier_input = (
        frame[classifier["feature_names"]]
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
    )
    probabilities = classifier["calibrated_model"].predict_proba(classifier_input)
    classes = np.asarray(classifier["classes"])
    frame["attack_probability"] = 1.0 - probabilities[
        :, list(classes).index("normal")
    ]
    frame["classifier_confidence"] = probabilities.max(axis=1)
    frame["classifier_prediction"] = classes[probabilities.argmax(axis=1)]

    engine_columns = [
        "rules_score", "stat_score", "iforest_score", "gru_score",
        "graph_score", "sensitivity_score", "attack_probability",
    ]
    matrix = frame[engine_columns].to_numpy(float).copy()
    cold = frame["profile_source"].astype(str).isin(
        ["peer", "global", "probationary"]
    ).to_numpy()
    cold_factor = float(fusion["cold_start_factor"])
    for engine in ("stat_score", "iforest_score", "graph_score"):
        matrix[cold, engine_columns.index(engine)] *= cold_factor
    weights = np.array(
        [float(fusion[f"weight_{engine}"]) for engine in engine_columns]
    )
    frame["risk_score"] = matrix @ weights
    override_scale = float(fusion.get("classifier_override_scale", 0.0))
    if override_scale:
        frame["risk_score"] = np.maximum(
            frame["risk_score"].to_numpy(float),
            override_scale * frame["attack_probability"].to_numpy(float),
        )
    threshold = float(fusion["threshold"])
    decision = frame["risk_score"].to_numpy(float) >= threshold
    for category, cutoff in fusion.get("classifier_category_cutoffs", {}).items():
        decision |= (
            frame["classifier_prediction"].eq(category).to_numpy()
            & (
                frame["classifier_confidence"].to_numpy(float)
                >= float(cutoff)
            )
        )
    frame["prediction"] = decision
    frame["operating_threshold"] = threshold
    return frame


def metrics(frame: pd.DataFrame) -> dict:
    truth = frame["label"].to_numpy(bool)
    prediction = frame["prediction"].to_numpy(bool)
    scores = frame["risk_score"].to_numpy(float)
    tp = int(np.sum(prediction & truth))
    fp = int(np.sum(prediction & ~truth))
    tn = int(np.sum(~prediction & ~truth))
    fn = int(np.sum(~prediction & truth))
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    count = max(1, int(np.ceil(len(frame) * 0.01)))
    top = np.argsort(-scores)[:count]
    campaign_ids = frame.loc[
        truth & frame["attack_campaign_id"].notna(), "attack_campaign_id"
    ].unique()
    campaign_hits = sum(
        bool(frame.loc[frame["attack_campaign_id"].eq(campaign), "prediction"].any())
        for campaign in campaign_ids
    )
    per_class = {
        category: float(subset["prediction"].mean())
        for category, subset in frame.loc[frame["label"]].groupby("anomaly_type")
    }
    return {
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(2 * precision * recall / max(1e-12, precision + recall)),
        "pr_auc": float(average_precision_score(truth, scores)),
        "roc_auc": float(roc_auc_score(truth, scores)),
        "fpr": float(fp / max(1, fp + tn)),
        "campaign_recall": float(campaign_hits / max(1, len(campaign_ids))),
        "top1_precision": float(truth[top].mean()),
        "top1_recall": float(truth[top].sum() / max(1, truth.sum())),
        "minimum_malicious_class_recall": float(min(per_class.values())),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "per_class_recall": per_class,
    }


def verify_metrics(name: str, actual: dict) -> None:
    failures = []
    for metric, expected in EXPECTED[name].items():
        difference = abs(float(actual[metric]) - float(expected))
        if difference > 1e-12:
            failures.append(
                f"{metric}: expected {expected:.15g}, actual {actual[metric]:.15g}"
            )
    if failures:
        raise AssertionError(f"{name} reproduction mismatch: " + "; ".join(failures))


def main() -> None:
    assets = load_assets()
    populations = {
        "VLD": (
            ROOT / "data/processed/validation_features.parquet",
            ROOT / "data/ground_truth/validation_labels.csv",
        ),
        "CLD": (
            ROOT / "data/processed/cold_start_features.parquet",
            ROOT / "data/ground_truth/cold_start_labels.csv",
        ),
    }
    all_metrics = {}
    prediction_columns = [
        "event_id", "timestamp", "entity_id", "label", "anomaly_type",
        "attack_campaign_id", "profile_source", "profile_maturity",
        "rules_score", "stat_score", "iforest_score", "gru_score",
        "graph_score", "sensitivity_score", "attack_probability",
        "classifier_prediction", "classifier_confidence", "risk_score",
        "operating_threshold", "prediction",
    ]
    feature_schema = {}
    for name, paths in populations.items():
        frame = score_population(*paths, assets)
        actual = metrics(frame)
        verify_metrics(name, actual)
        all_metrics[name] = actual
        frame[prediction_columns].to_parquet(
            FROZEN / f"{name.lower()}_raw_predictions.parquet", index=False
        )
        features = pd.read_parquet(paths[0])
        feature_schema[name] = {
            "columns": list(features.columns),
            "dtypes": {column: str(dtype) for column, dtype in features.dtypes.items()},
        }

    with (FROZEN / "feature_schema.json").open("w", encoding="utf-8") as handle:
        json.dump(feature_schema, handle, indent=2)
    with (FROZEN / "final_metrics.json").open("w", encoding="utf-8") as handle:
        json.dump(all_metrics, handle, indent=2)

    hash_targets = [
        ROOT / "data/raw/raw_events.csv",
        ROOT / "data/ground_truth/event_labels.csv",
        ROOT / "data/processed/events_features.parquet",
        ROOT / "data/raw/validation_events.csv",
        ROOT / "data/ground_truth/validation_labels.csv",
        ROOT / "data/processed/validation_features.parquet",
        ROOT / "data/raw/cold_start_events.csv",
        ROOT / "data/ground_truth/cold_start_labels.csv",
        ROOT / "data/processed/cold_start_features.parquet",
        FROZEN / "isolation_forest.joblib",
        FROZEN / "gru_sequence.pth",
        FROZEN / "anomaly_classifier.joblib",
        FROZEN / "gru_config.json",
        FROZEN / "classifier_config.json",
        FROZEN / "fusion_config.json",
        FROZEN / "classifier_features.json",
        FROZEN / "observed_entity_profiles.json",
        FROZEN / "observed_peer_profiles.json",
        FROZEN / "observed_global_profiles.json",
        FROZEN / "feature_schema.json",
        FROZEN / "final_configuration.json",
        FROZEN / "final_metrics.json",
        FROZEN / "commands.txt",
        FROZEN / "regression_tests.xml",
        FROZEN / "vld_raw_predictions.parquet",
        FROZEN / "cld_raw_predictions.parquet",
        ROOT / "src/cyversec/preprocessing/sequence_builder.py",
        ROOT / "src/cyversec/preprocessing/pipeline.py",
        ROOT / "src/cyversec/preprocessing/behavior_features.py",
        ROOT / "src/cyversec/preprocessing/geo_features.py",
        ROOT / "src/cyversec/preprocessing/rolling_features.py",
        ROOT / "src/cyversec/preprocessing/advanced_features.py",
        ROOT / "src/cyversec/detection/rules.py",
        ROOT / "src/cyversec/detection/sequence_model.py",
    ]
    manifest = {
        "candidate": 33,
        "status": "frozen",
        "random_seeds": {
            "data_generation": 42,
            "VLD": 515,
            "CLD": 606,
            "fusion_search": 20260725,
            "isolation_forest": 42,
            "selected_gru_initialization_and_training": 1004,
            "selected_classifier": 2001,
        },
        "runtime": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": sklearn.__version__,
            "torch": torch.__version__,
        },
        "metrics": all_metrics,
        "files": {
            str(path.relative_to(ROOT)).replace("\\", "/"): {
                "sha256": sha256(path),
                "bytes": path.stat().st_size,
            }
            for path in hash_targets
        },
    }
    with (FROZEN / "manifest.json").open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
    print(json.dumps({"status": "PASS", "metrics": all_metrics}, indent=2))


if __name__ == "__main__":
    sys.exit(main())
