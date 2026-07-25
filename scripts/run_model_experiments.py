"""Bounded CHR/VLD-only model experiments.

This script deliberately has no HLD input. It trains base models on CHR train,
uses CHR val for early stopping/calibration, and uses VLD only for candidate
selection and operating-point evidence.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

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
OUT = ROOT / "artifacts" / "model_experiments"
GRU_OUT = OUT / "gru"
CLASSIFIER_OUT = OUT / "classifier"

METADATA_COLUMNS = {
    "event_id", "session_id", "entity_id", "entity_type", "role",
    "department_or_group", "timestamp", "source_ip", "country", "city",
    "resource_accessed", "resource_type", "action", "auth_method",
    "auth_status", "failure_reason", "command_sequence", "device_id",
    "device_fingerprint", "os_or_firmware", "mac_hash", "protocol",
    "previous_event_timestamp", "split", "label", "anomaly_type",
    "attack_campaign_id", "profile_source", "profile_maturity",
}
# These raw values are prone to generator/population shortcuts. Their causal,
# normalized derivatives remain available.
RAW_SHORTCUT_COLUMNS = {
    "latitude", "longitude", "bytes_transferred", "session_duration_seconds",
}


def load_populations() -> tuple[pd.DataFrame, pd.DataFrame]:
    chr_features = pd.read_parquet(ROOT / "data/processed/events_features.parquet")
    chr_labels = pd.read_csv(ROOT / "data/ground_truth/event_labels.csv")
    validation_features = pd.read_parquet(
        ROOT / "data/processed/validation_features.parquet"
    )
    validation_labels = pd.read_csv(
        ROOT / "data/ground_truth/validation_labels.csv"
    )
    chronology = chr_features.merge(
        chr_labels, on="event_id", how="left", validate="one_to_one"
    )
    validation = validation_features.merge(
        validation_labels, on="event_id", how="left", validate="one_to_one"
    )
    if chronology["label"].isna().any() or validation["label"].isna().any():
        raise ValueError("Unmatched event labels")
    chronology["label"] = chronology["label"].astype(bool)
    validation["label"] = validation["label"].astype(bool)
    return chronology, validation


def threshold_metrics(labels: np.ndarray, scores: np.ndarray) -> dict:
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    candidates = np.unique(
        np.concatenate(([0.0, 1.0], np.quantile(scores, np.linspace(0, 1, 401))))
    )
    rows = []
    for threshold in candidates:
        prediction = scores >= threshold
        tn, fp, fn, tp = confusion_matrix(labels, prediction, labels=[0, 1]).ravel()
        fpr = fp / max(1, fp + tn)
        rows.append(
            {
                "threshold": float(threshold),
                "precision": float(precision_score(labels, prediction, zero_division=0)),
                "recall": float(recall_score(labels, prediction, zero_division=0)),
                "f1": float(f1_score(labels, prediction, zero_division=0)),
                "fpr": float(fpr),
                "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
            }
        )
    feasible = [row for row in rows if row["fpr"] <= 0.01]
    selected = max(feasible or rows, key=lambda row: (row["f1"], row["recall"]))
    selected["pr_auc"] = float(average_precision_score(labels, scores))
    selected["roc_auc"] = float(roc_auc_score(labels, scores))
    return selected


def gru_configs() -> list[dict]:
    return [
        {"sequence_length": 10, "hidden_dim": 16, "num_layers": 1, "dropout": 0.0,
         "loss_type": "weighted_bce", "balanced_sampling": False, "lr": 1e-3},
        {"sequence_length": 10, "hidden_dim": 32, "num_layers": 1, "dropout": 0.1,
         "loss_type": "weighted_bce", "balanced_sampling": False, "lr": 1e-3},
        {"sequence_length": 20, "hidden_dim": 32, "num_layers": 1, "dropout": 0.15,
         "loss_type": "weighted_bce", "balanced_sampling": False, "lr": 1e-3},
        {"sequence_length": 30, "hidden_dim": 32, "num_layers": 1, "dropout": 0.15,
         "loss_type": "weighted_bce", "balanced_sampling": False, "lr": 1e-3},
        {"sequence_length": 20, "hidden_dim": 64, "num_layers": 1, "dropout": 0.2,
         "loss_type": "weighted_bce", "balanced_sampling": False, "lr": 7e-4},
        {"sequence_length": 20, "hidden_dim": 32, "num_layers": 2, "dropout": 0.2,
         "loss_type": "weighted_bce", "balanced_sampling": False, "lr": 1e-3},
        {"sequence_length": 20, "hidden_dim": 32, "num_layers": 1, "dropout": 0.15,
         "loss_type": "focal", "balanced_sampling": False, "lr": 1e-3},
        {"sequence_length": 20, "hidden_dim": 32, "num_layers": 1, "dropout": 0.15,
         "loss_type": "bce", "balanced_sampling": True, "lr": 1e-3},
    ]


def run_gru_experiments(
    chronology: pd.DataFrame, validation: pd.DataFrame
) -> tuple[GRUDetector, dict]:
    GRU_OUT.mkdir(parents=True, exist_ok=True)
    train = chronology.loc[chronology["split"] == "train"]
    early_stop = chronology.loc[chronology["split"] == "val"]
    results = []
    best_model = None
    best_result = None

    for index, config in enumerate(gru_configs(), start=1):
        seq_length = config["sequence_length"]
        X_train, y_train, _ = build_entity_sequences(train, seq_length=seq_length)
        X_stop, y_stop, _ = build_entity_sequences(early_stop, seq_length=seq_length)
        X_vld, y_vld, _ = build_entity_sequences(validation, seq_length=seq_length)
        # Seed before module construction so initial weights are reproducible,
        # not merely the subsequent sampling/training loop.
        torch.manual_seed(1000 + index)
        np.random.seed(1000 + index)
        model = GRUDetector(
            input_dim=SEQUENCE_FEATURE_DIM,
            hidden_dim=config["hidden_dim"],
            num_layers=config["num_layers"],
            dropout=config["dropout"],
            device="cpu",
        )
        model.fit(
            X_train, y_train, X_stop, y_stop,
            epochs=8, batch_size=512, lr=config["lr"], patience=2,
            loss_type=config["loss_type"],
            balanced_sampling=config["balanced_sampling"],
            seed=1000 + index,
        )
        vld_scores = model.predict_proba(X_vld)
        metrics = threshold_metrics(y_vld, vld_scores)
        result = {
            "candidate": f"gru_{index:02d}",
            **config,
            "epochs_completed": len(model.training_history),
            **metrics,
        }
        results.append(result)
        pd.DataFrame(model.training_history).to_csv(
            GRU_OUT / f"gru_{index:02d}_history.csv", index=False
        )
        model.save(str(GRU_OUT / f"gru_{index:02d}.pth"))
        if best_result is None or (result["pr_auc"], result["f1"]) > (
            best_result["pr_auc"], best_result["f1"]
        ):
            best_model, best_result = model, result
        print(json.dumps(result, indent=2))

    pd.DataFrame(results).sort_values(
        ["pr_auc", "f1"], ascending=False
    ).to_csv(GRU_OUT / "candidate_summary.csv", index=False)
    with open(GRU_OUT / "selected.json", "w", encoding="utf-8") as handle:
        json.dump(best_result, handle, indent=2)
    best_model.save(str(GRU_OUT / "selected_gru.pth"))
    return best_model, best_result


def add_engine_features(
    frame: pd.DataFrame,
    iforest: IsolationForestDetector,
    gru: GRUDetector,
    sequence_length: int,
) -> pd.DataFrame:
    scored = frame.copy()
    scored["iforest_score"] = iforest.predict_score(scored)
    sequences, _, event_ids = build_entity_sequences(
        scored, seq_length=sequence_length
    )
    score_map = dict(zip(event_ids, gru.predict_proba(sequences)))
    scored["gru_score"] = scored["event_id"].map(score_map).fillna(0.0)
    graph = GraphAnomalyDetector()
    records = scored.to_dict("records")
    scored["graph_score"] = [graph.score_event(row) for row in records]
    thresholds = settings.load_thresholds_dict()
    scored["rules_triggered"] = [
        float(len(evaluate_rules(row, thresholds)[0])) for row in records
    ]
    return scored


def classifier_configs() -> list[dict]:
    return [
        {"family": "random_forest", "n_estimators": 300, "max_depth": None,
         "min_samples_leaf": 1, "max_features": "sqrt",
         "class_weight": "balanced_subsample"},
        {"family": "random_forest", "n_estimators": 400, "max_depth": 18,
         "min_samples_leaf": 1, "max_features": 0.7,
         "class_weight": "balanced_subsample"},
        {"family": "random_forest", "n_estimators": 400, "max_depth": None,
         "min_samples_leaf": 2, "max_features": 0.7,
         "class_weight": "balanced"},
        {"family": "extra_trees", "n_estimators": 400, "max_depth": None,
         "min_samples_leaf": 1, "max_features": 0.7,
         "class_weight": "balanced"},
    ]


def run_classifier_experiments(
    chronology: pd.DataFrame,
    validation: pd.DataFrame,
    gru: GRUDetector,
    selected_gru: dict,
) -> dict:
    CLASSIFIER_OUT.mkdir(parents=True, exist_ok=True)
    numeric = chronology.select_dtypes(include=[np.number, "bool"]).columns
    feature_cols = [
        column for column in numeric
        if column not in METADATA_COLUMNS | RAW_SHORTCUT_COLUMNS
    ]
    normal_train = chronology.loc[
        (chronology["split"] == "train")
        & (chronology["anomaly_type"] == "normal")
    ]
    iforest = IsolationForestDetector(
        n_estimators=200, contamination=0.02, random_state=42
    )
    iforest.fit(normal_train, feature_cols)
    sequence_length = int(selected_gru["sequence_length"])
    train = add_engine_features(
        chronology.loc[chronology["split"] == "train"],
        iforest, gru, sequence_length,
    )
    calibration = add_engine_features(
        chronology.loc[chronology["split"] == "val"],
        iforest, gru, sequence_length,
    )
    vld = add_engine_features(validation, iforest, gru, sequence_length)
    classifier_features = feature_cols + [
        "iforest_score", "gru_score", "graph_score", "rules_triggered"
    ]
    for frame in (train, calibration, vld):
        frame[classifier_features] = (
            frame[classifier_features].replace([np.inf, -np.inf], np.nan).fillna(0.0)
        )
    y_train = train["anomaly_type"].replace({"insider_drift": "normal"})
    y_cal = calibration["anomaly_type"].replace({"insider_drift": "normal"})
    y_vld = vld["anomaly_type"].replace({"insider_drift": "normal"})
    results = []
    best = None

    for index, config in enumerate(classifier_configs(), start=1):
        kwargs = {key: value for key, value in config.items() if key != "family"}
        kwargs.update(random_state=2000 + index, n_jobs=-1)
        if config["family"] == "extra_trees":
            base = ExtraTreesClassifier(**kwargs)
        else:
            base = RandomForestClassifier(**kwargs)
        base.fit(train[classifier_features], y_train)
        calibrated = CalibratedClassifierCV(FrozenEstimator(base), method="sigmoid")
        calibrated.fit(calibration[classifier_features], y_cal)
        prediction = calibrated.predict(vld[classifier_features])
        report = classification_report(
            y_vld, prediction, output_dict=True, zero_division=0
        )
        attack_classes = sorted(set(y_vld) - {"normal"})
        recalls = {label: float(report[label]["recall"]) for label in attack_classes}
        zero_recall = sum(value == 0.0 for value in recalls.values())
        result = {
            "candidate": f"classifier_{index:02d}",
            **config,
            "macro_f1": float(f1_score(y_vld, prediction, average="macro")),
            "attack_macro_recall": float(np.mean(list(recalls.values()))),
            "zero_recall_attack_classes": int(zero_recall),
            **{f"recall_{key}": value for key, value in recalls.items()},
        }
        results.append(result)
        artifact = {
            "base_model": base,
            "calibrated_model": calibrated,
            "feature_names": classifier_features,
            "classes": calibrated.classes_.tolist(),
            "calibration_method": "sigmoid",
            "calibration_source": "CHR-val",
            "candidate_config": config,
        }
        joblib.dump(artifact, CLASSIFIER_OUT / f"classifier_{index:02d}.joblib")
        pd.DataFrame(
            confusion_matrix(y_vld, prediction, labels=calibrated.classes_),
            index=calibrated.classes_, columns=calibrated.classes_,
        ).to_csv(CLASSIFIER_OUT / f"classifier_{index:02d}_confusion.csv")
        rank = (
            -zero_recall,
            result["macro_f1"],
            result["attack_macro_recall"],
        )
        if best is None or rank > best[0]:
            best = (rank, result, artifact)
        print(json.dumps(result, indent=2))

    pd.DataFrame(results).sort_values(
        ["zero_recall_attack_classes", "macro_f1"],
        ascending=[True, False],
    ).to_csv(CLASSIFIER_OUT / "candidate_summary.csv", index=False)
    selected = best[1]
    with open(CLASSIFIER_OUT / "selected.json", "w", encoding="utf-8") as handle:
        json.dump(selected, handle, indent=2)
    joblib.dump(best[2], CLASSIFIER_OUT / "selected_classifier.joblib")
    iforest.save(str(OUT / "candidate_isolation_forest.joblib"))
    vld[[
        "event_id", "label", "anomaly_type", "attack_campaign_id",
        "iforest_score", "gru_score", "graph_score", "rules_triggered",
    ]].to_parquet(OUT / "validation_engine_scores.parquet", index=False)
    with open(OUT / "classifier_features.json", "w", encoding="utf-8") as handle:
        json.dump(classifier_features, handle, indent=2)
    return selected


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--family", choices=("all", "gru", "classifier"), default="all"
    )
    args = parser.parse_args()
    chronology, validation = load_populations()
    if args.family in {"all", "gru"}:
        gru, selected_gru = run_gru_experiments(chronology, validation)
    else:
        with open(GRU_OUT / "selected.json", encoding="utf-8") as handle:
            selected_gru = json.load(handle)
        gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM)
        gru.load(str(GRU_OUT / "selected_gru.pth"))
    if args.family in {"all", "classifier"}:
        run_classifier_experiments(chronology, validation, gru, selected_gru)


if __name__ == "__main__":
    torch.set_num_threads(max(1, min(8, torch.get_num_threads())))
    main()
