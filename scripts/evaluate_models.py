"""Authoritative, validation-frozen evaluation for CyVerSec."""

from __future__ import annotations

import json
import time
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import yaml
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
    roc_auc_score,
)

from cyversec.detection.anomaly_classifier import AnomalyClassifier
from cyversec.detection.graph_detector import GraphAnomalyDetector
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.rules import evaluate_rules
from cyversec.detection.sequence_model import GRUDetector
from cyversec.preprocessing.sequence_builder import build_entity_sequences, SEQUENCE_FEATURE_DIM
from cyversec.settings import settings


ROOT = Path(__file__).resolve().parents[1]
TABLES = ROOT / "reports/tables"
FIGURES = ROOT / "reports/figures"
PREDICTIONS = ROOT / "reports/predictions"
DEFAULT_WEIGHTS = {
    "rules": 0.20,
    "statistical": 0.20,
    "isolation_forest": 0.20,
    "sequence": 0.20,
    "graph": 0.10,
    "resource_criticality": 0.10,
}
ENGINE_COLUMNS = {
    "rules": "rules_score",
    "statistical": "stat_score",
    "isolation_forest": "iforest_score",
    "sequence": "gru_score",
    "graph": "graph_score",
    "resource_criticality": "sensitivity_score",
}


def _load_labels(path: Path) -> pd.DataFrame:
    labels = pd.read_csv(path)
    labels["label"] = labels["label"].astype(str).str.lower().eq("true")
    return labels


def _join_labels(features: pd.DataFrame, labels: pd.DataFrame) -> pd.DataFrame:
    return features.merge(labels, on="event_id", how="left", validate="one_to_one")


def score_dataset(
    features: pd.DataFrame,
    labels: pd.DataFrame,
    iforest: IsolationForestDetector,
    gru: GRUDetector,
) -> pd.DataFrame:
    frame = _join_labels(features.copy(), labels)
    threshold_config = settings.load_thresholds_dict()
    rules_score, rules_count = [], []
    for row in frame.to_dict("records"):
        triggered, maximum, _ = evaluate_rules(row, threshold_config)
        rules_score.append(float(maximum))
        rules_count.append(float(len(triggered)))
    frame["rules_score"] = rules_score
    frame["rules_triggered"] = rules_count
    frame["iforest_score"] = np.clip(iforest.predict_score(frame), 0.0, 1.0)

    sequences, _, event_ids = build_entity_sequences(frame, seq_length=10)
    sequence_map = dict(zip(event_ids, gru.predict_proba(sequences)))
    frame["gru_score"] = frame["event_id"].map(sequence_map).fillna(0.0).clip(0.0, 1.0)

    graph_detector = GraphAnomalyDetector()
    frame["graph_score"] = [
        float(np.clip(graph_detector.score_event(row), 0.0, 1.0))
        for row in frame.to_dict("records")
    ]
    deviation_columns = [
        column
        for column in frame.columns
        if "deviation" in column and pd.api.types.is_numeric_dtype(frame[column])
    ]
    mean_deviation = (
        frame[deviation_columns].mean(axis=1) if deviation_columns else pd.Series(0.0, index=frame.index)
    )
    frame["stat_score"] = np.clip(1.0 - np.exp(-mean_deviation / 3.0), 0.0, 1.0)
    frame["sensitivity_score"] = np.clip(
        (frame["resource_sensitivity"].astype(float) - 1.0) / 4.0, 0.0, 1.0
    )
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    return frame


def fused_scores(frame: pd.DataFrame, weights: dict) -> np.ndarray:
    return sum(
        float(weights[name]) * frame[column].to_numpy(float)
        for name, column in ENGINE_COLUMNS.items()
    )


def binary_metrics(y_true, score, threshold) -> dict:
    truth = np.asarray(y_true, dtype=int)
    scores = np.asarray(score, dtype=float)
    predicted = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(truth, predicted, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "precision": float(precision_score(truth, predicted, zero_division=0)),
        "recall": float(recall_score(truth, predicted, zero_division=0)),
        "f1": float(f1_score(truth, predicted, zero_division=0)),
        "pr_auc": float(average_precision_score(truth, scores)),
        "roc_auc": float(roc_auc_score(truth, scores)),
        "fpr": float(fp / max(1, fp + tn)),
        "fnr": float(fn / max(1, fn + tp)),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "alerts": int(predicted.sum()),
        "alerts_per_10000": float(predicted.mean() * 10000.0),
    }


def _threshold_candidates(scores) -> np.ndarray:
    return np.unique(
        np.concatenate(
            [np.linspace(0.0, 1.0, 201), np.quantile(scores, np.linspace(0, 1, 101))]
        )
    )


def select_threshold(y_true, scores, fpr_ceiling=0.01, objective="f1") -> tuple:
    truth = np.asarray(y_true, dtype=int)
    score_array = np.asarray(scores, dtype=float)
    pr_auc = float(average_precision_score(truth, score_array))
    roc_auc = float(roc_auc_score(truth, score_array))
    rows = []
    for threshold in _threshold_candidates(score_array):
        predicted = score_array >= threshold
        tp = int(np.sum(predicted & (truth == 1)))
        fp = int(np.sum(predicted & (truth == 0)))
        fn = int(np.sum(~predicted & (truth == 1)))
        tn = int(np.sum(~predicted & (truth == 0)))
        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        rows.append(
            {
                "threshold": float(threshold),
                "precision": precision,
                "recall": recall,
                "f1": 2 * precision * recall / max(1e-12, precision + recall),
                "pr_auc": pr_auc,
                "roc_auc": roc_auc,
                "fpr": fp / max(1, fp + tn),
                "fnr": fn / max(1, fn + tp),
                "tn": tn,
                "fp": fp,
                "fn": fn,
                "tp": tp,
                "alerts": tp + fp,
                "alerts_per_10000": (tp + fp) / len(truth) * 10000.0,
            }
        )
    eligible = [row for row in rows if row["fpr"] <= fpr_ceiling and row["alerts"] > 0]
    pool = eligible or rows
    if objective == "recall":
        selected = max(pool, key=lambda row: (row["recall"], row["precision"], row["threshold"]))
    elif objective == "precision":
        selected = max(pool, key=lambda row: (row["precision"], row["recall"], row["threshold"]))
    else:
        selected = max(pool, key=lambda row: (row["f1"], row["recall"], row["threshold"]))
    return selected, rows


def tune_weights(validation: pd.DataFrame) -> tuple:
    rng = np.random.default_rng(42)
    candidates = [DEFAULT_WEIGHTS]
    # Include sparse-but-complete corners. Every path retains 5%; validation can
    # legitimately favor a strong engine without silently disabling the others.
    for dominant in ENGINE_COLUMNS:
        candidate = {name: 0.05 for name in ENGINE_COLUMNS}
        candidate[dominant] = 0.75
        candidates.append(candidate)
    for sequence_weight in [0.50, 0.60, 0.70]:
        remainder = (1.0 - sequence_weight) / 5.0
        candidate = {name: remainder for name in ENGINE_COLUMNS}
        candidate["sequence"] = sequence_weight
        candidates.append(candidate)
    for _ in range(79):
        raw = rng.dirichlet(np.ones(6) * 2.0)
        # Preserve every path with a small non-zero contribution.
        raw = 0.05 + 0.70 * raw
        raw = raw / raw.sum()
        candidates.append(dict(zip(ENGINE_COLUMNS, raw)))

    truth = validation["label"].astype(int).to_numpy()
    support_top1 = max(1, int(np.ceil(len(validation) * 0.01)))
    rows = []
    best = None
    for index, weights in enumerate(candidates):
        scores = fused_scores(validation, weights)
        selected, _ = select_threshold(truth, scores, fpr_ceiling=0.01)
        top_indices = np.argsort(-scores)[:support_top1]
        recall_top1 = float(truth[top_indices].sum() / max(1, truth.sum()))
        objective = (
            0.4 * selected["pr_auc"] + 0.3 * selected["f1"] + 0.3 * recall_top1
        )
        row = {
            "candidate": index,
            **{f"weight_{key}": value for key, value in weights.items()},
            "selected_threshold": selected["threshold"],
            "validation_pr_auc": selected["pr_auc"],
            "validation_f1": selected["f1"],
            "validation_fpr": selected["fpr"],
            "validation_recall_top1pct": recall_top1,
            "objective": objective,
        }
        rows.append(row)
        if best is None or row["objective"] > best["objective"]:
            best = {**row, "weights": weights}
    return best, pd.DataFrame(rows)


def calibrator_outputs(classifier, frame):
    matrix = frame[classifier.feature_names].to_numpy()
    probabilities = classifier.calibrated_model.predict_proba(matrix)
    classes = list(classifier.calibrated_model.classes_)
    predicted_index = probabilities.argmax(axis=1)
    frame["predicted_category"] = [classes[index] for index in predicted_index]
    frame["classifier_confidence"] = probabilities.max(axis=1)
    normal_index = classes.index("normal")
    frame["attack_probability"] = 1.0 - probabilities[:, normal_index]
    return probabilities, classes


def calibration_evidence(validation, holdout):
    rows = []
    for name, frame in [("validation", validation), ("independent_holdout", holdout)]:
        truth = frame["label"].astype(int).to_numpy()
        probability = frame["attack_probability"].to_numpy()
        bin_ids = np.minimum((probability * 10).astype(int), 9)
        ece = 0.0
        for bin_id in range(10):
            mask = bin_ids == bin_id
            if mask.any():
                ece += mask.mean() * abs(probability[mask].mean() - truth[mask].mean())
        rows.append(
            {
                "dataset": name,
                "support": len(frame),
                "positive_support": int(truth.sum()),
                "brier_score": brier_score_loss(truth, probability),
                "expected_calibration_error_10_bins": float(ece),
            }
        )
    pd.DataFrame(rows).to_csv(TABLES / "calibration_metrics.csv", index=False)

    plt.figure(figsize=(6, 5))
    for name, frame in [("Validation", validation), ("Independent holdout", holdout)]:
        probability = frame["attack_probability"].to_numpy()
        truth = frame["label"].astype(int).to_numpy()
        bin_ids = np.minimum((probability * 10).astype(int), 9)
        x, y = [], []
        for bin_id in range(10):
            mask = bin_ids == bin_id
            if mask.any():
                x.append(probability[mask].mean())
                y.append(truth[mask].mean())
        plt.plot(x, y, marker="o", label=name)
    plt.plot([0, 1], [0, 1], "--", color="gray")
    plt.xlabel("Mean predicted attack probability")
    plt.ylabel("Observed malicious fraction")
    plt.legend()
    plt.tight_layout()
    plt.savefig(FIGURES / "reliability_diagram.png", dpi=160)
    plt.close()


def classification_evidence(classifier, holdout):
    truth = holdout["anomaly_type"].replace({"insider_drift": "normal"})
    predicted = holdout["predicted_category"]
    labels = sorted(set(classifier.classes) | set(truth.unique()))
    precision, recall, f1, support = precision_recall_fscore_support(
        truth, predicted, labels=labels, zero_division=0
    )
    pd.DataFrame(
        {
            "category": labels,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "support": support.astype(int),
        }
    ).to_csv(TABLES / "per_class_metrics.csv", index=False)
    malicious = holdout["label"].astype(bool)
    summary = []
    for scope, mask in [("all_events", np.ones(len(holdout), dtype=bool)), ("true_malicious_only", malicious)]:
        summary.append(
            {
                "scope": scope,
                "support": int(mask.sum()),
                "macro_f1": f1_score(truth[mask], predicted[mask], average="macro", zero_division=0),
                "weighted_f1": f1_score(
                    truth[mask], predicted[mask], average="weighted", zero_division=0
                ),
            }
        )
    pd.DataFrame(summary).to_csv(TABLES / "classification_summary.csv", index=False)
    matrix = confusion_matrix(truth, predicted, labels=labels)
    pd.DataFrame(matrix, index=labels, columns=labels).to_csv(
        TABLES / "multiclass_confusion_matrix.csv"
    )


def alert_budget_evidence(holdout):
    total_malicious = int(holdout["label"].sum())
    malicious_campaigns = set(
        holdout.loc[holdout["label"], "attack_campaign_id"].dropna().astype(str)
    )
    rows = []
    for budget in [0.005, 0.01, 0.02]:
        count = max(1, int(np.ceil(len(holdout) * budget)))
        selected = holdout.nlargest(count, "risk_score")
        tp = int(selected["label"].sum())
        surfaced = set(
            selected.loc[selected["label"], "attack_campaign_id"].dropna().astype(str)
        )
        missed_critical = holdout[
            holdout["label"]
            & (holdout["resource_sensitivity"] >= 4)
            & ~holdout["event_id"].isin(selected["event_id"])
        ]
        rows.append(
            {
                "alert_budget_fraction": budget,
                "event_alerts": count,
                "true_positives": tp,
                "false_positives": count - tp,
                "precision": tp / count,
                "recall": tp / max(1, total_malicious),
                "attack_categories_surfaced": "|".join(
                    sorted(selected.loc[selected["label"], "anomaly_type"].unique())
                ),
                "critical_attack_events_missed": len(missed_critical),
                "malicious_campaigns_surfaced": len(surfaced),
                "eligible_malicious_campaigns": len(malicious_campaigns),
                "true_campaign_recall": len(surfaced) / max(1, len(malicious_campaigns)),
            }
        )
    pd.DataFrame(rows).to_csv(TABLES / "alert_budget_metrics.csv", index=False)


def campaign_correlation_evidence(holdout, threshold):
    selected = holdout[holdout["risk_score"] >= threshold].sort_values("timestamp")
    groups = []
    for (_, category), group in selected.groupby(["entity_id", "predicted_category"]):
        current = []
        for row in group.to_dict("records"):
            if current and row["timestamp"] - current[-1]["timestamp"] > pd.Timedelta(hours=12):
                groups.append(current)
                current = []
            current.append(row)
        if current:
            groups.append(current)
    surfaced = set()
    true_groups = 0
    for group in groups:
        campaign_ids = {
            str(row["attack_campaign_id"])
            for row in group
            if row["label"] and pd.notna(row["attack_campaign_id"])
        }
        if campaign_ids:
            true_groups += 1
            surfaced |= campaign_ids
    eligible = set(
        holdout.loc[holdout["label"], "attack_campaign_id"].dropna().astype(str)
    )
    result = {
        "event_alert_count": int(len(selected)),
        "correlated_alert_count": int(len(groups)),
        "average_events_per_correlated_alert": len(selected) / max(1, len(groups)),
        "duplicate_reduction_percentage": 100.0 * (1 - len(groups) / max(1, len(selected))),
        "campaign_precision": true_groups / max(1, len(groups)),
        "unique_malicious_campaigns_surfaced": len(surfaced),
        "eligible_malicious_campaigns": len(eligible),
        "campaign_recall": len(surfaced) / max(1, len(eligible)),
    }
    pd.DataFrame([result]).to_csv(TABLES / "campaign_metrics.csv", index=False)


def ablation_evidence(validation, holdout):
    configurations = {
        "rules_only": {"rules": 1.0},
        "statistical_only": {"statistical": 1.0},
        "isolation_forest_only": {"isolation_forest": 1.0},
        "gru_only": {"sequence": 1.0},
        "rules_plus_isolation_forest": {"rules": 0.5, "isolation_forest": 0.5},
        "hybrid_without_graph": {
            key: value
            for key, value in SELECTED_WEIGHTS.items()
            if key != "graph"
        },
        "full_hybrid": SELECTED_WEIGHTS,
    }
    rows = []
    for name, partial_weights in configurations.items():
        weight_sum = sum(partial_weights.values())
        weights = {key: value / weight_sum for key, value in partial_weights.items()}
        start = time.perf_counter()
        val_scores = sum(
            weights[key] * validation[ENGINE_COLUMNS[key]].to_numpy(float) for key in weights
        )
        test_scores = sum(
            weights[key] * holdout[ENGINE_COLUMNS[key]].to_numpy(float) for key in weights
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0 / (len(validation) + len(holdout))
        threshold_metrics, _ = select_threshold(
            validation["label"].astype(int), val_scores, fpr_ceiling=0.01
        )
        metrics = binary_metrics(
            holdout["label"].astype(int), test_scores, threshold_metrics["threshold"]
        )
        top_count = max(1, int(np.ceil(len(holdout) * 0.01)))
        top = np.argsort(-test_scores)[:top_count]
        truth = holdout["label"].astype(int).to_numpy()
        prediction_frame = holdout[
            ["event_id", "timestamp", "entity_id", "anomaly_type", "attack_campaign_id", "label"]
        ].copy()
        prediction_frame["score"] = test_scores
        prediction_frame["threshold"] = threshold_metrics["threshold"]
        prediction_frame["prediction"] = test_scores >= threshold_metrics["threshold"]
        prediction_frame.to_parquet(PREDICTIONS / f"ablation_{name}.parquet", index=False)
        rows.append(
            {
                "model": name,
                **metrics,
                "recall_at_top_1_percent": truth[top].sum() / max(1, truth.sum()),
                "precision_at_top_1_percent": truth[top].mean(),
                "measured_score_composition_latency_ms_per_event": elapsed_ms,
            }
        )
    pd.DataFrame(rows).to_csv(TABLES / "ablation_results.csv", index=False)


def engine_evidence(validation, holdout):
    rows = []
    for dataset, frame in [("validation", validation), ("independent_holdout", holdout)]:
        for engine, column in ENGINE_COLUMNS.items():
            for label_name, mask in [
                ("normal", ~frame["label"].astype(bool)),
                ("malicious", frame["label"].astype(bool)),
            ]:
                values = frame.loc[mask, column]
                rows.append(
                    {
                        "dataset": dataset,
                        "engine": engine,
                        "label": label_name,
                        "support": len(values),
                        "mean": values.mean(),
                        "std": values.std(ddof=0),
                        "p50": values.quantile(0.5),
                        "p95": values.quantile(0.95),
                        "minimum": values.min(),
                        "maximum": values.max(),
                    }
                )
    pd.DataFrame(rows).to_csv(TABLES / "engine_score_summary.csv", index=False)
    figure, axes = plt.subplots(2, 3, figsize=(12, 7))
    for axis, (engine, column) in zip(axes.flat, ENGINE_COLUMNS.items()):
        axis.hist(
            holdout.loc[~holdout["label"], column],
            bins=30,
            alpha=0.6,
            density=True,
            label="normal",
        )
        axis.hist(
            holdout.loc[holdout["label"], column],
            bins=30,
            alpha=0.6,
            density=True,
            label="malicious",
        )
        axis.set_title(engine)
    axes[0, 0].legend()
    figure.tight_layout()
    figure.savefig(FIGURES / "engine_score_distributions.png", dpi=160)
    plt.close(figure)


def unknown_anomaly_evidence(train, validation, holdout, classifier_features, threshold):
    unknown_type = "lateral_movement"
    train_known = train[train["anomaly_type"] != unknown_type]
    val_known = validation[validation["anomaly_type"] != unknown_type]
    detector = AnomalyClassifier(n_estimators=100, random_state=77)
    detector.fit(
        train_known,
        train_known["anomaly_type"].replace({"insider_drift": "normal"}),
        val_known,
        val_known["anomaly_type"].replace({"insider_drift": "normal"}),
        classifier_features,
    )
    subset = holdout[holdout["anomaly_type"] == unknown_type].copy()
    probabilities = detector.calibrated_model.predict_proba(
        subset[classifier_features].to_numpy()
    )
    classes = list(detector.calibrated_model.classes_)
    best_index = probabilities.argmax(axis=1)
    predicted = np.array([classes[index] for index in best_index])
    confidence = probabilities.max(axis=1)
    binary_flag = subset["risk_score"].to_numpy() >= threshold
    unknown_route = binary_flag & ((predicted == "normal") | (confidence < 0.5))
    pd.DataFrame(
        [
            {
                "held_out_attack_type": unknown_type,
                "support": len(subset),
                "binary_recall": binary_flag.mean(),
                "suspicious_unknown_recall": unknown_route.mean(),
                "mean_classifier_confidence": confidence.mean(),
            }
        ]
    ).to_csv(TABLES / "unknown_anomaly_metrics.csv", index=False)
    raw = subset[["event_id", "attack_campaign_id", "risk_score"]].copy()
    raw["classifier_prediction"] = predicted
    raw["classifier_confidence"] = confidence
    raw["binary_flag"] = binary_flag
    raw["suspicious_unknown"] = unknown_route
    raw.to_parquet(PREDICTIONS / "unknown_lateral_movement.parquet", index=False)


def run_evaluation():
    global SELECTED_WEIGHTS
    for directory in [TABLES, FIGURES, PREDICTIONS]:
        directory.mkdir(parents=True, exist_ok=True)

    chrono_features = pd.read_parquet(ROOT / "data/processed/events_features.parquet")
    holdout_features = pd.read_parquet(ROOT / "data/processed/holdout_features.parquet")
    validation_features = pd.read_parquet(ROOT / "data/processed/validation_features.parquet")
    chrono_labels = _load_labels(ROOT / "data/ground_truth/event_labels.csv")
    holdout_labels = _load_labels(ROOT / "data/ground_truth/holdout_labels.csv")
    validation_labels = _load_labels(ROOT / "data/ground_truth/validation_labels.csv")

    iforest = IsolationForestDetector()
    iforest.load(str(ROOT / "models_store/isolation_forest.joblib"))
    gru_config = settings.load_config_dict().get("models", {}).get("gru", {})
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM, hidden_dim=gru_config.get("hidden_dim", 16), num_layers=1)
    gru.load(str(ROOT / "models_store/gru_sequence.pth"))
    classifier = AnomalyClassifier()
    classifier.load(str(ROOT / "models_store/anomaly_classifier.joblib"))

    chrono = score_dataset(chrono_features, chrono_labels, iforest, gru)
    holdout = score_dataset(holdout_features, holdout_labels, iforest, gru)
    validation = score_dataset(validation_features, validation_labels, iforest, gru)
    calibrator_outputs(classifier, chrono)
    calibrator_outputs(classifier, holdout)
    calibrator_outputs(classifier, validation)
    train = chrono[chrono["split"] == "train"].copy()

    selected, search = tune_weights(validation)
    SELECTED_WEIGHTS = {
        key: float(value) for key, value in selected["weights"].items()
    }
    search.to_csv(TABLES / "risk_weight_search.csv", index=False)
    with open(ROOT / "config/selected_risk_weights.yaml", "w", encoding="utf-8") as handle:
        yaml.safe_dump(
            {
                "selection_dataset": "chronological_validation",
                "objective": "0.4*PR-AUC + 0.3*F1 + 0.3*Recall@Top1%",
                "fpr_ceiling": 0.01,
                "weights": SELECTED_WEIGHTS,
            },
            handle,
            sort_keys=False,
        )

    validation["risk_score"] = fused_scores(validation, SELECTED_WEIGHTS)
    holdout["risk_score"] = fused_scores(holdout, SELECTED_WEIGHTS)
    modes = []
    for mode, ceiling, objective in [
        ("high_recall_monitoring", 0.02, "recall"),
        ("balanced_soc_review", 0.01, "f1"),
        ("critical_only_escalation", 0.001, "precision"),
    ]:
        selected_mode, _ = select_threshold(
            validation["label"].astype(int),
            validation["risk_score"],
            fpr_ceiling=ceiling,
            objective=objective,
        )
        modes.append({"mode": mode, "selection_dataset": "validation", **selected_mode})
    mode_frame = pd.DataFrame(modes)
    mode_frame.to_csv(TABLES / "threshold_tuning.csv", index=False)
    with open(ROOT / "config/selected_operating_thresholds.yaml", "w", encoding="utf-8") as handle:
        yaml.safe_dump(
            {
                row["mode"]: float(row["threshold"])
                for row in modes
            },
            handle,
            sort_keys=False,
        )
    balanced_threshold = float(
        mode_frame.loc[mode_frame["mode"] == "balanced_soc_review", "threshold"].iloc[0]
    )

    overall = binary_metrics(
        holdout["label"].astype(int), holdout["risk_score"], balanced_threshold
    )
    pd.DataFrame([{"dataset": "independent_holdout", **overall}]).to_csv(
        TABLES / "overall_metrics.csv", index=False
    )
    pd.DataFrame(
        [
            {"actual": "normal", "predicted_normal": overall["tn"], "predicted_anomalous": overall["fp"]},
            {"actual": "malicious", "predicted_normal": overall["fn"], "predicted_anomalous": overall["tp"]},
        ]
    ).to_csv(TABLES / "confusion_matrix.csv", index=False)

    raw_columns = [
        "event_id", "timestamp", "entity_id", "anomaly_type", "attack_campaign_id",
        "label", "profile_source", "profile_maturity", "profile_confidence",
        "cold_start_applied", "predicted_category", "classifier_confidence",
        "attack_probability", *ENGINE_COLUMNS.values(), "risk_score",
    ]
    validation[raw_columns].to_parquet(PREDICTIONS / "validation_full_hybrid.parquet", index=False)
    holdout[raw_columns].to_parquet(PREDICTIONS / "holdout_full_hybrid.parquet", index=False)

    calibration_evidence(validation, holdout)
    classification_evidence(classifier, holdout)
    alert_budget_evidence(holdout)
    campaign_correlation_evidence(holdout, balanced_threshold)
    engine_evidence(validation, holdout)
    ablation_evidence(validation, holdout)
    unknown_anomaly_evidence(
        train, validation, holdout, classifier.feature_names, balanced_threshold
    )

    normal = holdout.loc[~holdout["label"], "risk_score"]
    malicious = holdout.loc[holdout["label"], "risk_score"]
    plt.figure(figsize=(7, 5))
    plt.hist(normal, bins=35, alpha=0.65, label="normal", density=True)
    plt.hist(malicious, bins=35, alpha=0.65, label="malicious", density=True)
    plt.axvline(balanced_threshold, color="black", linestyle="--", label="balanced threshold")
    plt.xlabel("Fused risk (0–1; ranking score, not probability)")
    plt.ylabel("Density")
    plt.legend()
    plt.tight_layout()
    plt.savefig(FIGURES / "risk_distribution.png", dpi=160)
    plt.close()
    print(json.dumps({"weights": SELECTED_WEIGHTS, "balanced_threshold": balanced_threshold, "holdout": overall}, indent=2))


SELECTED_WEIGHTS = DEFAULT_WEIGHTS


if __name__ == "__main__":
    run_evaluation()
