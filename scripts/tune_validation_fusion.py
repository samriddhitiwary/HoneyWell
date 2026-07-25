"""Tune fusion and cold-start controls using VLD only.

HLD is intentionally absent. Outputs are experiment evidence, not frozen
production configuration.
"""

from __future__ import annotations

import json
import itertools
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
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
EXPERIMENTS = ROOT / "artifacts/model_experiments"
OUT = EXPERIMENTS / "fusion"
ENGINES = (
    "rules_score", "stat_score", "iforest_score", "gru_score", "graph_score",
    "sensitivity_score", "attack_probability",
)


def load_validation() -> pd.DataFrame:
    features = pd.read_parquet(ROOT / "data/processed/validation_features.parquet")
    labels = pd.read_csv(ROOT / "data/ground_truth/validation_labels.csv")
    labels["label"] = labels["label"].astype(str).str.lower().eq("true")
    return features.merge(labels, on="event_id", validate="one_to_one")


def score_validation() -> pd.DataFrame:
    frame = load_validation()
    iforest = IsolationForestDetector()
    iforest.load(str(EXPERIMENTS / "candidate_isolation_forest.joblib"))
    with open(EXPERIMENTS / "gru/selected.json", encoding="utf-8") as handle:
        gru_config = json.load(handle)
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM)
    gru.load(str(EXPERIMENTS / "gru/selected_gru.pth"))
    classifier = joblib.load(EXPERIMENTS / "classifier/selected_classifier.joblib")

    rows = frame.to_dict("records")
    thresholds = settings.load_thresholds_dict()
    rule_results = [evaluate_rules(row, thresholds) for row in rows]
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
        float(np.clip(graph.score_event(row), 0.0, 1.0)) for row in rows
    ]
    deviations = [
        column for column in frame.columns
        if "deviation" in column and pd.api.types.is_numeric_dtype(frame[column])
    ]
    mean_deviation = frame[deviations].mean(axis=1)
    frame["stat_score"] = np.clip(1.0 - np.exp(-mean_deviation / 3.0), 0.0, 1.0)
    frame["sensitivity_score"] = np.clip(
        (frame["resource_sensitivity"].astype(float) - 1.0) / 4.0, 0.0, 1.0
    )
    classifier_features = classifier["feature_names"]
    # The selected classifier was trained with these four engine inputs.
    model_input = frame.copy()
    model_input[classifier_features] = (
        model_input[classifier_features]
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
    )
    probabilities = classifier["calibrated_model"].predict_proba(
        model_input[classifier_features]
    )
    classes = list(classifier["classes"])
    normal_index = classes.index("normal")
    frame["attack_probability"] = 1.0 - probabilities[:, normal_index]
    frame["classifier_confidence"] = probabilities.max(axis=1)
    entropy = -(probabilities * np.log(np.clip(probabilities, 1e-12, 1.0))).sum(axis=1)
    frame["classifier_entropy"] = entropy / np.log(len(classes))
    frame["classifier_prediction"] = np.asarray(classes)[probabilities.argmax(axis=1)]
    return frame


def choose_threshold(truth: np.ndarray, scores: np.ndarray) -> dict:
    order = np.argsort(-scores, kind="stable")
    sorted_scores = scores[order]
    sorted_truth = truth[order]
    cumulative_tp = np.cumsum(sorted_truth)
    cumulative_fp = np.cumsum(1 - sorted_truth)
    # Evaluate only after the final member of each tied-score group so that
    # `score >= threshold` has exactly the represented confusion matrix.
    endpoints = np.flatnonzero(
        np.r_[sorted_scores[:-1] != sorted_scores[1:], True]
    )
    tp = cumulative_tp[endpoints]
    fp = cumulative_fp[endpoints]
    positives = max(1, int(truth.sum()))
    negatives = max(1, int(len(truth) - truth.sum()))
    fn = positives - tp
    tn = negatives - fp
    fpr = fp / negatives
    precision = tp / np.maximum(1, tp + fp)
    recall = tp / positives
    f1 = 2.0 * precision * recall / np.maximum(1e-12, precision + recall)
    feasible = (fpr <= 0.01) & ((tp + fp) > 0)
    if not np.any(feasible):
        raise RuntimeError("No valid VLD operating threshold")
    feasible_indices = np.flatnonzero(feasible)
    # Lexicographic maximum: F1, then recall.
    local = np.lexsort((recall[feasible_indices], f1[feasible_indices]))[-1]
    selected_index = feasible_indices[local]
    pr_auc = float(average_precision_score(truth, scores))
    roc_auc = float(roc_auc_score(truth, scores))
    return {
        "threshold": float(sorted_scores[endpoints[selected_index]]),
        "precision": float(precision[selected_index]),
        "recall": float(recall[selected_index]),
        "f1": float(f1[selected_index]),
        "fpr": float(fpr[selected_index]),
        "tp": int(tp[selected_index]), "fp": int(fp[selected_index]),
        "tn": int(tn[selected_index]), "fn": int(fn[selected_index]),
        "pr_auc": pr_auc, "roc_auc": roc_auc,
    }


def campaign_recall(frame: pd.DataFrame, prediction: np.ndarray) -> float:
    malicious = frame["label"].to_numpy(bool)
    campaigns = frame.loc[
        malicious & frame["attack_campaign_id"].notna(), "attack_campaign_id"
    ].unique()
    if len(campaigns) == 0:
        return 0.0
    caught = 0
    for campaign in campaigns:
        mask = frame["attack_campaign_id"].eq(campaign).to_numpy()
        caught += bool(np.any(prediction[mask]))
    return caught / len(campaigns)


def tune(frame: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    rng = np.random.default_rng(20260725)
    truth = frame["label"].astype(int).to_numpy()
    candidates = []
    equal = np.repeat(1.0 / len(ENGINES), len(ENGINES))
    candidates.append(equal)
    # Include interpretable corners and a reproducible bounded Dirichlet search.
    for dominant in range(len(ENGINES)):
        weights = np.repeat(0.05, len(ENGINES))
        weights[dominant] = 0.70
        candidates.append(weights / weights.sum())
    candidates.extend(rng.dirichlet(np.repeat(1.5, len(ENGINES)), size=240))

    results = []
    best = None
    for cold_factor in (0.25, 0.5, 0.75, 1.0):
        engine_matrix = frame[list(ENGINES)].to_numpy(float).copy()
        cold = frame["profile_source"].astype(str).isin(
            ["peer", "global", "probationary"]
        ).to_numpy()
        # Peer profiles provide useful priors but should not let novelty-only
        # engines overpower direct rules, sequence, and classifier evidence.
        for engine in ("stat_score", "iforest_score", "graph_score"):
            engine_matrix[cold, ENGINES.index(engine)] *= cold_factor
        for index, weights in enumerate(candidates):
            score = engine_matrix @ weights
            selected = choose_threshold(truth, score)
            prediction = score >= selected["threshold"]
            per_class = {}
            for category, subset in frame.loc[frame["label"]].groupby("anomaly_type"):
                per_class[category] = float(prediction[subset.index].mean())
            weak_floor = min(
                per_class.get(category, 0.0)
                for category in (
                    "device_spoofing", "impossible_travel",
                    "lateral_movement", "low_and_slow_exfiltration",
                )
            )
            campaign = campaign_recall(frame, prediction)
            objective = (
                0.35 * selected["pr_auc"]
                + 0.35 * selected["f1"]
                + 0.20 * campaign
                + 0.10 * weak_floor
            )
            row = {
                "candidate": index, "cold_start_factor": cold_factor,
                "classifier_override_scale": 0.0,
                **{f"weight_{name}": float(value) for name, value in zip(ENGINES, weights)},
                **selected, "campaign_recall": campaign,
                "weak_class_recall_floor": weak_floor,
                **{f"recall_{key}": value for key, value in per_class.items()},
                "objective": objective,
            }
            results.append(row)
            if best is None or row["objective"] > best["objective"]:
                best = {**row, "scores": score, "prediction": prediction}

    # A very high calibrated attack probability is direct supervised evidence.
    # Evaluate a bounded max-fusion overlay on only the best linear candidate;
    # this preserves the engine blend while allowing high-confidence known
    # attacks to outrank noisy novelty signals.
    base_scores = best["scores"].copy()
    for scale in np.linspace(0.50, 0.90, 41):
        score = np.maximum(
            base_scores,
            scale * frame["attack_probability"].to_numpy(float),
        )
        selected = choose_threshold(truth, score)
        prediction = score >= selected["threshold"]
        per_class = {
            category: float(prediction[subset.index].mean())
            for category, subset in frame.loc[frame["label"]].groupby("anomaly_type")
        }
        weak_floor = min(
            per_class.get(category, 0.0)
            for category in (
                "device_spoofing", "impossible_travel",
                "lateral_movement", "low_and_slow_exfiltration",
            )
        )
        campaign = campaign_recall(frame, prediction)
        objective = (
            0.35 * selected["pr_auc"]
            + 0.35 * selected["f1"]
            + 0.20 * campaign
            + 0.10 * weak_floor
        )
        row = {
            **{
                key: value for key, value in best.items()
                if key not in {
                    "scores", "prediction", "threshold", "precision", "recall",
                    "f1", "fpr", "tp", "fp", "tn", "fn", "pr_auc", "roc_auc",
                    "campaign_recall", "weak_class_recall_floor", "objective",
                } and not key.startswith("recall_")
            },
            "classifier_override_scale": float(scale),
            **selected,
            "campaign_recall": campaign,
            "weak_class_recall_floor": weak_floor,
            **{f"recall_{key}": value for key, value in per_class.items()},
            "objective": objective,
        }
        results.append(row)
        if row["objective"] > best["objective"]:
            best = {**row, "scores": score, "prediction": prediction}

    # Category-aware supervised overrides are tuned only after the continuous
    # ranker is fixed. They recover high-confidence weak-class events without
    # lowering the global threshold for all normal traffic.
    weak_categories = (
        "device_spoofing", "impossible_travel",
        "lateral_movement", "low_and_slow_exfiltration",
    )
    cutoff_grid = (0.50, 0.60, 0.70, 0.80, 0.90, 0.95, 0.98, 0.99, 1.01)
    base_prediction = best["scores"] >= best["threshold"]
    normal = truth == 0
    for cutoffs in itertools.product(cutoff_grid, repeat=len(weak_categories)):
        prediction = base_prediction.copy()
        for category, cutoff in zip(weak_categories, cutoffs):
            prediction |= (
                frame["classifier_prediction"].eq(category).to_numpy()
                & (frame["classifier_confidence"].to_numpy(float) >= cutoff)
            )
        tp = int(np.sum(prediction & (truth == 1)))
        fp = int(np.sum(prediction & normal))
        fn = int(np.sum(~prediction & (truth == 1)))
        tn = int(np.sum(~prediction & normal))
        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)
        if precision < 0.55 or fpr > 0.01:
            continue
        per_class = {
            category: float(prediction[subset.index].mean())
            for category, subset in frame.loc[frame["label"]].groupby("anomaly_type")
        }
        weak_floor = min(per_class.get(category, 0.0) for category in weak_categories)
        campaign = campaign_recall(frame, prediction)
        f1 = 2 * precision * recall / max(1e-12, precision + recall)
        objective = (
            0.35 * best["pr_auc"]
            + 0.35 * f1
            + 0.20 * campaign
            + 0.10 * weak_floor
        )
        if objective > best["objective"]:
            best = {
                **{
                    key: value for key, value in best.items()
                    if key not in {
                        "prediction", "precision", "recall", "f1", "fpr",
                        "tp", "fp", "tn", "fn", "campaign_recall",
                        "weak_class_recall_floor", "objective",
                    } and not key.startswith("recall_")
                },
                "classifier_category_cutoffs": dict(zip(weak_categories, cutoffs)),
                "prediction": prediction,
                "precision": float(precision), "recall": float(recall),
                "f1": float(f1), "fpr": float(fpr),
                "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                "campaign_recall": campaign,
                "weak_class_recall_floor": weak_floor,
                **{f"recall_{key}": value for key, value in per_class.items()},
                "objective": objective,
            }
    return pd.DataFrame(results), best


def unknown_routing(frame: pd.DataFrame, best: dict) -> pd.DataFrame:
    detected = best["prediction"]
    true_attack = frame["label"].to_numpy(bool)
    rows = []
    for confidence_cutoff in (0.35, 0.45, 0.55, 0.65, 0.75):
        for entropy_cutoff in (0.45, 0.55, 0.65, 0.75):
            uncertain = (
                (frame["classifier_confidence"].to_numpy() < confidence_cutoff)
                | (frame["classifier_entropy"].to_numpy() > entropy_cutoff)
                | frame["classifier_prediction"].eq("normal").to_numpy()
            )
            routed = detected & uncertain
            rows.append(
                {
                    "confidence_cutoff": confidence_cutoff,
                    "entropy_cutoff": entropy_cutoff,
                    "malicious_routed_unknown": int(np.sum(routed & true_attack)),
                    "normal_routed_unknown": int(np.sum(routed & ~true_attack)),
                    "unknown_precision": float(
                        np.sum(routed & true_attack) / max(1, np.sum(routed))
                    ),
                    "fraction_of_detected_attacks_routed_unknown": float(
                        np.sum(routed & true_attack)
                        / max(1, np.sum(detected & true_attack))
                    ),
                }
            )
    return pd.DataFrame(rows)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    frame = score_validation().reset_index(drop=True)
    results, best = tune(frame)
    results.sort_values("objective", ascending=False).to_csv(
        OUT / "fusion_candidates.csv", index=False
    )
    selected = {
        key: value for key, value in best.items()
        if key not in {"scores", "prediction"}
    }
    with open(OUT / "selected.json", "w", encoding="utf-8") as handle:
        json.dump(selected, handle, indent=2)
    unknown = unknown_routing(frame, best)
    unknown.sort_values(
        ["unknown_precision", "fraction_of_detected_attacks_routed_unknown"],
        ascending=False,
    ).to_csv(OUT / "unknown_routing_candidates.csv", index=False)
    output = frame[[
        "event_id", "timestamp", "entity_id", "label", "anomaly_type",
        "attack_campaign_id", "profile_source", *ENGINES,
        "classifier_prediction", "classifier_confidence", "classifier_entropy",
    ]].copy()
    output["risk_score"] = best["scores"]
    output["prediction"] = best["prediction"]
    output.to_parquet(OUT / "validation_predictions.parquet", index=False)
    print(json.dumps(selected, indent=2))
    print(unknown.sort_values("unknown_precision", ascending=False).head(5).to_string(index=False))


if __name__ == "__main__":
    main()
