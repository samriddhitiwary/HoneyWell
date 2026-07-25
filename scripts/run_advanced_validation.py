"""Compare fusion families and evaluate the selected family on CLD.

Model selection is based only on CHR and VLD. CLD is reported as an
independent robustness check and is never used to fit or tune a parameter.
HLD is intentionally not referenced.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

from cyversec.data_generation.generator import _save_dataset, generate_population_dataset
from cyversec.detection.graph_detector import GraphAnomalyDetector
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.rules import evaluate_rules
from cyversec.detection.sequence_model import GRUDetector
from cyversec.preprocessing.sequence_builder import (
    SEQUENCE_FEATURE_DIM,
    build_entity_sequences,
)
from cyversec.preprocessing.pipeline import run_feature_pipeline
from cyversec.settings import settings
from tune_validation_fusion import choose_threshold, campaign_recall


ROOT = Path(__file__).resolve().parents[1]
EXPERIMENTS = ROOT / "artifacts/model_experiments"
OUT = EXPERIMENTS / "advanced_validation"
ENGINE_COLUMNS = [
    "rules_score", "stat_score", "iforest_score", "gru_score", "graph_score",
    "sensitivity_score", "attack_probability",
]
META_COLUMNS = ENGINE_COLUMNS + [
    "classifier_confidence", "classifier_entropy", "profile_confidence",
    "confidence_adjusted_novelty", "detector_disagreement",
]


def labelled_population(feature_path: Path, label_path: Path) -> pd.DataFrame:
    features = pd.read_parquet(feature_path)
    labels = pd.read_csv(label_path)
    labels["label"] = labels["label"].astype(str).str.lower().eq("true")
    return features.merge(labels, on="event_id", validate="one_to_one")


def load_assets():
    iforest = IsolationForestDetector()
    iforest.load(str(EXPERIMENTS / "candidate_isolation_forest.joblib"))
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM)
    gru.load(str(EXPERIMENTS / "gru/selected_gru.pth"))
    with open(EXPERIMENTS / "gru/selected.json", encoding="utf-8") as handle:
        sequence_length = int(json.load(handle)["sequence_length"])
    classifier = joblib.load(EXPERIMENTS / "classifier/selected_classifier.joblib")
    return iforest, gru, sequence_length, classifier


def score_population(frame: pd.DataFrame, assets) -> pd.DataFrame:
    iforest, gru, sequence_length, classifier = assets
    scored = frame.copy().reset_index(drop=True)
    thresholds = settings.load_thresholds_dict()
    records = scored.to_dict("records")
    rule_results = [evaluate_rules(row, thresholds) for row in records]
    scored["rules_score"] = [float(result[1]) for result in rule_results]
    scored["rules_triggered"] = [float(len(result[0])) for result in rule_results]
    scored["iforest_score"] = np.clip(iforest.predict_score(scored), 0.0, 1.0)
    sequences, _, ids = build_entity_sequences(scored, seq_length=sequence_length)
    scored["gru_score"] = scored["event_id"].map(
        dict(zip(ids, gru.predict_proba(sequences)))
    ).fillna(0.0)
    graph = GraphAnomalyDetector()
    scored["graph_score"] = [
        float(np.clip(graph.score_event(row), 0.0, 1.0)) for row in records
    ]
    deviation_columns = [
        column for column in scored.columns
        if "deviation" in column and pd.api.types.is_numeric_dtype(scored[column])
    ]
    mean_deviation = (
        scored[deviation_columns].mean(axis=1)
        if deviation_columns else pd.Series(0.0, index=scored.index)
    )
    scored["stat_score"] = np.clip(
        1.0 - np.exp(-mean_deviation / 3.0), 0.0, 1.0
    )
    scored["sensitivity_score"] = np.clip(
        (scored["resource_sensitivity"].astype(float) - 1.0) / 4.0, 0.0, 1.0
    )
    feature_names = classifier["feature_names"]
    model_input = scored[feature_names].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    probabilities = classifier["calibrated_model"].predict_proba(model_input)
    classes = list(classifier["classes"])
    scored["attack_probability"] = 1.0 - probabilities[:, classes.index("normal")]
    scored["classifier_confidence"] = probabilities.max(axis=1)
    scored["classifier_prediction"] = np.asarray(classes)[
        probabilities.argmax(axis=1)
    ]
    scored["classifier_entropy"] = (
        -(probabilities * np.log(np.clip(probabilities, 1e-12, 1.0))).sum(axis=1)
        / np.log(len(classes))
    )
    scored["detector_disagreement"] = scored[ENGINE_COLUMNS[:-1]].std(axis=1)
    for column in ("profile_confidence", "confidence_adjusted_novelty"):
        if column not in scored:
            scored[column] = 0.0
    scored[META_COLUMNS] = (
        scored[META_COLUMNS].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    )
    return scored


def top_one_metrics(truth: np.ndarray, scores: np.ndarray) -> tuple[float, float]:
    count = max(1, int(np.ceil(len(scores) * 0.01)))
    selected = np.argsort(-scores)[:count]
    hits = int(truth[selected].sum())
    return hits / count, hits / max(1, int(truth.sum()))


def evaluation_row(
    name: str,
    frame: pd.DataFrame,
    scores: np.ndarray,
    threshold: float | None = None,
    override_config: dict | None = None,
) -> dict:
    truth = frame["label"].astype(int).to_numpy()
    if threshold is None:
        try:
            selected = choose_threshold(truth, scores)
        except RuntimeError:
            # A tied/constant single engine may have no non-empty alert set
            # below the FPR ceiling. Represent its legitimate zero-alert point.
            selected = None
            threshold = float(np.nextafter(np.max(scores), np.inf))
    else:
        selected = None
    if threshold is None:
        threshold = selected["threshold"]
    prediction = scores >= threshold
    if override_config:
        for category, cutoff in override_config.get(
            "classifier_category_cutoffs", {}
        ).items():
            prediction |= (
                frame["classifier_prediction"].eq(category).to_numpy()
                & (
                    frame["classifier_confidence"].to_numpy(float)
                    >= float(cutoff)
                )
            )
    if selected is None:
        # CLD uses the frozen VLD threshold; calculate scalar metrics directly.
        tp = int(np.sum(prediction & (truth == 1)))
        fp = int(np.sum(prediction & (truth == 0)))
        fn = int(np.sum(~prediction & (truth == 1)))
        tn = int(np.sum(~prediction & (truth == 0)))
        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        selected = {
            "threshold": threshold, "precision": precision, "recall": recall,
            "f1": 2 * precision * recall / max(1e-12, precision + recall),
            "fpr": fp / max(1, fp + tn), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "pr_auc": float(average_precision_score(truth, scores)),
            "roc_auc": float(roc_auc_score(truth, scores)),
        }
    top_precision, top_recall = top_one_metrics(truth, scores)
    per_class = {
        category: float(prediction[subset.index].mean())
        for category, subset in frame.loc[frame["label"]].groupby("anomaly_type")
    }
    return {
        "family": name, **selected,
        "top1_precision": top_precision, "top1_recall": top_recall,
        "campaign_recall": campaign_recall(frame, prediction),
        **{f"recall_{key}": value for key, value in per_class.items()},
    }


def linear_scores(frame: pd.DataFrame, selected: dict) -> np.ndarray:
    matrix = frame[ENGINE_COLUMNS].to_numpy(float).copy()
    cold = frame["profile_source"].astype(str).isin(
        ["peer", "global", "probationary"]
    ).to_numpy()
    cold_factor = float(selected["cold_start_factor"])
    for engine in ("stat_score", "iforest_score", "graph_score"):
        matrix[cold, ENGINE_COLUMNS.index(engine)] *= cold_factor
    weights = np.array(
        [selected[f"weight_{engine}"] for engine in ENGINE_COLUMNS], dtype=float
    )
    scores = matrix @ weights
    override_scale = float(selected.get("classifier_override_scale", 0.0))
    if override_scale > 0.0:
        scores = np.maximum(
            scores,
            override_scale * frame["attack_probability"].to_numpy(float),
        )
    return scores


def meta_candidates():
    return [
        ("meta_logistic_c01", make_pipeline(
            StandardScaler(), LogisticRegression(
                C=0.1, class_weight="balanced", max_iter=2000, random_state=42
            ),
        )),
        ("meta_logistic_c1", make_pipeline(
            StandardScaler(), LogisticRegression(
                C=1.0, class_weight="balanced", max_iter=2000, random_state=43
            ),
        )),
        ("meta_histgb", HistGradientBoostingClassifier(
            max_iter=150, learning_rate=0.05, max_leaf_nodes=15,
            min_samples_leaf=30, l2_regularization=1.0, random_state=44,
            class_weight="balanced",
        )),
        ("meta_rf", RandomForestClassifier(
            n_estimators=300, max_depth=6, min_samples_leaf=10,
            class_weight="balanced_subsample", n_jobs=-1, random_state=45,
        )),
    ]


def mode_metrics(
    frame: pd.DataFrame,
    scores: np.ndarray,
    override_config: dict | None = None,
    balanced_threshold: float | None = None,
) -> list[dict]:
    truth = frame["label"].astype(int).to_numpy()
    # Balanced is the standard <=1% FPR F1 point.
    balanced = evaluation_row(
        "balanced", frame, scores, balanced_threshold, override_config
    )
    rows = [balanced]
    # High recall permits up to 2% FPR and selects maximum recall, then precision.
    thresholds = np.unique(np.quantile(scores, np.linspace(0, 1, 1001)))
    high_candidates = []
    for threshold in thresholds:
        prediction = scores >= threshold
        if override_config:
            for category, cutoff in override_config.get(
                "classifier_category_cutoffs", {}
            ).items():
                prediction |= (
                    frame["classifier_prediction"].eq(category).to_numpy()
                    & (
                        frame["classifier_confidence"].to_numpy(float)
                        >= float(cutoff)
                    )
                )
        normal = truth == 0
        fpr = float(np.sum(prediction & normal) / max(1, normal.sum()))
        if fpr <= 0.02:
            recall = float(np.sum(prediction & (truth == 1)) / max(1, truth.sum()))
            precision = float(
                np.sum(prediction & (truth == 1)) / max(1, prediction.sum())
            )
            high_candidates.append((recall, precision, float(threshold)))
    high_threshold = max(high_candidates)[2]
    rows.append(evaluation_row(
        "high_recall", frame, scores, high_threshold, override_config
    ))
    count = max(1, int(np.ceil(len(scores) * 0.01)))
    top_threshold = float(np.partition(scores, -count)[-count])
    rows.append(evaluation_row(
        "top_1pct", frame, scores, top_threshold, None
    ))
    return rows


def cold_start_breakdown(
    frame: pd.DataFrame,
    scores: np.ndarray,
    threshold: float,
    override_config: dict | None = None,
) -> pd.DataFrame:
    prediction = scores >= threshold
    if override_config:
        for category, cutoff in override_config.get(
            "classifier_category_cutoffs", {}
        ).items():
            prediction |= (
                frame["classifier_prediction"].eq(category).to_numpy()
                & (
                    frame["classifier_confidence"].to_numpy(float)
                    >= float(cutoff)
                )
            )
    rows = []
    for maturity in ("new", "probationary", "established"):
        mask = frame["profile_maturity"].astype(str).eq(maturity).to_numpy()
        truth = frame["label"].to_numpy(bool)
        normal = mask & ~truth
        attack = mask & truth
        rows.append({
            "profile_maturity": maturity,
            "events": int(mask.sum()),
            "normal_events": int(normal.sum()),
            "attack_events": int(attack.sum()),
            "fpr": float(np.sum(prediction & normal) / max(1, normal.sum())),
            "attack_recall": float(np.sum(prediction & attack) / max(1, attack.sum())),
            "precision": float(
                np.sum(prediction & attack) / max(1, np.sum(prediction & mask))
            ),
        })
    return pd.DataFrame(rows)


def regenerate_cold_start() -> None:
    """Regenerate CLD with the current feature schema before robust evaluation."""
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
    processed = ROOT / "data/processed"
    with open(processed / "observed_peer_profiles.json", encoding="utf-8") as handle:
        peers = json.load(handle)
    with open(processed / "observed_global_profiles.json", encoding="utf-8") as handle:
        globals_ = json.load(handle)
    trusted_normal_ids = set(
        frame.loc[frame["anomaly_type"].eq("normal"), "event_id"].astype(str)
    )
    raw = frame.drop(columns=["label", "anomaly_type", "attack_campaign_id"])
    features = run_feature_pipeline(
        raw,
        entity_profiles={},
        peer_profiles=peers,
        global_profiles=globals_,
        update_event_ids=trusted_normal_ids,
    )
    features.to_parquet(processed / "cold_start_features.parquet", index=False)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    assets = load_assets()
    chronology = labelled_population(
        ROOT / "data/processed/events_features.parquet",
        ROOT / "data/ground_truth/event_labels.csv",
    )
    meta_train = score_population(
        chronology.loc[chronology["split"] == "test"], assets
    )
    validation = score_population(
        labelled_population(
            ROOT / "data/processed/validation_features.parquet",
            ROOT / "data/ground_truth/validation_labels.csv",
        ),
        assets,
    )
    with open(EXPERIMENTS / "fusion/selected.json", encoding="utf-8") as handle:
        linear_selected = json.load(handle)

    comparison = []
    score_sets = {}
    for engine in ENGINE_COLUMNS:
        score_sets[engine] = validation[engine].to_numpy(float)
        comparison.append(evaluation_row(engine, validation, score_sets[engine]))
    score_sets["optimized_linear"] = linear_scores(validation, linear_selected)
    comparison.append(
        evaluation_row(
            "optimized_linear",
            validation,
            score_sets["optimized_linear"],
            float(linear_selected["threshold"]),
            linear_selected,
        )
    )
    best_name = "optimized_linear"
    best_model = None
    best_rank = (comparison[-1]["pr_auc"], comparison[-1]["f1"])
    train_truth = meta_train["label"].astype(int)
    for name, model in meta_candidates():
        model.fit(meta_train[META_COLUMNS], train_truth)
        scores = model.predict_proba(validation[META_COLUMNS])[:, 1]
        score_sets[name] = scores
        row = evaluation_row(name, validation, scores)
        comparison.append(row)
        rank = (row["pr_auc"], row["f1"])
        if rank > best_rank:
            best_name, best_model, best_rank = name, model, rank

    comparison_frame = pd.DataFrame(comparison).sort_values(
        ["pr_auc", "f1"], ascending=False
    )
    comparison_frame.to_csv(OUT / "fusion_family_comparison.csv", index=False)
    selected_scores = score_sets[best_name]
    selected_metrics = next(row for row in comparison if row["family"] == best_name)
    modes = pd.DataFrame(mode_metrics(
        validation,
        selected_scores,
        linear_selected if best_name == "optimized_linear" else None,
        float(selected_metrics["threshold"]),
    ))
    modes.to_csv(OUT / "operating_modes.csv", index=False)
    selection = {
        "family": best_name,
        "balanced_threshold": float(selected_metrics["threshold"]),
        "validation_metrics": selected_metrics,
        "meta_columns": META_COLUMNS if best_model is not None else [],
        "linear_configuration": linear_selected if best_model is None else None,
    }
    with open(OUT / "selected.json", "w", encoding="utf-8") as handle:
        json.dump(selection, handle, indent=2)
    if best_model is not None:
        joblib.dump(best_model, OUT / "selected_meta_fusion.joblib")

    validation_output = validation[[
        "event_id", "label", "anomaly_type", "attack_campaign_id",
        "profile_source", "profile_maturity", *META_COLUMNS,
    ]].copy()
    validation_output["risk_score"] = selected_scores
    validation_output.to_parquet(OUT / "validation_predictions.parquet", index=False)

    # CLD is evaluated once after VLD selection; it is never used above.
    regenerate_cold_start()
    cold = score_population(
        labelled_population(
            ROOT / "data/processed/cold_start_features.parquet",
            ROOT / "data/ground_truth/cold_start_labels.csv",
        ),
        assets,
    )
    if best_model is None:
        cold_scores = linear_scores(cold, linear_selected)
    else:
        cold_scores = best_model.predict_proba(cold[META_COLUMNS])[:, 1]
    cold_metrics = evaluation_row(
        "cold_start",
        cold,
        cold_scores,
        float(selected_metrics["threshold"]),
        linear_selected if best_name == "optimized_linear" else None,
    )
    with open(OUT / "cold_start_metrics.json", "w", encoding="utf-8") as handle:
        json.dump(cold_metrics, handle, indent=2)
    cold_start_breakdown(
        cold,
        cold_scores,
        float(selected_metrics["threshold"]),
        linear_selected if best_name == "optimized_linear" else None,
    ).to_csv(OUT / "cold_start_breakdown.csv", index=False)
    cold_output = cold[[
        "event_id", "label", "anomaly_type", "attack_campaign_id",
        "profile_source", "profile_maturity", *META_COLUMNS,
    ]].copy()
    cold_output["risk_score"] = cold_scores
    cold_output.to_parquet(OUT / "cold_start_predictions.parquet", index=False)
    print(comparison_frame[[
        "family", "precision", "recall", "f1", "pr_auc", "roc_auc", "fpr",
        "top1_precision", "top1_recall", "campaign_recall",
    ]].to_string(index=False))
    print(json.dumps(selection, indent=2))
    print(json.dumps(cold_metrics, indent=2))


if __name__ == "__main__":
    main()
