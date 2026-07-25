"""Compare Candidate 34 fusion and routing policies without accessing HLD."""

from __future__ import annotations

import json
from math import ceil
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts" / "candidate_34"
REPORTS = ROOT / "reports" / "candidate_34"
MODELS = ROOT / "models_store" / "candidate_34"
BASELINE = ARTIFACTS / "baseline_predictions"
FEATURES = ARTIFACTS / "features"
CLASSIFIER = ARTIFACTS / "classifier_predictions"
PREDICTIONS = ARTIFACTS / "fusion_predictions"
FROZEN33 = ROOT / "artifacts" / "frozen_candidate_33"

POPULATIONS = ("CHR", "VLD", "CLD", "DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")
SELECTION_POPULATIONS = ("VLD", "DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")
ATTACK_CLASSES = (
    "brute_force",
    "credential_misuse",
    "credential_stuffing",
    "device_spoofing",
    "impossible_travel",
    "lateral_movement",
    "low_and_slow_exfiltration",
)
META_COLUMNS = (
    "rules_score",
    "stat_attack_score",
    "iforest_score",
    "gru_score",
    "graph_score",
    "sensitivity_score",
    "classifier_attack_probability",
    "impossible_travel_score_c34",
    "lateral_movement_score_c34",
    "legitimate_geo_context_score",
    "legitimate_admin_context_score",
)


def slug(population: str) -> str:
    return population.lower().replace("-", "_")


def load_population(population: str) -> pd.DataFrame:
    name = slug(population)
    baseline = pd.read_parquet(BASELINE / f"{name}_predictions.parquet")
    classifier = pd.read_parquet(
        CLASSIFIER / f"rf_02_{name}.parquet"
    ).rename(
        columns={
            "classifier_prediction": "classifier_prediction_c34",
            "classifier_confidence": "classifier_confidence_c34",
            "attack_probability": "classifier_attack_probability",
        }
    )
    feature_columns = [
        "event_id",
        "split",
        "impossible_travel_score_c34",
        "lateral_movement_score_c34",
        "legitimate_geo_context_score",
        "legitimate_admin_context_score",
        "impossible_travel_corroboration_count",
    ]
    features = pd.read_parquet(
        FEATURES / f"{name}_features.parquet", columns=feature_columns
    )
    frame = baseline.merge(classifier, on="event_id", validate="one_to_one")
    frame = frame.merge(features, on="event_id", validate="one_to_one")
    frame["stat_attack_score"] = 1.0 - frame["stat_score"].astype(float)
    return frame


def meta_model(populations: dict[str, pd.DataFrame]):
    chronology = populations["CHR"]
    validation = chronology.loc[chronology["split"].eq("val")].copy()
    model = make_pipeline(
        StandardScaler(),
        LogisticRegression(
            class_weight="balanced",
            C=0.5,
            max_iter=2000,
            random_state=340201,
        ),
    )
    model.fit(validation[list(META_COLUMNS)], validation["label"].astype(int))
    joblib.dump(
        {
            "model": model,
            "feature_names": list(META_COLUMNS),
            "training_population": "CHR val only",
            "random_seed": 340201,
            "existing_hld_accessed": False,
        },
        MODELS / "meta_fusion.joblib",
    )
    return model


def family_scores(
    frame: pd.DataFrame, meta, lateral_scale: float = 1.0
) -> dict[str, np.ndarray]:
    classifier = frame["classifier_attack_probability"].to_numpy(float)
    lateral = frame["lateral_movement_score_c34"].to_numpy(float)
    admin_context = frame["legitimate_admin_context_score"].to_numpy(float)
    lateral_overlay = np.where(admin_context < 0.5, lateral * lateral_scale, 0.0)
    linear = (
        0.05 * frame["rules_score"].to_numpy(float)
        + 0.08 * frame["stat_attack_score"].to_numpy(float)
        + 0.16 * frame["iforest_score"].to_numpy(float)
        + 0.20 * frame["gru_score"].to_numpy(float)
        + 0.05 * frame["graph_score"].to_numpy(float)
        + 0.08 * frame["sensitivity_score"].to_numpy(float)
        + 0.28 * classifier
        + 0.05 * frame["impossible_travel_score_c34"].to_numpy(float)
        + 0.05 * lateral
    )
    return {
        "candidate_33": frame["risk_score"].to_numpy(float),
        "candidate_34_linear": np.clip(linear, 0.0, 1.0),
        "classifier_only": classifier,
        "gru_plus_classifier": np.clip(
            0.45 * frame["gru_score"].to_numpy(float) + 0.55 * classifier,
            0.0,
            1.0,
        ),
        "rules_plus_classifier": np.clip(
            0.25 * frame["rules_score"].to_numpy(float) + 0.75 * classifier,
            0.0,
            1.0,
        ),
        "validation_meta_fusion": meta.predict_proba(
            frame[list(META_COLUMNS)]
        )[:, 1],
        "classifier_causal_overlay": np.maximum(
            classifier, np.clip(lateral_overlay, 0.0, 1.0)
        ),
    }


def category_decisions(
    frame: pd.DataFrame,
    family: str,
    alert: np.ndarray,
    lateral_cutoff: float | None,
    geo_cutoff: float | None,
) -> np.ndarray:
    if family == "candidate_33":
        return np.where(
            alert,
            frame["final_predicted_category"].astype(str).to_numpy(),
            "normal",
        )
    category = frame["classifier_prediction_c34"].astype(str).to_numpy().copy()
    if lateral_cutoff is not None:
        lateral_route = (
            frame["lateral_movement_score_c34"].to_numpy(float) >= lateral_cutoff
        ) & (frame["legitimate_admin_context_score"].to_numpy(float) < 0.5)
        category[lateral_route] = "lateral_movement"
    if geo_cutoff is not None:
        geo_route = (
            frame["impossible_travel_score_c34"].to_numpy(float) >= geo_cutoff
        ) & (
            frame["impossible_travel_corroboration_count"].to_numpy(float) >= 2.0
        ) & (frame["legitimate_geo_context_score"].to_numpy(float) < 0.5)
        category[geo_route] = "impossible_travel"
    return np.where(alert, category, "normal")


def binary_counts(truth: np.ndarray, alert: np.ndarray) -> tuple[int, int, int, int]:
    tp = int(np.sum(truth & alert))
    fp = int(np.sum(~truth & alert))
    tn = int(np.sum(~truth & ~alert))
    fn = int(np.sum(truth & ~alert))
    return tp, fp, tn, fn


def population_metrics(
    population: str,
    frame: pd.DataFrame,
    family: str,
    score: np.ndarray,
    threshold: float,
    lateral_cutoff: float | None,
    geo_cutoff: float | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], pd.DataFrame]:
    truth = frame["label"].astype(bool).to_numpy()
    alert = score >= threshold
    category = category_decisions(
        frame, family, alert, lateral_cutoff, geo_cutoff
    )
    tp, fp, tn, fn = binary_counts(truth, alert)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    top_count = max(1, ceil(len(frame) * 0.01))
    top_indices = np.argsort(-score, kind="stable")[:top_count]
    top_truth = truth[top_indices]
    top_precision = float(top_truth.mean())
    top_recall = float(top_truth.sum() / truth.sum()) if truth.sum() else 0.0
    malicious_campaigns = set(
        frame.loc[truth, "attack_campaign_id"].dropna().astype(str)
    )
    surfaced_campaigns = set(
        frame.loc[truth & alert, "attack_campaign_id"].dropna().astype(str)
    )
    campaign_recall = (
        len(surfaced_campaigns) / len(malicious_campaigns)
        if malicious_campaigns
        else 0.0
    )
    class_rows: list[dict[str, Any]] = []
    binary_recalls = []
    category_recalls = []
    for attack_class in sorted(
        frame.loc[truth, "anomaly_type"].dropna().astype(str).unique()
    ):
        mask = frame["anomaly_type"].astype(str).to_numpy() == attack_class
        binary_recall = float(alert[mask].mean()) if mask.any() else 0.0
        category_recall = (
            float(np.mean(category[mask] == attack_class)) if mask.any() else 0.0
        )
        binary_recalls.append(binary_recall)
        category_recalls.append(category_recall)
        class_rows.append(
            {
                "family": family,
                "population": population,
                "attack_class": attack_class,
                "support": int(mask.sum()),
                "binary_recall": binary_recall,
                "category_recall": category_recall,
            }
        )
    metrics = {
        "family": family,
        "population": population,
        "threshold": float(threshold),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "pr_auc": float(average_precision_score(truth, score)),
        "roc_auc": float(roc_auc_score(truth, score)),
        "fpr": fpr,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "top1_precision": top_precision,
        "top1_recall": top_recall,
        "campaign_recall": campaign_recall,
        "minimum_class_binary_recall": min(binary_recalls),
        "minimum_class_category_recall": min(category_recalls),
        "impossible_travel_binary_recall": next(
            (
                row["binary_recall"]
                for row in class_rows
                if row["attack_class"] == "impossible_travel"
            ),
            0.0,
        ),
        "impossible_travel_category_recall": next(
            (
                row["category_recall"]
                for row in class_rows
                if row["attack_class"] == "impossible_travel"
            ),
            0.0,
        ),
        "lateral_movement_binary_recall": next(
            (
                row["binary_recall"]
                for row in class_rows
                if row["attack_class"] == "lateral_movement"
            ),
            0.0,
        ),
        "lateral_movement_category_recall": next(
            (
                row["category_recall"]
                for row in class_rows
                if row["attack_class"] == "lateral_movement"
            ),
            0.0,
        ),
    }
    output = pd.DataFrame(
        {
            "population": population,
            "event_id": frame["event_id"],
            "timestamp": frame["timestamp"],
            "entity_id": frame["entity_id"],
            "profile_source": frame["profile_source"],
            "label": frame["label"],
            "anomaly_type": frame["anomaly_type"],
            "attack_campaign_id": frame["attack_campaign_id"],
            "risk_score": score,
            "operating_threshold": threshold,
            "prediction": alert,
            "classifier_prediction": frame["classifier_prediction_c34"],
            "classifier_confidence": frame["classifier_confidence_c34"],
            "classifier_attack_probability": frame[
                "classifier_attack_probability"
            ],
            "final_predicted_category": category,
            "impossible_travel_score_c34": frame[
                "impossible_travel_score_c34"
            ],
            "lateral_movement_score_c34": frame[
                "lateral_movement_score_c34"
            ],
        }
    )
    return metrics, class_rows, output


def candidate_objective(rows: list[dict[str, Any]]) -> float:
    return float(
        0.20 * np.mean([row["f1"] for row in rows])
        + 0.17 * np.min([row["f1"] for row in rows])
        + 0.11 * np.mean([row["pr_auc"] for row in rows])
        + 0.08 * np.mean([row["campaign_recall"] for row in rows])
        + 0.08 * np.mean([row["top1_recall"] for row in rows])
        + 0.08 * np.mean([row["precision"] for row in rows])
        + 0.07 * np.mean([row["recall"] for row in rows])
        + 0.07
        * np.mean([row["impossible_travel_binary_recall"] for row in rows])
        + 0.07
        * np.mean([row["lateral_movement_category_recall"] for row in rows])
        + 0.04 * np.min([row["minimum_class_binary_recall"] for row in rows])
        + 0.03 * (1.0 - np.mean([row["fpr"] for row in rows]))
    )


def select_policy(
    family: str,
    populations: dict[str, pd.DataFrame],
    all_scores: dict[str, dict[str, np.ndarray]],
) -> dict[str, Any]:
    if family == "candidate_33":
        config = json.loads((FROZEN33 / "fusion_config.json").read_text())
        return {
            "family": family,
            "threshold": float(config["threshold"]),
            "lateral_cutoff": None,
            "geo_cutoff": None,
            "lateral_scale": 1.0,
            "fixed_frozen_baseline": True,
        }
    lateral_options = [None]
    if family == "classifier_causal_overlay":
        lateral_options = [0.36, 0.38, 0.40]
    candidates = []
    for lateral_cutoff in lateral_options:
        lateral_scale = (
            1.0 if lateral_cutoff is None else 0.45 / lateral_cutoff
        )
        # A fixed 0.0125 grid is fine-grained enough for the operating policy
        # while keeping the complete cross-population audit inexpensive.
        for threshold in np.linspace(0.35, 0.75, 33):
            rows = []
            for population in SELECTION_POPULATIONS:
                frame = populations[population]
                score = all_scores[population][family]
                if family == "classifier_causal_overlay":
                    lateral = frame["lateral_movement_score_c34"].to_numpy(float)
                    context = (
                        frame["legitimate_admin_context_score"].to_numpy(float)
                    )
                    score = np.maximum(
                        frame["classifier_attack_probability"].to_numpy(float),
                        np.where(
                            context < 0.5,
                            np.clip(lateral * lateral_scale, 0.0, 1.0),
                            0.0,
                        ),
                    )
                metrics, _, _ = population_metrics(
                    population,
                    frame,
                    family,
                    score,
                    float(threshold),
                    lateral_cutoff,
                    None,
                )
                rows.append(metrics)
            maximum_fpr = max(row["fpr"] for row in rows)
            minimum_recall = min(
                row["minimum_class_binary_recall"] for row in rows
            )
            eligible = maximum_fpr < 0.01 and minimum_recall > 0.0
            candidates.append(
                {
                    "family": family,
                    "threshold": float(threshold),
                    "lateral_cutoff": lateral_cutoff,
                    "geo_cutoff": None,
                    "lateral_scale": float(lateral_scale),
                    "fixed_frozen_baseline": False,
                    "eligible": eligible,
                    "objective": candidate_objective(rows)
                    - 5.0 * max(0.0, maximum_fpr - 0.01)
                    - (0.10 if minimum_recall == 0.0 else 0.0),
                }
            )
    eligible = [row for row in candidates if row["eligible"]]
    pool = eligible or candidates
    return max(pool, key=lambda row: (row["objective"], row["threshold"]))


def aggregate_selection(
    metrics: pd.DataFrame, policies: dict[str, dict[str, Any]]
) -> pd.DataFrame:
    rows = []
    for family, policy in policies.items():
        selected = metrics.loc[
            metrics["family"].eq(family)
            & metrics["population"].isin(SELECTION_POPULATIONS)
        ]
        rows.append(
            {
                "family": family,
                "threshold": policy["threshold"],
                "lateral_cutoff": policy["lateral_cutoff"],
                "mean_f1": selected["f1"].mean(),
                "worst_f1": selected["f1"].min(),
                "mean_pr_auc": selected["pr_auc"].mean(),
                "mean_precision": selected["precision"].mean(),
                "mean_recall": selected["recall"].mean(),
                "mean_fpr": selected["fpr"].mean(),
                "maximum_fpr": selected["fpr"].max(),
                "mean_top1_recall": selected["top1_recall"].mean(),
                "mean_campaign_recall": selected["campaign_recall"].mean(),
                "mean_impossible_travel_binary_recall": selected[
                    "impossible_travel_binary_recall"
                ].mean(),
                "mean_impossible_travel_category_recall": selected[
                    "impossible_travel_category_recall"
                ].mean(),
                "mean_lateral_movement_binary_recall": selected[
                    "lateral_movement_binary_recall"
                ].mean(),
                "mean_lateral_movement_category_recall": selected[
                    "lateral_movement_category_recall"
                ].mean(),
                "minimum_class_binary_recall": selected[
                    "minimum_class_binary_recall"
                ].min(),
                "zero_recall_population_classes": int(
                    (
                        selected["minimum_class_binary_recall"]
                        .to_numpy(float)
                        == 0.0
                    ).sum()
                ),
                "objective": candidate_objective(selected.to_dict("records")),
            }
        )
    table = pd.DataFrame(rows)
    return table.sort_values(
        ["zero_recall_population_classes", "objective"],
        ascending=[True, False],
    )


def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    MODELS.mkdir(parents=True, exist_ok=True)
    PREDICTIONS.mkdir(parents=True, exist_ok=True)
    populations = {
        population: load_population(population) for population in POPULATIONS
    }
    meta = meta_model(populations)
    all_scores = {
        population: family_scores(frame, meta)
        for population, frame in populations.items()
    }
    families = list(next(iter(all_scores.values())).keys())
    policies = {
        family: select_policy(family, populations, all_scores)
        for family in families
    }
    metric_rows = []
    class_rows = []
    outputs: dict[tuple[str, str], pd.DataFrame] = {}
    for family, policy in policies.items():
        for population, frame in populations.items():
            score = all_scores[population][family]
            if family == "classifier_causal_overlay":
                lateral = frame["lateral_movement_score_c34"].to_numpy(float)
                context = frame["legitimate_admin_context_score"].to_numpy(float)
                score = np.maximum(
                    frame["classifier_attack_probability"].to_numpy(float),
                    np.where(
                        context < 0.5,
                        np.clip(
                            lateral * float(policy["lateral_scale"]), 0.0, 1.0
                        ),
                        0.0,
                    ),
                )
            metrics, classes, output = population_metrics(
                population,
                frame,
                family,
                score,
                float(policy["threshold"]),
                policy["lateral_cutoff"],
                policy["geo_cutoff"],
            )
            metric_rows.append(metrics)
            class_rows.extend(classes)
            outputs[(family, population)] = output
    metrics = pd.DataFrame(metric_rows)
    per_class = pd.DataFrame(class_rows)
    selection = aggregate_selection(metrics, policies)
    selected_family = str(selection.iloc[0]["family"])
    for population in POPULATIONS:
        outputs[(selected_family, population)].to_parquet(
            PREDICTIONS / f"{slug(population)}_predictions.parquet", index=False
        )
    metrics.to_csv(REPORTS / "fusion_family_metrics.csv", index=False)
    per_class.to_csv(REPORTS / "fusion_per_class_metrics.csv", index=False)
    selection.to_csv(REPORTS / "fusion_selection.csv", index=False)
    selected_policy = policies[selected_family]
    configuration = {
        "candidate": 34,
        "selected_family": selected_family,
        "selected_classifier": "rf_02",
        "selection_populations": list(SELECTION_POPULATIONS),
        "selection_uses_existing_hld": False,
        "policy": selected_policy,
        "all_policies": policies,
        "meta_training_population": "CHR val only",
        "statistical_engine_treatment": "direction corrected as 1 - stat_score",
        "random_seeds": {"classifier": 340102, "meta_fusion": 340201},
        "ranking": selection.to_dict("records"),
    }
    (ARTIFACTS / "selected_fusion_config.json").write_text(
        json.dumps(configuration, indent=2), encoding="utf-8"
    )
    print(selection.to_string(index=False))
    print(f"\nSelected family: {selected_family}")


if __name__ == "__main__":
    main()
