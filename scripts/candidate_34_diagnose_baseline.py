"""Diagnose Candidate 33 on VLD, CLD, and Candidate 34 DEV populations.

The existing HLD is intentionally absent from every path in this module.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from verify_frozen_candidate_33 import load_assets, score_population
from cyversec.detection.rules import evaluate_rules
from cyversec.settings import settings


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "artifacts" / "candidate_34"
REPORTS = ROOT / "reports" / "candidate_34"
FEATURES = OUT / "features"

POPULATIONS = {
    "CHR": (
        FEATURES / "chr_features.parquet",
        ROOT / "data" / "ground_truth" / "event_labels.csv",
    ),
    "VLD": (
        FEATURES / "vld_features.parquet",
        ROOT / "data" / "ground_truth" / "validation_labels.csv",
    ),
    "CLD": (
        FEATURES / "cld_features.parquet",
        ROOT / "data" / "ground_truth" / "cold_start_labels.csv",
    ),
    **{
        name: (
            FEATURES / f"{name.lower().replace('-', '_')}_features.parquet",
            OUT
            / "dev_populations"
            / name.lower().replace("-", "_")
            / "labels.csv",
        )
        for name in ("DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")
    },
}

ENGINE_COLUMNS = [
    "rules_score",
    "stat_score",
    "iforest_score",
    "gru_score",
    "graph_score",
    "sensitivity_score",
    "attack_probability",
    "risk_score",
]


def safe_ratio(numerator: float, denominator: float) -> float:
    return float(numerator / denominator) if denominator else 0.0


def population_metrics(frame: pd.DataFrame) -> dict[str, Any]:
    truth = frame["label"].to_numpy(bool)
    prediction = frame["prediction"].to_numpy(bool)
    scores = frame["risk_score"].to_numpy(float)
    tp = int(np.sum(truth & prediction))
    fp = int(np.sum(~truth & prediction))
    tn = int(np.sum(~truth & ~prediction))
    fn = int(np.sum(truth & ~prediction))
    precision = safe_ratio(tp, tp + fp)
    recall = safe_ratio(tp, tp + fn)
    count = max(1, int(np.ceil(len(frame) * 0.01)))
    top = frame.nlargest(count, "risk_score")
    actual_campaigns = set(
        frame.loc[
            truth & frame["attack_campaign_id"].notna(), "attack_campaign_id"
        ].astype(str)
    )
    surfaced = set(
        frame.loc[
            truth
            & prediction
            & frame["attack_campaign_id"].notna(),
            "attack_campaign_id",
        ].astype(str)
    )
    return {
        "support": len(frame),
        "malicious_support": int(truth.sum()),
        "precision": precision,
        "recall": recall,
        "f1": safe_ratio(2 * precision * recall, precision + recall),
        "pr_auc": float(average_precision_score(truth, scores)),
        "roc_auc": float(roc_auc_score(truth, scores)),
        "fpr": safe_ratio(fp, fp + tn),
        "top1_precision": float(top["label"].mean()),
        "top1_recall": safe_ratio(int(top["label"].sum()), int(truth.sum())),
        "campaign_recall": safe_ratio(len(surfaced), len(actual_campaigns)),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def score_all() -> dict[str, pd.DataFrame]:
    assets = load_assets()
    outputs = {}
    prediction_dir = OUT / "baseline_predictions"
    prediction_dir.mkdir(parents=True, exist_ok=True)
    for population, (features, labels) in POPULATIONS.items():
        cache_path = (
            prediction_dir
            / f"{population.lower().replace('-', '_')}_predictions.parquet"
        )
        if cache_path.is_file():
            print(f"Reusing cached Candidate 33 baseline on {population}...")
            cached = pd.read_parquet(cache_path)
            feature_frame = pd.read_parquet(
                features,
                columns=[
                    "event_id",
                    "impossible_travel_score_c34",
                    "lateral_movement_score_c34",
                    "legitimate_geo_context_score",
                    "legitimate_admin_context_score",
                ],
            )
            outputs[population] = cached.merge(
                feature_frame, on="event_id", validate="one_to_one"
            )
            continue
        print(f"Scoring Candidate 33 baseline on {population}...")
        frame = score_population(features, labels, assets)
        frame["population"] = population
        frame["final_predicted_category"] = np.where(
            ~frame["prediction"],
            "normal",
            np.where(
                frame["classifier_prediction"].eq("normal"),
                "suspicious_unknown",
                frame["classifier_prediction"],
            ),
        )
        outputs[population] = frame
        columns = [
            "population",
            "event_id",
            "timestamp",
            "entity_id",
            "label",
            "anomaly_type",
            "attack_campaign_id",
            "profile_source",
            "profile_maturity",
            *ENGINE_COLUMNS,
            "rules_triggered",
            "classifier_prediction",
            "classifier_confidence",
            "final_predicted_category",
            "prediction",
        ]
        frame[columns].to_parquet(cache_path, index=False)
    return outputs


def hard_normal_lookup(population: str) -> pd.DataFrame:
    if not population.startswith("DEV-"):
        return pd.DataFrame(columns=["event_id", "hard_normal_scenario"])
    path = (
        OUT
        / "dev_populations"
        / population.lower().replace("-", "_")
        / "hard_normal_metadata.csv"
    )
    return pd.read_csv(path)


def error_analysis(outputs: dict[str, pd.DataFrame]) -> pd.DataFrame:
    rows = []
    threshold_config = settings.load_thresholds_dict()
    for population, frame in outputs.items():
        lookup = hard_normal_lookup(population)
        scenario = (
            lookup.set_index("event_id")["hard_normal_scenario"].to_dict()
            if len(lookup)
            else {}
        )
        error = frame.loc[
            frame["prediction"].ne(frame["label"])
        ].copy()
        for _, row in error.iterrows():
            rule_result = evaluate_rules(row.to_dict(), threshold_config)
            triggered = rule_result[0]
            rows.append(
                {
                    "population": population,
                    "event_id": row["event_id"],
                    "error_type": "false_positive" if row["prediction"] else "false_negative",
                    "actual_category": row["anomaly_type"],
                    "predicted_category": row["final_predicted_category"],
                    "profile_source": row["profile_source"],
                    "profile_maturity": row["profile_maturity"],
                    "hard_normal_scenario": scenario.get(row["event_id"], ""),
                    "classifier_confidence": row["classifier_confidence"],
                    **{column: row[column] for column in ENGINE_COLUMNS},
                    "rules_triggered": "|".join(triggered),
                    "impossible_travel_score_c34": row[
                        "impossible_travel_score_c34"
                    ],
                    "lateral_movement_score_c34": row[
                        "lateral_movement_score_c34"
                    ],
                    "legitimate_geo_context_score": row[
                        "legitimate_geo_context_score"
                    ],
                    "legitimate_admin_context_score": row[
                        "legitimate_admin_context_score"
                    ],
                }
            )
    return pd.DataFrame(rows)


def class_confusion(outputs: dict[str, pd.DataFrame]) -> pd.DataFrame:
    rows = []
    for population, frame in outputs.items():
        malicious = frame.loc[frame["label"]]
        grouped = (
            malicious.groupby(
                ["anomaly_type", "final_predicted_category"], dropna=False
            )
            .size()
            .reset_index(name="count")
        )
        grouped.insert(0, "population", population)
        rows.append(grouped)
    return pd.concat(rows, ignore_index=True)


def engine_summary(outputs: dict[str, pd.DataFrame]) -> pd.DataFrame:
    rows = []
    for population, frame in outputs.items():
        grouped = frame.groupby(["label", "anomaly_type"], dropna=False)
        for (label, category), subset in grouped:
            for engine in ENGINE_COLUMNS:
                values = subset[engine].astype(float)
                rows.append(
                    {
                        "population": population,
                        "label": bool(label),
                        "anomaly_type": category,
                        "engine": engine,
                        "support": len(values),
                        "mean": values.mean(),
                        "std": values.std(ddof=0),
                        "p10": values.quantile(0.10),
                        "p50": values.quantile(0.50),
                        "p90": values.quantile(0.90),
                        "p99": values.quantile(0.99),
                    }
                )
    return pd.DataFrame(rows)


def feature_shift() -> pd.DataFrame:
    label_paths = {
        "CHR": ROOT / "data" / "ground_truth" / "event_labels.csv",
        "VLD": ROOT / "data" / "ground_truth" / "validation_labels.csv",
        "CLD": ROOT / "data" / "ground_truth" / "cold_start_labels.csv",
        **{
            name: OUT
            / "dev_populations"
            / name.lower().replace("-", "_")
            / "labels.csv"
            for name in ("DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")
        },
    }
    frames = {}
    for population in label_paths:
        feature_path = FEATURES / f"{population.lower().replace('-', '_')}_features.parquet"
        features = pd.read_parquet(feature_path)
        labels = pd.read_csv(label_paths[population], usecols=["event_id", "label"])
        labels["label"] = labels["label"].astype(str).str.lower().isin(
            {"true", "1", "yes"}
        )
        frames[population] = features.merge(labels, on="event_id", validate="one_to_one")
    reference = frames["CHR"].loc[~frames["CHR"]["label"]]
    numeric_columns = [
        column
        for column in reference.select_dtypes(include=[np.number]).columns
        if column not in {
            "latitude",
            "longitude",
            "bytes_transferred",
            "session_duration_seconds",
            "source_asn",
        }
    ]
    rows = []
    for population, frame in frames.items():
        normal = frame.loc[~frame["label"]]
        for column in numeric_columns:
            ref = reference[column].astype(float)
            current = normal[column].astype(float)
            pooled = np.sqrt((ref.var(ddof=0) + current.var(ddof=0)) / 2.0)
            rows.append(
                {
                    "population": population,
                    "feature": column,
                    "reference_mean": ref.mean(),
                    "population_mean": current.mean(),
                    "standardized_mean_difference": (
                        (current.mean() - ref.mean()) / pooled if pooled > 0 else 0.0
                    ),
                    "reference_p50": ref.quantile(0.50),
                    "population_p50": current.quantile(0.50),
                    "reference_p95": ref.quantile(0.95),
                    "population_p95": current.quantile(0.95),
                }
            )
    return pd.DataFrame(rows)


def campaign_analysis(outputs: dict[str, pd.DataFrame]) -> pd.DataFrame:
    rows = []
    for population, frame in outputs.items():
        malicious = frame.loc[
            frame["label"] & frame["attack_campaign_id"].notna()
        ]
        for campaign, subset in malicious.groupby("attack_campaign_id"):
            category = str(subset["anomaly_type"].iloc[0])
            rows.append(
                {
                    "population": population,
                    "campaign_id": campaign,
                    "anomaly_type": category,
                    "event_count": len(subset),
                    "binary_alert_count": int(subset["prediction"].sum()),
                    "binary_recall": float(subset["prediction"].mean()),
                    "correct_category_count": int(
                        subset["final_predicted_category"].eq(category).sum()
                    ),
                    "correct_category_recall": float(
                        subset["final_predicted_category"].eq(category).mean()
                    ),
                    "mean_risk_score": subset["risk_score"].mean(),
                    "max_risk_score": subset["risk_score"].max(),
                }
            )
    return pd.DataFrame(rows)


def calibration_and_confidence(
    outputs: dict[str, pd.DataFrame],
) -> tuple[pd.DataFrame, pd.DataFrame]:
    calibration_rows = []
    confidence_rows = []
    bins = np.linspace(0.0, 1.0, 11)
    for population, frame in outputs.items():
        truth = frame["label"].to_numpy(bool)
        probability = frame["attack_probability"].to_numpy(float)
        indices = np.clip(np.digitize(probability, bins, right=True) - 1, 0, 9)
        for index in range(10):
            mask = indices == index
            if mask.any():
                calibration_rows.append(
                    {
                        "population": population,
                        "bin_lower": bins[index],
                        "bin_upper": bins[index + 1],
                        "support": int(mask.sum()),
                        "mean_attack_probability": float(probability[mask].mean()),
                        "observed_attack_rate": float(truth[mask].mean()),
                    }
                )
        for (label, category), subset in frame.groupby(
            ["label", "anomaly_type"], dropna=False
        ):
            confidence_rows.append(
                {
                    "population": population,
                    "label": bool(label),
                    "anomaly_type": category,
                    "support": len(subset),
                    "mean_classifier_confidence": subset[
                        "classifier_confidence"
                    ].mean(),
                    "p50_classifier_confidence": subset[
                        "classifier_confidence"
                    ].quantile(0.50),
                    "p90_classifier_confidence": subset[
                        "classifier_confidence"
                    ].quantile(0.90),
                }
            )
    return pd.DataFrame(calibration_rows), pd.DataFrame(confidence_rows)


def false_positive_rules(errors: pd.DataFrame) -> pd.DataFrame:
    false_positives = errors.loc[errors["error_type"].eq("false_positive")]
    rows = []
    for population, subset in false_positives.groupby("population"):
        counts: dict[str, int] = {}
        for text in subset["rules_triggered"].fillna(""):
            for rule in filter(None, str(text).split("|")):
                counts[rule] = counts.get(rule, 0) + 1
        for rule, count in sorted(counts.items(), key=lambda item: -item[1]):
            rows.append(
                {
                    "population": population,
                    "rule_trigger": rule,
                    "false_positive_count": count,
                    "share_of_false_positives": safe_ratio(count, len(subset)),
                }
            )
    return pd.DataFrame(rows)


def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    outputs = score_all()
    metrics = pd.DataFrame(
        [
            {"population": population, **population_metrics(frame)}
            for population, frame in outputs.items()
        ]
    )
    errors = error_analysis(outputs)
    confusion = class_confusion(outputs)
    engines = engine_summary(outputs)
    shift = feature_shift()
    campaigns = campaign_analysis(outputs)
    calibration, confidence = calibration_and_confidence(outputs)
    rule_triggers = false_positive_rules(errors)

    metrics.to_csv(REPORTS / "baseline_metrics.csv", index=False)
    errors.to_csv(REPORTS / "error_analysis.csv", index=False)
    confusion.to_csv(REPORTS / "class_confusion.csv", index=False)
    engines.to_csv(REPORTS / "engine_score_summary.csv", index=False)
    shift.to_csv(REPORTS / "feature_distribution_shift.csv", index=False)
    campaigns.to_csv(REPORTS / "campaign_error_analysis.csv", index=False)
    calibration.to_csv(REPORTS / "calibration_curves.csv", index=False)
    confidence.to_csv(
        REPORTS / "classifier_confidence_distribution.csv", index=False
    )
    rule_triggers.to_csv(
        REPORTS / "false_positive_rule_triggers.csv", index=False
    )
    print(metrics.to_string(index=False))


if __name__ == "__main__":
    main()
