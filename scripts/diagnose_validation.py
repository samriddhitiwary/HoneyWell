"""Validation-only failure analysis. Never reads HLD artifacts."""

from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import yaml
from sklearn.metrics import precision_recall_fscore_support


ROOT = Path(__file__).resolve().parents[1]
TABLES = ROOT / "reports/tables"
FIGURES = ROOT / "reports/figures"
PREDICTIONS = ROOT / "reports/predictions"
ENGINES = [
    "rules_score",
    "stat_score",
    "iforest_score",
    "gru_score",
    "graph_score",
    "sensitivity_score",
]


def run_diagnosis():
    predictions = pd.read_parquet(PREDICTIONS / "validation_full_hybrid.parquet")
    features = pd.read_parquet(ROOT / "data/processed/validation_features.parquet")
    labels = pd.read_csv(ROOT / "data/ground_truth/validation_labels.csv")
    frame = features.merge(labels, on="event_id", validate="one_to_one").merge(
        predictions[
            [
                "event_id",
                "risk_score",
                "predicted_category",
                "classifier_confidence",
                "attack_probability",
                *ENGINES,
            ]
        ],
        on="event_id",
        validate="one_to_one",
    )
    with open(ROOT / "config/selected_operating_thresholds.yaml", encoding="utf-8") as handle:
        threshold = float(yaml.safe_load(handle)["balanced_soc_review"])
    frame["binary_prediction"] = frame["risk_score"] >= threshold
    frame["error_type"] = np.select(
        [
            frame["label"].astype(bool) & ~frame["binary_prediction"],
            ~frame["label"].astype(bool) & frame["binary_prediction"],
            frame["label"].astype(bool) & frame["binary_prediction"],
        ],
        ["false_negative", "false_positive", "true_positive"],
        default="true_negative",
    )

    class_rows = []
    for attack_type, group in frame.groupby("anomaly_type", sort=True):
        for engine in ENGINES + ["risk_score", "classifier_confidence", "attack_probability"]:
            values = group[engine].astype(float)
            class_rows.append(
                {
                    "anomaly_type": attack_type,
                    "engine": engine,
                    "support": len(group),
                    "mean": values.mean(),
                    "std": values.std(ddof=0),
                    "p05": values.quantile(0.05),
                    "p50": values.quantile(0.50),
                    "p95": values.quantile(0.95),
                    "minimum": values.min(),
                    "maximum": values.max(),
                }
            )
    pd.DataFrame(class_rows).to_csv(TABLES / "engine_class_summary.csv", index=False)

    numeric_features = [
        column
        for column in features.select_dtypes(include=[np.number, "bool"]).columns
        if column not in {"label"}
    ]
    variance = features[numeric_features].var(numeric_only=True)
    correlations = frame[ENGINES + ["risk_score"]].corr()
    model_artifact = joblib.load(ROOT / "models_store/anomaly_classifier.joblib")
    importances = pd.Series(
        model_artifact["base_model"].feature_importances_,
        index=model_artifact["feature_names"],
    )
    error_rows = []
    for error_type, group in frame.groupby("error_type"):
        error_rows.append(
            {
                "analysis": "error_support",
                "item": error_type,
                "value": len(group),
                "detail": f"{len(group) / len(frame):.6f} of validation events",
            }
        )
    for feature, value in variance.nsmallest(15).items():
        error_rows.append(
            {
                "analysis": "near_constant_feature",
                "item": feature,
                "value": value,
                "detail": "validation numeric variance",
            }
        )
    for feature, value in importances.sort_values(ascending=False).head(25).items():
        error_rows.append(
            {
                "analysis": "classifier_feature_importance",
                "item": feature,
                "value": value,
                "detail": "Random Forest impurity importance",
            }
        )
    for left in ENGINES:
        for right in ENGINES:
            if left < right and abs(correlations.loc[left, right]) >= 0.75:
                error_rows.append(
                    {
                        "analysis": "engine_redundancy",
                        "item": f"{left}|{right}",
                        "value": correlations.loc[left, right],
                        "detail": "absolute Pearson correlation >= 0.75",
                    }
                )
    pd.DataFrame(error_rows).to_csv(TABLES / "error_analysis.csv", index=False)

    context_columns = [
        "event_id",
        "timestamp",
        "entity_id",
        "anomaly_type",
        "attack_campaign_id",
        "risk_score",
        "classifier_confidence",
        "predicted_category",
        "profile_source",
        "profile_confidence",
        "cold_start_applied",
        "new_device_flag",
        "device_fingerprint_mismatch",
        "os_mismatch_flag",
        "mac_mismatch_flag",
        "new_resource_flag",
        "resource_type",
        "resource_sensitivity",
        "geo_velocity_kmh",
        "entity_events_60m",
        "entity_bytes_24h",
        *ENGINES,
    ]
    frame.loc[frame["error_type"] == "false_positive", context_columns].sort_values(
        "risk_score", ascending=False
    ).to_csv(TABLES / "false_positive_analysis.csv", index=False)
    frame.loc[frame["error_type"] == "false_negative", context_columns].sort_values(
        "risk_score"
    ).to_csv(TABLES / "false_negative_analysis.csv", index=False)

    support = (
        frame.groupby("anomaly_type")
        .agg(
            support=("event_id", "size"),
            malicious_support=("label", "sum"),
            binary_recall=("binary_prediction", "mean"),
            mean_risk=("risk_score", "mean"),
            mean_gru=("gru_score", "mean"),
            mean_graph=("graph_score", "mean"),
            mean_classifier_confidence=("classifier_confidence", "mean"),
        )
        .reset_index()
    )
    support.to_csv(TABLES / "validation_class_failure_summary.csv", index=False)

    figure, axes = plt.subplots(2, 3, figsize=(13, 8))
    for axis, engine in zip(axes.flat, ENGINES):
        axis.hist(frame.loc[~frame["label"].astype(bool), engine], bins=35, alpha=0.65, density=True, label="normal")
        axis.hist(frame.loc[frame["label"].astype(bool), engine], bins=35, alpha=0.65, density=True, label="malicious")
        axis.set_title(engine)
    axes[0, 0].legend()
    figure.tight_layout()
    figure.savefig(FIGURES / "engine_score_distributions.png", dpi=160)
    plt.close(figure)

    plt.figure(figsize=(7, 5))
    plt.hist(frame.loc[~frame["label"].astype(bool), "risk_score"], bins=40, alpha=0.65, density=True, label="normal")
    plt.hist(frame.loc[frame["label"].astype(bool), "risk_score"], bins=40, alpha=0.65, density=True, label="malicious")
    plt.axvline(threshold, color="black", linestyle="--", label="balanced threshold")
    plt.xlabel("Risk score")
    plt.ylabel("Density")
    plt.legend()
    plt.tight_layout()
    plt.savefig(FIGURES / "risk_score_distributions.png", dpi=160)
    plt.close()

    plt.figure(figsize=(8, 7))
    image = plt.imshow(correlations, vmin=-1, vmax=1, cmap="coolwarm")
    plt.xticks(range(len(correlations)), correlations.columns, rotation=45, ha="right")
    plt.yticks(range(len(correlations)), correlations.index)
    plt.colorbar(image)
    plt.tight_layout()
    plt.savefig(FIGURES / "engine_score_correlation.png", dpi=160)
    plt.close()

    print(support.to_string(index=False))
    print("\nError counts:")
    print(frame["error_type"].value_counts().to_string())
    print("\nEngine correlations:")
    print(correlations.round(3).to_string())


if __name__ == "__main__":
    run_diagnosis()
