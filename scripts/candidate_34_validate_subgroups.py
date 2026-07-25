"""Validate Candidate 34 geographic and lateral subgroups on DEV only."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts" / "candidate_34"
DEV = ARTIFACTS / "dev_populations"
PREDICTIONS = ARTIFACTS / "fusion_predictions"
REPORTS = ROOT / "reports" / "candidate_34"
POPULATIONS = ("DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")
GEO_NORMALS = (
    "corporate_vpn",
    "commercial_proxy",
    "legitimate_travel",
    "new_office_location",
    "remote_work",
)
LATERAL_NORMALS = (
    "administrator_multi_server",
    "service_account_expansion",
    "disaster_recovery",
    "temporary_resource_access",
)


def slug(value: str) -> str:
    return value.lower().replace("-", "_")


def counts(truth: np.ndarray, prediction: np.ndarray) -> dict[str, float | int]:
    tp = int(np.sum(truth & prediction))
    fp = int(np.sum(~truth & prediction))
    tn = int(np.sum(~truth & ~prediction))
    fn = int(np.sum(truth & ~prediction))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def load(population: str) -> pd.DataFrame:
    name = slug(population)
    predictions = pd.read_parquet(PREDICTIONS / f"{name}_predictions.parquet")
    metadata = pd.read_csv(DEV / name / "hard_normal_metadata.csv")
    return predictions.merge(metadata, on="event_id", how="left", validate="one_to_one")


def validate_geo(frame: pd.DataFrame, population: str):
    attack = frame["anomaly_type"].eq("impossible_travel")
    normal = frame["hard_normal_scenario"].isin(GEO_NORMALS)
    cohort = frame.loc[attack | normal].copy()
    truth = cohort["anomaly_type"].eq("impossible_travel").to_numpy()
    category_prediction = (
        cohort["final_predicted_category"].eq("impossible_travel").to_numpy()
    )
    binary_prediction = cohort["prediction"].astype(bool).to_numpy()
    summary = {
        "population": population,
        "cohort_support": len(cohort),
        "attack_support": int(truth.sum()),
        **{
            f"category_{key}": value
            for key, value in counts(truth, category_prediction).items()
        },
        **{
            f"binary_{key}": value
            for key, value in counts(truth, binary_prediction).items()
        },
    }
    rows = [
        {
            "population": population,
            "subgroup": "true_impossible_travel",
            "label": "malicious",
            "support": int(attack.sum()),
            "binary_alert_rate": float(frame.loc[attack, "prediction"].mean()),
            "correct_category_rate": float(
                frame.loc[attack, "final_predicted_category"]
                .eq("impossible_travel")
                .mean()
            ),
            "false_positive_rate": np.nan,
        }
    ]
    for scenario in GEO_NORMALS:
        mask = frame["hard_normal_scenario"].eq(scenario)
        rows.append(
            {
                "population": population,
                "subgroup": scenario,
                "label": "normal",
                "support": int(mask.sum()),
                "binary_alert_rate": float(frame.loc[mask, "prediction"].mean()),
                "correct_category_rate": np.nan,
                "false_positive_rate": float(frame.loc[mask, "prediction"].mean()),
            }
        )
    return summary, rows


def validate_lateral(frame: pd.DataFrame, population: str):
    attack = frame["anomaly_type"].eq("lateral_movement")
    normal = frame["hard_normal_scenario"].isin(LATERAL_NORMALS)
    cohort = frame.loc[attack | normal].copy()
    truth = cohort["anomaly_type"].eq("lateral_movement").to_numpy()
    category_prediction = (
        cohort["final_predicted_category"].eq("lateral_movement").to_numpy()
    )
    binary_prediction = cohort["prediction"].astype(bool).to_numpy()
    summary = {
        "population": population,
        "cohort_support": len(cohort),
        "attack_support": int(truth.sum()),
        **{
            f"category_{key}": value
            for key, value in counts(truth, category_prediction).items()
        },
        **{
            f"binary_{key}": value
            for key, value in counts(truth, binary_prediction).items()
        },
    }
    rows = [
        {
            "population": population,
            "subgroup": "true_lateral_movement",
            "label": "malicious",
            "support": int(attack.sum()),
            "binary_alert_rate": float(frame.loc[attack, "prediction"].mean()),
            "correct_category_rate": float(
                frame.loc[attack, "final_predicted_category"]
                .eq("lateral_movement")
                .mean()
            ),
            "false_positive_rate": np.nan,
        }
    ]
    for scenario in LATERAL_NORMALS:
        mask = frame["hard_normal_scenario"].eq(scenario)
        rows.append(
            {
                "population": population,
                "subgroup": scenario,
                "label": "normal",
                "support": int(mask.sum()),
                "binary_alert_rate": float(frame.loc[mask, "prediction"].mean()),
                "correct_category_rate": np.nan,
                "false_positive_rate": float(frame.loc[mask, "prediction"].mean()),
            }
        )
    return summary, rows


def main() -> None:
    geo_summary = []
    geo_rows = []
    lateral_summary = []
    lateral_rows = []
    for population in POPULATIONS:
        frame = load(population)
        summary, rows = validate_geo(frame, population)
        geo_summary.append(summary)
        geo_rows.extend(rows)
        summary, rows = validate_lateral(frame, population)
        lateral_summary.append(summary)
        lateral_rows.extend(rows)
    pd.DataFrame(geo_summary).to_csv(
        REPORTS / "geo_validation_summary.csv", index=False
    )
    pd.DataFrame(geo_rows).to_csv(
        REPORTS / "geo_subgroup_metrics.csv", index=False
    )
    pd.DataFrame(lateral_summary).to_csv(
        REPORTS / "lateral_validation_summary.csv", index=False
    )
    pd.DataFrame(lateral_rows).to_csv(
        REPORTS / "lateral_subgroup_metrics.csv", index=False
    )
    print(pd.DataFrame(geo_summary).to_string(index=False))
    print(pd.DataFrame(lateral_summary).to_string(index=False))
    print("Existing HLD accessed: False")


if __name__ == "__main__":
    main()
