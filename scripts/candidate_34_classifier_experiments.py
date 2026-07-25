"""Candidate 34 classifier family experiments using CHR, VLD, CLD, and DEV only."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import f1_score, precision_recall_fscore_support

from cyversec.candidate34.features import CANDIDATE34_FEATURE_COLUMNS


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts" / "candidate_34"
FEATURES = ARTIFACTS / "features"
BASELINE = ARTIFACTS / "baseline_predictions"
MODELS = ROOT / "models_store" / "candidate_34"
REPORTS = ROOT / "reports" / "candidate_34"
FROZEN = ROOT / "artifacts" / "frozen_candidate_33"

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

CANDIDATES: dict[str, dict[str, Any]] = {
    "rf_01": {
        "family": "random_forest",
        "n_estimators": 300,
        "max_depth": None,
        "min_samples_leaf": 1,
        "max_features": "sqrt",
        "class_weight": "balanced_subsample",
        "random_state": 340101,
    },
    "rf_02": {
        "family": "random_forest",
        "n_estimators": 500,
        "max_depth": 18,
        "min_samples_leaf": 2,
        "max_features": "sqrt",
        "class_weight": "balanced_subsample",
        "random_state": 340102,
    },
    "rf_03": {
        "family": "random_forest",
        "n_estimators": 500,
        "max_depth": 24,
        "min_samples_leaf": 1,
        "max_features": 0.5,
        "class_weight": "balanced_subsample",
        "random_state": 340103,
    },
    "rf_04": {
        "family": "random_forest",
        "n_estimators": 600,
        "max_depth": 18,
        "min_samples_leaf": 2,
        "max_features": 0.7,
        "class_weight": {
            "normal": 1.0,
            "brute_force": 2.0,
            "credential_misuse": 2.0,
            "credential_stuffing": 2.0,
            "device_spoofing": 2.0,
            "impossible_travel": 3.5,
            "lateral_movement": 3.5,
            "low_and_slow_exfiltration": 2.5,
        },
        "random_state": 340104,
    },
    "hgb_01": {
        "family": "hist_gradient_boosting",
        "learning_rate": 0.08,
        "max_iter": 250,
        "max_leaf_nodes": 31,
        "min_samples_leaf": 20,
        "l2_regularization": 1.0,
        "class_weight": "balanced",
        "random_state": 340105,
    },
}


def paths(population: str) -> tuple[Path, Path]:
    slug = population.lower().replace("-", "_")
    return (
        FEATURES / f"{slug}_features.parquet",
        BASELINE / f"{slug}_predictions.parquet",
    )


def classifier_features() -> list[str]:
    frozen = json.loads(
        (FROZEN / "classifier_features.json").read_text(encoding="utf-8")
    )
    return list(dict.fromkeys(frozen + CANDIDATE34_FEATURE_COLUMNS))


def load_population(population: str, feature_names: list[str]) -> pd.DataFrame:
    feature_path, prediction_path = paths(population)
    features = pd.read_parquet(feature_path)
    predictions = pd.read_parquet(prediction_path)
    engine_columns = [
        "event_id",
        "label",
        "anomaly_type",
        "iforest_score",
        "gru_score",
        "graph_score",
        "rules_triggered",
    ]
    engine = predictions[engine_columns]
    frame = features.merge(engine, on="event_id", validate="one_to_one")
    frame["target"] = frame["anomaly_type"].replace({"insider_drift": "normal"})
    frame[feature_names] = (
        frame[feature_names].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    )
    return frame


def build_estimator(config: dict[str, Any]):
    parameters = {key: value for key, value in config.items() if key != "family"}
    if config["family"] == "random_forest":
        return RandomForestClassifier(n_jobs=-1, **parameters)
    if config["family"] == "hist_gradient_boosting":
        return HistGradientBoostingClassifier(**parameters)
    raise ValueError(config["family"])


def calibration_error(
    truth: np.ndarray, predicted: np.ndarray, confidence: np.ndarray
) -> float:
    bins = np.linspace(0.0, 1.0, 11)
    indices = np.clip(np.digitize(confidence, bins, right=True) - 1, 0, 9)
    value = 0.0
    correct = truth == predicted
    for index in range(10):
        mask = indices == index
        if mask.any():
            value += (
                mask.mean()
                * abs(float(correct[mask].mean()) - float(confidence[mask].mean()))
            )
    return float(value)


def evaluate(
    candidate: str,
    model: CalibratedClassifierCV,
    classes: np.ndarray,
    populations: dict[str, pd.DataFrame],
    feature_names: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    summary_rows = []
    class_rows = []
    for population, frame in populations.items():
        truth = frame["target"].astype(str).to_numpy()
        probability = model.predict_proba(frame[feature_names])
        prediction = classes[probability.argmax(axis=1)]
        confidence = probability.max(axis=1)
        macro = f1_score(truth, prediction, average="macro", zero_division=0)
        weighted = f1_score(
            truth, prediction, average="weighted", zero_division=0
        )
        summary_rows.append(
            {
                "candidate": candidate,
                "population": population,
                "macro_f1": float(macro),
                "weighted_f1": float(weighted),
                "normal_misclassification_rate": float(
                    np.mean(prediction[truth == "normal"] != "normal")
                ),
                "expected_calibration_error": calibration_error(
                    truth, prediction, confidence
                ),
            }
        )
        labels = ["normal", *ATTACK_CLASSES]
        precision, recall, f1, support = precision_recall_fscore_support(
            truth, prediction, labels=labels, zero_division=0
        )
        for category, p, r, score, count in zip(
            labels, precision, recall, f1, support
        ):
            class_rows.append(
                {
                    "candidate": candidate,
                    "population": population,
                    "category": category,
                    "support": int(count),
                    "precision": float(p),
                    "recall": float(r),
                    "f1": float(score),
                }
            )
        output = pd.DataFrame(
            {
                "event_id": frame["event_id"],
                "classifier_prediction": prediction,
                "classifier_confidence": confidence,
                "attack_probability": 1.0
                - probability[:, list(classes).index("normal")],
            }
        )
        output.to_parquet(
            ARTIFACTS
            / "classifier_predictions"
            / f"{candidate}_{population.lower().replace('-', '_')}.parquet",
            index=False,
        )
    return summary_rows, class_rows


def selection_table(
    summaries: pd.DataFrame, per_class: pd.DataFrame
) -> pd.DataFrame:
    rows = []
    for candidate in CANDIDATES:
        selected = summaries.loc[
            summaries["candidate"].eq(candidate)
            & summaries["population"].isin(SELECTION_POPULATIONS)
        ]
        class_selected = per_class.loc[
            per_class["candidate"].eq(candidate)
            & per_class["population"].isin(SELECTION_POPULATIONS)
            & per_class["category"].isin(ATTACK_CLASSES)
        ]
        impossible = class_selected.loc[
            class_selected["category"].eq("impossible_travel"), "recall"
        ]
        lateral = class_selected.loc[
            class_selected["category"].eq("lateral_movement"), "recall"
        ]
        zero_recall = int(
            class_selected.loc[class_selected["support"].gt(0), "recall"].eq(0).sum()
        )
        mean_macro = float(selected["macro_f1"].mean())
        worst_macro = float(selected["macro_f1"].min())
        mean_normal_error = float(
            selected["normal_misclassification_rate"].mean()
        )
        mean_impossible = float(impossible.mean())
        mean_lateral = float(lateral.mean())
        objective = (
            0.30 * mean_macro
            + 0.25 * worst_macro
            + 0.18 * mean_impossible
            + 0.18 * mean_lateral
            + 0.09 * (1.0 - mean_normal_error)
            - 0.02 * zero_recall
        )
        rows.append(
            {
                "candidate": candidate,
                "mean_macro_f1": mean_macro,
                "worst_macro_f1": worst_macro,
                "mean_impossible_travel_recall": mean_impossible,
                "mean_lateral_movement_recall": mean_lateral,
                "mean_normal_misclassification_rate": mean_normal_error,
                "zero_recall_population_classes": zero_recall,
                "objective": objective,
            }
        )
    return pd.DataFrame(rows).sort_values(
        ["zero_recall_population_classes", "objective"],
        ascending=[True, False],
    )


def main() -> None:
    MODELS.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    (ARTIFACTS / "classifier_predictions").mkdir(parents=True, exist_ok=True)
    features = classifier_features()
    populations = {
        population: load_population(population, features)
        for population in POPULATIONS
    }
    chronology = populations["CHR"]
    train = chronology.loc[chronology["split"].eq("train")]
    calibration = chronology.loc[chronology["split"].eq("val")]
    all_summary = []
    all_classes = []
    for candidate, config in CANDIDATES.items():
        print(f"Training {candidate}...")
        estimator = build_estimator(config)
        estimator.fit(train[features], train["target"])
        calibrated = CalibratedClassifierCV(
            FrozenEstimator(estimator), method="sigmoid"
        )
        calibrated.fit(calibration[features], calibration["target"])
        classes = np.asarray(calibrated.classes_)
        package = {
            "candidate": candidate,
            "config": config,
            "calibrated_model": calibrated,
            "classes": classes.tolist(),
            "feature_names": features,
            "training_population": "CHR train only",
            "calibration_population": "CHR val only",
            "existing_hld_accessed": False,
        }
        joblib.dump(package, MODELS / f"{candidate}.joblib")
        summary, class_rows = evaluate(
            candidate, calibrated, classes, populations, features
        )
        all_summary.extend(summary)
        all_classes.extend(class_rows)
    summaries = pd.DataFrame(all_summary)
    per_class = pd.DataFrame(all_classes)
    selection = selection_table(summaries, per_class)
    selected = str(selection.iloc[0]["candidate"])
    summaries.to_csv(REPORTS / "classifier_summary.csv", index=False)
    per_class.to_csv(REPORTS / "classifier_per_class.csv", index=False)
    selection.to_csv(REPORTS / "classifier_selection.csv", index=False)
    (ARTIFACTS / "classifier_selection.json").write_text(
        json.dumps(
            {
                "selected": selected,
                "selection_populations": list(SELECTION_POPULATIONS),
                "selection_uses_existing_hld": False,
                "ranking": selection.to_dict("records"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(selection.to_string(index=False))


if __name__ == "__main__":
    main()
