"""Classifier feature-family ablation on CHR/VLD only."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import f1_score, precision_score, recall_score

from run_advanced_validation import (
    ROOT,
    labelled_population,
    load_assets,
    score_population,
)


OUT = ROOT / "artifacts/model_experiments/feature_ablation"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    assets = load_assets()
    chronology = labelled_population(
        ROOT / "data/processed/events_features.parquet",
        ROOT / "data/ground_truth/event_labels.csv",
    )
    train = score_population(chronology.loc[chronology["split"] == "train"], assets)
    calibration = score_population(
        chronology.loc[chronology["split"] == "val"], assets
    )
    validation = score_population(
        labelled_population(
            ROOT / "data/processed/validation_features.parquet",
            ROOT / "data/ground_truth/validation_labels.csv",
        ),
        assets,
    )
    selected_artifact = assets[3]
    full_features = list(selected_artifact["feature_names"])
    groups = {
        "full_engineered": full_features,
        "without_advanced_sequence_graph": [
            feature for feature in full_features
            if feature not in {
                "distinct_resources_5m", "distinct_resources_60m",
                "distinct_resource_types_60m", "resource_breadth_growth_60m",
                "action_entropy_7d", "rare_transition_score",
                "graph_degree_growth", "auth_burstiness",
            }
        ],
        "without_device_evidence": [
            feature for feature in full_features
            if feature not in {
                "device_fingerprint_mismatch", "mac_mismatch_flag",
                "os_mismatch_flag", "protocol_mismatch_flag",
                "device_attribute_disagreement_count",
            }
        ],
        "without_profile_confidence": [
            feature for feature in full_features
            if feature not in {
                "profile_confidence", "confidence_adjusted_novelty",
            }
        ],
    }
    y_train = train["anomaly_type"].replace({"insider_drift": "normal"})
    y_cal = calibration["anomaly_type"].replace({"insider_drift": "normal"})
    y_vld = validation["anomaly_type"].replace({"insider_drift": "normal"})
    rows = []
    candidates = [(name, features, "random_forest") for name, features in groups.items()]
    candidates.append(("hist_gradient_full", full_features, "hist_gradient"))
    for index, (name, features, family) in enumerate(candidates, start=1):
        for frame in (train, calibration, validation):
            frame[features] = (
                frame[features].replace([np.inf, -np.inf], np.nan).fillna(0.0)
            )
        if family == "hist_gradient":
            base = HistGradientBoostingClassifier(
                max_iter=180, learning_rate=0.06, max_leaf_nodes=31,
                min_samples_leaf=20, l2_regularization=1.0,
                class_weight="balanced", random_state=900 + index,
            )
        else:
            base = RandomForestClassifier(
                n_estimators=400, min_samples_leaf=2, max_features=0.7,
                class_weight="balanced", n_jobs=-1, random_state=900 + index,
            )
        base.fit(train[features], y_train)
        calibrated = CalibratedClassifierCV(FrozenEstimator(base), method="sigmoid")
        calibrated.fit(calibration[features], y_cal)
        prediction = calibrated.predict(validation[features])
        if name == "full_engineered":
            joblib.dump(
                {
                    "base_model": base,
                    "calibrated_model": calibrated,
                    "feature_names": features,
                    "classes": calibrated.classes_.tolist(),
                    "calibration_method": "sigmoid",
                    "calibration_source": "CHR-val",
                    "candidate_config": {
                        "family": family,
                        "n_estimators": 400,
                        "min_samples_leaf": 2,
                        "max_features": 0.7,
                        "class_weight": "balanced",
                        "random_state": 901,
                    },
                },
                OUT / "selected_full_engineered_classifier.joblib",
            )
        classes = sorted(set(y_vld) - {"normal"})
        recalls = {
            category: float(
                recall_score(y_vld.eq(category), prediction == category)
            )
            for category in classes
        }
        rows.append({
            "candidate": name, "family": family, "feature_count": len(features),
            "macro_f1": float(f1_score(y_vld, prediction, average="macro")),
            "weighted_f1": float(f1_score(y_vld, prediction, average="weighted")),
            "macro_precision": float(
                precision_score(y_vld, prediction, average="macro", zero_division=0)
            ),
            "attack_macro_recall": float(np.mean(list(recalls.values()))),
            "zero_recall_attack_classes": int(
                sum(value == 0.0 for value in recalls.values())
            ),
            **{f"recall_{key}": value for key, value in recalls.items()},
        })
    result = pd.DataFrame(rows).sort_values(
        ["zero_recall_attack_classes", "macro_f1"], ascending=[True, False]
    )
    result.to_csv(OUT / "feature_ablation.csv", index=False)
    print(result.to_string(index=False))


if __name__ == "__main__":
    main()
