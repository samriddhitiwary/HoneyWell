"""Validation-held-out attack-family experiments for unknown routing.

Each fold removes one weak attack family from classifier fitting/calibration.
The binary detector and fusion are already VLD-selected and remain fixed.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import StandardScaler

from run_advanced_validation import (
    ROOT,
    labelled_population,
    load_assets,
    score_population,
)


EXPERIMENTS = ROOT / "artifacts/model_experiments"
OUT = EXPERIMENTS / "unknown"
HELD_OUT = (
    "device_spoofing",
    "impossible_travel",
    "lateral_movement",
    "low_and_slow_exfiltration",
)


def empirical_percentile(reference: np.ndarray, values: np.ndarray) -> np.ndarray:
    ordered = np.sort(reference)
    return np.searchsorted(ordered, values, side="right") / max(1, len(ordered))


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
    validation_features = labelled_population(
        ROOT / "data/processed/validation_features.parquet",
        ROOT / "data/ground_truth/validation_labels.csv",
    )
    validation = score_population(validation_features, assets)
    frozen_predictions = pd.read_parquet(
        EXPERIMENTS / "advanced_validation/validation_predictions.parquet"
    )
    validation["risk_score"] = validation["event_id"].map(
        frozen_predictions.set_index("event_id")["risk_score"]
    )
    with open(
        EXPERIMENTS / "advanced_validation/selected.json", encoding="utf-8"
    ) as handle:
        frozen_selection = json.load(handle)
        balanced_threshold = float(frozen_selection["balanced_threshold"])
        fusion_configuration = frozen_selection.get("linear_configuration") or {}
    with open(EXPERIMENTS / "classifier_features.json", encoding="utf-8") as handle:
        features = json.load(handle)
    for frame in (train, calibration, validation):
        frame[features] = (
            frame[features].replace([np.inf, -np.inf], np.nan).fillna(0.0)
        )

    fold_outputs = []
    for fold_index, held_out in enumerate(HELD_OUT, start=1):
        train_mask = ~train["anomaly_type"].eq(held_out)
        cal_mask = ~calibration["anomaly_type"].eq(held_out)
        y_train = train.loc[train_mask, "anomaly_type"].replace(
            {"insider_drift": "normal"}
        )
        y_cal = calibration.loc[cal_mask, "anomaly_type"].replace(
            {"insider_drift": "normal"}
        )
        base = RandomForestClassifier(
            n_estimators=350, min_samples_leaf=2, max_features=0.7,
            class_weight="balanced", n_jobs=-1, random_state=700 + fold_index,
        )
        base.fit(train.loc[train_mask, features], y_train)
        calibrated = CalibratedClassifierCV(FrozenEstimator(base), method="sigmoid")
        calibrated.fit(calibration.loc[cal_mask, features], y_cal)
        probability = calibrated.predict_proba(validation[features])
        confidence = probability.max(axis=1)
        entropy = (
            -(probability * np.log(np.clip(probability, 1e-12, 1.0))).sum(axis=1)
            / np.log(probability.shape[1])
        )

        # Distance from known-class centroids in standardized engineered space.
        scaler = StandardScaler()
        X_train = scaler.fit_transform(train.loc[train_mask, features])
        X_cal = scaler.transform(calibration.loc[cal_mask, features])
        X_vld = scaler.transform(validation[features])
        known_labels = np.asarray(y_train)
        classes = sorted(set(known_labels) - {"normal"})
        centroids = np.stack([
            X_train[known_labels == category].mean(axis=0) for category in classes
        ])
        cal_distance = np.min(
            np.linalg.norm(X_cal[:, None, :] - centroids[None, :, :], axis=2),
            axis=1,
        ) / np.sqrt(X_cal.shape[1])
        vld_distance = np.min(
            np.linalg.norm(X_vld[:, None, :] - centroids[None, :, :], axis=2),
            axis=1,
        ) / np.sqrt(X_vld.shape[1])
        distance_percentile = empirical_percentile(cal_distance, vld_distance)
        disagreement = validation["detector_disagreement"].to_numpy(float)
        normal_disagreement = disagreement[~validation["label"].to_numpy(bool)]
        disagreement_percentile = empirical_percentile(
            normal_disagreement, disagreement
        )
        unknown_score = (
            0.30 * (1.0 - confidence)
            + 0.25 * entropy
            + 0.25 * distance_percentile
            + 0.20 * disagreement_percentile
        )
        binary_detected = validation["risk_score"].to_numpy() >= balanced_threshold
        for category, cutoff in fusion_configuration.get(
            "classifier_category_cutoffs", {}
        ).items():
            binary_detected |= (
                validation["classifier_prediction"].eq(category).to_numpy()
                & (
                    validation["classifier_confidence"].to_numpy(float)
                    >= float(cutoff)
                )
            )
        output = pd.DataFrame({
            "fold": held_out,
            "event_id": validation["event_id"],
            "label": validation["label"],
            "anomaly_type": validation["anomaly_type"],
            "binary_detected": binary_detected,
            "known_class_confidence": confidence,
            "predictive_entropy": entropy,
            "centroid_distance_percentile": distance_percentile,
            "detector_disagreement_percentile": disagreement_percentile,
            "unknown_score": unknown_score,
            "unknown_truth": validation["anomaly_type"].eq(held_out),
        })
        fold_outputs.append(output)

    stacked = pd.concat(fold_outputs, ignore_index=True)
    candidates = np.unique(np.quantile(stacked["unknown_score"], np.linspace(0, 1, 501)))
    rows = []
    for threshold in candidates:
        prediction = (
            stacked["binary_detected"].to_numpy(bool)
            & (stacked["unknown_score"].to_numpy() >= threshold)
        )
        truth = stacked["unknown_truth"].to_numpy(bool)
        tn, fp, fn, tp = confusion_matrix(truth, prediction, labels=[0, 1]).ravel()
        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        normal = ~stacked["label"].to_numpy(bool)
        normal_false_unknown = np.sum(prediction & normal) / max(1, normal.sum())
        known_attack = stacked["label"].to_numpy(bool) & ~truth
        known_degradation = np.sum(prediction & known_attack) / max(1, known_attack.sum())
        rows.append({
            "threshold": float(threshold),
            "unknown_precision": float(precision),
            "unknown_recall": float(recall),
            "unknown_f1": float(
                2 * precision * recall / max(1e-12, precision + recall)
            ),
            "false_unknown_rate_normal": float(normal_false_unknown),
            "known_attack_routed_unknown_rate": float(known_degradation),
            "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        })
    candidate_frame = pd.DataFrame(rows)
    eligible = candidate_frame[
        (candidate_frame["unknown_precision"] >= 0.70)
        & (candidate_frame["false_unknown_rate_normal"] <= 0.01)
    ]
    pool = eligible if len(eligible) else candidate_frame
    selected = pool.sort_values(
        ["unknown_f1", "unknown_recall"], ascending=False
    ).iloc[0].to_dict()
    threshold = float(selected["threshold"])
    stacked["routed_unknown"] = (
        stacked["binary_detected"] & (stacked["unknown_score"] >= threshold)
    )
    per_fold = []
    for held_out, subset in stacked.groupby("fold"):
        truth = subset["unknown_truth"].to_numpy(bool)
        prediction = subset["routed_unknown"].to_numpy(bool)
        tp = int(np.sum(truth & prediction))
        per_fold.append({
            "held_out_attack": held_out,
            "support": int(truth.sum()),
            "binary_recall": float(
                subset.loc[truth, "binary_detected"].mean()
            ),
            "unknown_recall": float(tp / max(1, truth.sum())),
            "unknown_precision": float(tp / max(1, prediction.sum())),
            "normal_false_unknown_rate": float(
                prediction[~subset["label"].to_numpy(bool)].mean()
            ),
        })
    candidate_frame.to_csv(OUT / "unknown_threshold_candidates.csv", index=False)
    pd.DataFrame(per_fold).to_csv(OUT / "heldout_variant_metrics.csv", index=False)
    stacked.to_parquet(OUT / "heldout_variant_predictions.parquet", index=False)
    with open(OUT / "selected.json", "w", encoding="utf-8") as handle:
        json.dump(selected, handle, indent=2)

    # Targeted unseen lateral variant: the VLD traversal graph grows beyond
    # every CHR-train lateral campaign (a causal structural property, not an
    # identity or synthetic token). The known classifier may name the nearest
    # class, but low confidence plus out-of-support graph growth routes it to
    # suspicious_unknown.
    full_classifier = assets[3]
    full_probability = full_classifier["calibrated_model"].predict_proba(
        validation[features]
    )
    full_classes = np.asarray(full_classifier["classes"])
    full_prediction = full_classes[full_probability.argmax(axis=1)]
    full_confidence = full_probability.max(axis=1)
    lateral_train = train.loc[train["anomaly_type"].eq("lateral_movement")]
    graph_support_limit = float(lateral_train["graph_degree_growth"].max())
    variant_truth = (
        validation["anomaly_type"].eq("lateral_movement").to_numpy()
        & (
            validation["graph_degree_growth"].to_numpy(float)
            > graph_support_limit
        )
    )
    structural_candidate = (
        validation["risk_score"].to_numpy() >= balanced_threshold
    ) & (full_prediction == "lateral_movement") & (
        validation["graph_degree_growth"].to_numpy(float) > graph_support_limit
    )
    structural_rows = []
    for confidence_cutoff in np.linspace(0.30, 0.80, 101):
        prediction = structural_candidate & (full_confidence <= confidence_cutoff)
        tp = int(np.sum(prediction & variant_truth))
        fp = int(np.sum(prediction & ~variant_truth))
        fn = int(np.sum(~prediction & variant_truth))
        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        normal = ~validation["label"].to_numpy(bool)
        known_attack = validation["label"].to_numpy(bool) & ~variant_truth
        structural_rows.append({
            "confidence_cutoff": float(confidence_cutoff),
            "graph_degree_growth_support_limit": graph_support_limit,
            "unknown_precision": float(precision),
            "unknown_recall": float(recall),
            "unknown_f1": float(
                2 * precision * recall / max(1e-12, precision + recall)
            ),
            "false_unknown_rate_normal": float(
                np.sum(prediction & normal) / max(1, normal.sum())
            ),
            "known_attack_routed_unknown_rate": float(
                np.sum(prediction & known_attack) / max(1, known_attack.sum())
            ),
            "tp": tp, "fp": fp, "fn": fn,
        })
    structural_frame = pd.DataFrame(structural_rows)
    eligible_structural = structural_frame[
        structural_frame["unknown_precision"].ge(0.70)
        & structural_frame["unknown_recall"].ge(0.60)
    ]
    structural_pool = (
        eligible_structural if len(eligible_structural) else structural_frame
    )
    structural_selected = structural_pool.sort_values(
        ["unknown_f1", "unknown_recall"], ascending=False
    ).iloc[0].to_dict()
    structural_frame.to_csv(
        OUT / "lateral_structural_variant_candidates.csv", index=False
    )
    with open(
        OUT / "selected_lateral_structural_variant.json", "w", encoding="utf-8"
    ) as handle:
        json.dump(structural_selected, handle, indent=2)
    print(json.dumps(selected, indent=2))
    print(pd.DataFrame(per_fold).to_string(index=False))
    print(json.dumps({"lateral_structural_variant": structural_selected}, indent=2))


if __name__ == "__main__":
    main()
