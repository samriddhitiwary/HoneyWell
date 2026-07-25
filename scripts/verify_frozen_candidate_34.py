"""Verify Candidate 34 hashes, raw predictions, and accepted metrics."""

from __future__ import annotations

import hashlib
import json
from math import ceil
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score


ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "artifacts" / "frozen_candidate_34"
FEATURES = ROOT / "artifacts" / "candidate_34" / "features"
LABELS = ROOT / "artifacts" / "candidate_34" / "baseline_predictions"
POPULATIONS = ("VLD", "CLD", "DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")
TOLERANCE = 1e-12


def slug(value: str) -> str:
    return value.lower().replace("-", "_")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_hashes() -> tuple[int, int]:
    manifest = json.loads((FROZEN / "manifest.json").read_text(encoding="utf-8"))
    checked = 0
    for name, expected in manifest["files"].items():
        path = FROZEN / name
        if not path.is_file():
            raise FileNotFoundError(f"Frozen artifact missing: {path}")
        if path.stat().st_size != expected["bytes"] or sha256(path) != expected["sha256"]:
            raise RuntimeError(f"Frozen artifact hash mismatch: {name}")
        checked += 1
    datasets = json.loads(
        (FROZEN / "dataset_hashes.json").read_text(encoding="utf-8")
    )
    dataset_checked = 0
    for relative, expected in datasets.items():
        path = ROOT / relative
        if not path.is_file():
            raise FileNotFoundError(f"Frozen dataset missing: {relative}")
        if path.stat().st_size != expected["bytes"] or sha256(path) != expected["sha256"]:
            raise RuntimeError(f"Frozen dataset hash mismatch: {relative}")
        dataset_checked += 1
    return checked, dataset_checked


def score_population(
    population: str, package: dict[str, Any], policy: dict[str, Any]
) -> tuple[pd.DataFrame, pd.DataFrame]:
    name = slug(population)
    features = pd.read_parquet(FEATURES / f"{name}_features.parquet")
    engine_inputs = pd.read_parquet(
        LABELS / f"{name}_predictions.parquet",
        columns=[
            "event_id",
            "iforest_score",
            "gru_score",
            "graph_score",
            "rules_triggered",
        ],
    )
    features = features.merge(engine_inputs, on="event_id", validate="one_to_one")
    model = package["calibrated_model"]
    classes = np.asarray(package["classes"])
    probability = model.predict_proba(features[package["feature_names"]])
    classifier_prediction = classes[probability.argmax(axis=1)]
    classifier_confidence = probability.max(axis=1)
    attack_probability = 1.0 - probability[:, list(classes).index("normal")]
    lateral = features["lateral_movement_score_c34"].to_numpy(float)
    admin_context = features["legitimate_admin_context_score"].to_numpy(float)
    lateral_overlay = np.where(
        admin_context < 0.5,
        np.clip(lateral * float(policy["lateral_scale"]), 0.0, 1.0),
        0.0,
    )
    risk_score = np.maximum(attack_probability, lateral_overlay)
    threshold = float(policy["threshold"])
    prediction = risk_score >= threshold
    category = classifier_prediction.astype(object).copy()
    lateral_route = (
        lateral >= float(policy["lateral_cutoff"])
    ) & (admin_context < 0.5)
    category[lateral_route] = "lateral_movement"
    category = np.where(prediction, category, "normal")
    raw = pd.DataFrame(
        {
            "population": population,
            "event_id": features["event_id"],
            "timestamp": features["timestamp"],
            "entity_id": features["entity_id"],
            "profile_source": features["profile_source"],
            "risk_score": risk_score,
            "operating_threshold": threshold,
            "prediction": prediction,
            "classifier_prediction": classifier_prediction,
            "classifier_confidence": classifier_confidence,
            "classifier_attack_probability": attack_probability,
            "final_predicted_category": category,
            "impossible_travel_score_c34": features[
                "impossible_travel_score_c34"
            ],
            "lateral_movement_score_c34": features[
                "lateral_movement_score_c34"
            ],
        }
    )
    labels = pd.read_parquet(
        LABELS / f"{name}_predictions.parquet",
        columns=["event_id", "label", "anomaly_type", "attack_campaign_id"],
    )
    joined = raw.merge(labels, on="event_id", validate="one_to_one")
    return raw, joined


def verify_raw(expected: pd.DataFrame, actual: pd.DataFrame, population: str) -> None:
    if list(expected.columns) != list(actual.columns):
        raise RuntimeError(f"{population} raw prediction columns differ")
    if not expected["event_id"].equals(actual["event_id"]):
        raise RuntimeError(f"{population} raw prediction event order differs")
    numeric = expected.select_dtypes(include=[np.number]).columns
    for column in numeric:
        if not np.allclose(
            expected[column].to_numpy(float),
            actual[column].to_numpy(float),
            rtol=0.0,
            atol=TOLERANCE,
            equal_nan=True,
        ):
            difference = np.max(
                np.abs(
                    expected[column].to_numpy(float)
                    - actual[column].to_numpy(float)
                )
            )
            raise RuntimeError(
                f"{population} {column} reproduction mismatch: {difference}"
            )
    for column in expected.columns.difference(numeric):
        left = expected[column].astype(str).fillna("<NA>")
        right = actual[column].astype(str).fillna("<NA>")
        if not left.equals(right):
            raise RuntimeError(f"{population} {column} reproduction mismatch")


def metrics(frame: pd.DataFrame) -> dict[str, Any]:
    truth = frame["label"].astype(bool).to_numpy()
    prediction = frame["prediction"].astype(bool).to_numpy()
    score = frame["risk_score"].to_numpy(float)
    tp = int(np.sum(truth & prediction))
    fp = int(np.sum(~truth & prediction))
    tn = int(np.sum(~truth & ~prediction))
    fn = int(np.sum(truth & ~prediction))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0
    top_count = max(1, ceil(len(frame) * 0.01))
    top = np.argsort(-score, kind="stable")[:top_count]
    malicious_campaigns = set(
        frame.loc[truth, "attack_campaign_id"].dropna().astype(str)
    )
    surfaced_campaigns = set(
        frame.loc[truth & prediction, "attack_campaign_id"].dropna().astype(str)
    )
    binary_recalls = []
    category_recalls = {}
    for attack_class in sorted(
        frame.loc[truth, "anomaly_type"].dropna().astype(str).unique()
    ):
        mask = frame["anomaly_type"].astype(str).to_numpy() == attack_class
        binary_recalls.append(float(prediction[mask].mean()))
        category_recalls[attack_class] = float(
            frame.loc[mask, "final_predicted_category"].eq(attack_class).mean()
        )
    binary_by_class = {}
    for attack_class in category_recalls:
        mask = frame["anomaly_type"].astype(str).to_numpy() == attack_class
        binary_by_class[attack_class] = float(prediction[mask].mean())
    return {
        "threshold": float(frame["operating_threshold"].iloc[0]),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "pr_auc": float(average_precision_score(truth, score)),
        "roc_auc": float(roc_auc_score(truth, score)),
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "top1_precision": float(truth[top].mean()),
        "top1_recall": float(truth[top].sum() / truth.sum()),
        "campaign_recall": len(surfaced_campaigns) / len(malicious_campaigns),
        "minimum_class_binary_recall": min(binary_recalls),
        "minimum_class_category_recall": min(category_recalls.values()),
        "impossible_travel_binary_recall": binary_by_class["impossible_travel"],
        "impossible_travel_category_recall": category_recalls["impossible_travel"],
        "lateral_movement_binary_recall": binary_by_class["lateral_movement"],
        "lateral_movement_category_recall": category_recalls["lateral_movement"],
    }


def verify_metrics(expected: dict[str, Any], actual: dict[str, Any], population: str):
    ignored = {"family", "population"}
    for key, value in expected.items():
        if key in ignored:
            continue
        observed = actual[key]
        if isinstance(value, (int, float)) and not np.isclose(
            float(value), float(observed), rtol=0.0, atol=TOLERANCE
        ):
            raise RuntimeError(
                f"{population} metric {key}: expected {value}, observed {observed}"
            )


def main() -> None:
    hash_count, dataset_count = verify_hashes()
    package = joblib.load(FROZEN / "attack_classifier.joblib")
    configuration = json.loads(
        (FROZEN / "fusion_config.json").read_text(encoding="utf-8")
    )
    policy = configuration["policy"]
    expected_metrics = {
        row["population"]: row
        for row in json.loads(
            (FROZEN / "final_metrics.json").read_text(encoding="utf-8")
        )["metrics"]
    }
    reproduced = {}
    for population in POPULATIONS:
        raw, joined = score_population(population, package, policy)
        expected_raw = pd.read_parquet(
            FROZEN / f"{slug(population)}_raw_predictions.parquet"
        )
        verify_raw(expected_raw, raw, population)
        observed = metrics(joined)
        verify_metrics(expected_metrics[population], observed, population)
        reproduced[population] = observed
    result = {
        "status": "PASS",
        "candidate": 34,
        "frozen_hashes_verified": hash_count,
        "dataset_hashes_verified": dataset_count,
        "absolute_tolerance": TOLERANCE,
        "existing_hld_accessed": False,
        "populations_reproduced": list(POPULATIONS),
        "metrics": reproduced,
    }
    output = json.dumps(result, indent=2)
    print(output)


if __name__ == "__main__":
    main()
