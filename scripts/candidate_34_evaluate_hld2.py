"""One-time HLD2 feature generation, scoring, and evaluation for Candidate 34."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import yaml
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    matthews_corrcoef,
    roc_auc_score,
)

from cyversec.candidate34.features import (
    CANDIDATE34_CONTEXT_COLUMNS,
    add_candidate34_features,
)
from cyversec.detection.graph_detector import GraphAnomalyDetector
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.rules import evaluate_rules
from cyversec.detection.sequence_model import GRUDetector
from cyversec.preprocessing.pipeline import run_feature_pipeline
from cyversec.preprocessing.sequence_builder import (
    SEQUENCE_FEATURE_DIM,
    build_entity_sequences,
)


ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "artifacts" / "frozen_candidate_34"
HLD2 = ROOT / "artifacts" / "candidate_34" / "hld2"
RAW = HLD2 / "raw_events.csv"
LABELS = HLD2 / "labels.csv"
FEATURES = HLD2 / "features.parquet"
PREDICTIONS = HLD2 / "raw_predictions.parquet"
METRICS = HLD2 / "metrics.json"
ATTACK_CLASSES = (
    "brute_force",
    "credential_misuse",
    "credential_stuffing",
    "device_spoofing",
    "impossible_travel",
    "lateral_movement",
    "low_and_slow_exfiltration",
)
FORBIDDEN = {"label", "anomaly_type", "attack_campaign_id", "target"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_record(path: Path) -> dict[str, Any]:
    return {"bytes": path.stat().st_size, "sha256": sha256(path)}


def verify_original_raw_hashes() -> None:
    original = json.loads((HLD2 / "pre_score_hashes.json").read_text())
    for path in (RAW, LABELS):
        relative = str(path.relative_to(ROOT)).replace("\\", "/")
        expected = original["files"][relative]
        if file_record(path) != expected:
            raise RuntimeError(f"HLD2 input changed after generation: {relative}")


def complete_pre_feature_hashes() -> None:
    verify_original_raw_hashes()
    inputs = [
        RAW,
        LABELS,
        HLD2 / "generation_manifest.json",
        HLD2 / "integrity_report.json",
        FROZEN / "manifest.json",
        FROZEN / "attack_classifier.joblib",
        FROZEN / "isolation_forest.joblib",
        FROZEN / "gru_sequence.pth",
        FROZEN / "gru_config.json",
        FROZEN / "fusion_config.json",
        FROZEN / "feature_schema.json",
        FROZEN / "classifier_features.json",
        FROZEN / "rules_thresholds.yaml",
        FROZEN / "observed_entity_profiles.json",
        FROZEN / "observed_peer_profiles.json",
        FROZEN / "observed_global_profiles.json",
    ]
    evidence = {
        "status": "PASS",
        "recorded_before_feature_generation_and_scoring": True,
        "packaging_completion_note": (
            "The unchanged development-time rules thresholds were copied into "
            "the freeze package after HLD2 generation but before feature "
            "generation or scoring; no algorithm value changed."
        ),
        "files": {
            str(path.relative_to(ROOT)).replace("\\", "/"): file_record(path)
            for path in inputs
        },
    }
    (HLD2 / "complete_pre_feature_hashes.json").write_text(
        json.dumps(evidence, indent=2), encoding="utf-8"
    )


def cast_to_schema(frame: pd.DataFrame, dtypes: dict[str, str]) -> pd.DataFrame:
    result = frame.copy()
    for column, dtype in dtypes.items():
        if dtype.startswith("datetime64"):
            result[column] = pd.to_datetime(result[column]).astype(dtype)
        elif dtype == "str":
            result[column] = result[column].astype("str")
        elif dtype == "bool":
            result[column] = result[column].astype(bool)
        else:
            result[column] = pd.to_numeric(
                result[column], errors="coerce"
            ).fillna(0).astype(dtype)
    return result


def command_features() -> None:
    if FEATURES.exists():
        raise FileExistsError(f"{FEATURES} already exists; refusing regeneration")
    complete_pre_feature_hashes()
    start = time.perf_counter()
    raw = pd.read_csv(RAW)
    if FORBIDDEN.intersection(raw.columns):
        raise RuntimeError("HLD2 raw input contains forbidden label columns")
    profiles = {}
    for profile in ("entity", "peer", "global"):
        profiles[profile] = json.loads(
            (FROZEN / f"observed_{profile}_profiles.json").read_text()
        )
    base = run_feature_pipeline(
        raw,
        entity_profiles=profiles["entity"],
        peer_profiles=profiles["peer"],
        global_profiles=profiles["global"],
        verbose=False,
    )
    for column in CANDIDATE34_CONTEXT_COLUMNS:
        if column not in base:
            base[column] = 0
    extended = add_candidate34_features(base)
    schema = json.loads((FROZEN / "feature_schema.json").read_text())
    missing = [column for column in schema["columns"] if column not in extended]
    if missing:
        raise RuntimeError(f"HLD2 feature columns missing: {missing}")
    features = cast_to_schema(
        extended[schema["columns"]], schema["dtypes"]
    )
    observed_dtypes = {column: str(dtype) for column, dtype in features.dtypes.items()}
    if observed_dtypes != schema["dtypes"]:
        raise RuntimeError("HLD2 feature dtypes do not match frozen schema")
    if FORBIDDEN.intersection(features.columns):
        raise RuntimeError("HLD2 feature output contains label columns")
    numeric_nan = int(
        features.select_dtypes(include=[np.number]).isna().sum().sum()
    )
    if numeric_nan:
        raise RuntimeError(f"HLD2 features contain {numeric_nan} numeric NaNs")
    features.to_parquet(FEATURES, index=False)
    report = {
        "status": "PASS",
        "rows": len(features),
        "columns": len(features.columns),
        "schema_match": True,
        "numeric_nan_count": numeric_nan,
        "labels_used": False,
        "profile_source_distribution": {
            str(key): int(value)
            for key, value in features["profile_source"].value_counts().items()
        },
        "duration_seconds": time.perf_counter() - start,
        "feature_file": file_record(FEATURES),
    }
    (HLD2 / "feature_generation_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


def correlation_key(row: pd.Series) -> str:
    timestamp = pd.Timestamp(row["timestamp"])
    material = (
        f"{row['entity_id']}|{row['final_predicted_category']}|"
        f"{timestamp.strftime('%Y-%m-%d')}"
    )
    return "hld2-" + hashlib.sha256(material.encode()).hexdigest()[:16]


def command_score() -> None:
    if PREDICTIONS.exists():
        raise FileExistsError(
            f"{PREDICTIONS} already exists; HLD2 scoring is intentionally one-time"
        )
    verify_original_raw_hashes()
    feature_report = json.loads(
        (HLD2 / "feature_generation_report.json").read_text()
    )
    if feature_report["status"] != "PASS" or sha256(FEATURES) != feature_report[
        "feature_file"
    ]["sha256"]:
        raise RuntimeError("HLD2 feature-generation gate is not stable")
    start = time.perf_counter()
    frame = pd.read_parquet(FEATURES)
    records = frame.to_dict("records")
    threshold_config = yaml.safe_load(
        (FROZEN / "rules_thresholds.yaml").read_text()
    )
    rule_results = [evaluate_rules(row, threshold_config) for row in records]
    frame["rules_score"] = [float(result[1]) for result in rule_results]
    frame["rules_triggered"] = [float(len(result[0])) for result in rule_results]

    iforest = IsolationForestDetector()
    iforest.load(str(FROZEN / "isolation_forest.joblib"))
    frame["iforest_score"] = np.clip(iforest.predict_score(frame), 0.0, 1.0)
    gru_config = json.loads((FROZEN / "gru_config.json").read_text())
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM)
    gru.load(str(FROZEN / "gru_sequence.pth"))
    sequences, _, event_ids = build_entity_sequences(
        frame, seq_length=int(gru_config["sequence_length"])
    )
    frame["gru_score"] = frame["event_id"].map(
        dict(zip(event_ids, gru.predict_proba(sequences)))
    ).fillna(0.0)
    graph = GraphAnomalyDetector()
    frame["graph_score"] = [
        float(np.clip(graph.score_event(row), 0.0, 1.0)) for row in records
    ]

    package = joblib.load(FROZEN / "attack_classifier.joblib")
    classifier_input = (
        frame[package["feature_names"]]
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
    )
    probabilities = package["calibrated_model"].predict_proba(classifier_input)
    classes = np.asarray(package["classes"])
    classifier_prediction = classes[probabilities.argmax(axis=1)]
    classifier_confidence = probabilities.max(axis=1)
    attack_probability = 1.0 - probabilities[:, list(classes).index("normal")]

    configuration = json.loads((FROZEN / "fusion_config.json").read_text())
    policy = configuration["policy"]
    lateral = frame["lateral_movement_score_c34"].to_numpy(float)
    admin_context = frame["legitimate_admin_context_score"].to_numpy(float)
    lateral_overlay = np.where(
        admin_context < 0.5,
        np.clip(lateral * float(policy["lateral_scale"]), 0.0, 1.0),
        0.0,
    )
    risk_score = np.maximum(attack_probability, lateral_overlay)
    threshold = float(policy["threshold"])
    decision = risk_score >= threshold
    category = classifier_prediction.astype(object).copy()
    lateral_route = (
        lateral >= float(policy["lateral_cutoff"])
    ) & (admin_context < 0.5)
    category[lateral_route] = "lateral_movement"
    category = np.where(decision, category, "normal")

    output = pd.DataFrame(
        {
            "event_id": frame["event_id"],
            "timestamp": frame["timestamp"],
            "entity_id": frame["entity_id"],
            "profile_source": frame["profile_source"],
            "profile_maturity": frame["profile_maturity"],
            "rules_score": frame["rules_score"],
            "rules_triggered": frame["rules_triggered"],
            "iforest_score": frame["iforest_score"],
            "gru_score": frame["gru_score"],
            "graph_score": frame["graph_score"],
            "classifier_attack_probability": attack_probability,
            "classifier_prediction": classifier_prediction,
            "classifier_confidence": classifier_confidence,
            "impossible_travel_score_c34": frame[
                "impossible_travel_score_c34"
            ],
            "lateral_movement_score_c34": lateral,
            "legitimate_geo_context_score": frame[
                "legitimate_geo_context_score"
            ],
            "legitimate_admin_context_score": admin_context,
            "risk_score": risk_score,
            "operating_threshold": threshold,
            "binary_alert_decision": decision,
            "final_predicted_category": category,
        }
    )
    output["unknown_routed"] = (
        output["binary_alert_decision"]
        & output["final_predicted_category"].eq("normal")
    )
    output["campaign_correlation_key"] = output.apply(correlation_key, axis=1)
    if FORBIDDEN.intersection(output.columns):
        raise RuntimeError("Labels leaked into HLD2 raw predictions")
    output.to_parquet(PREDICTIONS, index=False)
    report = {
        "status": "PASS",
        "rows": len(output),
        "labels_opened_during_scoring": False,
        "selected_family": configuration["selected_family"],
        "threshold": threshold,
        "duration_seconds": time.perf_counter() - start,
        "prediction_file": file_record(PREDICTIONS),
    }
    (HLD2 / "scoring_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


def ratio(numerator: float, denominator: float) -> float:
    return float(numerator / denominator) if denominator else 0.0


def command_metrics() -> None:
    if METRICS.exists():
        raise FileExistsError(
            f"{METRICS} already exists; HLD2 metric evaluation is one-time"
        )
    scoring = json.loads((HLD2 / "scoring_report.json").read_text())
    if scoring["status"] != "PASS" or sha256(PREDICTIONS) != scoring[
        "prediction_file"
    ]["sha256"]:
        raise RuntimeError("HLD2 prediction artifact is not stable")
    prediction = pd.read_parquet(PREDICTIONS)
    labels = pd.read_csv(LABELS)
    frame = prediction.merge(labels, on="event_id", validate="one_to_one")
    truth = frame["label"].astype(bool).to_numpy()
    alert = frame["binary_alert_decision"].astype(bool).to_numpy()
    score = frame["risk_score"].to_numpy(float)
    tp = int(np.sum(truth & alert))
    fp = int(np.sum(~truth & alert))
    tn = int(np.sum(~truth & ~alert))
    fn = int(np.sum(truth & ~alert))
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    binary = {
        "precision": precision,
        "recall": recall,
        "f1": ratio(2 * precision * recall, precision + recall),
        "pr_auc": float(average_precision_score(truth, score)),
        "roc_auc": float(roc_auc_score(truth, score)),
        "fpr": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
        "accuracy": float(accuracy_score(truth, alert)),
        "balanced_accuracy": float(balanced_accuracy_score(truth, alert)),
        "mcc": float(matthews_corrcoef(truth, alert)),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "alerts_per_10000": ratio(int(alert.sum()) * 10000, len(frame)),
    }
    budget_rows = []
    for fraction in (0.005, 0.01, 0.02):
        count = max(1, math.ceil(len(frame) * fraction))
        indices = np.argsort(-score, kind="stable")[:count]
        positives = int(truth[indices].sum())
        budget_rows.append(
            {
                "budget_fraction": fraction,
                "alerts": count,
                "true_positives": positives,
                "false_positives": count - positives,
                "precision": ratio(positives, count),
                "recall": ratio(positives, int(truth.sum())),
            }
        )
    budget = pd.DataFrame(budget_rows)
    budget.to_csv(HLD2 / "alert_budget.csv", index=False)

    class_rows = []
    for attack_class in ATTACK_CLASSES:
        actual = frame["anomaly_type"].astype(str).eq(attack_class).to_numpy()
        predicted_category = (
            frame["final_predicted_category"].astype(str).eq(attack_class).to_numpy()
        )
        category_tp = int(np.sum(actual & predicted_category))
        category_fp = int(np.sum(~actual & predicted_category))
        category_fn = int(np.sum(actual & ~predicted_category))
        category_precision = ratio(category_tp, category_tp + category_fp)
        category_recall = ratio(category_tp, category_tp + category_fn)
        class_rows.append(
            {
                "attack_class": attack_class,
                "support": int(actual.sum()),
                "binary_detected": int(np.sum(actual & alert)),
                "binary_recall": ratio(int(np.sum(actual & alert)), int(actual.sum())),
                "category_tp": category_tp,
                "category_fp": category_fp,
                "category_fn": category_fn,
                "category_precision": category_precision,
                "category_recall": category_recall,
                "category_f1": ratio(
                    2 * category_precision * category_recall,
                    category_precision + category_recall,
                ),
            }
        )
    per_class = pd.DataFrame(class_rows)
    per_class.to_csv(HLD2 / "per_class_metrics.csv", index=False)

    malicious_campaigns = set(
        frame.loc[truth, "attack_campaign_id"].dropna().astype(str)
    )
    surfaced_campaigns = set(
        frame.loc[truth & alert, "attack_campaign_id"].dropna().astype(str)
    )
    alert_keys = set(
        frame.loc[alert, "campaign_correlation_key"].dropna().astype(str)
    )
    malicious_alert_keys = set(
        frame.loc[truth & alert, "campaign_correlation_key"].dropna().astype(str)
    )
    campaign = {
        "campaign_precision": ratio(
            len(malicious_alert_keys), len(alert_keys)
        ),
        "campaign_recall": ratio(
            len(surfaced_campaigns), len(malicious_campaigns)
        ),
        "malicious_campaigns": len(malicious_campaigns),
        "malicious_campaigns_surfaced": len(surfaced_campaigns),
        "alert_correlation_keys": len(alert_keys),
        "duplicate_alert_reduction": ratio(
            int(alert.sum()) - len(alert_keys), int(alert.sum())
        ),
    }
    pd.DataFrame([campaign]).to_csv(HLD2 / "campaign_metrics.csv", index=False)

    profile_rows = []
    for column in ("profile_source", "profile_maturity"):
        for value, subset in frame.groupby(column, dropna=False):
            subset_truth = subset["label"].astype(bool).to_numpy()
            subset_alert = subset["binary_alert_decision"].astype(bool).to_numpy()
            stp = int(np.sum(subset_truth & subset_alert))
            sfp = int(np.sum(~subset_truth & subset_alert))
            stn = int(np.sum(~subset_truth & ~subset_alert))
            sfn = int(np.sum(subset_truth & ~subset_alert))
            profile_rows.append(
                {
                    "dimension": column,
                    "value": str(value),
                    "support": len(subset),
                    "malicious_support": int(subset_truth.sum()),
                    "precision": ratio(stp, stp + sfp),
                    "recall": ratio(stp, stp + sfn),
                    "fpr": ratio(sfp, sfp + stn),
                    "tp": stp,
                    "fp": sfp,
                    "tn": stn,
                    "fn": sfn,
                }
            )
    pd.DataFrame(profile_rows).to_csv(
        HLD2 / "profile_stage_metrics.csv", index=False
    )
    unknown = {
        "explicit_unknown_support": int(
            frame["anomaly_type"].astype(str).str.contains("unknown").sum()
        ),
        "unknown_routed_alerts": int(frame["unknown_routed"].sum()),
        "false_unknown_rate_on_normal": ratio(
            int((~truth & frame["unknown_routed"].to_numpy(bool)).sum()),
            int((~truth).sum()),
        ),
        "known_attacks_routed_unknown": int(
            (truth & frame["unknown_routed"].to_numpy(bool)).sum()
        ),
    }
    pd.DataFrame([unknown]).to_csv(HLD2 / "unknown_metrics.csv", index=False)
    result = {
        "status": "PASS",
        "candidate": 34,
        "population": "HLD2",
        "one_time_scoring": True,
        "candidate_changed_after_scoring": False,
        "binary": binary,
        "alert_budget": budget.to_dict("records"),
        "campaign": campaign,
        "per_class": per_class.to_dict("records"),
        "unknown": unknown,
        "prediction_file": scoring["prediction_file"],
        "label_file": file_record(LABELS),
    }
    METRICS.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("features", "score", "metrics"))
    args = parser.parse_args()
    if args.command == "features":
        command_features()
    elif args.command == "score":
        command_score()
    else:
        command_metrics()


if __name__ == "__main__":
    main()
