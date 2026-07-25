"""One-time independent HLD evaluation for frozen Candidate 33.

The command is intentionally split into four phases:

1. ``integrity`` reads only the HLD label event_id column.
2. ``features`` builds features from raw events and frozen profiles without labels.
3. ``score`` loads frozen models and writes predictions without opening labels.
4. ``metrics`` joins labels only after the prediction artifact exists.

The score phase refuses to overwrite an existing prediction artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    matthews_corrcoef,
    roc_auc_score,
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
from cyversec.settings import settings


ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "artifacts" / "frozen_candidate_33"
HLD_RAW = ROOT / "data" / "raw" / "holdout_events.csv"
HLD_LABELS = ROOT / "data" / "ground_truth" / "holdout_labels.csv"
HLD_EXISTING_FEATURES = ROOT / "data" / "processed" / "holdout_features.parquet"
HLD_FEATURES = FROZEN / "hld_features.parquet"
HLD_PREDICTIONS = FROZEN / "hld_raw_predictions.parquet"

FORBIDDEN_FEATURE_COLUMNS = {
    "label",
    "anomaly_type",
    "attack_campaign_id",
    "is_malicious",
    "target",
}
IDENTIFIER_COLUMNS = (
    "event_id",
    "session_id",
    "entity_id",
    "device_id",
    "device_fingerprint",
    "mac_hash",
    "source_ip",
)
ATTACK_CATEGORIES = (
    "brute_force",
    "credential_misuse",
    "credential_stuffing",
    "device_spoofing",
    "impossible_travel",
    "lateral_movement",
    "low_and_slow_exfiltration",
)
FROZEN_REFERENCE = {
    "VLD": {
        "precision": 0.75,
        "recall": 0.9074074074074074,
        "f1": 0.8212290502793296,
        "pr_auc": 0.8741069404758617,
        "roc_auc": 0.9879535373318252,
        "fpr": 0.005021520803443328,
        "campaign_recall": 0.88,
        "top1_recall": 0.5987654320987654,
    },
    "CLD": {
        "precision": 0.9215686274509803,
        "recall": 0.9096774193548387,
        "f1": 0.9155844155844156,
        "pr_auc": 0.9402826177983401,
        "roc_auc": 0.9954609509083032,
        "fpr": 0.002039775624681285,
        "campaign_recall": 0.92,
        "top1_recall": 0.3935483870967742,
    },
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_record(path: Path) -> dict[str, Any]:
    return {
        "path": str(path.relative_to(ROOT)).replace("\\", "/"),
        "bytes": path.stat().st_size,
        "sha256": sha256(path),
    }


def is_nonidentity_sentinel(value: str) -> bool:
    normalized = str(value).strip().upper()
    return (
        not normalized
        or normalized in {"NAN", "NONE", "NULL", "UNKNOWN", "N/A", "NA"}
        or normalized.endswith("-UNKNOWN")
        or normalized.startswith("UNKNOWN-")
    )


def json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if isinstance(value, np.generic):
        value = value.item()
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(json_safe(value), indent=2, allow_nan=False),
        encoding="utf-8",
    )


def frozen_schema() -> tuple[list[str], dict[str, str]]:
    schema = json.loads((FROZEN / "feature_schema.json").read_text(encoding="utf-8"))
    reference = schema["VLD"]
    if reference != schema["CLD"]:
        raise RuntimeError("Frozen VLD and CLD feature schemas differ.")
    return reference["columns"], reference["dtypes"]


def schema_result(frame: pd.DataFrame) -> dict[str, Any]:
    expected_columns, expected_dtypes = frozen_schema()
    actual_columns = list(frame.columns)
    actual_dtypes = {column: str(dtype) for column, dtype in frame.dtypes.items()}
    missing = [column for column in expected_columns if column not in actual_columns]
    extra = [column for column in actual_columns if column not in expected_columns]
    dtype_mismatches = {
        column: {
            "expected": expected_dtypes[column],
            "actual": actual_dtypes.get(column),
        }
        for column in expected_columns
        if column in actual_dtypes and actual_dtypes[column] != expected_dtypes[column]
    }
    return {
        "exact_column_order_match": actual_columns == expected_columns,
        "exact_dtype_match": not dtype_mismatches,
        "schema_match": (
            actual_columns == expected_columns
            and not missing
            and not extra
            and not dtype_mismatches
        ),
        "missing_columns": missing,
        "extra_columns": extra,
        "dtype_mismatches": dtype_mismatches,
        "forbidden_label_columns": sorted(
            FORBIDDEN_FEATURE_COLUMNS.intersection(actual_columns)
        ),
    }


def command_integrity() -> None:
    selected_feature_path = (
        HLD_FEATURES if HLD_FEATURES.is_file() else HLD_EXISTING_FEATURES
    )
    required = [
        HLD_RAW,
        HLD_LABELS,
        HLD_EXISTING_FEATURES,
        ROOT / "data" / "raw" / "holdout_profiles.json",
        ROOT / "data" / "raw" / "holdout_stats.json",
        FROZEN / "feature_schema.json",
        FROZEN / "final_configuration.json",
        FROZEN / "fusion_config.json",
        FROZEN / "isolation_forest.joblib",
        FROZEN / "gru_sequence.pth",
        FROZEN / "anomaly_classifier.joblib",
        FROZEN / "observed_entity_profiles.json",
        FROZEN / "observed_peer_profiles.json",
        FROZEN / "observed_global_profiles.json",
    ]
    if selected_feature_path not in required:
        required.append(selected_feature_path)
    missing_files = [str(path) for path in required if not path.is_file()]
    if missing_files:
        raise FileNotFoundError(f"Missing HLD/frozen files: {missing_files}")

    # Hash every HLD input before any scoring.
    pre_score = {
        "created_before_scoring": True,
        "files": {str(path.relative_to(ROOT)).replace("\\", "/"): file_record(path)
                  for path in required},
    }
    write_json(FROZEN / "hld_pre_score_hashes.json", pre_score)

    raw = pd.read_csv(HLD_RAW)
    # Strictly read event_id only; label values remain unopened.
    label_ids = pd.read_csv(HLD_LABELS, usecols=["event_id"])
    existing_features = pd.read_parquet(selected_feature_path)

    raw_ids = raw["event_id"].astype(str)
    label_event_ids = label_ids["event_id"].astype(str)
    feature_ids = existing_features["event_id"].astype(str)
    id_checks = {
        "raw_event_ids_unique": bool(raw_ids.is_unique),
        "label_event_ids_unique": bool(label_event_ids.is_unique),
        "feature_event_ids_unique": bool(feature_ids.is_unique),
        "raw_label_event_ids_match": set(raw_ids) == set(label_event_ids),
        "raw_feature_event_ids_match": set(raw_ids) == set(feature_ids),
    }

    overlap: dict[str, dict[str, int]] = {}
    ignored_sentinel_overlap: dict[str, dict[str, list[str]]] = {}
    population_files = {
        "CHR": ROOT / "data" / "raw" / "raw_events.csv",
        "VLD": ROOT / "data" / "raw" / "validation_events.csv",
        "CLD": ROOT / "data" / "raw" / "cold_start_events.csv",
    }
    for population, path in population_files.items():
        available = pd.read_csv(path, nrows=0).columns
        columns = [column for column in IDENTIFIER_COLUMNS if column in available]
        other = pd.read_csv(path, usecols=columns)
        overlap[population] = {}
        ignored_sentinel_overlap[population] = {}
        for column in columns:
            shared = (
                set(raw[column].dropna().astype(str))
                & set(other[column].dropna().astype(str))
            )
            sentinels = sorted(value for value in shared if is_nonidentity_sentinel(value))
            identifiers = shared - set(sentinels)
            overlap[population][column] = len(identifiers)
            ignored_sentinel_overlap[population][column] = sentinels

    raw_timestamps = pd.to_datetime(raw["timestamp"], errors="coerce", utc=True)
    previous = pd.to_datetime(
        existing_features["previous_event_timestamp"], errors="coerce", utc=True
    )
    timestamps = pd.to_datetime(
        existing_features["timestamp"], errors="coerce", utc=True
    )
    chronology = {
        "raw_timestamp_parse_failures": int(raw_timestamps.isna().sum()),
        "feature_timestamp_parse_failures": int(timestamps.isna().sum()),
        "previous_after_current_count": int((previous > timestamps).fillna(False).sum()),
        "features_sorted_by_timestamp_event_id": bool(
            existing_features[["timestamp", "event_id"]]
            .reset_index(drop=True)
            .equals(
                existing_features[["timestamp", "event_id"]]
                .sort_values(["timestamp", "event_id"], kind="stable")
                .reset_index(drop=True)
            )
        ),
    }
    schema = schema_result(existing_features)
    label_separation = {
        "raw_contains_no_label_columns": not bool(
            FORBIDDEN_FEATURE_COLUMNS.intersection(raw.columns)
        ),
        "features_contain_no_label_columns": not bool(
            FORBIDDEN_FEATURE_COLUMNS.intersection(existing_features.columns)
        ),
        "labels_physically_separate": HLD_LABELS.parent != HLD_RAW.parent,
    }
    all_overlap_zero = all(
        count == 0 for values in overlap.values() for count in values.values()
    )
    base_checks = [
        *id_checks.values(),
        all_overlap_zero,
        *label_separation.values(),
        chronology["raw_timestamp_parse_failures"] == 0,
        chronology["feature_timestamp_parse_failures"] == 0,
        chronology["previous_after_current_count"] == 0,
        chronology["features_sorted_by_timestamp_event_id"],
    ]
    if all(base_checks) and schema["schema_match"] and not schema["forbidden_label_columns"]:
        status = "PASS"
    elif all(base_checks) and not schema["forbidden_label_columns"]:
        status = "REQUIRES_FROZEN_FEATURE_REBUILD"
    else:
        status = "FAIL"
    report = {
        "status": status,
        "label_access_boundary": "Only the event_id column was read before scoring.",
        "hld_files_exist": True,
        "event_counts": {
            "raw": len(raw),
            "label_ids": len(label_ids),
            "existing_features": len(existing_features),
        },
        "event_id_checks": id_checks,
        "identifier_overlap_counts": overlap,
        "ignored_nonidentity_sentinel_overlaps": ignored_sentinel_overlap,
        "all_identifier_overlaps_zero": all_overlap_zero,
        "label_separation": label_separation,
        "existing_feature_schema": schema,
        "feature_file_checked": str(selected_feature_path.relative_to(ROOT)).replace(
            "\\", "/"
        ),
        "chronological_causality_checks": chronology,
        "pre_score_hash_file": "artifacts/frozen_candidate_33/hld_pre_score_hashes.json",
    }
    write_json(FROZEN / "hld_integrity_report.json", report)
    print(json.dumps(report, indent=2))
    if report["status"] == "FAIL":
        raise RuntimeError("HLD integrity gate failed; scoring is prohibited.")


def command_features() -> None:
    integrity = json.loads(
        (FROZEN / "hld_integrity_report.json").read_text(encoding="utf-8")
    )
    if integrity["status"] not in {"PASS", "REQUIRES_FROZEN_FEATURE_REBUILD"}:
        raise RuntimeError("HLD raw-data integrity is not sufficient for feature generation.")
    if HLD_PREDICTIONS.exists():
        raise RuntimeError("HLD predictions already exist; feature regeneration is locked.")

    raw = pd.read_csv(HLD_RAW)
    forbidden = FORBIDDEN_FEATURE_COLUMNS.intersection(raw.columns)
    if forbidden:
        raise RuntimeError(f"Raw HLD unexpectedly contains labels: {sorted(forbidden)}")
    profiles = {}
    for name in ("entity", "peer", "global"):
        profiles[name] = json.loads(
            (FROZEN / f"observed_{name}_profiles.json").read_text(encoding="utf-8")
        )

    start = time.perf_counter()
    features = run_feature_pipeline(
        raw,
        entity_profiles=profiles["entity"],
        peer_profiles=profiles["peer"],
        global_profiles=profiles["global"],
        verbose=False,
    )
    duration = time.perf_counter() - start
    schema = schema_result(features)
    if not schema["schema_match"] or schema["forbidden_label_columns"]:
        raise RuntimeError(f"Generated HLD schema mismatch: {schema}")
    if set(features["event_id"].astype(str)) != set(raw["event_id"].astype(str)):
        raise RuntimeError("Generated HLD event IDs do not match raw HLD event IDs.")

    features.to_parquet(HLD_FEATURES, index=False)
    reloaded = pd.read_parquet(HLD_FEATURES)
    reloaded_schema = schema_result(reloaded)
    if not reloaded_schema["schema_match"]:
        raise RuntimeError(f"Persisted HLD schema mismatch: {reloaded_schema}")

    existing = pd.read_parquet(HLD_EXISTING_FEATURES)
    try:
        pd.testing.assert_frame_equal(
            reloaded.reset_index(drop=True),
            existing.reset_index(drop=True),
            check_exact=True,
            check_dtype=True,
        )
        matches_existing = True
        mismatch = None
    except AssertionError as exc:
        matches_existing = False
        mismatch = str(exc).splitlines()[0]

    numeric = reloaded.select_dtypes(include=[np.number])
    report = {
        "status": "PASS",
        "processing_command": (
            "$env:PYTHONPATH='src'; "
            "python scripts/evaluate_frozen_candidate_33_hld.py features"
        ),
        "processing_duration_seconds": duration,
        "raw_event_count": len(raw),
        "feature_row_count": len(reloaded),
        "schema": reloaded_schema,
        "nan_counts": {
            "all_columns": int(reloaded.isna().sum().sum()),
            "numeric_columns": int(numeric.isna().sum().sum()),
        },
        "profile_source_distribution": {
            str(key): int(value)
            for key, value in reloaded["profile_source"].value_counts(
                dropna=False
            ).items()
        },
        "profile_maturity_distribution": {
            str(key): int(value)
            for key, value in reloaded["profile_maturity"].value_counts(
                dropna=False
            ).items()
        },
        "matches_preexisting_hld_features_exactly": matches_existing,
        "preexisting_comparison_note": mismatch,
        "feature_file": file_record(HLD_FEATURES),
        "labels_opened": False,
        "frozen_profiles_used": [
            "observed_entity_profiles.json",
            "observed_peer_profiles.json",
            "observed_global_profiles.json",
        ],
    }
    write_json(FROZEN / "hld_feature_generation_report.json", report)
    print(json.dumps(report, indent=2))


def load_frozen_assets():
    iforest = IsolationForestDetector()
    iforest.load(str(FROZEN / "isolation_forest.joblib"))
    gru = GRUDetector(input_dim=SEQUENCE_FEATURE_DIM)
    gru.load(str(FROZEN / "gru_sequence.pth"))
    classifier = joblib.load(FROZEN / "anomaly_classifier.joblib")
    gru_config = json.loads((FROZEN / "gru_config.json").read_text(encoding="utf-8"))
    fusion = json.loads((FROZEN / "fusion_config.json").read_text(encoding="utf-8"))
    return iforest, gru, classifier, gru_config, fusion


def correlation_key(row: pd.Series) -> str:
    timestamp = pd.Timestamp(row["timestamp"])
    material = (
        f"{row['entity_id']}|{row['final_predicted_category']}|"
        f"{timestamp.strftime('%Y-%m-%d')}"
    )
    return "hld-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def command_score() -> None:
    if HLD_PREDICTIONS.exists():
        raise FileExistsError(
            f"{HLD_PREDICTIONS} already exists; one-time scoring cannot be repeated."
        )
    feature_report = json.loads(
        (FROZEN / "hld_feature_generation_report.json").read_text(encoding="utf-8")
    )
    if feature_report["status"] != "PASS":
        raise RuntimeError("HLD feature-generation gate is not PASS.")

    # This phase must never open HLD_LABELS.
    frame = pd.read_parquet(HLD_FEATURES)
    schema = schema_result(frame)
    if not schema["schema_match"] or schema["forbidden_label_columns"]:
        raise RuntimeError(f"HLD feature schema is not frozen: {schema}")
    if sha256(HLD_FEATURES) != feature_report["feature_file"]["sha256"]:
        raise RuntimeError("HLD feature hash changed after feature generation.")

    iforest, gru, classifier, gru_config, fusion = load_frozen_assets()
    start = time.perf_counter()
    records = frame.to_dict("records")
    threshold_config = settings.load_thresholds_dict()
    rule_results = [evaluate_rules(row, threshold_config) for row in records]
    frame["rules_score"] = [float(result[1]) for result in rule_results]
    frame["rules_triggered"] = [int(len(result[0])) for result in rule_results]
    frame["iforest_score"] = np.clip(iforest.predict_score(frame), 0.0, 1.0)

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
    deviation_columns = [
        column
        for column in frame.columns
        if "deviation" in column
        and pd.api.types.is_numeric_dtype(frame[column])
    ]
    mean_deviation = frame[deviation_columns].mean(axis=1)
    frame["stat_score"] = np.clip(
        1.0 - np.exp(-mean_deviation / 3.0), 0.0, 1.0
    )
    frame["sensitivity_score"] = np.clip(
        (frame["resource_sensitivity"].astype(float) - 1.0) / 4.0,
        0.0,
        1.0,
    )
    classifier_input = (
        frame[classifier["feature_names"]]
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
    )
    probabilities = classifier["calibrated_model"].predict_proba(classifier_input)
    classes = np.asarray(classifier["classes"])
    normal_index = list(classes).index("normal")
    frame["attack_probability"] = 1.0 - probabilities[:, normal_index]
    frame["classifier_confidence"] = probabilities.max(axis=1)
    frame["classifier_prediction"] = classes[probabilities.argmax(axis=1)]

    engine_columns = [
        "rules_score",
        "stat_score",
        "iforest_score",
        "gru_score",
        "graph_score",
        "sensitivity_score",
        "attack_probability",
    ]
    matrix = frame[engine_columns].to_numpy(float).copy()
    cold = frame["profile_source"].astype(str).isin(
        ["peer", "global", "probationary"]
    ).to_numpy()
    cold_factor = float(fusion["cold_start_factor"])
    for engine in ("stat_score", "iforest_score", "graph_score"):
        matrix[cold, engine_columns.index(engine)] *= cold_factor
    weights = np.asarray(
        [float(fusion[f"weight_{engine}"]) for engine in engine_columns]
    )
    frame["final_risk_score"] = matrix @ weights
    override_scale = float(fusion["classifier_override_scale"])
    frame["final_risk_score"] = np.maximum(
        frame["final_risk_score"].to_numpy(float),
        override_scale * frame["attack_probability"].to_numpy(float),
    )
    threshold = float(fusion["threshold"])
    decision = frame["final_risk_score"].to_numpy(float) >= threshold
    for category, cutoff in fusion["classifier_category_cutoffs"].items():
        decision |= (
            frame["classifier_prediction"].eq(category).to_numpy()
            & (
                frame["classifier_confidence"].to_numpy(float)
                >= float(cutoff)
            )
        )
    frame["binary_alert_decision"] = decision
    frame["final_predicted_category"] = np.where(
        ~decision,
        "normal",
        np.where(
            frame["classifier_prediction"].eq("normal"),
            "suspicious_unknown",
            frame["classifier_prediction"],
        ),
    )
    frame["unknown_routed"] = (
        frame["binary_alert_decision"]
        & frame["final_predicted_category"].eq("suspicious_unknown")
    )
    frame["degraded_mode"] = cold
    frame["degraded_mode_reason"] = np.where(
        cold, "cold_start_profile_attenuation", "none"
    )
    frame["cold_start_factor_applied"] = np.where(cold, cold_factor, 1.0)
    frame["operating_threshold"] = threshold
    frame["campaign_correlation_key"] = frame.apply(correlation_key, axis=1)
    duration = time.perf_counter() - start

    output_columns = [
        "event_id",
        "timestamp",
        "entity_id",
        "profile_source",
        "profile_maturity",
        "rules_score",
        "rules_triggered",
        "stat_score",
        "iforest_score",
        "gru_score",
        "graph_score",
        "sensitivity_score",
        "attack_probability",
        "classifier_prediction",
        "classifier_confidence",
        "final_risk_score",
        "binary_alert_decision",
        "final_predicted_category",
        "campaign_correlation_key",
        "unknown_routed",
        "degraded_mode",
        "degraded_mode_reason",
        "cold_start_factor_applied",
        "operating_threshold",
    ]
    frame[output_columns].to_parquet(HLD_PREDICTIONS, index=False)
    record = {
        "status": "PASS",
        "one_time_score_completed": True,
        "labels_opened": False,
        "rows": len(frame),
        "duration_seconds": duration,
        "prediction_file": file_record(HLD_PREDICTIONS),
        "command": (
            "$env:PYTHONPATH='src'; "
            "python scripts/evaluate_frozen_candidate_33_hld.py score"
        ),
    }
    write_json(FROZEN / "hld_scoring_report.json", record)
    print(json.dumps(record, indent=2))


def safe_ratio(numerator: int | float, denominator: int | float) -> float:
    return float(numerator / denominator) if denominator else 0.0


def binary_counts(truth: np.ndarray, prediction: np.ndarray) -> tuple[int, int, int, int]:
    truth = np.asarray(truth, dtype=bool)
    prediction = np.asarray(prediction, dtype=bool)
    tp = int(np.sum(truth & prediction))
    fp = int(np.sum(~truth & prediction))
    tn = int(np.sum(~truth & ~prediction))
    fn = int(np.sum(truth & ~prediction))
    return tp, fp, tn, fn


def binary_metric_record(
    truth: np.ndarray, prediction: np.ndarray, scores: np.ndarray | None = None
) -> dict[str, Any]:
    truth = np.asarray(truth, dtype=bool)
    prediction = np.asarray(prediction, dtype=bool)
    tp, fp, tn, fn = binary_counts(truth, prediction)
    precision = safe_ratio(tp, tp + fp)
    recall = safe_ratio(tp, tp + fn)
    f1 = safe_ratio(2 * precision * recall, precision + recall)
    result: dict[str, Any] = {
        "support": int(len(truth)),
        "positive_support": int(truth.sum()),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": safe_ratio(fp, fp + tn),
        "false_negative_rate": safe_ratio(fn, fn + tp),
        "accuracy": float(accuracy_score(truth, prediction)),
        "balanced_accuracy": float(balanced_accuracy_score(truth, prediction)),
        "mcc": float(matthews_corrcoef(truth, prediction)),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "alerts_per_10000": safe_ratio(int(prediction.sum()) * 10000, len(truth)),
    }
    if scores is not None:
        result["pr_auc"] = float(average_precision_score(truth, scores))
        result["roc_auc"] = float(roc_auc_score(truth, scores))
    return result


def budget_metrics(frame: pd.DataFrame, truth: np.ndarray) -> pd.DataFrame:
    rows = []
    total_positive = int(truth.sum())
    for fraction in (0.005, 0.01, 0.02):
        count = max(1, int(math.ceil(len(frame) * fraction)))
        selected = frame.nlargest(count, "final_risk_score")
        selected_truth = selected["label"].to_numpy(bool)
        tp = int(selected_truth.sum())
        fp = int(count - tp)
        rows.append(
            {
                "budget_fraction": fraction,
                "budget_percent": fraction * 100,
                "alerts": count,
                "true_positives": tp,
                "false_positives": fp,
                "precision": safe_ratio(tp, count),
                "recall": safe_ratio(tp, total_positive),
            }
        )
    return pd.DataFrame(rows)


def campaign_metrics(frame: pd.DataFrame) -> dict[str, Any]:
    malicious = frame["label"].to_numpy(bool)
    actual_campaigns = set(
        frame.loc[
            malicious & frame["attack_campaign_id"].notna(),
            "attack_campaign_id",
        ].astype(str)
    )
    surfaced = set(
        frame.loc[
            malicious
            & frame["binary_alert_decision"]
            & frame["attack_campaign_id"].notna(),
            "attack_campaign_id",
        ].astype(str)
    )
    alerts = frame.loc[frame["binary_alert_decision"]]
    grouped = alerts.groupby("campaign_correlation_key")["label"].any()
    total_groups = int(len(grouped))
    malicious_groups = int(grouped.sum())
    return {
        "campaign_precision": safe_ratio(malicious_groups, total_groups),
        "campaign_recall": safe_ratio(len(surfaced), len(actual_campaigns)),
        "malicious_campaigns_total": len(actual_campaigns),
        "malicious_campaigns_surfaced": len(surfaced),
        "raw_alert_count": int(len(alerts)),
        "correlated_alert_group_count": total_groups,
        "duplicate_alert_reduction_count": int(len(alerts) - total_groups),
        "duplicate_alert_reduction": safe_ratio(
            len(alerts) - total_groups, len(alerts)
        ),
        "campaign_precision_definition": (
            "Predicted correlation groups containing at least one malicious event "
            "divided by all predicted correlation groups."
        ),
    }


def per_class_metrics(frame: pd.DataFrame) -> pd.DataFrame:
    rows = []
    all_categories = list(ATTACK_CATEGORIES)
    extras = sorted(
        set(frame.loc[frame["label"], "anomaly_type"].astype(str))
        - set(ATTACK_CATEGORIES)
        - {"normal", "insider_drift"}
    )
    for category in all_categories + extras:
        truth = frame["label"].to_numpy(bool) & frame["anomaly_type"].eq(
            category
        ).to_numpy()
        category_prediction = (
            frame["binary_alert_decision"].to_numpy(bool)
            & frame["final_predicted_category"].eq(category).to_numpy()
        )
        tp, fp, tn, fn = binary_counts(truth, category_prediction)
        precision = safe_ratio(tp, tp + fp)
        recall = safe_ratio(tp, tp + fn)
        detection_tp = int(np.sum(truth & frame["binary_alert_decision"].to_numpy(bool)))
        rows.append(
            {
                "category": category,
                "support": int(truth.sum()),
                "precision": precision,
                "recall": recall,
                "f1": safe_ratio(2 * precision * recall, precision + recall),
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "binary_detection_tp": detection_tp,
                "binary_detection_fn": int(truth.sum() - detection_tp),
                "binary_detection_recall": safe_ratio(detection_tp, truth.sum()),
            }
        )
    return pd.DataFrame(rows)


def grouped_metrics(frame: pd.DataFrame) -> pd.DataFrame:
    rows = []
    truth = frame["label"].to_numpy(bool)
    prediction = frame["binary_alert_decision"].to_numpy(bool)
    group_specs = [
        ("profile_stage", "new", frame["profile_maturity"].eq("new").to_numpy()),
        (
            "profile_stage",
            "probationary",
            frame["profile_maturity"].eq("probationary").to_numpy(),
        ),
        (
            "profile_stage",
            "established",
            frame["profile_maturity"].eq("established").to_numpy(),
        ),
        ("profile_source", "entity", frame["profile_source"].eq("entity").to_numpy()),
        ("profile_source", "peer", frame["profile_source"].eq("peer").to_numpy()),
        ("profile_source", "global", frame["profile_source"].eq("global").to_numpy()),
    ]
    for dimension, group, mask in group_specs:
        if not mask.any():
            rows.append(
                {
                    "dimension": dimension,
                    "group": group,
                    "support": 0,
                    "positive_support": 0,
                    "precision": None,
                    "recall": None,
                    "f1": None,
                    "fpr": None,
                    "tp": 0,
                    "fp": 0,
                    "tn": 0,
                    "fn": 0,
                }
            )
            continue
        record = binary_metric_record(truth[mask], prediction[mask])
        rows.append(
            {
                "dimension": dimension,
                "group": group,
                "support": record["support"],
                "positive_support": record["positive_support"],
                "precision": record["precision"],
                "recall": record["recall"],
                "f1": record["f1"],
                "fpr": record["fpr"],
                "tp": record["tp"],
                "fp": record["fp"],
                "tn": record["tn"],
                "fn": record["fn"],
            }
        )
    return pd.DataFrame(rows)


def unknown_metrics(frame: pd.DataFrame) -> dict[str, Any]:
    anomaly = frame["anomaly_type"].astype(str).str.lower()
    unknown_truth = (
        anomaly.str.contains("unknown")
        | anomaly.str.contains("held_out")
        | anomaly.str.contains("structural_variant")
    ).to_numpy()
    predicted = frame["unknown_routed"].to_numpy(bool)
    tp, fp, tn, fn = binary_counts(unknown_truth, predicted)
    precision = safe_ratio(tp, tp + fp)
    recall = safe_ratio(tp, tp + fn)
    normal = ~frame["label"].to_numpy(bool)
    known_attacks = frame["label"].to_numpy(bool) & ~unknown_truth
    return {
        "unknown_support": int(unknown_truth.sum()),
        "unknown_precision": precision,
        "unknown_recall": recall,
        "unknown_f1": safe_ratio(2 * precision * recall, precision + recall),
        "false_unknown_rate_on_normal_events": safe_ratio(
            int(np.sum(predicted & normal)), int(normal.sum())
        ),
        "known_attacks_routed_unknown": int(np.sum(predicted & known_attacks)),
        "known_attack_routed_unknown_rate": safe_ratio(
            int(np.sum(predicted & known_attacks)), int(known_attacks.sum())
        ),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "held_out_structural_variant": {
            "support": int(unknown_truth.sum()),
            "precision": precision,
            "recall": recall,
            "f1": safe_ratio(2 * precision * recall, precision + recall),
            "binary_detection_recall": safe_ratio(
                int(
                    np.sum(
                        unknown_truth
                        & frame["binary_alert_decision"].to_numpy(bool)
                    )
                ),
                int(unknown_truth.sum()),
            ),
            "categories": sorted(set(frame.loc[unknown_truth, "anomaly_type"].astype(str))),
        },
        "routing_definition": (
            "A binary alert whose frozen calibrated classifier predicts normal "
            "is routed as suspicious_unknown; no HLD-derived routing threshold is used."
        ),
    }


def command_metrics() -> None:
    if not HLD_PREDICTIONS.is_file():
        raise FileNotFoundError("HLD predictions must be saved before labels are joined.")
    scoring = json.loads(
        (FROZEN / "hld_scoring_report.json").read_text(encoding="utf-8")
    )
    if sha256(HLD_PREDICTIONS) != scoring["prediction_file"]["sha256"]:
        raise RuntimeError("HLD prediction hash changed before label join.")

    predictions = pd.read_parquet(HLD_PREDICTIONS)
    labels = pd.read_csv(HLD_LABELS)
    labels["label"] = labels["label"].astype(str).str.lower().isin(
        {"true", "1", "yes"}
    )
    frame = predictions.merge(labels, on="event_id", validate="one_to_one")
    if len(frame) != len(predictions) or len(frame) != len(labels):
        raise RuntimeError("Prediction/label row counts do not match one-to-one.")

    truth = frame["label"].to_numpy(bool)
    prediction = frame["binary_alert_decision"].to_numpy(bool)
    scores = frame["final_risk_score"].to_numpy(float)
    binary = binary_metric_record(truth, prediction, scores)
    budgets = budget_metrics(frame, truth)
    campaigns = campaign_metrics(frame)
    classes = per_class_metrics(frame)
    groups = grouped_metrics(frame)
    unknown = unknown_metrics(frame)

    major = classes[
        classes["category"].isin(ATTACK_CATEGORIES) & classes["support"].gt(0)
    ]
    any_zero = bool(major["binary_detection_recall"].eq(0).any())
    any_below_half = bool(major["binary_detection_recall"].lt(0.5).any())
    if binary["f1"] < 0.70 or binary["fpr"] > 0.02 or any_zero:
        classification = "severe degradation"
    elif binary["f1"] >= 0.80 and not any_below_half:
        classification = "strong generalization"
    else:
        classification = "moderate degradation"

    comparison_rows = []
    for metric in (
        "precision",
        "recall",
        "f1",
        "pr_auc",
        "roc_auc",
        "fpr",
        "campaign_recall",
        "top1_recall",
    ):
        if metric == "campaign_recall":
            hld_value = campaigns["campaign_recall"]
        elif metric == "top1_recall":
            hld_value = float(
                budgets.loc[
                    budgets["budget_fraction"].eq(0.01), "recall"
                ].iloc[0]
            )
        else:
            hld_value = binary[metric]
        comparison_rows.append(
            {
                "metric": metric,
                "VLD": FROZEN_REFERENCE["VLD"][metric],
                "CLD": FROZEN_REFERENCE["CLD"][metric],
                "HLD": hld_value,
                "HLD_vs_VLD": hld_value - FROZEN_REFERENCE["VLD"][metric],
            }
        )
    comparison = pd.DataFrame(comparison_rows)

    pd.DataFrame([binary]).to_csv(
        FROZEN / "hld_binary_metrics.csv", index=False
    )
    budgets.to_csv(FROZEN / "hld_alert_budget.csv", index=False)
    pd.DataFrame([campaigns]).to_csv(
        FROZEN / "hld_campaign_metrics.csv", index=False
    )
    classes.to_csv(FROZEN / "hld_per_class_metrics.csv", index=False)
    groups.to_csv(FROZEN / "hld_profile_stage_metrics.csv", index=False)
    pd.DataFrame([{
        key: value
        for key, value in unknown.items()
        if not isinstance(value, (dict, list))
    }]).to_csv(FROZEN / "hld_unknown_metrics.csv", index=False)
    pd.DataFrame(
        [
            {"actual": "normal", "predicted": "normal", "count": binary["tn"]},
            {"actual": "normal", "predicted": "malicious", "count": binary["fp"]},
            {"actual": "malicious", "predicted": "normal", "count": binary["fn"]},
            {"actual": "malicious", "predicted": "malicious", "count": binary["tp"]},
        ]
    ).to_csv(FROZEN / "hld_confusion_matrix.csv", index=False)
    comparison.to_csv(FROZEN / "hld_vld_cld_comparison.csv", index=False)

    result = {
        "candidate": 33,
        "evaluation_population": "HLD",
        "evaluation_type": "single untouched independent evaluation",
        "hld_based_tuning_performed": False,
        "binary_detection": binary,
        "analyst_budget": budgets.to_dict("records"),
        "campaign_metrics": campaigns,
        "attack_category_metrics": classes.to_dict("records"),
        "profile_stage_and_source_metrics": groups.to_dict("records"),
        "unknown_routing": unknown,
        "comparison": comparison.to_dict("records"),
        "generalization_classification": classification,
        "classification_rules": {
            "strong_generalization": (
                "HLD F1 >= 0.80 and no major class recall below 50%."
            ),
            "moderate_degradation": (
                "HLD F1 between 0.70 and 0.80 or one major class below 50%."
            ),
            "severe_degradation": (
                "HLD F1 below 0.70, FPR above 2%, or any major class at zero recall."
            ),
        },
    }
    write_json(FROZEN / "hld_metrics.json", result)
    print(json.dumps(result, indent=2))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "phase", choices=("integrity", "features", "score", "metrics")
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    commands = {
        "integrity": command_integrity,
        "features": command_features,
        "score": command_score,
        "metrics": command_metrics,
    }
    commands[args.phase]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
