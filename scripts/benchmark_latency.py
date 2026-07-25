"""Warm, varied service/API/explanation latency benchmark."""

import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from cyversec.api.dependencies import get_db
from cyversec.api.main import app
from cyversec.detection.anomaly_classifier import AnomalyClassifier
from cyversec.detection.rules import evaluate_rules
from cyversec.explainability.alert_explanation import get_alert_explanation
from cyversec.services.event_service import EventService
from cyversec.settings import settings
from cyversec.storage.models import Base


ROOT = Path(__file__).resolve().parents[1]


def _event_dict(row, prefix):
    excluded = {"split", "label", "anomaly_type", "attack_campaign_id"}
    event = {}
    for key, value in row.items():
        if key in excluded:
            continue
        if pd.isna(value):
            event[key] = None
        elif isinstance(value, pd.Timestamp):
            event[key] = value.isoformat()
        elif isinstance(value, np.generic):
            event[key] = value.item()
        else:
            event[key] = value
    event["event_id"] = f"{prefix}-{row['event_id']}"
    return event


def _summary(stage, durations):
    values = np.asarray(durations, dtype=float)
    return {
        "stage": stage,
        "samples": len(values),
        "median_ms": float(np.median(values)),
        "p95_ms": float(np.percentile(values, 95)),
        "average_ms": float(np.mean(values)),
        "throughput_events_per_second": float(1000.0 / np.mean(values)),
    }


def run_benchmark():
    raw = pd.read_csv(ROOT / "data/raw/holdout_events.csv")
    labels = pd.read_csv(ROOT / "data/ground_truth/holdout_labels.csv")
    events = (
        raw.merge(labels, on="event_id")
        .sort_values("timestamp")
        .groupby("anomaly_type", group_keys=False)
        .apply(lambda group: group.sample(min(len(group), 80), random_state=42), include_groups=False)
        .sort_values("timestamp")
    )
    if len(events) < 520:
        extra = raw.merge(labels, on="event_id").sample(
            520 - len(events), random_state=91
        )
        events = pd.concat([events, extra], ignore_index=True).sort_values("timestamp")
    events = events.head(520)

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    with open(ROOT / "data/processed/observed_peer_profiles.json", encoding="utf-8") as handle:
        peers = json.load(handle)
    service = EventService(db, peers)

    # Warm model, SQL, feature, and SHAP paths.
    for index, (_, row) in enumerate(events.head(20).iterrows()):
        service.process_and_score_event(_event_dict(row, f"WARM-{index:03d}"))

    records = []
    service_durations = []
    for index, (_, row) in enumerate(events.iloc[20:520].iterrows()):
        event = _event_dict(row, f"FAST-{index:04d}")
        started = time.perf_counter_ns()
        response = service.process_and_score_event(event)
        elapsed = (time.perf_counter_ns() - started) / 1_000_000.0
        service_durations.append(elapsed)
        records.append(
            {
                "stage": "fast_service_scoring",
                "event_id": event["event_id"],
                "duration_ms": elapsed,
                "alert_generated": response.anomaly_detected,
            }
        )

    # Measure local explanation independently on varied high-risk model inputs.
    features = pd.read_parquet(ROOT / "data/processed/holdout_features.parquet")
    predictions = pd.read_parquet(
        ROOT / "reports/predictions/holdout_full_hybrid.parquet"
    )
    explanation_frame = features.merge(
        predictions[
            ["event_id", "iforest_score", "gru_score", "graph_score", "risk_score"]
        ],
        on="event_id",
    ).nlargest(50, "risk_score")
    classifier = AnomalyClassifier()
    classifier.load(str(ROOT / "models_store/anomaly_classifier.joblib"))
    thresholds = settings.load_thresholds_dict()
    explanation_durations = []
    for _, row in explanation_frame.iterrows():
        model_row = row.to_frame().T.copy()
        model_row["rules_triggered"] = float(
            len(evaluate_rules(row.to_dict(), thresholds)[0])
        )
        category = classifier.calibrated_model.predict(
            model_row[classifier.feature_names].to_numpy()
        )[0]
        started = time.perf_counter_ns()
        influences = get_alert_explanation(
            model_row,
            classifier.feature_names,
            classifier,
            category,
            classifier.classes,
        )
        elapsed = (time.perf_counter_ns() - started) / 1_000_000.0
        explanation_durations.append(elapsed)
        records.append(
            {
                "stage": "alert_explanation",
                "event_id": row["event_id"],
                "duration_ms": elapsed,
                "alert_generated": bool(influences),
            }
        )

    # Actual FastAPI serialization, dependency injection, scoring, and persistence.
    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    api_durations = []
    with TestClient(app) as client:
        for index, (_, row) in enumerate(events.iloc[:10].iterrows()):
            client.post(
                "/api/v1/events/score",
                json=_event_dict(row, f"API-WARM-{index:03d}"),
            )
        for index, (_, row) in enumerate(events.iloc[10:110].iterrows()):
            event = _event_dict(row, f"API-{index:04d}")
            started = time.perf_counter_ns()
            result = client.post("/api/v1/events/score", json=event)
            elapsed = (time.perf_counter_ns() - started) / 1_000_000.0
            if result.status_code != 200:
                raise RuntimeError(result.text)
            api_durations.append(elapsed)
            records.append(
                {
                    "stage": "end_to_end_api",
                    "event_id": event["event_id"],
                    "duration_ms": elapsed,
                    "alert_generated": result.json()["anomaly_detected"],
                }
            )
    app.dependency_overrides.clear()

    summary = pd.DataFrame(
        [
            _summary("fast_service_scoring", service_durations),
            _summary("alert_explanation", explanation_durations),
            _summary("end_to_end_api", api_durations),
        ]
    )
    summary.to_csv(ROOT / "reports/tables/latency_metrics.csv", index=False)
    pd.DataFrame(records).to_csv(
        ROOT / "reports/tables/latency_raw_timings.csv", index=False
    )
    print(summary.to_string(index=False))


if __name__ == "__main__":
    run_benchmark()
