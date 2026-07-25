import os
import json
import numpy as np
import pandas as pd
from pathlib import Path

from cyversec.settings import settings
from cyversec.preprocessing.pipeline import run_feature_pipeline
from cyversec.preprocessing.sequence_builder import build_entity_sequences, SEQUENCE_FEATURE_DIM
from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.sequence_model import GRUDetector
from cyversec.detection.graph_detector import GraphAnomalyDetector
from cyversec.detection.anomaly_classifier import AnomalyClassifier

def train_models():
    project_root = Path(__file__).resolve().parents[1]
    processed_parquet = project_root / "data" / "processed" / "events_features.parquet"
    labels_csv = project_root / "data" / "ground_truth" / "event_labels.csv"
    profiles_json = project_root / "data" / "raw" / "entity_profiles.json"
    
    if not processed_parquet.exists() or not labels_csv.exists():
        print("Processed features parquet or labels CSV not found. Run generate_data.py and pipeline.py first.")
        # Attempt to run pipeline to create features if raw files are generated but parquet is missing
        raw_csv = project_root / "data" / "raw" / "raw_events.csv"
        if raw_csv.exists() and profiles_json.exists():
            print("Parquet missing but raw events exist. Running feature pipeline...")
            from cyversec.preprocessing.pipeline import generate_processed_dataset
            generate_processed_dataset()
        else:
            raise FileNotFoundError("Raw events not found. Generate data first.")
            
    # Load dataset
    df = pd.read_parquet(processed_parquet)
    labels = pd.read_csv(labels_csv)
    
    # Verify rows match
    assert len(df) == len(labels), "Features and labels rows count mismatch!"
    
    # Merge splits info and labels temporarily to filter
    df["label"] = labels["label"]
    df["anomaly_type"] = labels["anomaly_type"]
    
    # Feature columns to train on (exclude metadata / leakage columns)
    exclude_cols = [
        "event_id", "session_id", "entity_id", "entity_type", "role", "department_or_group",
        "timestamp", "source_ip", "country", "city", "resource_accessed", "resource_type",
        "action", "auth_method", "auth_status", "failure_reason", "command_sequence",
        "device_id", "device_fingerprint", "os_or_firmware", "mac_hash", "protocol",
        "previous_event_timestamp", "split", "label", "anomaly_type",
        "profile_source", "profile_maturity"
    ]
    feature_cols = [col for col in df.columns if col not in exclude_cols]
    
    # Split chronologically
    train_df = df[df["split"] == "train"].copy()
    val_df = df[df["split"] == "val"].copy()
    test_df = df[df["split"] == "test"].copy()
    
    # 1. Train Isolation Forest (unsupervised)
    # We train exclusively on normal-labeled events in the training split
    normal_train = train_df[train_df["anomaly_type"] == "normal"].copy()
    print(f"Training Isolation Forest on {len(normal_train)} normal events...")
    
    iforest = IsolationForestDetector(
        n_estimators=settings.load_config_dict().get("models", {}).get("isolation_forest", {}).get("n_estimators", 100),
        contamination=0.02,
        random_state=42
    )
    iforest.fit(normal_train, feature_cols)
    iforest.save(str(project_root / "models_store" / "isolation_forest.joblib"))
    print("Saved Isolation Forest model.")
    
    # Generate Isolation Forest scores for all splits
    df["iforest_score"] = iforest.predict_score(df)
    
    # 2. Train GRU Sequence Model
    print("Building sequences for GRU model training...")
    X_train, y_train, _ = build_entity_sequences(df[df["split"] == "train"], seq_length=10)
    X_val, y_val, _ = build_entity_sequences(df[df["split"] == "val"], seq_length=10)
    
    print(f"Training GRU Sequence model on shape: {X_train.shape}...")
    gru = GRUDetector(
        input_dim=SEQUENCE_FEATURE_DIM,
        hidden_dim=settings.load_config_dict().get("models", {}).get("gru", {}).get("hidden_dim", 16),
        num_layers=1,
        device="cpu"
    )
    gru.fit(X_train, y_train, X_val, y_val, epochs=settings.load_config_dict().get("models", {}).get("gru", {}).get("epochs", 3))
    gru.save(str(project_root / "models_store" / "gru_sequence.pth"))
    print("Saved GRU Sequence model.")
    
    # Generate GRU scores for all events
    # We score each event chronologically per entity
    X_all, _, event_ids_all = build_entity_sequences(df, seq_length=10)
    gru_scores = gru.predict_proba(X_all)
    
    # Map back using event_id
    gru_scores_map = dict(zip(event_ids_all, gru_scores))
    df["gru_score"] = df["event_id"].map(gru_scores_map).fillna(0.0)
    
    # 3. Graph Scorer predictions
    print("Generating Graph detector heuristic scores...")
    graph_detector = GraphAnomalyDetector()
    graph_scores = []
    for _, row in df.iterrows():
        graph_scores.append(graph_detector.score_event(row.to_dict()))
    df["graph_score"] = graph_scores
    
    # 4. Count of Rules triggered
    from cyversec.detection.rules import evaluate_rules
    rules_triggered_count = []
    thresholds = settings.load_thresholds_dict()
    for _, row in df.iterrows():
        triggered, _, _ = evaluate_rules(row.to_dict(), thresholds)
        rules_triggered_count.append(float(len(triggered)))
    df["rules_triggered"] = rules_triggered_count

    # 5. Train Multiclass Anomaly Classifier
    # Augmented features list for classifier
    augmented_features = feature_cols + ["iforest_score", "gru_score", "graph_score", "rules_triggered"]
    
    train_aug = df[df["split"] == "train"].copy()
    # Use a separate VLD population for calibration so thresholds/probabilities
    # are not optimized only on identities seen during base-model training.
    validation_features = pd.read_parquet(
        project_root / "data" / "processed" / "validation_features.parquet"
    )
    validation_labels = pd.read_csv(
        project_root / "data" / "ground_truth" / "validation_labels.csv"
    )
    val_aug = validation_features.merge(
        validation_labels, on="event_id", how="left", validate="one_to_one"
    )
    val_aug["iforest_score"] = iforest.predict_score(val_aug)
    X_calibration, _, calibration_ids = build_entity_sequences(val_aug, seq_length=10)
    calibration_score_map = dict(zip(calibration_ids, gru.predict_proba(X_calibration)))
    val_aug["gru_score"] = val_aug["event_id"].map(calibration_score_map).fillna(0.0)
    val_aug["graph_score"] = [
        graph_detector.score_event(row) for row in val_aug.to_dict("records")
    ]
    val_aug["rules_triggered"] = [
        float(len(evaluate_rules(row, thresholds)[0]))
        for row in val_aug.to_dict("records")
    ]
    
    print(f"Training Multiclass Classifier on {len(train_aug)} events...")
    classifier = AnomalyClassifier(n_estimators=100, random_state=42)
    # Insider drift remains binary-negative ambiguity, not a confirmed attack class.
    y_train_classifier = train_aug["anomaly_type"].replace({"insider_drift": "normal"})
    y_val_classifier = val_aug["anomaly_type"].replace({"insider_drift": "normal"})
    classifier.fit(
        df_train=train_aug,
        y_train=y_train_classifier,
        df_val=val_aug,
        y_val=y_val_classifier,
        feature_cols=augmented_features
    )
    classifier.save(str(project_root / "models_store" / "anomaly_classifier.joblib"))
    pd.DataFrame(gru.training_history).to_csv(
        project_root / "models_store" / "gru_training_history.csv", index=False
    )
    print("Saved Multiclass Classifier. Model training pipeline complete!")

if __name__ == "__main__":
    train_models()
