import json
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, Any, Tuple

from cyversec.settings import settings
from cyversec.preprocessing.cleaner import clean_events
from cyversec.preprocessing.temporal_features import extract_temporal_features
from cyversec.preprocessing.geo_features import extract_geo_features
from cyversec.preprocessing.auth_features import extract_auth_features
from cyversec.preprocessing.behavior_features import extract_causal_behavior_features
from cyversec.preprocessing.rolling_features import extract_rolling_features
from cyversec.preprocessing.graph_features import extract_graph_features
from cyversec.preprocessing.advanced_features import extract_advanced_features
from cyversec.profiling.observed_profiles import (
    compile_observed_global_profiles,
    compile_observed_peer_profiles,
    learn_observed_profiles,
    resolve_profiles_for_events,
)

def run_feature_pipeline(
    raw_df: pd.DataFrame,
    entity_profiles: Dict[str, Any] = None,
    peer_profiles: Dict[str, Any] = None,
    global_profiles: Dict[str, Any] = None,
    update_event_ids=None,
    verbose: bool = True,
) -> pd.DataFrame:
    """Executes the feature engineering steps sequentially on the dataframe."""
    thresholds = settings.load_thresholds_dict()
    
    log = print if verbose else (lambda *_args, **_kwargs: None)
    log("Running pipeline: cleaning raw events...")
    df = clean_events(raw_df)
    
    log("Running pipeline: temporal features...")
    df = extract_temporal_features(df, thresholds)
    
    log("Running pipeline: geographic features...")
    df = extract_geo_features(df, thresholds)
    
    log("Running pipeline: authentication features...")
    df = extract_auth_features(df, thresholds)
    
    log("Running pipeline: causal observed-profile features...")
    df = extract_causal_behavior_features(
        df,
        entity_profiles=entity_profiles,
        peer_profiles=peer_profiles,
        global_profiles=global_profiles,
        update_event_ids=update_event_ids,
    )
    
    log("Running pipeline: rolling features...")
    df = extract_rolling_features(df, thresholds)
    
    log("Running pipeline: graph features...")
    graph_profiles, _ = resolve_profiles_for_events(
        df,
        entity_profiles or {},
        peer_profiles or {},
        global_profiles or {},
    )
    graph_updates = (
        update_event_ids
        if update_event_ids is not None
        else set(df["event_id"].astype(str))
    )
    df = extract_graph_features(df, graph_profiles, update_event_ids=graph_updates)
    log("Running pipeline: advanced causal features...")
    df = extract_advanced_features(df)
    
    # Final check: Fill remaining NaNs or Infinities in numeric columns
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    for col in numeric_cols:
        df[col] = df[col].replace([np.inf, -np.inf], 0.0)
        df[col] = df[col].fillna(0.0)
        
    return df

def generate_processed_dataset() -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Loads raw events, runs the pipeline, and saves the parquet features and ground truth labels."""
    project_root = Path(__file__).resolve().parents[3]
    raw_file = project_root / "data" / "raw" / "raw_events.csv"
    gt_file = project_root / "data" / "ground_truth" / "event_labels.csv"
    
    if not raw_file.exists() or not gt_file.exists():
        raise FileNotFoundError("Raw events or labels not found. Run data generation first.")
        
    df_raw = pd.read_csv(raw_file)
    labels_df = pd.read_csv(gt_file)
    label_lookup = labels_df.set_index("event_id")
    trusted_train_ids = set(
        label_lookup[
            (~label_lookup["label"].astype(bool))
            & (label_lookup["anomaly_type"] == "normal")
        ].index
    ) & set(df_raw.loc[df_raw["split"] == "train", "event_id"])

    # Training rows update their baselines strictly after each trusted event.
    train_raw = df_raw[df_raw["split"] == "train"].copy()
    train_features = run_feature_pipeline(
        train_raw, update_event_ids=trusted_train_ids
    )

    # Freeze end-of-training baselines for every later split and independent population.
    observed_profiles = learn_observed_profiles(train_raw, trusted_train_ids)
    peer_profiles = compile_observed_peer_profiles(observed_profiles)
    global_profiles = compile_observed_global_profiles(train_raw, trusted_train_ids)
    later_raw = df_raw[df_raw["split"] != "train"].copy()
    later_features = run_feature_pipeline(
        later_raw,
        entity_profiles=observed_profiles,
        peer_profiles=peer_profiles,
        global_profiles=global_profiles,
    )
    features_df = (
        pd.concat([train_features, later_features], ignore_index=True)
        .sort_values(["timestamp", "event_id"], kind="stable")
        .reset_index(drop=True)
    )
    labels_df = (
        features_df[["event_id"]]
        .merge(labels_df, on="event_id", how="left", validate="one_to_one")
    )
    
    # Save the processed features
    processed_dir = project_root / "data" / "processed"
    processed_dir.mkdir(parents=True, exist_ok=True)
    with open(processed_dir / "observed_entity_profiles.json", "w", encoding="utf-8") as handle:
        json.dump(observed_profiles, handle, indent=2)
    with open(processed_dir / "observed_peer_profiles.json", "w", encoding="utf-8") as handle:
        json.dump(peer_profiles, handle, indent=2)
    with open(processed_dir / "observed_global_profiles.json", "w", encoding="utf-8") as handle:
        json.dump(global_profiles, handle, indent=2)
    
    features_df.to_parquet(processed_dir / "events_features.parquet", index=False)
    print(f"Features pipeline complete! Parquet file saved to {processed_dir}/events_features.parquet")
    
    return features_df, labels_df

if __name__ == "__main__":
    generate_processed_dataset()
