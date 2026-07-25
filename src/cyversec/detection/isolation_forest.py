import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from typing import List

class IsolationForestDetector:
    def __init__(self, n_estimators: int = 100, contamination: float = 0.02, random_state: int = 42):
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            n_jobs=-1
        )
        self.feature_names: List[str] = []
        
    def fit(self, df_features: pd.DataFrame, feature_cols: List[str]):
        """Fits the Isolation Forest on normal baseline events."""
        self.feature_names = feature_cols
        X = df_features[self.feature_names].values
        self.model.fit(X)
        
    def predict_score(self, df_event: pd.DataFrame) -> float:
        """Scores a single or multiple event rows. Returns anomaly score [0.0 - 1.0]."""
        X = df_event[self.feature_names].values
        # decision_function returns positive for inliers, negative for outliers (usually in [-0.5, 0.5]).
        # We scale it: decision_score of +0.2 (very normal) maps to 0.0, 
        # 0.0 (threshold) maps to 0.5, and -0.2 (highly anomalous) maps to 1.0.
        decision_scores = self.model.decision_function(X)
        anomaly_scores = 0.5 - (decision_scores * 2.5)
        anomaly_scores = np.clip(anomaly_scores, 0.0, 1.0)
        
        return float(anomaly_scores[0]) if len(anomaly_scores) == 1 else anomaly_scores.tolist()

    def save(self, path: str):
        """Persists the model to disk."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump({"model": self.model, "feature_names": self.feature_names}, path)
        
    def load(self, path: str):
        """Loads model from disk."""
        data = joblib.load(path)
        self.model = data["model"]
        self.feature_names = data["feature_names"]
