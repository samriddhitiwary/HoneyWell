import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator
from typing import List, Dict, Any, Tuple

class AnomalyClassifier:
    def __init__(self, n_estimators: int = 100, random_state: int = 42):
        self.base_model = RandomForestClassifier(
            n_estimators=n_estimators,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1
        )
        self.calibrated_model = None
        self.feature_names: List[str] = []
        self.classes: List[str] = []
        
    def fit(
        self,
        df_train: pd.DataFrame,
        y_train: pd.Series,
        df_val: pd.DataFrame,
        y_val: pd.Series,
        feature_cols: List[str]
    ):
        """Fits and calibrates the Random Forest classifier using validation splits."""
        self.feature_names = feature_cols
        
        X_train = df_train[self.feature_names].values
        
        self.base_model.fit(X_train, y_train)
        X_val = df_val[self.feature_names].values
        self.calibrated_model = CalibratedClassifierCV(
            FrozenEstimator(self.base_model), method="sigmoid"
        )
        self.calibrated_model.fit(X_val, y_val)
        self.classes = self.calibrated_model.classes_.tolist()
        
    def predict(self, df_event: pd.DataFrame) -> Tuple[str, float, List[Dict[str, Any]]]:
        """
        Predicts the attack category and calibrated probabilities.
        Returns:
            category: str (highest probability class)
            confidence: float (highest probability value)
            alternatives: List of dicts (category, confidence)
        """
        X = df_event[self.feature_names].values
        
        # Compute probabilities
        probs = self.calibrated_model.predict_proba(X)[0]
        
        # Map probabilities to classes
        class_probs = {self.classes[i]: float(probs[i]) for i in range(len(self.classes))}
        
        # Sort in descending order
        sorted_probs = sorted(class_probs.items(), key=lambda x: x[1], reverse=True)
        
        best_class, best_prob = sorted_probs[0]
        
        # Low confidence fallback (unknown anomaly support)
        # If the highest probability class is normal but Isolation Forest is high, we handle this in risk fusion/inference.
        # If the classifier is uncertain about the attack class (e.g. max probability is below 0.35), label as suspicious_unknown.
        category = best_class
        confidence = best_prob
        
        if category != "normal" and confidence < 0.35:
            category = "suspicious_unknown"
            
        alternatives = [{"category": c, "confidence": p} for c, p in sorted_probs[1:]]
        
        return category, confidence, alternatives

    def save(self, path: str):
        """Persists model files to disk."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump({
            "base_model": self.base_model,
            "calibrated_model": self.calibrated_model,
            "feature_names": self.feature_names,
            "classes": self.classes,
            "calibration_method": "sigmoid",
            "calibration_source": "validation_split",
        }, path)
        
    def load(self, path: str):
        """Loads model file from disk."""
        data = joblib.load(path)
        self.base_model = data.get("base_model", self.base_model)
        self.calibrated_model = data["calibrated_model"]
        self.feature_names = data["feature_names"]
        self.classes = data["classes"]
