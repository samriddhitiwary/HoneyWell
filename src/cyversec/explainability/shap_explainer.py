import numpy as np
import pandas as pd
from typing import Dict, Any, List

class SHAPExplainer:
    def __init__(self, classifier_model: Any = None):
        self.classifier = classifier_model
        self.explainer = None
        
        # Pre-initialize tree explainer if classifier is available
        if classifier_model and hasattr(classifier_model, "calibrated_model") and classifier_model.calibrated_model:
            try:
                import shap
                # Calibration wraps a frozen estimator; explain the persisted base RF.
                base_rf = getattr(classifier_model, "base_model", None)
                if base_rf is None:
                    base_rf = classifier_model.calibrated_model
                self.explainer = shap.TreeExplainer(base_rf)
            except Exception as e:
                print(f"Failed to initialize SHAP TreeExplainer: {e}")
                
    def explain_instance(
        self,
        df_event: pd.DataFrame,
        feature_cols: List[str],
        predicted_class_idx: int = 0
    ) -> Dict[str, float]:
        """
        Calculates local SHAP values for a single event row.
        Returns:
            contributions: Dict of feature name -> raw SHAP value
        """
        if not self.explainer:
            # Fallback to general feature importance values
            return self._get_fallback_importance(feature_cols)
            
        try:
            X = df_event[feature_cols].values
            shap_values = self.explainer.shap_values(X)
            
            # shap_values format can vary depending on SHAP versions.
            # In multi-class, it is usually a list of arrays (one per class), or a 3D array [samples, features, classes].
            if isinstance(shap_values, list):
                # Class list format
                class_vals = shap_values[predicted_class_idx][0]
            elif len(shap_values.shape) == 3:
                # 3D array format [samples, features, classes]
                class_vals = shap_values[0, :, predicted_class_idx]
            else:
                # 2D array format [samples, features] (binary case)
                class_vals = shap_values[0]
                
            contributions = {}
            for i, feat in enumerate(feature_cols):
                contributions[feat] = float(class_vals[i])
                
            return contributions
        except Exception as e:
            print(f"SHAP explanation failed: {e}. Falling back to default importances.")
            return self._get_fallback_importance(feature_cols)
            
    def _get_fallback_importance(self, feature_cols: List[str]) -> Dict[str, float]:
        """Provides fallback feature importance using Random Forest's global feature importances."""
        contributions = {}
        if self.classifier and hasattr(self.classifier, "calibrated_model") and self.classifier.calibrated_model:
            try:
                base_rf = getattr(self.classifier, "base_model", None)
                if base_rf is None:
                    base_rf = self.classifier.calibrated_model
                importances = base_rf.feature_importances_
                for i, feat in enumerate(feature_cols):
                    contributions[feat] = float(importances[i])
            except Exception:
                for feat in feature_cols:
                    contributions[feat] = 0.0
        else:
            for feat in feature_cols:
                contributions[feat] = 0.0
        return contributions
