import pandas as pd
from typing import Dict, Any, List
from cyversec.explainability.shap_explainer import SHAPExplainer

def get_alert_explanation(
    df_event: pd.DataFrame,
    feature_cols: List[str],
    classifier_model: Any,
    predicted_class: str,
    classes_list: List[str]
) -> Dict[str, float]:
    """
    Extracts local feature contribution values for the specific alert.
    If the predicted class is not in classes_list, defaults to index 0.
    """
    # 1. Resolve class index
    class_idx = 0
    if predicted_class in classes_list:
        class_idx = classes_list.index(predicted_class)
        
    # 2. Extract SHAP values
    explainer = SHAPExplainer(classifier_model)
    local_contributions = explainer.explain_instance(
        df_event=df_event,
        feature_cols=feature_cols,
        predicted_class_idx=class_idx
    )
    
    # 3. Sort by absolute influence value
    sorted_contributions = sorted(
        local_contributions.items(),
        key=lambda x: abs(x[1]),
        reverse=True
    )
    
    return {k: v for k, v in sorted_contributions[:5]} # Top 5 key features
