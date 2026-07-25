import unittest
import numpy as np
import pandas as pd
import tempfile
import os

from cyversec.detection.isolation_forest import IsolationForestDetector
from cyversec.detection.sequence_model import GRUDetector
from cyversec.detection.anomaly_classifier import AnomalyClassifier

class TestModelInterfaces(unittest.TestCase):
    def test_isolation_forest_workflow(self):
        # Create small synthetic dataframe
        np.random.seed(42)
        X = np.random.randn(50, 4)
        df = pd.DataFrame(X, columns=["f1", "f2", "f3", "f4"])
        
        detector = IsolationForestDetector(n_estimators=10, random_state=42)
        detector.fit(df, ["f1", "f2", "f3", "f4"])
        
        scores = detector.predict_score(df)
        self.assertEqual(len(scores), 50)
        
        # Test serialization
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "if.joblib")
            detector.save(path)
            
            new_detector = IsolationForestDetector()
            new_detector.load(path)
            new_scores = new_detector.predict_score(df)
            np.testing.assert_array_almost_equal(scores, new_scores)
            
    def test_classifier_workflow(self):
        np.random.seed(42)
        X_train = np.random.randn(40, 5)
        df_train = pd.DataFrame(X_train, columns=["f1", "f2", "f3", "f4", "f5"])
        y_train = np.random.choice(["normal", "brute_force"], size=40)
        
        X_val = np.random.randn(10, 5)
        df_val = pd.DataFrame(X_val, columns=["f1", "f2", "f3", "f4", "f5"])
        y_val = np.random.choice(["normal", "brute_force"], size=10)
        
        clf = AnomalyClassifier(n_estimators=5, random_state=42)
        clf.fit(df_train, y_train, df_val, y_val, ["f1", "f2", "f3", "f4", "f5"])
        
        cat, conf, alts = clf.predict(df_val.head(1))
        self.assertIn(cat, ["normal", "brute_force"])
        self.assertTrue(0.0 <= conf <= 1.0)

if __name__ == "__main__":
    unittest.main()
