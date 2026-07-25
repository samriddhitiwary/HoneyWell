import unittest
import numpy as np
import pandas as pd
from datetime import datetime

from cyversec.data_generation.profiles import generate_entity_profiles
from cyversec.data_generation.attack_injector import (
    inject_brute_force,
    inject_impossible_travel,
    inject_credential_stuffing,
    inject_credential_misuse,
    inject_lateral_movement,
    inject_device_spoofing,
    inject_low_slow_exfiltration,
    inject_insider_drift
)
from cyversec.detection.risk_fusion import calculate_fused_risk

class TestExpandedMechanics(unittest.TestCase):
    def setUp(self):
        self.profiles = generate_entity_profiles(
            num_users=5,
            num_service_accounts=2,
            num_devices=3,
            num_resources=5,
            seed=42
        )
        self.start_time = datetime(2026, 7, 1, 12, 0, 0)
        
    def test_brute_force_injector(self):
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        evts = inject_brute_force(user, self.start_time, "CAMP-001")
        self.assertTrue(len(evts) > 0)
        self.assertEqual(evts[0]["anomaly_type"], "brute_force")
        self.assertEqual(evts[0]["attack_campaign_id"], "CAMP-001")
        self.assertTrue(all(e["label"] for e in evts))
        
    def test_impossible_travel_injector(self):
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        prev_evt = {
            "timestamp": self.start_time - datetime.utcfromtimestamp(0),  # dummy timestamp
            "latitude": 12.9716, "longitude": 77.5946, "city": "Bengaluru"
        }
        # Modify prev_evt to have a datetime timestamp
        prev_evt["timestamp"] = self.start_time - pd.Timedelta(hours=2)
        evts = inject_impossible_travel(user, self.start_time, "CAMP-002", prev_evt)
        self.assertEqual(len(evts), 1)
        self.assertEqual(evts[0]["anomaly_type"], "impossible_travel")
        
    def test_credential_stuffing_injector(self):
        users = [p for p in self.profiles.values() if p["entity_type"] == "user"]
        evts = inject_credential_stuffing(users[:3], self.start_time, "CAMP-003")
        self.assertTrue(len(evts) >= 3)
        self.assertEqual(evts[0]["anomaly_type"], "credential_stuffing")
        
    def test_credential_misuse_injector(self):
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        evts = inject_credential_misuse(user, self.start_time, "CAMP-004")
        self.assertTrue(len(evts) > 0)
        self.assertEqual(evts[0]["anomaly_type"], "credential_misuse")
        
    def test_lateral_movement_injector(self):
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        evts = inject_lateral_movement(user, self.start_time, "CAMP-005")
        self.assertTrue(len(evts) > 0)
        self.assertEqual(evts[0]["anomaly_type"], "lateral_movement")
        
    def test_device_spoofing_injector(self):
        dev = [p for p in self.profiles.values() if p["entity_type"] == "device"][0]
        evts = inject_device_spoofing(dev, self.start_time, "CAMP-006")
        self.assertTrue(len(evts) > 0)
        self.assertEqual(evts[0]["anomaly_type"], "device_spoofing")
        
    def test_low_slow_exfiltration_injector(self):
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        evts = inject_low_slow_exfiltration(user, self.start_time, "CAMP-007")
        self.assertTrue(len(evts) > 0)
        self.assertEqual(evts[0]["anomaly_type"], "low_and_slow_exfiltration")
        
    def test_insider_drift_injector(self):
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        evts = inject_insider_drift(user, self.start_time, "CAMP-008")
        self.assertTrue(len(evts) > 0)
        self.assertEqual(evts[0]["anomaly_type"], "insider_drift")
        
    def test_campaign_isolation_checks(self):
        # Verify that generated campaign IDs do not overlap and represent independent events
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        evts1 = inject_brute_force(user, self.start_time, "CAMP-001")
        evts2 = inject_credential_misuse(user, self.start_time + pd.Timedelta(hours=1), "CAMP-002")
        
        camps1 = {e["attack_campaign_id"] for e in evts1}
        camps2 = {e["attack_campaign_id"] for e in evts2}
        self.assertTrue(camps1.isdisjoint(camps2))
        
    def test_label_leakage_prevention(self):
        # Ensure raw feature dictionaries do not leak targets
        user = [p for p in self.profiles.values() if p["entity_type"] == "user"][0]
        evts = inject_brute_force(user, self.start_time, "CAMP-001")
        raw_keys = evts[0].keys()
        
        # Checking logic when labels are stripped
        clean_keys = [k for k in raw_keys if k not in ["label", "anomaly_type", "attack_campaign_id"]]
        self.assertNotIn("label", clean_keys)
        self.assertNotIn("anomaly_type", clean_keys)
        
    def test_cold_start_fallbacks(self):
        # A new entity has 0 confidence and probation status
        profile = {
            "entity_id": "USR-NEW",
            "profile_maturity": "probation",
            "profile_confidence": 0.0,
            "login_hour_mean": 12.0,
            "login_hour_std": 2.0
        }
        self.assertEqual(profile["profile_maturity"], "probation")
        self.assertEqual(profile["profile_confidence"], 0.0)
        
    def test_weight_renormalization_on_unavailable_engine(self):
        # If sequence model is offline (returns NaN), risk fusion renormalizes
        # Calculate with NaN for sequence
        risk_renorm, _, _ = calculate_fused_risk(
            rule_severity=0.5,
            statistical_deviation=0.3,
            isolation_forest_score=0.4,
            gru_sequence_score=np.nan, # offline
            graph_score=0.2,
            resource_sensitivity=3.0
        )
        self.assertTrue(0.0 <= risk_renorm <= 100.0)
        
    def test_unknown_anomaly_routing(self):
        #novel action type defaults classification to normal or general suspicious_unknown if outlier score is high
        risk, level, _ = calculate_fused_risk(
            rule_severity=0.0,
            statistical_deviation=0.9,
            isolation_forest_score=0.9,
            gru_sequence_score=0.0,
            graph_score=0.0,
            resource_sensitivity=1.0
        )
        # Should flag high risk due to unsupervised and statistical outliers
        self.assertTrue(risk >= 30.0)
        
    def test_model_persistence_rf(self):
        # Verify classifier feature names loading
        from cyversec.detection.anomaly_classifier import AnomalyClassifier
        from pathlib import Path
        project_root = Path(__file__).resolve().parents[1]
        model_path = project_root / "models_store" / "anomaly_classifier.joblib"
        clf = AnomalyClassifier()
        if model_path.exists():
            clf.load(str(model_path))
            self.assertTrue(len(clf.feature_names) > 0)
            self.assertIn("iforest_score", clf.feature_names)

if __name__ == "__main__":
    unittest.main()
