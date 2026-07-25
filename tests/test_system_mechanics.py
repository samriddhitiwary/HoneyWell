import unittest
import numpy as np
import pandas as pd
from cyversec.detection.risk_fusion import calculate_fused_risk
from cyversec.preprocessing.sequence_builder import build_entity_sequences

class TestSystemMechanics(unittest.TestCase):
    def test_risk_bounds_and_modifiers(self):
        # 1. Test basic risk calculation without modifiers
        risk, level, contrib = calculate_fused_risk(
            rule_severity=0.5,
            statistical_deviation=0.3,
            isolation_forest_score=0.4,
            gru_sequence_score=0.2,
            graph_score=0.1,
            resource_sensitivity=3.0
        )
        self.assertTrue(0.0 <= risk <= 100.0)
        self.assertIn(level, ["Low", "Medium", "High", "Critical"])
        
        # 2. Test modifiers: VPN connection, commercial proxy, etc.
        # Recognized corporate VPN should NOT raise score, but commercial proxies might
        modifiers_corporate = {"corporate_vpn": True}
        risk_corp, _, _ = calculate_fused_risk(
            rule_severity=0.0, statistical_deviation=0.0, isolation_forest_score=0.0,
            gru_sequence_score=0.0, graph_score=0.0, resource_sensitivity=1.0,
            context_modifiers=modifiers_corporate
        )
        self.assertEqual(risk_corp, 0.0)

        # High confidence classification adds points
        modifiers_attack = {"high_confidence_attack": True}
        risk_attack, _, _ = calculate_fused_risk(
            rule_severity=0.0, statistical_deviation=0.0, isolation_forest_score=0.0,
            gru_sequence_score=0.0, graph_score=0.0, resource_sensitivity=1.0,
            context_modifiers=modifiers_attack
        )
        self.assertEqual(risk_attack, 10.0)
        
        # Commercial proxy adds +5 points
        modifiers_proxy = {"commercial_proxy": True}
        risk_proxy, _, _ = calculate_fused_risk(
            rule_severity=0.0, statistical_deviation=0.0, isolation_forest_score=0.0,
            gru_sequence_score=0.0, graph_score=0.0, resource_sensitivity=1.0,
            context_modifiers=modifiers_proxy
        )
        self.assertEqual(risk_proxy, 5.0)

    def test_quarantine_feedback_safety(self):
        from cyversec.drift.quarantine import process_quarantine_checks
        
        # Set up a mock profile
        profile = {
            "entity_id": "USR-001",
            "entity_type": "user",
            "trusted_devices": [],
            "quarantine": {
                "devices": {
                    "DEV-001": {
                        "device_id": "DEV-001",
                        "fingerprint": "FP1",
                        "os": "Windows 11",
                        "mac_hash": "MAC1",
                        "count": 1,
                        "first_seen": "2026-07-01T10:00:00",
                        "last_seen": "2026-07-01T10:00:00"
                    }
                },
                "resources": {},
                "locations": {}
            }
        }
        
        row = {
            "new_device_flag": 1.0,
            "device_id": "DEV-001",
            "device_fingerprint": "FP1",
            "os_or_firmware": "Windows 11",
            "mac_hash": "MAC1"
        }
        
        thresholds = {"detection": {"profile_update_threshold": 35}}
        
        # 1. High risk event (risk = 75 >= 35) should NOT increment count or promote anything (baseline poisoning check)
        prof_high = process_quarantine_checks(profile, row, risk_score=75.0, anomaly_detected=True, rule_max_severity=0.8, thresholds=thresholds)
        self.assertEqual(prof_high["quarantine"]["devices"]["DEV-001"]["count"], 1)
        self.assertEqual(len(prof_high["trusted_devices"]), 0)
        
        # 2. Safe event (risk = 20 < 35) but count is low (count=1 -> 2) should increment but NOT promote
        prof_safe_low = process_quarantine_checks(profile, row, risk_score=20.0, anomaly_detected=False, rule_max_severity=0.0, thresholds=thresholds)
        self.assertEqual(prof_safe_low["quarantine"]["devices"]["DEV-001"]["count"], 2)
        self.assertEqual(len(prof_safe_low["trusted_devices"]), 0)
        
        # 3. Safe event when count reaches promotion threshold (count=9 -> 10) and time delta > 2 days
        profile_high_count = {
            "entity_id": "USR-001",
            "entity_type": "user",
            "trusted_devices": [],
            "quarantine": {
                "devices": {
                    "DEV-001": {
                        "device_id": "DEV-001",
                        "fingerprint": "FP1",
                        "os": "Windows 11",
                        "mac_hash": "MAC1",
                        "count": 9,
                        "first_seen": "2026-07-20T10:00:00", # 5 days ago relative to current time
                        "last_seen": "2026-07-25T10:00:00"
                    }
                },
                "resources": {},
                "locations": {}
            }
        }
        prof_promoted = process_quarantine_checks(profile_high_count, row, risk_score=20.0, anomaly_detected=False, rule_max_severity=0.0, thresholds=thresholds)
        # Should be removed from quarantine and added to trusted_devices
        self.assertEqual(len(prof_promoted["quarantine"]["devices"]), 0)
        self.assertEqual(len(prof_promoted["trusted_devices"]), 1)
        self.assertEqual(prof_promoted["trusted_devices"][0]["device_id"], "DEV-001")
        
    def test_sequence_padding_bounds(self):
        # Create tiny dataframe with 3 events for one entity
        df = pd.DataFrame([
            {"event_id": "E1", "entity_id": "USR-001", "timestamp": pd.Timestamp("2026-07-01 10:00:00"), "action": "login", "auth_status": "success"},
            {"event_id": "E2", "entity_id": "USR-001", "timestamp": pd.Timestamp("2026-07-01 10:05:00"), "action": "read", "auth_status": "success"},
            {"event_id": "E3", "entity_id": "USR-001", "timestamp": pd.Timestamp("2026-07-01 10:10:00"), "action": "write", "auth_status": "success"},
        ])
        
        # Build sequences of length 5 (longer than data length)
        X, y, event_ids = build_entity_sequences(df, seq_length=5)
        
        from cyversec.preprocessing.sequence_builder import SEQUENCE_FEATURE_DIM
        self.assertEqual(X.shape, (3, 5, SEQUENCE_FEATURE_DIM))
        # Ensure early events are zero-padded
        np.testing.assert_array_equal(X[0, :4, :], 0.0)
        
    def test_nan_infinity_checks(self):
        # Test input safety under nan or inf
        risk, _, _ = calculate_fused_risk(
            rule_severity=np.nan,
            statistical_deviation=np.inf,
            isolation_forest_score=-np.inf,
            gru_sequence_score=0.5,
            graph_score=0.2,
            resource_sensitivity=4.0
        )
        # Should resolve using np.clip to standard boundary
        self.assertTrue(0.0 <= risk <= 100.0)

if __name__ == "__main__":
    unittest.main()
