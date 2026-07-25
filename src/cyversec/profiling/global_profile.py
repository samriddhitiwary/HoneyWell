import json
from pathlib import Path
from typing import Dict, Any

# Static global baselines for fallbacks
GLOBAL_BASELINES = {
    "user": {
        "login_hour_mean": 12.0,
        "login_hour_std": 3.0,
        "mean_bytes": 150000.0,
        "std_bytes": 50000.0,
        "mean_duration": 3600.0,
        "access_frequency_per_day": 10.0,
        "typical_actions": ["login", "read", "write", "logout"],
        "allowed_auth_methods": ["saml_sso", "password_mfa"],
        "allowed_locations": [
            {"country": "India", "city": "Bengaluru", "lat": 12.9716, "lon": 77.5946},
            {"country": "United States", "city": "Houston", "lat": 29.7604, "lon": -95.3698}
        ]
    },
    "service_account": {
        "login_hour_mean": 12.0,
        "login_hour_std": 7.0,
        "mean_bytes": 2000000.0,
        "std_bytes": 500000.0,
        "mean_duration": 60.0,
        "access_frequency_per_day": 100.0,
        "typical_actions": ["login", "read", "write", "execute"],
        "allowed_auth_methods": ["ssh_key", "cert"],
        "allowed_locations": [
            {"country": "Germany", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821}
        ]
    },
    "device": {
        "login_hour_mean": 12.0,
        "login_hour_std": 7.0,
        "mean_bytes": 50000.0,
        "std_bytes": 10000.0,
        "mean_duration": 1800.0,
        "access_frequency_per_day": 24.0,
        "typical_actions": ["read", "write"],
        "allowed_auth_methods": ["cert"],
        "allowed_locations": [
            {"country": "India", "city": "Bengaluru", "lat": 12.9716, "lon": 77.5946}
        ]
    }
}

def get_global_baseline(entity_type: str) -> Dict[str, Any]:
    """Retrieve a training-observed fallback, with static defaults only for bootstrap."""
    clean_type = str(entity_type).lower()
    observed_path = (
        Path(__file__).resolve().parents[3]
        / "data"
        / "processed"
        / "observed_global_profiles.json"
    )
    if observed_path.exists():
        try:
            with open(observed_path, encoding="utf-8") as handle:
                observed = json.load(handle)
            if clean_type in observed:
                return observed[clean_type]
        except (OSError, json.JSONDecodeError):
            return GLOBAL_BASELINES.get(clean_type, GLOBAL_BASELINES["user"])
    return GLOBAL_BASELINES.get(clean_type, GLOBAL_BASELINES["user"])
