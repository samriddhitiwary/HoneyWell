REASON_CODE_DESCRIPTIONS = {
    "impossible_travel": "Login coordinates indicate physical movement exceeding 900 km/h.",
    "brute_force": "Frequent authentication failures observed in a short rolling window.",
    "success_after_failure": "Account logged in successfully after a series of password failures.",
    "credential_stuffing": "Source IP targeted multiple distinct client accounts simultaneously.",
    "device_fingerprint_mismatch": "Client browser/device signature differs from historical baseline.",
    "device_os_mismatch": "Client operating system version differs from historical baseline.",
    "device_mac_mismatch": "Client MAC address hash does not match registered device hash.",
    "lateral_movement": "Entity accessed an atypical sequence of sensitive resources.",
    "low_and_slow_exfiltration": "Accumulated bytes volume during off-hours suggests data collection.",
    "insider_drift": "Gradual shift in working hours and resource selection."
}

def get_reason_description(reason_code: str) -> str:
    """Translates reason codes to clear human descriptions."""
    return REASON_CODE_DESCRIPTIONS.get(reason_code, "Unspecified behavioral anomaly detected.")
