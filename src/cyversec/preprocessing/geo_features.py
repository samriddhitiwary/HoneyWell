import numpy as np
import pandas as pd
from typing import Dict, Any

def haversine_np(lon1, lat1, lon2, lat2):
    """
    Calculate the great circle distance between two points 
    on the earth (specified in decimal degrees)
    """
    # convert decimal degrees to radians 
    lon1, lat1, lon2, lat2 = map(np.radians, [lon1, lat1, lon2, lat2])

    dlon = lon2 - lon1 
    dlat = lat2 - lat1 
    a = np.sin(dlat/2.0)**2 + np.cos(lat1) * np.cos(lat2) * np.sin(dlon/2.0)**2
    c = 2.0 * np.arcsin(np.sqrt(a)) 
    km = 6367.0 * c
    return km

def extract_geo_features(df: pd.DataFrame, thresholds: Dict[str, Any]) -> pd.DataFrame:
    """Compute travel features without allowing implausible events to poison history."""
    df = df.copy()
    max_speed = thresholds.get("rules", {}).get("impossible_travel", {}).get(
        "max_plausible_speed_kmh", 900.0
    )
    states = {}
    results = {}
    for index, row in df.sort_values(["timestamp", "event_id"], kind="stable").iterrows():
        entity = row["entity_id"]
        timestamp = pd.Timestamp(row["timestamp"])
        prior = states.get(entity)
        distance = 0.0
        velocity = 0.0
        if prior is not None:
            distance = float(
                haversine_np(
                    row["longitude"],
                    row["latitude"],
                    prior["longitude"],
                    prior["latitude"],
                )
            )
            hours = (timestamp - prior["timestamp"]).total_seconds() / 3600.0
            velocity = distance / hours if hours > 0.001 else 0.0
        results[index] = (distance, velocity)
        # Quarantine an implausible location: the next benign event is compared
        # with the last plausible location rather than the attacker-controlled one.
        if prior is None or velocity <= max_speed:
            states[entity] = {
                "timestamp": timestamp,
                "latitude": float(row["latitude"]),
                "longitude": float(row["longitude"]),
            }
    df["geo_distance_km"] = [results[index][0] for index in df.index]
    df["geo_velocity_kmh"] = [results[index][1] for index in df.index]
    return df
