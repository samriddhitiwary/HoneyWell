"""Write machine-readable independence and temporal-integrity evidence."""

from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _row(check, left, right, acceptable_overlap=0, notes=""):
    overlap = len(set(left.dropna().astype(str)) & set(right.dropna().astype(str)))
    return {
        "check": check,
        "chronological_unique": int(left.dropna().astype(str).nunique()),
        "holdout_unique": int(right.dropna().astype(str).nunique()),
        "overlap_count": int(overlap),
        "acceptable_overlap": int(acceptable_overlap),
        "passed": bool(overlap <= acceptable_overlap),
        "notes": notes,
    }


def validate_datasets():
    chrono = pd.read_csv(PROJECT_ROOT / "data/raw/raw_events.csv")
    holdout = pd.read_csv(PROJECT_ROOT / "data/raw/holdout_events.csv")
    chrono_labels = pd.read_csv(PROJECT_ROOT / "data/ground_truth/event_labels.csv")
    holdout_labels = pd.read_csv(PROJECT_ROOT / "data/ground_truth/holdout_labels.csv")

    rows = [
        _row("entity_id_overlap", chrono["entity_id"], holdout["entity_id"]),
        _row(
            "campaign_id_overlap",
            chrono_labels["attack_campaign_id"],
            holdout_labels["attack_campaign_id"],
        ),
        _row("device_id_overlap", chrono["device_id"], holdout["device_id"]),
        _row(
            "device_fingerprint_overlap",
            chrono["device_fingerprint"],
            holdout["device_fingerprint"],
        ),
        _row("source_ip_overlap", chrono["source_ip"], holdout["source_ip"]),
        _row(
            "resource_overlap",
            chrono["resource_accessed"],
            holdout["resource_accessed"],
            notes="Exact resource identifiers; semantic resource types are evaluated separately.",
        ),
        _row(
            "command_sequence_overlap",
            chrono["command_sequence"],
            holdout["command_sequence"],
        ),
        _row(
            "resource_type_semantic_overlap",
            chrono["resource_type"],
            holdout["resource_type"],
            acceptable_overlap=chrono["resource_type"].nunique(),
            notes="Expected enterprise schema overlap; identifiers remain disjoint.",
        ),
    ]

    chrono["timestamp"] = pd.to_datetime(chrono["timestamp"])
    boundary_rows = []
    for left, right in [("train", "val"), ("val", "test")]:
        left_max = chrono.loc[chrono["split"] == left, "timestamp"].max()
        right_min = chrono.loc[chrono["split"] == right, "timestamp"].min()
        boundary_rows.append(
            {
                "check": f"strict_time_{left}_before_{right}",
                "chronological_unique": "",
                "holdout_unique": "",
                "overlap_count": 0 if left_max < right_min else 1,
                "acceptable_overlap": 0,
                "passed": bool(left_max < right_min),
                "notes": f"{left_max.isoformat()} < {right_min.isoformat()}",
            }
        )

    evidence = pd.DataFrame(rows + boundary_rows)
    output = PROJECT_ROOT / "reports/tables/dataset_disjointness.csv"
    output.parent.mkdir(parents=True, exist_ok=True)
    evidence.to_csv(output, index=False)
    if not evidence["passed"].all():
        raise AssertionError(evidence.loc[~evidence["passed"]].to_string(index=False))
    print(evidence.to_string(index=False))
    return evidence


if __name__ == "__main__":
    validate_datasets()
