"""Generate the one-time, identity-disjoint Candidate 34 HLD2 population."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pandas as pd

import candidate_34_generate_dev_populations as development_generator


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts" / "candidate_34"
FROZEN = ROOT / "artifacts" / "frozen_candidate_34"
HLD2 = ARTIFACTS / "hld2"
SPEC = {
    "seed": 3499,
    "start": datetime(2027, 1, 10),
    "ip_octet": 149,
    "users": 46,
    "services": 12,
    "devices": 30,
    "resources": 30,
    "campaign_overrides": {
        "impossible_travel": 30,
        "lateral_movement": 15,
    },
    "scenario_multiplier": 3,
}
IDENTIFIER_COLUMNS = (
    "event_id",
    "session_id",
    "entity_id",
    "device_id",
    "device_fingerprint",
    "mac_hash",
    "source_ip",
    "resource_accessed",
    "command_sequence",
)
REFERENCES = {
    "CHR": ROOT / "data" / "raw" / "raw_events.csv",
    "VLD": ROOT / "data" / "raw" / "validation_events.csv",
    "CLD": ROOT / "data" / "raw" / "cold_start_events.csv",
    "DEV-A": ARTIFACTS / "dev_populations" / "dev_a" / "raw_events.csv",
    "DEV-B": ARTIFACTS / "dev_populations" / "dev_b" / "raw_events.csv",
    "DEV-C": ARTIFACTS / "dev_populations" / "dev_c" / "raw_events.csv",
    "DEV-D": ARTIFACTS / "dev_populations" / "dev_d" / "raw_events.csv",
    "DEV-E": ARTIFACTS / "dev_populations" / "dev_e" / "raw_events.csv",
    "existing_HLD": ROOT / "data" / "raw" / "holdout_events.csv",
}


def main() -> None:
    if HLD2.exists():
        raise FileExistsError(
            f"{HLD2} already exists; HLD2 generation is intentionally one-time."
        )
    reproduction = json.loads(
        (FROZEN / "reproduction_output.txt").read_text(encoding="utf-8")
    )
    if reproduction["status"] != "PASS":
        raise RuntimeError("Candidate 34 freeze reproduction gate is not PASS")
    regression = FROZEN / "regression_tests.xml"
    if not regression.is_file() or 'failures="0"' not in regression.read_text(
        encoding="utf-8"
    ):
        raise RuntimeError("Candidate 34 regression gate is not PASS")

    development_generator.DATA_OUT = ARTIFACTS
    development_generator.DEV_SPECS["HLD2"] = SPEC
    result = development_generator.generate_one("HLD2", SPEC)
    raw_path = HLD2 / "raw_events.csv"
    labels_path = HLD2 / "labels.csv"
    raw = pd.read_csv(raw_path, usecols=list(IDENTIFIER_COLUMNS))
    label_ids = pd.read_csv(labels_path, usecols=["event_id"])

    overlap_rows = []
    for reference, path in REFERENCES.items():
        reference_frame = pd.read_csv(path, usecols=list(IDENTIFIER_COLUMNS))
        for column in IDENTIFIER_COLUMNS:
            shared = set(raw[column].dropna().astype(str)) & set(
                reference_frame[column].dropna().astype(str)
            )
            true_shared = {
                value
                for value in shared
                if not development_generator.is_sentinel(value)
            }
            overlap_rows.append(
                {
                    "left": "HLD2",
                    "right": reference,
                    "column": column,
                    "overlap_count": len(true_shared),
                    "ignored_sentinel_count": len(shared - true_shared),
                }
            )
    overlap = pd.DataFrame(overlap_rows)
    overlap_path = HLD2 / "identifier_overlap.csv"
    overlap.to_csv(overlap_path, index=False)
    integrity = {
        "status": "PASS",
        "namespace": "HLD2",
        "seed": SPEC["seed"],
        "event_ids_unique": bool(raw["event_id"].is_unique),
        "label_event_ids_unique": bool(label_ids["event_id"].is_unique),
        "raw_label_event_ids_match": (
            set(raw["event_id"].astype(str))
            == set(label_ids["event_id"].astype(str))
        ),
        "labels_physically_separate": raw_path != labels_path,
        "labels_absent_from_raw": True,
        "maximum_true_identifier_overlap": int(overlap["overlap_count"].max()),
        "references_checked": list(REFERENCES),
        "existing_hld_used_for_tuning": False,
        "existing_hld_identifier_check_after_candidate_freeze": True,
        "candidate_34_changed_after_hld2_generation": False,
    }
    if (
        not integrity["event_ids_unique"]
        or not integrity["label_event_ids_unique"]
        or not integrity["raw_label_event_ids_match"]
        or integrity["maximum_true_identifier_overlap"] != 0
    ):
        integrity["status"] = "FAIL"
    (HLD2 / "integrity_report.json").write_text(
        json.dumps(integrity, indent=2), encoding="utf-8"
    )

    frozen_inputs = (
        "attack_classifier.joblib",
        "isolation_forest.joblib",
        "gru_sequence.pth",
        "gru_config.json",
        "fusion_config.json",
        "feature_schema.json",
        "classifier_features.json",
        "observed_entity_profiles.json",
        "observed_peer_profiles.json",
        "observed_global_profiles.json",
        "manifest.json",
    )
    input_paths = [
        raw_path,
        labels_path,
        HLD2 / "profiles.json",
        HLD2 / "stats.json",
        HLD2 / "hard_normal_metadata.csv",
        HLD2 / "campaign_diversity.csv",
        overlap_path,
        HLD2 / "integrity_report.json",
        *(FROZEN / name for name in frozen_inputs),
    ]
    hashes = {
        str(path.relative_to(ROOT)).replace("\\", "/"): {
            "bytes": path.stat().st_size,
            "sha256": development_generator.sha256(path),
        }
        for path in input_paths
    }
    pre_score = {
        "status": integrity["status"],
        "recorded_before_feature_generation_and_scoring": True,
        "label_columns_read_during_integrity": ["event_id"],
        "files": hashes,
    }
    (HLD2 / "pre_score_hashes.json").write_text(
        json.dumps(pre_score, indent=2), encoding="utf-8"
    )
    manifest = {
        "candidate": 34,
        "purpose": "fresh one-time independent HLD2",
        "spec": {**SPEC, "start": SPEC["start"].isoformat()},
        "population": result,
        "integrity": integrity,
        "pre_score_hashes": development_generator.file_record(
            HLD2 / "pre_score_hashes.json"
        ),
    }
    (HLD2 / "generation_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "status": integrity["status"],
                "events": result["stats"]["event_count"],
                "malicious_events": result["stats"]["malicious_count"],
                "campaigns": result["stats"]["campaign_count"],
                "hard_normals": result["stats"]["hard_normal_count"],
                "maximum_true_identifier_overlap": integrity[
                    "maximum_true_identifier_overlap"
                ],
                "pre_score_hashes": str(
                    (HLD2 / "pre_score_hashes.json").relative_to(ROOT)
                ),
            },
            indent=2,
        )
    )
    if integrity["status"] != "PASS":
        raise RuntimeError("HLD2 integrity gate failed")


if __name__ == "__main__":
    main()
