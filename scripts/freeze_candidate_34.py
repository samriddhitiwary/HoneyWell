"""Freeze the accepted Candidate 34 configuration and auditable evidence."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "artifacts" / "candidate_34"
FROZEN = ROOT / "artifacts" / "frozen_candidate_34"
REPORTS = ROOT / "reports" / "candidate_34"
MODELS = ROOT / "models_store" / "candidate_34"
FROZEN33 = ROOT / "artifacts" / "frozen_candidate_33"
POPULATIONS = ("VLD", "CLD", "DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")


def slug(value: str) -> str:
    return value.lower().replace("-", "_")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def copy(source: Path, destination_name: str | None = None) -> Path:
    destination = FROZEN / (destination_name or source.name)
    shutil.copy2(source, destination)
    return destination


def main() -> None:
    FROZEN.mkdir(parents=True, exist_ok=True)
    configuration = json.loads(
        (SOURCE / "selected_fusion_config.json").read_text(encoding="utf-8")
    )
    if configuration["selected_family"] != "classifier_causal_overlay":
        raise RuntimeError("Unexpected Candidate 34 selected family")
    package = joblib.load(MODELS / "rf_02.joblib")
    if package["candidate"] != "rf_02":
        raise RuntimeError("Unexpected Candidate 34 classifier package")

    copy(MODELS / "rf_02.joblib", "attack_classifier.joblib")
    copy(FROZEN33 / "isolation_forest.joblib")
    copy(FROZEN33 / "gru_sequence.pth")
    copy(FROZEN33 / "gru_config.json")
    copy(ROOT / "config" / "thresholds.yaml", "rules_thresholds.yaml")
    copy(SOURCE / "selected_fusion_config.json", "fusion_config.json")
    copy(SOURCE / "feature_schema.json")
    copy(SOURCE / "dev_population_manifest.json")
    copy(REPORTS / "fusion_family_metrics.csv")
    copy(REPORTS / "fusion_per_class_metrics.csv")
    copy(REPORTS / "fusion_selection.csv")
    copy(REPORTS / "geo_validation_summary.csv")
    copy(REPORTS / "geo_subgroup_metrics.csv")
    copy(REPORTS / "lateral_validation_summary.csv")
    copy(REPORTS / "lateral_subgroup_metrics.csv")
    copy(
        ROOT / "src" / "cyversec" / "candidate34" / "features.py",
        "candidate34_features.py",
    )
    for profile in ("entity", "peer", "global"):
        copy(FROZEN33 / f"observed_{profile}_profiles.json")

    (FROZEN / "classifier_features.json").write_text(
        json.dumps(package["feature_names"], indent=2), encoding="utf-8"
    )
    final_metrics = pd.read_csv(REPORTS / "fusion_family_metrics.csv")
    final_metrics = final_metrics.loc[
        final_metrics["family"].eq(configuration["selected_family"])
        & final_metrics["population"].isin(POPULATIONS)
    ]
    (FROZEN / "final_metrics.json").write_text(
        json.dumps(
            {
                "candidate": 34,
                "status": "frozen",
                "metrics": final_metrics.to_dict("records"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    final_configuration = {
        "candidate": 34,
        "status": "frozen",
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
        "official_predecessor": "candidate-33-frozen",
        "selected_family": configuration["selected_family"],
        "classifier": package["config"],
        "classifier_training_population": package["training_population"],
        "classifier_calibration_population": package["calibration_population"],
        "feature_count": len(package["feature_names"]),
        "fusion_policy": configuration["policy"],
        "profile_baselines": "Candidate 33 observed entity/peer/global profiles",
        "selection_populations": configuration["selection_populations"],
        "selection_uses_existing_hld": False,
        "existing_hld_accessed_during_development": False,
        "random_seeds": {
            **configuration["random_seeds"],
            "DEV-A": 3401,
            "DEV-B": 3402,
            "DEV-C": 3403,
            "DEV-D": 3404,
            "DEV-E": 3405,
        },
    }
    (FROZEN / "final_configuration.json").write_text(
        json.dumps(final_configuration, indent=2), encoding="utf-8"
    )

    dataset_hashes: dict[str, dict[str, int | str]] = {}
    schema = json.loads((SOURCE / "feature_schema.json").read_text())
    for report in schema["population_reports"]:
        path = ROOT / report["output"]
        dataset_hashes[report["output"]] = {
            "bytes": path.stat().st_size,
            "sha256": sha256(path),
        }
    for population in ("CHR", *POPULATIONS):
        path = (
            SOURCE
            / "baseline_predictions"
            / f"{slug(population)}_predictions.parquet"
        )
        relative = str(path.relative_to(ROOT)).replace("\\", "/")
        dataset_hashes[relative] = {
            "bytes": path.stat().st_size,
            "sha256": sha256(path),
        }
    development = json.loads(
        (SOURCE / "dev_population_manifest.json").read_text(encoding="utf-8")
    )
    for population in development["populations"].values():
        for relative, details in population["files"].items():
            dataset_hashes[relative] = details
    (FROZEN / "dataset_hashes.json").write_text(
        json.dumps(dataset_hashes, indent=2), encoding="utf-8"
    )

    forbidden = {"label", "anomaly_type", "attack_campaign_id"}
    for population in POPULATIONS:
        source = (
            SOURCE / "fusion_predictions" / f"{slug(population)}_predictions.parquet"
        )
        frame = pd.read_parquet(source)
        raw = frame.drop(columns=list(forbidden.intersection(frame.columns)))
        if forbidden.intersection(raw.columns):
            raise RuntimeError("Labels leaked into frozen raw predictions")
        raw.to_parquet(
            FROZEN / f"{slug(population)}_raw_predictions.parquet", index=False
        )

    commands = """Candidate 34 freeze and reproducibility commands

$env:PYTHONPATH='src'
python scripts/freeze_candidate_34.py
python scripts/verify_frozen_candidate_34.py
pytest -q tests --junitxml=artifacts/frozen_candidate_34/regression_tests.xml
python scripts/verify_frozen_candidate_34.py

Candidate 34 development and selection did not access or rescore the existing
HLD. HLD2 must be generated only after the commands above pass.
"""
    (FROZEN / "commands.txt").write_text(commands, encoding="utf-8")

    manifest_files = sorted(
        path
        for path in FROZEN.iterdir()
        if path.is_file() and path.name != "manifest.json"
    )
    manifest = {
        "candidate": 34,
        "status": "frozen",
        "algorithm": "SHA-256",
        "existing_hld_accessed": False,
        "files": {
            path.name: {"bytes": path.stat().st_size, "sha256": sha256(path)}
            for path in manifest_files
        },
    }
    (FROZEN / "manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "status": "PASS",
                "frozen_files": len(manifest_files),
                "manifest": str(FROZEN / "manifest.json"),
                "existing_hld_accessed": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
