"""Finalize immutable HLD2 evidence and the non-controlled comparison table."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
HLD2 = ROOT / "artifacts" / "candidate_34" / "hld2"
REPORTS = ROOT / "reports" / "candidate_34"
C33 = ROOT / "artifacts" / "frozen_candidate_33" / "hld_metrics.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    hld2 = json.loads((HLD2 / "metrics.json").read_text())
    c33 = json.loads(C33.read_text())
    c33_classes = {
        row["category"]: row for row in c33["attack_category_metrics"]
    }
    c34_classes = {row["attack_class"]: row for row in hld2["per_class"]}
    c33_top1 = next(
        row
        for row in c33["analyst_budget"]
        if row["budget_fraction"] == 0.01
    )
    c34_top1 = next(
        row
        for row in hld2["alert_budget"]
        if row["budget_fraction"] == 0.01
    )
    values = [
        ("Precision", c33["binary_detection"]["precision"], hld2["binary"]["precision"]),
        ("Recall", c33["binary_detection"]["recall"], hld2["binary"]["recall"]),
        ("F1", c33["binary_detection"]["f1"], hld2["binary"]["f1"]),
        ("PR-AUC", c33["binary_detection"]["pr_auc"], hld2["binary"]["pr_auc"]),
        ("ROC-AUC", c33["binary_detection"]["roc_auc"], hld2["binary"]["roc_auc"]),
        ("FPR", c33["binary_detection"]["fpr"], hld2["binary"]["fpr"]),
        ("Top-1% precision", c33_top1["precision"], c34_top1["precision"]),
        ("Top-1% recall", c33_top1["recall"], c34_top1["recall"]),
        (
            "Campaign recall",
            c33["campaign_metrics"]["campaign_recall"],
            hld2["campaign"]["campaign_recall"],
        ),
        (
            "Impossible-travel binary recall",
            c33_classes["impossible_travel"]["binary_detection_recall"],
            c34_classes["impossible_travel"]["binary_recall"],
        ),
        (
            "Impossible-travel category recall",
            c33_classes["impossible_travel"]["recall"],
            c34_classes["impossible_travel"]["category_recall"],
        ),
        (
            "Lateral-movement binary recall",
            c33_classes["lateral_movement"]["binary_detection_recall"],
            c34_classes["lateral_movement"]["binary_recall"],
        ),
        (
            "Lateral-movement category recall",
            c33_classes["lateral_movement"]["recall"],
            c34_classes["lateral_movement"]["category_recall"],
        ),
    ]
    comparison = pd.DataFrame(
        [
            {
                "metric": metric,
                "candidate_33_hld": old,
                "candidate_34_hld2": new,
                "difference": new - old,
                "comparison_protocol": (
                    "different independent holdouts; descriptive, not controlled"
                ),
            }
            for metric, old, new in values
        ]
    )
    comparison.to_csv(REPORTS / "hld_comparison.csv", index=False)
    files = sorted(
        path
        for path in HLD2.iterdir()
        if path.is_file() and path.name != "artifact_manifest.json"
    )
    manifest = {
        "candidate": 34,
        "population": "HLD2",
        "status": "final",
        "one_time_scoring": True,
        "algorithm": "SHA-256",
        "files": {
            path.name: {"bytes": path.stat().st_size, "sha256": sha256(path)}
            for path in files
        },
    }
    (HLD2 / "artifact_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    print(comparison.to_string(index=False))
    print(
        json.dumps(
            {
                "manifest_files": len(files),
                "prediction_sha256": manifest["files"]["raw_predictions.parquet"][
                    "sha256"
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
