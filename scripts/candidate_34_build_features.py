"""Build Candidate 34 features for CHR, VLD, CLD, and DEV populations."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from cyversec.candidate34.features import (
    CANDIDATE34_CONTEXT_COLUMNS,
    CANDIDATE34_FEATURE_COLUMNS,
    add_candidate34_features,
)
from cyversec.preprocessing.pipeline import run_feature_pipeline


ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "artifacts" / "frozen_candidate_33"
OUT = ROOT / "artifacts" / "candidate_34"
POP_OUT = OUT / "features"

BASE = {
    "CHR": ROOT / "data" / "processed" / "events_features.parquet",
    "VLD": ROOT / "data" / "processed" / "validation_features.parquet",
    "CLD": ROOT / "data" / "processed" / "cold_start_features.parquet",
}
DEV = {
    name: (
        OUT
        / "dev_populations"
        / name.lower().replace("-", "_")
        / "raw_events.csv"
    )
    for name in ("DEV-A", "DEV-B", "DEV-C", "DEV-D", "DEV-E")
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def profiles() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    values = []
    for name in ("entity", "peer", "global"):
        values.append(
            json.loads(
                (FROZEN / f"observed_{name}_profiles.json").read_text(
                    encoding="utf-8"
                )
            )
        )
    return tuple(values)  # type: ignore[return-value]


def expected_columns() -> list[str]:
    schema = json.loads((FROZEN / "feature_schema.json").read_text(encoding="utf-8"))
    base = schema["VLD"]["columns"]
    return base + CANDIDATE34_CONTEXT_COLUMNS + CANDIDATE34_FEATURE_COLUMNS


def normalize_columns(frame: pd.DataFrame) -> pd.DataFrame:
    result = frame.copy()
    for column in CANDIDATE34_CONTEXT_COLUMNS:
        if column not in result:
            result[column] = 0
    result = add_candidate34_features(result)
    expected = expected_columns()
    missing = [column for column in expected if column not in result]
    if missing:
        raise RuntimeError(f"Candidate 34 feature columns missing: {missing}")
    extra = [column for column in result if column not in expected]
    if extra:
        raise RuntimeError(f"Unexpected Candidate 34 feature columns: {extra}")
    return result[expected]


def build(population: str, reuse_base: bool = False) -> dict[str, Any]:
    start = time.perf_counter()
    existing_output = (
        POP_OUT / f"{population.lower().replace('-', '_')}_features.parquet"
    )
    if reuse_base and existing_output.is_file():
        base = pd.read_parquet(existing_output).drop(
            columns=CANDIDATE34_FEATURE_COLUMNS, errors="ignore"
        )
        source = str(existing_output.relative_to(ROOT)).replace("\\", "/")
        processing = (
            "Reused persisted frozen-base/context columns and refreshed only "
            "the Candidate 34 causal extension"
        )
    elif population in BASE:
        base = pd.read_parquet(BASE[population])
        source = str(BASE[population].relative_to(ROOT)).replace("\\", "/")
        processing = "Frozen processed base plus Candidate 34 causal extension"
    else:
        raw = pd.read_csv(DEV[population])
        entity, peer, global_profiles = profiles()
        base = run_feature_pipeline(
            raw,
            entity_profiles=entity,
            peer_profiles=peer,
            global_profiles=global_profiles,
            verbose=False,
        )
        source = str(DEV[population].relative_to(ROOT)).replace("\\", "/")
        processing = (
            "Frozen preprocessing pipeline and frozen observed profiles plus "
            "Candidate 34 causal extension"
        )
    features = normalize_columns(base)
    output = POP_OUT / f"{population.lower().replace('-', '_')}_features.parquet"
    output.parent.mkdir(parents=True, exist_ok=True)
    features.to_parquet(output, index=False)
    duration = time.perf_counter() - start
    record = {
        "population": population,
        "source": source,
        "processing": processing,
        "rows": len(features),
        "columns": len(features.columns),
        "numeric_nan_count": int(
            features.select_dtypes(include=[np.number]).isna().sum().sum()
        ),
        "forbidden_label_columns": sorted(
            {"label", "anomaly_type", "attack_campaign_id"}.intersection(
                features.columns
            )
        ),
        "duration_seconds": duration,
        "output": str(output.relative_to(ROOT)).replace("\\", "/"),
        "bytes": output.stat().st_size,
        "sha256": sha256(output),
        "profile_source_distribution": {
            str(key): int(value)
            for key, value in features["profile_source"].value_counts(
                dropna=False
            ).items()
        },
    }
    report_path = POP_OUT / f"{population.lower().replace('-', '_')}_report.json"
    report_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def finalize() -> None:
    reports = []
    for population in list(BASE) + list(DEV):
        path = POP_OUT / f"{population.lower().replace('-', '_')}_report.json"
        if not path.is_file():
            raise FileNotFoundError(f"Missing feature report: {path}")
        reports.append(json.loads(path.read_text(encoding="utf-8")))
    feature_frames = []
    for report in reports:
        output_path = ROOT / report["output"]
        frame = pd.read_parquet(output_path)
        for column in CANDIDATE34_CONTEXT_COLUMNS:
            if column == "source_asn":
                frame[column] = (
                    pd.to_numeric(frame[column], errors="coerce")
                    .fillna(0)
                    .astype("int64")
                )
            else:
                frame[column] = (
                    pd.to_numeric(frame[column], errors="coerce")
                    .fillna(0.0)
                    .astype("float64")
                )
        frame.to_parquet(output_path, index=False)
        report["bytes"] = output_path.stat().st_size
        report["sha256"] = sha256(output_path)
        report_path = POP_OUT / (
            f"{report['population'].lower().replace('-', '_')}_report.json"
        )
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        feature_frames.append(frame)
    reference_columns = list(feature_frames[0].columns)
    reference_dtypes = {
        column: str(dtype) for column, dtype in feature_frames[0].dtypes.items()
    }
    mismatches = []
    for report, frame in zip(reports, feature_frames):
        dtypes = {column: str(dtype) for column, dtype in frame.dtypes.items()}
        if list(frame.columns) != reference_columns or dtypes != reference_dtypes:
            mismatches.append(report["population"])
    if mismatches:
        raise RuntimeError(f"Cross-population schema mismatch: {mismatches}")
    schema = {
        "candidate": 34,
        "columns": reference_columns,
        "dtypes": reference_dtypes,
        "candidate34_context_columns": CANDIDATE34_CONTEXT_COLUMNS,
        "candidate34_engineered_columns": CANDIDATE34_FEATURE_COLUMNS,
        "population_reports": reports,
        "schema_match_all_populations": True,
        "labels_used_in_feature_generation": False,
        "existing_hld_opened": False,
    }
    (OUT / "feature_schema.json").write_text(
        json.dumps(schema, indent=2), encoding="utf-8"
    )
    print(json.dumps(schema, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "population",
        choices=list(BASE) + list(DEV) + ["finalize", "all"],
    )
    parser.add_argument(
        "--reuse-base",
        action="store_true",
        help="Refresh Candidate 34 extensions from an existing feature artifact.",
    )
    args = parser.parse_args()
    if args.population == "finalize":
        finalize()
    elif args.population == "all":
        for population in list(BASE) + list(DEV):
            print(json.dumps(build(population, reuse_base=args.reuse_base), indent=2))
        finalize()
    else:
        print(json.dumps(build(args.population, reuse_base=args.reuse_base), indent=2))


if __name__ == "__main__":
    main()
