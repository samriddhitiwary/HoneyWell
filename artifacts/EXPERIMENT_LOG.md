# CyVerSec Experiment Log

## Evaluation Remediation Phase

### 2026-07-25 — Starting state

Purpose: replace the prototype's unsupported evaluation claims with reproducible,
machine-generated evidence before final reporting and packaging.

Workspace state:

- Root: `C:\Users\samri\cod\HoneyWell`
- Git metadata: unavailable (`git status` reports that the directory is not a repository)
- Python environment: local `venv/`
- Existing artifacts: chronological and holdout CSV/Parquet files, three model artifacts,
  metric CSVs, figures, Markdown report/slides, and one legacy submission ZIP

Audited starting data:

- Chronological: 7,177 events; 7,073 normal-category; 89 malicious; 15 insider drift;
  4,329/1,431/1,417 stored train/validation/test rows.
- Holdout: 6,024 events; 5,823 normal-category; 176 malicious; 25 insider drift;
  90 malicious campaigns and 5 drift campaigns.
- All 56 holdout entity IDs overlap the chronological population.
- Campaign IDs and device fingerprints are disjoint, while IPs, device IDs, resources,
  and command sequences overlap.
- Stored campaign IDs are split-disjoint, but timestamp ranges overlap.

Audited starting metrics:

- Threshold 50 holdout: precision 0.8780, recall 0.2045, F1 0.3318,
  PR-AUC 0.4207, ROC-AUC 0.8898, FPR 0.000855, FNR 0.7955.
- Current ablation, drift, cold-start, and latency outputs are not acceptance evidence:
  source inspection shows scaled/constants, hardcoded scenarios, overlapping identities,
  and a partial microbenchmark respectively.
- Classifier calibration is not executed; the persisted object is the base Random Forest.

Commands:

```text
git status --short
repository/file inventory and metric-table inspection
source searches for calibration, thresholds, ablation, drift, cold-start, and latency
```

Next gate: run and persist the current test suite before changing behavior.

### 2026-07-25 — Baseline test collection failure

Command:

```text
venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q
```

Result: five collection errors. Every test module failed with
`ModuleNotFoundError: No module named 'cyversec'`; no assertions ran.

Cause: the project uses a `src/` layout but pytest had no source-path configuration.

Remediation: add `[tool.pytest.ini_options] pythonpath = ["src"]` to `pyproject.toml`
and rerun the unchanged tests. The original output was saved to `artifacts/test_run.txt`.

### 2026-07-25 — Baseline tests pass

Command:

```text
venv\Scripts\python.exe -B -m pytest tests -p no:cacheprovider -q \
  --junitxml=reports/tables/test_results.xml
```

Result: **24 passed, 0 failed, 0 errors, 1 deprecation warning in 25.72 seconds**.

Evidence:

- `artifacts/test_run.txt`
- `reports/tables/test_results.xml`
- `reports/tables/test_summary.csv`

The warning is confined to a test's use of deprecated `datetime.utcfromtimestamp()`.
No critical behavioral failure blocks the dataset remediation phase.

### 2026-07-25 — Independent causal datasets and observed baselines

Changes:

- Replaced the shared-identity holdout with CHR/HLD population namespaces using
  disjoint entity, campaign, device, fingerprint, IP, resource, and command identifiers.
- Generated campaigns inside fixed seven-day windows instead of moving them after split.
- Added balanced support in every chronological split and the holdout; insider drift
  remains label-negative.
- Replaced generator-intent baselines with profiles learned only from trusted normal
  training observations.
- Made graph features incremental: feature values are recorded before an explicitly
  trusted edge is added.
- Added peer/global fallback metadata to processed events.

Commands:

```text
venv\Scripts\python.exe -B scripts\generate_data.py --fast
venv\Scripts\python.exe -B -m cyversec.preprocessing.pipeline
venv\Scripts\python.exe -B scripts\generate_holdout_data.py
venv\Scripts\python.exe -B scripts\validate_datasets.py
venv\Scripts\python.exe -B -m pytest tests\test_generation_integrity.py tests\test_feature_causality.py -q
```

Measured outputs:

- Chronological: 28,157 events; 472 malicious; 60 label-negative insider drift.
- Chronological split rows: 9,413 train, 9,381 validation, 9,363 test.
- Independent HLD holdout: 10,338 events; 156 malicious; 20 label-negative drift.
- Holdout malicious support: brute force 27, stuffing 25, lateral movement 24,
  low-and-slow exfiltration 20, device spoofing 20, impossible travel 20,
  credential misuse 20.
- Exact CHR/HLD overlaps: entity 0, campaign 0, device 0, fingerprint 0, IP 0,
  resource identifier 0, command sequence 0.
- Semantic resource-type overlap: 8 types, intentionally retained and quantified.
- Temporal boundaries:
  `2026-07-07T23:59:34.305046 < 2026-07-08T00:03:30.223473` and
  `2026-07-14T23:59:06.639336 < 2026-07-15T00:01:01.895906`.
- Dataset/causality tests: 5 passed in 6.01 seconds.

Evidence:

- `reports/tables/dataset_disjointness.csv`
- `data/processed/observed_entity_profiles.json`
- `data/processed/observed_peer_profiles.json`
- `data/processed/observed_global_profiles.json`

### 2026-07-25 — Model mechanics remediation

Changes:

- Isolation Forest trained on 9,239 trusted normal training events.
- GRU now optimizes class-weighted logits and persists train/validation loss history.
- Lateral movement is supported in supervised training.
- Insider drift is mapped to normal for the confirmed attack classifier.
- Random Forest probabilities are sigmoid-calibrated using validation rows only.
- Missing/invalid risk engines are excluded and active weights are renormalized;
  responses record degraded mode and unavailable engines.

Command:

```text
venv\Scripts\python.exe -B scripts\train_models.py
```

Measured training result:

- GRU epoch 1: training loss 1.1240; validation loss 0.9123.
- Model regression subset: 20 passed, 2 warnings in 5.70 seconds.

Evidence:

- `models_store/isolation_forest.joblib`
- `models_store/gru_sequence.pth`
- `models_store/gru_training_history.csv`
- `models_store/anomaly_classifier.joblib`

### 2026-07-25 - Candidate 33 frozen and reproduced

Decision: **accepted and frozen**. No further model, feature, rule, generator,
threshold, or fusion search is authorized for this candidate. HLD was not
generated, read, scored, or used during this freeze sequence.

Hypothesis:

The copied candidate-33 checkpoints, calibration model, profile artifacts,
feature schema, fusion weights, category cutoffs, and threshold reproduce the
accepted VLD and CLD metrics exactly when loaded into a fresh scoring process.

Frozen configuration:

- GRU: candidate `gru_04`; input dimension 21; sequence length 30; hidden size
  32; one layer; dropout 0.15; weighted BCE; natural sampling; learning rate
  0.001; eight epochs; seed 1004.
- Classifier: candidate `classifier_01`; 300-tree Random Forest;
  `balanced_subsample`; sigmoid calibration on CHR validation; seed 2001.
- Isolation Forest: 200 estimators; contamination 0.02; seed 42; trained on
  CHR-train normal events only.
- Fusion candidate: 33; cold-start factor 0.5; classifier override scale 0.6.
- Fusion weights: rules 0.0841447180261953; statistical 0.018719188658189986;
  Isolation Forest 0.2784235854533952; GRU 0.2731673219950727; graph
  0.041668117256688356; sensitivity 0.18380292200005374; calibrated attack
  probability 0.12007414661040493.
- Category cutoffs: device spoofing 0.99; impossible travel 0.50; lateral
  movement 0.50; low-and-slow exfiltration 0.50.
- Balanced threshold: 0.613598223446537.

Exact commands:

```powershell
$env:PYTHONPATH='src'; python scripts/verify_frozen_candidate_33.py
$env:PYTHONPATH='src'; pytest -q tests --junitxml=artifacts/frozen_candidate_33/regression_tests.xml
$env:PYTHONPATH='src'; python scripts/verify_frozen_candidate_33.py
```

Reproduction result:

- VLD: precision 0.750000; recall 0.907407; F1 0.821229; PR-AUC 0.874107;
  ROC-AUC 0.987954; FPR 0.005022; campaign recall 0.880000; Top-1% precision
  0.970000; Top-1% recall 0.598765; minimum malicious-class recall 0.700000.
- CLD: precision 0.921569; recall 0.909677; F1 0.915584; PR-AUC 0.940283;
  ROC-AUC 0.995461; FPR 0.002040; campaign recall 0.920000.
- Exact checkpoint reproduction: PASS at absolute tolerance `1e-12`.
- Regression suite: 37 passed, 0 failed, 0 errors, 2 warnings in 8.75 seconds.

Primary SHA-256 evidence:

```text
CHR raw events        3eab05914b356a9dd4e2bbf1dc09da1b8d23e79a26899bcc69cc005ab855c069
CHR labels            da4164f28e4dad5f90369523dfca1f9293dadc57668721129986962b472d4a55
CHR features          f32610c274903d4682fd0577d03101dad3552d1bef00a66bb3bb6ce40e74cf47
VLD raw events        5158dd951f6ad2c594307a793899de2d5753a1ef20a8b92ca3cf1234036edab5
VLD labels            af7b5bf444e9966c39bbc99acc9f2fffb27d0cba9f17cea89b776f1d22022a77
VLD features          ccf90dabf770d127fe6a3c292b59f16636ad38643d4cbb6089d2d43a9d974da2
CLD raw events        5104f14c1f430ff029b45e4415649cb9f0daba55f2955d095962caa10383b731
CLD labels            533713a8217a87931fe3ef5d4ec9f523e6a3f813cbc69918e6fa0bb13f041519
CLD features          a9430e8a347004ac86e2213b30b0c14fe028f1b5089ed4452237e4c1a6bdbe2c
Isolation Forest      b50fb76bb1b21979cba6c22cf992c771b6c5f64d2e8aeb3bff2b36e91dd7310e
GRU checkpoint        0986f075dac9337c91158097124e784bc2c20b5bba6b80da502a8de9dd4888a0
Classifier/calibrator 3bfb2b89256c3682d3fefbe5e3c874d7307a78a5f488d8049d6d53752c2809f2
Final configuration   22d6abd1282f3392a181708c5a5a34c650443661551d18ecaef967ffc6dcfd10
Feature schema        29bb29f3af0fadc0a092032804fc0366992b30ca131fa9b0b7c4e9a75073f268
Regression JUnit      18c8b571973ed91989cdb7d4831b9fcdfb99bde88b927481a0569ca385eb497d
Freeze manifest       ee5bc79ec753c0a13215c008c138e94298a64bbcfbc6f60feb4d9e274157d3ea
```

Evidence:

- `artifacts/frozen_candidate_33/final_configuration.json`
- `artifacts/frozen_candidate_33/final_metrics.json`
- `artifacts/frozen_candidate_33/manifest.json`
- `artifacts/frozen_candidate_33/feature_schema.json`
- `artifacts/frozen_candidate_33/vld_raw_predictions.parquet`
- `artifacts/frozen_candidate_33/cld_raw_predictions.parquet`
- `artifacts/frozen_candidate_33/regression_tests.xml`
- `artifacts/frozen_candidate_33/commands.txt`

Acceptance: **accepted**. The frozen checkpoint improves the high-priority VLD
metrics over the previously verified baseline while preserving FPR below 1%
and ensuring at least 70% recall for every malicious VLD category. CLD confirms
strong identity-disjoint robustness. The known residual limitation is CLD
lateral-movement recall of 65%, recorded without post-CLD tuning.

### Technical report generated after reproducibility gate

The report was generated only after checkpoint reproduction and the complete
regression suite had passed. No model, feature, rule, generator, threshold, or
fusion experiment was run during report generation.

```powershell
python scripts/build_candidate33_report.py
```

Report SHA-256:

```text
DOCX 3586f87e28d3e7a8b534e3c379ce4e5e461f881df367f9af63f1cb1b3016a06a
PDF  eb383588e97ea478c493943f806bea14c855cbb41e70025541187bfa57ec2d00
```

The eight-page Word rendering was exported through Microsoft Word and visually
inspected page by page. The DOCX package integrity check passed.
