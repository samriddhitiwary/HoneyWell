# CyVerSec Candidate 34 Technical Report

**Status:** Frozen experimental candidate; one-time HLD2 evaluation complete  
**Date:** 2026-07-26  
**Official predecessor:** Candidate 33 (`candidate-33-frozen`)  
**Development branch:** `candidate-34-experiments`

## 1. Executive conclusion

Candidate 34 was developed without using the existing HLD for feature design,
model selection, threshold selection, or category routing. It passed the
development acceptance gate, exact-reproduction gate, and all 40 regression
tests. A fresh identity-disjoint HLD2 was then generated and scored exactly
once.

Candidate 34 materially improved the intended geographic and lateral-movement
weaknesses on fresh HLD2, and reduced FPR relative to Candidate 33's earlier
HLD result. However, it did not meet most aspirational HLD2 targets. In
particular, HLD2 precision was 69.93%, recall 84.03%, F1 76.34%, and PR-AUC
0.7942. Candidate 34 should therefore remain a frozen experimental candidate;
the evidence does not support an unqualified claim that it replaces Candidate
33.

Candidate 33 HLD and Candidate 34 HLD2 are different independent populations.
Their differences are descriptive and are not a controlled same-test-set
comparison.

## 2. Experimental controls

- Candidate 33's tag, manifest, VLD metrics, and CLD metrics were verified
  before Candidate 34 work began.
- Candidate 33 files and configuration were not changed by Candidate 34.
- Candidate 34 artifacts were isolated under:
  - `artifacts/candidate_34/`
  - `artifacts/frozen_candidate_34/`
  - `models_store/candidate_34/`
  - `reports/candidate_34/`
- Development used CHR, VLD, CLD, and five new DEV populations.
- The existing HLD was excluded from Candidate 34 development and selection.
- HLD2 used namespace `HLD2`, seed 3499, new identities, devices, IP pools,
  resources, commands, and campaign IDs.
- HLD2 had zero true identifier overlap with CHR, VLD, CLD, DEV-A through
  DEV-E, and the existing HLD.
- HLD2 labels remained absent from feature generation and scoring.
- Raw HLD2 predictions were persisted before labels were joined.
- The scoring command refuses to overwrite an existing HLD2 prediction file.

## 3. Data and feature design

Five development populations were generated:

| Population | Purpose |
|---|---|
| DEV-A | General identity-disjoint validation |
| DEV-B | Geographic and impossible-travel stress |
| DEV-C | Lateral-movement and graph stress |
| DEV-D | Cold-start and peer/global-profile stress |
| DEV-E | Precision and hard-normal stress |

The Candidate 34 schema contains 133 columns with identical names and dtypes
across CHR, VLD, CLD, and all DEV populations. It contains no label, anomaly
type, or campaign target column and has no numeric NaNs.

Thirty-four strictly causal features were added. The principal groups are:

- trusted-location distance, elapsed time, and implied velocity;
- concurrent and overlapping session geography;
- device, ASN, office, VPN, proxy, remote-work, and travel context;
- geographic corroboration and plausibility;
- resource breadth over 10 minutes, 1 hour, and 24 hours;
- new privileged edges and graph-neighbour expansion;
- sensitivity progression, administrative protocols, traversal commands,
  source fan-out, and authentication-anomaly sequencing;
- legitimate geographic and administrative context attenuation.

All features use the current event and prior state only. A regression test
specifically verifies that ASN continuity is based on network prefix rather
than an individual IP address.

## 4. Baseline diagnosis

Candidate 33 remained strong on VLD and CLD but degraded on multiple
identity-disjoint DEV populations. Frozen-baseline DEV F1 ranged from 62.87%
to 78.81%.

The main findings were:

- impossible-travel and lateral-movement recall generalized poorly;
- the statistical engine was directionally inverted or noisy on multiple
  populations;
- normal GRU scores drifted upward across populations;
- Isolation Forest retained overlap between normal and malicious scores;
- graph evidence was useful but sparse;
- legitimate travel, remote work, service-account expansion, temporary access,
  and high-risk administrative activity were the densest hard-normal errors.

## 5. Classifier and fusion selection

Four calibrated Random Forest variants and one calibrated
HistGradientBoosting variant were compared. All were trained on CHR train and
calibrated on CHR validation. Selection used VLD and DEV-A through DEV-E;
CLD was report-only.

The selected classifier was `rf_02`:

- 500 trees;
- maximum depth 18;
- minimum leaf size 2;
- square-root feature sampling;
- balanced-subsample class weights;
- seed 340102;
- sigmoid calibration.

Seven fusion families were compared:

1. frozen Candidate 33;
2. Candidate 34 linear;
3. classifier-only;
4. GRU plus classifier;
5. rules plus classifier;
6. validation-trained meta-fusion;
7. classifier plus causal lateral overlay.

The selected policy was:

```text
family                    classifier_causal_overlay
binary threshold          0.44999999999999996
lateral category cutoff   0.38
lateral score scale       1.1842105263157894
admin context gate        < 0.5
geographic override       disabled
```

The geographic override was rejected because it did not improve the robust
cross-population objective. The selected score is the maximum of calibrated
attack probability and context-gated scaled lateral evidence.

## 6. Development results

### Selected Candidate 34

| Population | Precision | Recall | F1 | PR-AUC | FPR |
|---|---:|---:|---:|---:|---:|
| VLD | 82.45% | 95.68% | 88.57% | 0.9603 | 0.338% |
| CLD | 83.43% | 97.42% | 89.88% | 0.9790 | 0.510% |
| DEV-A | 72.27% | 96.36% | 82.60% | 0.9302 | 0.493% |
| DEV-B | 69.06% | 93.37% | 79.39% | 0.8892 | 0.877% |
| DEV-C | 88.51% | 86.52% | 87.50% | 0.8764 | 0.214% |
| DEV-D | 82.68% | 93.67% | 87.83% | 0.9247 | 0.202% |
| DEV-E | 70.21% | 84.62% | 76.74% | 0.8213 | 0.385% |

Across VLD and DEV:

- mean F1: 83.77%;
- worst F1: 76.74%;
- mean PR-AUC: 0.9003;
- mean Top-1% recall: 65.79%;
- mean campaign recall: 89.07%;
- mean impossible-travel binary/category recall: 77.92% / 70.67%;
- mean lateral binary/category recall: 86.74% / 80.31%;
- maximum population FPR: 0.877%;
- zero-recall malicious classes: 0.

Compared on the same VLD/DEV selection populations, Candidate 34 improved
eight requested criteria over Candidate 33: mean F1, worst F1, mean PR-AUC,
Top-1% recall, campaign recall, precision, impossible-travel recall, and
lateral category recall. Mean FPR increased slightly but remained below 1% on
every population.

## 7. Freeze and reproducibility

The frozen package contains the classifier checkpoint, base-engine artifacts,
calibration, feature schema, classifier feature order, profile baselines,
rules thresholds, fusion policy, category cutoff, seeds, dataset hashes,
development metrics, and label-free raw predictions.

Verification results:

- 32 current immutable manifest entries verified;
- 46 dataset/input hashes verified;
- VLD, CLD, and all five DEV outputs reproduced at absolute tolerance 1e-12;
- 40 tests passed, 0 failed, with 2 non-failing warnings.

During the pre-score audit, `rules_thresholds.yaml` was found to be implicit
rather than copied into the freeze directory. The unchanged development-time
file was copied before HLD2 feature generation or scoring. No rule value,
model, feature, threshold, or prediction changed. The manifest was also
corrected to exclude the verifier's mutable console-output copy, eliminating a
circular self-hash. These were packaging-evidence corrections, not model
changes.

## 8. One-time HLD2 protocol

HLD2 contains:

- 17,707 total events;
- 238 malicious events;
- 96 malicious campaigns;
- 468 contextual hard-normal events;
- 133 feature columns;
- zero numeric NaNs;
- zero true identifier overlap with every required reference.

Feature generation took 520.62 seconds. Scoring took 31.91 seconds.

The label-free prediction artifact was written before evaluation:

```text
artifacts/candidate_34/hld2/raw_predictions.parquet
SHA-256:
b3f3a021d555d977a0ca3935c71410bd2cee06d5daaac19953b983fea7564623
```

## 9. Final HLD2 results

### Binary and operational metrics

| Metric | Candidate 34 HLD2 |
|---|---:|
| Precision | 69.93% |
| Recall | 84.03% |
| F1 | 76.34% |
| PR-AUC | 0.7942 |
| ROC-AUC | 0.9717 |
| FPR | 0.492% |
| TP / FP / TN / FN | 200 / 86 / 17,383 / 38 |
| Alerts per 10,000 | 161.52 |
| Campaign recall | 79.17% |
| Campaign precision | 62.11% |
| Duplicate alert reduction | 43.71% |

### Analyst budgets

| Budget | Precision | Recall | TP | FP |
|---|---:|---:|---:|---:|
| Top 0.5% | 94.38% | 35.29% | 84 | 5 |
| Top 1% | 79.78% | 59.66% | 142 | 36 |
| Top 2% | 58.59% | 87.39% | 208 | 147 |

### Per-class HLD2 results

| Attack class | Support | Binary recall | Category recall | Category precision |
|---|---:|---:|---:|---:|
| Brute force | 27 | 100.00% | 96.30% | 100.00% |
| Credential misuse | 20 | 75.00% | 60.00% | 100.00% |
| Credential stuffing | 26 | 100.00% | 100.00% | 92.86% |
| Device spoofing | 20 | 85.00% | 60.00% | 60.00% |
| Impossible travel | 30 | 60.00% | 46.67% | 19.72% |
| Lateral movement | 93 | 80.65% | 79.57% | 86.05% |
| Low-and-slow exfiltration | 22 | 100.00% | 95.45% | 91.30% |

The minimum malicious-class binary recall is 60.00%. No class has zero recall.
Impossible-travel category precision remains the principal weakness because 57
non-impossible events were assigned that category. Lateral category routing
generalized substantially better.

## 10. Descriptive holdout comparison

| Metric | Candidate 33 HLD | Candidate 34 HLD2 | Change |
|---|---:|---:|---:|
| Precision | 68.50% | 69.93% | +1.43 pp |
| Recall | 87.82% | 84.03% | -3.79 pp |
| F1 | 76.97% | 76.34% | -0.63 pp |
| PR-AUC | 0.8362 | 0.7942 | -0.0420 |
| ROC-AUC | 0.9705 | 0.9717 | +0.0012 |
| FPR | 0.718% | 0.492% | -0.225 pp |
| Top-1% precision | 95.56% | 79.78% | -15.78 pp |
| Top-1% recall | 55.13% | 59.66% | +4.54 pp |
| Campaign recall | 82.67% | 79.17% | -3.50 pp |
| Impossible-travel binary recall | 35.00% | 60.00% | +25.00 pp |
| Impossible-travel category recall | 25.00% | 46.67% | +21.67 pp |
| Lateral binary recall | 79.17% | 80.65% | +1.48 pp |
| Lateral category recall | 25.00% | 79.57% | +54.57 pp |

Because the holdouts differ, these changes must not be interpreted as
same-sample causal improvements.

## 11. Target assessment

Candidate 34 met the HLD2 targets for ROC-AUC, FPR, lateral binary recall, and
lateral category recall. It missed the aspirational targets for precision,
overall recall, F1, PR-AUC, Top-1% precision and recall, campaign recall,
impossible-travel binary and category recall, and minimum class recall.

No post-HLD2 tuning is permitted. The correct next action is to retain this
evidence unchanged and, if further work is authorized, begin a separately
named Candidate 35 using only development data and a new future holdout.

## 12. Reproduction commands

```powershell
$env:PYTHONPATH='src'

python scripts/verify_frozen_candidate_34.py
pytest -q tests

# Historical one-time commands; do not rerun because guards now refuse overwrite:
python scripts/candidate_34_generate_hld2.py
python scripts/candidate_34_evaluate_hld2.py features
python scripts/candidate_34_evaluate_hld2.py score
python scripts/candidate_34_evaluate_hld2.py metrics
python scripts/finalize_candidate_34_hld2.py
```

Primary evidence:

- `artifacts/frozen_candidate_34/manifest.json`
- `artifacts/frozen_candidate_34/final_configuration.json`
- `artifacts/frozen_candidate_34/final_metrics.json`
- `artifacts/candidate_34/hld2/artifact_manifest.json`
- `artifacts/candidate_34/hld2/metrics.json`
- `artifacts/candidate_34/hld2/raw_predictions.parquet`
- `reports/candidate_34/hld_comparison.csv`
- `reports/candidate_34/PROGRESS_LOG.md`
