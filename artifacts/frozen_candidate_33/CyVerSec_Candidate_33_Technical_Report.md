# CyVerSec Candidate 33

## Technical Verification Report

**System:** Frozen AI/ML Cybersecurity Detection Architecture  
**Freeze date:** 25 July 2026  
**Status:** Reproduced and accepted

> **Verification outcome:** The copied checkpoints reproduced every accepted
> VLD and CLD metric at an absolute tolerance of `1e-12`. The complete
> regression suite passed 37 of 37 tests. HLD was not accessed.

---

## 1. Executive verification summary

Candidate 33 is the frozen CyVerSec hybrid anomaly-detection configuration. It
combines deterministic security rules, causal statistical features, an
Isolation Forest, a causal GRU sequence model, a graph scorer, resource
criticality, and a calibrated supervised attack classifier.

Selection and thresholding used CHR and VLD only. CLD was retained as an
identity-disjoint cold-start robustness check.

The accepted VLD operating point achieves:

- Precision: **75.00%**
- Recall: **90.74%**
- F1: **82.12%**
- PR-AUC: **0.8741**
- ROC-AUC: **0.9880**
- False-positive rate: **0.502%**
- Campaign recall: **88%**
- Top-1% precision: **97%**
- Top-1% recall: **59.88%**
- Minimum malicious-class recall: **70%**

CLD independently reproduces:

- Precision: **92.16%**
- Recall: **90.97%**
- F1: **91.56%**
- PR-AUC: **0.9403**
- ROC-AUC: **0.9955**
- False-positive rate: **0.204%**
- Campaign recall: **92%**

> **Scope boundary:** This report verifies the frozen VLD/CLD candidate only.
> It does not claim a final HLD result. The independent HLD population remained
> untouched.

## 2. Freeze scope and evidence chain

The freeze package binds data, preprocessing, models, calibration, feature
order, fusion behavior, operating threshold, raw predictions, test output,
runtime versions, and random seeds through SHA-256 hashes.

A fresh process loads only the copied freeze artifacts and recomputes VLD and
CLD predictions.

| Frozen component | Artifact | Verification role |
|---|---|---|
| Isolation Forest | `isolation_forest.joblib` | Unsupervised normal-baseline scorer |
| GRU sequence model | `gru_sequence.pth` | Causal 30-event sequence score |
| Attack classifier | `anomaly_classifier.joblib` | Calibrated class probabilities |
| Fusion configuration | `fusion_config.json` | Weights, cutoffs, and threshold |
| Profile baselines | `observed_*_profiles.json` | Entity, peer, and global reference state |
| Feature contract | `feature_schema.json` | Column order and data types |
| Raw decisions | `vld_raw_predictions.parquet`, `cld_raw_predictions.parquet` | Per-event audit evidence |
| Regression result | `regression_tests.xml` | 37-test execution evidence |

The following elements are frozen:

- Dataset hashes
- Model checkpoints
- Feature schema
- Random seeds
- Fusion weights
- Classifier category cutoffs
- Operating threshold
- Preprocessing artifacts
- Calibration artifacts

## 3. Data and leakage controls

CyVerSec uses population namespaces to keep identities and campaigns separate.
CHR supplies model fitting and internal calibration, VLD supplies selection and
operating-point evidence, and CLD supplies a separately generated cold-start
robustness population.

Labels are joined by `event_id` only after causal features are produced.

| Control | Frozen implementation |
|---|---|
| Chronological causality | Rolling, geographic, sequence, and graph values use only prior state. |
| Profile trust | Observed identity profiles derive from trusted CHR normal events; peer and global fallbacks are explicit. |
| Identity separation | CHR, VLD, and CLD use distinct population namespaces and identifiers. |
| Campaign separation | Campaign IDs are population/split namespaced and remain within assigned time windows. |
| Label separation | Labels are excluded from feature construction and model input columns. |
| Raw shortcut control | The classifier excludes raw latitude, longitude, bytes, and duration values. |
| HLD isolation | No HLD scoring or tuning command appears in the candidate 33 freeze sequence. |

## 4. Feature representation

The frozen processed schema contains causal temporal, authentication, entity-,
peer-, and global-relative deviations; rolling traffic volumes; graph context;
device disagreement; protocol and location novelty; resource breadth;
burstiness; entropy; and rare-transition evidence.

The classifier contract contains 61 numeric features plus four base-engine
inputs.

| Feature family | Representative frozen signals |
|---|---|
| Authentication | IP/entity failure bursts, success-after-failure, source fan-out |
| Device integrity | Fingerprint, OS/firmware, MAC, protocol, and multi-attribute disagreement |
| Geographic | Causal distance/velocity, peer-relative location distance and novelty |
| Entity behavior | Relative duration/bytes, resource novelty, and profile confidence |
| Rolling exfiltration | 1-day, 3-day, and 7-day volume; off-hours ratio; volume ratio |
| Sequence | Action one-hot, entropy, rare transitions, breadth, sensitivity, and deviations |
| Graph | Prior-only degree, edge novelty, degree growth, and short-window breadth |

## 5. Frozen model architecture

### 5.1 Isolation Forest

The Isolation Forest contains:

- Estimators: `200`
- Contamination: `0.02`
- Random state: `42`
- Training population: CHR-train events labelled normal

Its score is bounded to `[0, 1]` before fusion.

### 5.2 Causal GRU sequence detector

The selected GRU is `gru_04`:

- Input dimension: `21`
- Sequence length: `30`
- Hidden size: `32`
- Layers: `1`
- Dropout: `0.15`
- Loss: weighted binary cross-entropy
- Sampling: natural
- Learning rate: `0.001`
- Completed epochs: `8`
- Random seed: `1004`

The network is unidirectional to preserve online causality.

### 5.3 Calibrated attack classifier

The selected supervised model is `classifier_01`:

- Algorithm: Random Forest
- Trees: `300`
- Maximum depth: unrestricted
- Minimum samples per leaf: `1`
- Maximum features: square root
- Class weighting: `balanced_subsample`
- Random seed: `2001`
- Calibration: sigmoid calibration on CHR validation

No VLD or CLD labels were used to fit the classifier.

## 6. Risk fusion and decision policy

The continuous risk score is the weighted sum of the following inputs after
cold-start attenuation of the statistical, Isolation Forest, and graph novelty
paths. A calibrated attack-probability maximum overlay is then applied.

| Fusion input | Frozen weight |
|---|---:|
| Rules score | `0.0841447180261953` |
| Statistical score | `0.018719188658189986` |
| Isolation Forest score | `0.2784235854533952` |
| GRU score | `0.2731673219950727` |
| Graph score | `0.041668117256688356` |
| Sensitivity score | `0.18380292200005374` |
| Attack probability | `0.12007414661040493` |

The frozen balanced threshold is:

```text
0.613598223446537
```

Classifier category overrides are gated by calibrated confidence:

| Category | Cutoff |
|---|---:|
| Device spoofing | `0.99` |
| Impossible travel | `0.50` |
| Lateral movement | `0.50` |
| Low-and-slow exfiltration | `0.50` |

The frozen cold-start factor is `0.5`, and the classifier override scale is
`0.6`.

## 7. Accepted validation metrics

| Metric | VLD | CLD |
|---|---:|---:|
| Precision | 75.00% | 92.16% |
| Recall | 90.74% | 90.97% |
| F1 | 82.12% | 91.56% |
| PR-AUC | 0.8741 | 0.9403 |
| ROC-AUC | 0.9880 | 0.9955 |
| False-positive rate | 0.502% | 0.204% |
| Campaign recall | 88.00% | 92.00% |
| Top-1% precision | 97.00% | 100.00% |
| Top-1% recall | 59.88% | 39.35% |
| True positives | 147 | 141 |
| False positives | 49 | 12 |
| False negatives | 15 | 14 |
| True negatives | 9,709 | 5,871 |

The VLD Top-1% recall target remains unmet at 59.88%, although Top-1%
precision is 97%. This is a retained residual limitation, not a reason to
alter the frozen selection.

## 8. Per-class detection effect

| Malicious category | VLD recall | CLD recall | Assessment |
|---|---:|---:|---|
| Brute force | 100.00% | 96.43% | Meets VLD floor |
| Credential misuse | 100.00% | 100.00% | Meets VLD floor |
| Credential stuffing | 100.00% | 100.00% | Meets VLD floor |
| Device spoofing | 85.00% | 100.00% | Meets VLD floor |
| Impossible travel | 70.00% | 70.00% | Meets VLD floor |
| Lateral movement | 72.73% | 65.00% | Meets VLD floor; CLD residual risk |
| Low-and-slow exfiltration | 100.00% | 100.00% | Meets VLD floor |

> **Residual class risk:** CLD lateral-movement recall is 65%, below the 70%
> VLD floor. This result was recorded after configuration selection and was not
> used for post-CLD tuning.

## 9. Cold-start interpretation

Overall CLD performance is strong, but profile-stage analysis remains
important because aggregate metrics can conceal first-observation behavior.

| Profile stage | Normal events | Attack events | FPR | Attack recall | Precision |
|---|---:|---:|---:|---:|---:|
| New | 35 | 74 | 22.86% | 82.43% | 88.41% |
| Probationary | 293 | 59 | 1.02% | 98.31% | 95.08% |
| Established | 5,555 | 22 | 0.018% | 100.00% | 95.65% |

> **Known limitation:** The first/new-profile FPR is 22.86% on only 35 normal
> CLD events, above the aspirational 5% target. The user explicitly froze
> candidate 33, so this limitation is documented rather than tuned away.

## 10. Reproducibility verification

The verifier loads the copied freeze artifacts in a fresh process, recomputes
all engine and classifier scores, applies the frozen fusion and category
cutoffs, writes raw predictions, and compares the resulting metrics against
the accepted values at an absolute tolerance of `1e-12`.

| Check | Result | Evidence |
|---|---|---|
| Checkpoint reload | PASS | All accepted VLD/CLD scalar metrics exactly reproduced |
| Raw VLD predictions | PASS | `vld_raw_predictions.parquet` |
| Raw CLD predictions | PASS | `cld_raw_predictions.parquet` |
| Feature schema | PASS | `feature_schema.json` with columns and data types |
| Regression suite | PASS | 37 passed; 0 failed; 0 errors; 2 warnings |
| HLD isolation | PASS | No HLD command in the freeze sequence |

The two test warnings are non-blocking: one deprecation warning in a test
fixture and one scikit-learn warning caused by deliberately small class support
in an interface-level classifier test.

## 11. Runtime and random seeds

| Item | Frozen value |
|---|---|
| Python | `3.12.6` |
| Platform | `Windows-11-10.0.26200-SP0` |
| NumPy / pandas | `2.3.3` / `3.0.0` |
| scikit-learn / PyTorch | `1.9.0` / `2.10.0+cpu` |
| Data / VLD / CLD seeds | `42` / `515` / `606` |
| GRU / classifier seeds | `1004` / `2001` |
| Fusion-search seed | `20260725` |

## 12. Primary integrity hashes

| Artifact | SHA-256 |
|---|---|
| CHR raw events | `3eab05914b356a9dd4e2bbf1dc09da1b8d23e79a26899bcc69cc005ab855c069` |
| CHR labels | `da4164f28e4dad5f90369523dfca1f9293dadc57668721129986962b472d4a55` |
| CHR features | `f32610c274903d4682fd0577d03101dad3552d1bef00a66bb3bb6ce40e74cf47` |
| VLD raw events | `5158dd951f6ad2c594307a793899de2d5753a1ef20a8b92ca3cf1234036edab5` |
| VLD labels | `af7b5bf444e9966c39bbc99acc9f2fffb27d0cba9f17cea89b776f1d22022a77` |
| VLD features | `ccf90dabf770d127fe6a3c292b59f16636ad38643d4cbb6089d2d43a9d974da2` |
| CLD raw events | `5104f14c1f430ff029b45e4415649cb9f0daba55f2955d095962caa10383b731` |
| CLD labels | `533713a8217a87931fe3ef5d4ec9f523e6a3f813cbc69918e6fa0bb13f041519` |
| CLD features | `a9430e8a347004ac86e2213b30b0c14fe028f1b5089ed4452237e4c1a6bdbe2c` |
| Isolation Forest | `b50fb76bb1b21979cba6c22cf992c771b6c5f64d2e8aeb3bff2b36e91dd7310e` |
| GRU checkpoint | `0986f075dac9337c91158097124e784bc2c20b5bba6b80da502a8de9dd4888a0` |
| Classifier/calibrator | `3bfb2b89256c3682d3fefbe5e3c874d7307a78a5f488d8049d6d53752c2809f2` |
| Final configuration | `22d6abd1282f3392a181708c5a5a34c650443661551d18ecaef967ffc6dcfd10` |
| Feature schema | `29bb29f3af0fadc0a092032804fc0366992b30ca131fa9b0b7c4e9a75073f268` |
| Regression JUnit | `18c8b571973ed91989cdb7d4831b9fcdfb99bde88b927481a0569ca385eb497d` |
| Freeze manifest | `ee5bc79ec753c0a13215c008c138e94298a64bbcfbc6f60feb4d9e274157d3ea` |

The complete SHA-256 inventory is stored in `manifest.json`. The experiment
log records the primary hashes and exact verification commands.

## 13. Verification commands

From the repository root:

```powershell
$env:PYTHONPATH='src'
python scripts/verify_frozen_candidate_33.py
```

```powershell
$env:PYTHONPATH='src'
pytest -q tests --junitxml=artifacts/frozen_candidate_33/regression_tests.xml
```

## 14. Evidence files

- `final_configuration.json`
- `final_metrics.json`
- `feature_schema.json`
- `manifest.json`
- `vld_raw_predictions.parquet`
- `cld_raw_predictions.parquet`
- `regression_tests.xml`
- `reproduction_output.txt`
- `commands.txt`
- `../EXPERIMENT_LOG.md`

## 15. Audit conclusion

Candidate 33 is reproducible and technically frozen. The accepted VLD and CLD
metrics are supported by per-event predictions, copied model and calibration
artifacts, a fixed feature contract, deterministic seeds, regression evidence,
and a SHA-256 manifest.

The strongest remaining concerns are:

1. VLD Top-1% recall of 59.88%.
2. First/new-profile CLD FPR of 22.86% on 35 normal events.
3. CLD lateral-movement recall of 65%.

These limitations are explicitly retained because replacing the accepted
result without a verified reproducibility defect would violate the freeze
decision.

**Final status: Candidate 33 is frozen, reproduced, and ready for independent
HLD evaluation when separately authorized.**
