# Candidate 33 Independent HLD Evaluation Summary

**Evaluation status:** Completed exactly once  
**Frozen configuration changed:** No  
**HLD-based tuning performed:** No  
**Generalization classification:** **Moderate degradation**

## Reproducibility gates

- Pre-HLD frozen VLD/CLD reproduction: **PASS**
- Pre-HLD manifest verification: **34/34 entries matched**
- Pre-HLD regression suite: **37 passed, 0 failed, 2 warnings**
- Post-HLD frozen VLD/CLD reproduction: **PASS**
- Post-HLD regression suite: **37 passed, 0 failed, 2 warnings**
- Frozen core hashes after HLD: **34/34 unchanged against Git `HEAD`**

## HLD integrity and scoring boundary

- Raw HLD events: **8,934**
- Raw event IDs unique: **Yes**
- Raw and label event IDs match one-to-one: **Yes**
- True identifier overlap with CHR, VLD, or CLD: **0**
- Label columns in HLD features: **0**
- Frozen feature-schema match: **Exact**
- Missing/extra feature columns: **0 / 0**
- Numeric NaN count: **0**
- Labels opened during feature generation or scoring: **No**
- Predictions persisted before label join: **Yes**

The pre-existing holdout feature file lacked 17 columns introduced before the
Candidate 33 freeze. Raw HLD events and labels were not regenerated. Features
were rebuilt from the unchanged raw HLD using the frozen preprocessing code,
feature schema, and observed entity/peer/global profile artifacts.

## Final binary metrics

| Metric | HLD |
|---|---:|
| Precision | 68.50% |
| Recall | 87.82% |
| F1 | 76.97% |
| PR-AUC | 0.8362 |
| ROC-AUC | 0.9705 |
| FPR | 0.718% |
| False-negative rate | 12.18% |
| Accuracy | 99.08% |
| Balanced accuracy | 93.55% |
| MCC | 0.7712 |
| TP / FP / TN / FN | 137 / 63 / 8,715 / 19 |
| Alerts per 10,000 events | 223.86 |

## Analyst-budget metrics

| Budget | Alerts | TP | FP | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| Top 0.5% | 45 | 44 | 1 | 97.78% | 28.21% |
| Top 1% | 90 | 86 | 4 | 95.56% | 55.13% |
| Top 2% | 179 | 132 | 47 | 73.74% | 84.62% |

## Campaign metrics

- Campaign precision: **65.47%**
- Campaign recall: **82.67%**
- Malicious campaigns surfaced: **62 of 75**
- Raw alerts: **200**
- Correlated alert groups: **139**
- Duplicate alert reduction: **61 alerts (30.50%)**

Campaign precision is the proportion of predicted correlation groups containing
at least one malicious event.

## Per-class HLD recall

The binary detection recall column measures whether the malicious event
generated an alert. Final-category recall additionally requires the alert to
receive the correct attack category.

| Attack category | Support | Binary detection recall | Final-category recall |
|---|---:|---:|---:|
| Brute force | 26 | 96.15% | 92.31% |
| Credential misuse | 20 | 100.00% | 85.00% |
| Credential stuffing | 26 | 100.00% | 100.00% |
| Device spoofing | 20 | 100.00% | 100.00% |
| Impossible travel | 20 | 35.00% | 25.00% |
| Lateral movement | 24 | 79.17% | 25.00% |
| Low-and-slow exfiltration | 20 | 100.00% | 100.00% |

Impossible-travel recall is the principal generalization concern. It is below
50%, but not zero; therefore it triggers moderate rather than severe
degradation under the prescribed rules.

## Cold-start and profile-source breakdown

All HLD identities are new relative to the frozen CHR profile baselines.

| Group | Support | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| New | 8,934 | 68.50% | 87.82% | 76.97% | 0.718% |
| Probationary | 0 | N/A | N/A | N/A | N/A |
| Established | 0 | N/A | N/A | N/A | N/A |
| Entity profile | 0 | N/A | N/A | N/A | N/A |
| Peer profile | 8,833 | 64.41% | 89.06% | 74.75% | 0.724% |
| Global profile | 101 | 100.00% | 82.14% | 90.20% | 0.000% |

## Unknown routing

The HLD contains no explicitly held-out or unknown-labelled attack category, so
unknown precision, recall, F1, and held-out structural-variant performance are
**not independently measurable on this HLD**.

Using the frozen operational rule—an alert is routed as
`suspicious_unknown` when the calibrated classifier predicts normal:

- Unknown-labelled support: **0**
- False-unknown rate on normal events: **0.137%**
- Known attacks routed unknown: **7 of 156 (4.49%)**
- Held-out structural-variant performance: **N/A**

No HLD-derived unknown-routing threshold was introduced.

## Comparison with frozen validation populations

| Metric | VLD | CLD | HLD | HLD vs VLD |
|---|---:|---:|---:|---:|
| Precision | 75.00% | 92.16% | 68.50% | -6.50 pp |
| Recall | 90.74% | 90.97% | 87.82% | -2.92 pp |
| F1 | 82.12% | 91.56% | 76.97% | -5.16 pp |
| PR-AUC | 0.8741 | 0.9403 | 0.8362 | -0.0379 |
| ROC-AUC | 0.9880 | 0.9955 | 0.9705 | -0.0174 |
| FPR | 0.502% | 0.204% | 0.718% | +0.216 pp |
| Campaign recall | 88.00% | 92.00% | 82.67% | -5.33 pp |
| Top-1% recall | 59.88% | 39.35% | 55.13% | -4.75 pp |

## Classification

The prescribed rules classify this result as **moderate degradation**:

- HLD F1 is between 0.70 and 0.80.
- Impossible-travel recall is below 50%.
- HLD FPR remains below 2%.
- No major attack class has zero binary recall.

There is no rule-defined severe generalization failure. Candidate 33 remains
frozen; no threshold, weight, feature, model, calibration, cutoff, seed,
preprocessing, or generator change was made after observing HLD performance.
