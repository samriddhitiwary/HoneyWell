# CyVerSec Technical Report

## Explainable AI for Adaptive Behavioral Threat Detection

**Evidence freeze:** 25 July 2026  
**Tagline:** Learn normal. Detect deviation. Explain risk. Adapt continuously.

## 1. Executive summary

CyVerSec is a working behavioral threat-detection prototype for users, service
accounts, and edge devices. It combines deterministic rules, observed behavioral
deviation, Isolation Forest, a CPU GRU, graph novelty, and resource criticality.
Weights and operating thresholds are frozen on an identity-disjoint validation
population. The untouched identity-disjoint holdout contains 8,934 events and 156
malicious events. Balanced-mode holdout performance is precision 53.64%, recall
37.82%, F1 44.36%, PR-AUC 0.4438, ROC-AUC 0.8960, and FPR 0.581%.

The result is credible rather than uniformly strong. Device spoofing and lateral
movement remain weak. A deliberately held-out lateral-movement class was not routed
as unknown. Those limitations are visible, not hidden.

## 2. Problem and threat model

Enterprise identity and OT telemetry is extremely imbalanced. Analysts need a small,
ranked queue, not a classifier that labels every unusual event malicious. CyVerSec
assumes events may contain compromised credentials, spoofed devices, unusual
relationships, burst attacks, and gradual exfiltration. Synthetic labels are stored
separately and never enter features.

## 3. Requirements

The implementation covers synthetic generation, seven confirmed attack families,
ambiguous insider drift, hierarchical profiles, sequence and graph analysis,
classification, explanation, drift quarantine, analyst feedback, API, persistence,
seven dashboard pages, reproducible evaluation, and packaging. Evidence mappings are
in `artifacts/REQUIREMENTS_TRACEABILITY.md`.

## 4. System architecture

Raw event -> cleaning -> causal features -> entity/peer/global baseline -> rules +
Isolation Forest + GRU + graph -> validation-selected fusion -> calibrated attack
category -> local explanation -> persisted alert -> analyst feedback/quarantine.

## 5. Data schema

Raw telemetry includes identity, timestamp, network, geography, resource, action,
authentication, session, transfer, command, and device attributes. Ground truth is a
separate table keyed by unique population-scoped `event_id`.

## 6. Synthetic-data assumptions

Normal behavior is role-, entity-type-, location-, device-, resource-, time-, and
volume-dependent. Every population contains the same enterprise resource taxonomy
but uses different exact identifiers, devices, fingerprints, IP pools, entities,
campaigns, and command namespaces. This avoids both trivial exact-ID reuse and
artificial omission of entire normal resource classes.

## 7. Attack taxonomy

Confirmed malicious labels are brute force, impossible travel, credential stuffing,
credential misuse, lateral movement, device spoofing, and low-and-slow exfiltration.
Insider drift is deliberately label-negative and excluded from confirmed attack
classes.

## 8. Dataset independence

CHR versus HLD exact overlaps are zero for entity IDs, campaign IDs, device IDs,
fingerprints, source IPs, resource identifiers, and command sequences. Eleven
resource types overlap intentionally because both populations model the same
enterprise schema. The machine-readable proof is
`reports/tables/dataset_disjointness.csv`.

## 9. Temporal splitting

CHR contains 30,851 events: 10,360 train, 10,203 validation-time-window, and 10,288
test. Boundaries are strict:

- train maximum `2026-07-07T23:59:28.205238` is before validation minimum
  `2026-07-08T00:01:07.720711`;
- validation maximum `2026-07-14T23:59:25.133299` is before test minimum
  `2026-07-15T00:01:12.659968`.

Campaigns are generated inside their windows and never reassigned afterward.

## 10. Feature engineering

Temporal, geographic, authentication, device, resource, session, rolling, and graph
features are computed in timestamp order. Rolling windows include only history up to
the current event. Current graph features are recorded before a trusted edge update.
Tests prove that appending a future event cannot change an earlier graph feature.

## 11. Behavioral profiles

Hidden generator profiles are used only to synthesize events. Model baselines are
learned from 10,183 trusted-normal CHR training events. Frozen entity, role/department
peer, and entity-type global profiles are persisted under `data/processed/`.

## 12. Cold start

CLD entities are absent from model training and trusted profile creation. They begin
with peer/global baselines, progress through probation after approved benign
observations, and mature after ten observations. Measured FPR falls from 32.35% on
the first 82 events to 2.95% during probation and 0.041% when established. The large
first-event FPR is a documented weakness.

## 13. Rules

Rules cover bursts/failures, source-IP fan-out, travel velocity, off-hours misuse,
relationship traversal, device mismatch, and cumulative transfer behavior.
Thresholds are versioned in `config/thresholds.yaml`.

## 14. Isolation Forest

Isolation Forest is fit only on trusted-normal training rows. The artifact contains
its preprocessing schema and score direction; scores are clipped to [0,1], with one
meaning more anomalous.

## 15. GRU

The one-layer CPU GRU receives left-padded, chronologically ordered 10-event
sequences. It uses class-weighted `BCEWithLogitsLoss`. The final recorded epoch has
training loss 1.1033 and validation loss 0.8583. Weights and history reload from the
persisted checkpoint.

## 16. Graph intelligence

The graph captures entity-resource relations incrementally. Exact relations support
established entities; unseen entities use peer-approved resource types so namespaces
do not cause universal false novelty.

## 17. Attack classifier

A class-weighted Random Forest is trained on confirmed CHR categories plus normal.
Lateral movement has training support. Insider drift maps to normal. On all HLD events
macro F1 is 0.6340 and weighted F1 is 0.9894; on the 156 truly malicious events,
attack-type macro F1 is 0.5095 and weighted F1 is 0.5987.

## 18. Probability calibration

Sigmoid calibration uses only the disjoint VLD population (9,147 events, 155
malicious). Binary attack-probability Brier/ECE are 0.00621/0.00364 on VLD and
0.00601/0.00573 on HLD. Calibration applies to category probabilities, not the fused
risk score.

## 19. Risk fusion

Validation search selected weights: rules 0.05, statistical 0.05, Isolation Forest
0.05, sequence 0.75, graph 0.05, and resource criticality 0.05. The risk score is a
ranking score, not a probability. Missing engines are excluded and active weights
renormalize; responses identify degraded mode and unavailable engines.

## 20. Explainability

Every alert-worthy live response contains rule evidence, observed-baseline
comparisons, sequence context, engine scores, action guidance, and up to five local
SHAP influences from the persisted base Random Forest.

## 21. Concept drift

An executable DRF experiment scores stable behavior, label-negative shift,
approved adaptation, and attacks during/after drift. Stable FPR is 1.774%; the 20
shift events and 12 post-adaptation events produced 0% measured FPR. Attack recall
during/after drift is 44.44% on 36 events. Ten approved observations promote a
trait; no malicious event ID is eligible for adaptation.

## 22. Analyst feedback

Feedback and alert status persist in SQLite. High-risk or rule-triggered traits
cannot enter trusted profiles. Low-risk observations enter quarantine and require
observation/time gates before promotion.

## 23. API

FastAPI exposes health/readiness, single and batch scoring, alerts, entity profile,
timeline, relationships, feedback, metrics, and demo controls. Live scoring uses the
frozen balanced threshold (52.93 on the 0-100 API scale).

## 24. Dashboard

Seven Streamlit pages implement SOC Overview, Alert Queue, Alert Investigation,
Entity History, Relationship Graph, Model and Drift Monitoring, and Analyst Feedback.
Pages consume API/database records rather than report constants.

## 25. Experimental protocol

Base training uses CHR train. GRU loss monitoring uses the later CHR window.
Classifier calibration, fusion weights, and three operating thresholds use only VLD.
HLD is scored once as final independent evidence. All ablations use the same HLD
labels and validation threshold policy, and raw predictions are persisted.

## 26. Binary results

Balanced HLD results at threshold 0.529335: TP 59, FP 51, TN 8,727, FN 97;
precision 0.5364, recall 0.3782, F1 0.4436, PR-AUC 0.4438, ROC-AUC 0.8960,
FPR 0.00581, and 123.1 alerts per 10,000 events.

## 27. Classification results

Brute force, credential misuse, credential stuffing, and low-and-slow exfiltration
classify strongly. Device spoofing has zero recall and lateral movement has very low
recall in the full per-class table. These categories need richer variants and
representation learning.

## 28. Alert budget

At 0.5%, 1%, and 2% budgets, HLD precision/recall are respectively
75.56%/21.79%, 57.78%/33.33%, and 41.34%/47.44%. The 1% queue contains 90 events:
52 true positives and 38 false positives.

## 29. Campaign correlation

At balanced threshold, 110 event alerts correlate into 66 analyst alerts, a 40%
duplicate reduction. Thirty of 75 ground-truth malicious campaign IDs are surfaced:
true campaign recall 40.0% and campaign precision 59.09%.

## 30. Cold-start results

Unseen/probationary/established precision is 63.33%/67.86%/75.00%; recall is
39.58%/26.76%/23.08%. Support is 82/376/7,289 events. Confidence is measured from
the actual profile path, not assigned in the report.

## 31. Drift results

See section 21 and `reports/predictions/drift_stages.parquet`. The adaptation
experiment uses a synthetic approval oracle for known-benign enrollment and therefore
measures mechanism safety, not unsupervised approval quality.

## 32. Ablation

Seven genuine configurations persist raw HLD predictions. GRU-only is strongest
individually (PR-AUC 0.4437, F1 0.4533). The full hybrid is slightly better ranked
by PR-AUC (0.4438) but slightly lower F1 (0.4436), showing that current auxiliary
engines add limited thresholded value.

## 33. Unknown anomalies

Lateral movement was removed from a separate classifier and evaluated on 24 HLD
events. At the frozen balanced binary threshold, recall and
`suspicious_unknown` recall are both 0%. Mean classifier confidence is 0.993, showing
overconfident misrouting. Unknown-anomaly handling is not acceptance-complete.

## 34. Latency

After warm-up, 500 varied service events measure median/p95/average 116.4/156.6/122.9
ms (8.14 events/s). Fifty local explanations measure 6.0/13.2/7.25 ms. One hundred
FastAPI requests measure 117.3/144.2/122.3 ms (8.18 events/s). These include actual
preprocessing, database access, models, fusion, serialization, persistence, and
conditional explanation.

## 35. Testing

The saved suite reports 37 passed, zero failures/errors/skips in 7.03 seconds. Two
warnings concern a deprecated datetime helper in a test and low support in a tiny
classifier unit fixture.

## 36. Security and privacy

The package contains synthetic data only, no credentials, and no environment secrets.
Ground truth is physically separated. Baseline updates are poison-resistant through
risk, rule, quarantine, count, and time gates.

## 37. Limitations

HLD recall is 37.82%; device spoofing, lateral movement, and unknown routing are weak.
First-event cold-start FPR is high. Synthetic generators still share semantic schemas
and injector code. Latency is suitable for event-driven review but not high-volume
streaming without batching and model-serving optimization. The official Honeywell
binary slide template was not present, so the deck uses a Honeywell-inspired visual
system rather than claiming template fidelity.

## 38. Reproduction

Run generation, causal preprocessing, VLD/HLD generation, training, evaluation,
cold-start, drift, latency, tests, report export, packaging, then verification. Exact
commands and outcomes are recorded in `artifacts/EXPERIMENT_LOG.md`.

## 39. Conclusion

CyVerSec is a reproducible, explainable prototype with strong ranking at a 1% SOC
budget and honest operational limits. It is ready with documented limitations, not a
production claim.
