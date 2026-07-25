# CyVerSec Presentation Content

## 1. Title

CyVerSec - Explainable AI for Adaptive Behavioral Threat Detection  
Learn normal. Detect deviation. Explain risk. Adapt continuously.

## 2. The problem

Enterprise and OT telemetry is overwhelmingly normal. Static signatures miss
behavioral abuse; unconstrained anomaly detection floods analysts. The operating
question is not only "is this odd?" but "which few events deserve review, why, and
what should happen next?"

## 3. SOC persona and use cases

The Tier-2 analyst needs a ranked queue, evidence, entity history, relationships,
safe feedback, and explicit degraded-mode status. CyVerSec covers compromised
credentials, travel anomalies, distributed stuffing, misuse, lateral movement,
device spoofing, and slow exfiltration.

## 4. Solution overview

Observe telemetry -> build causal entity/peer/global context -> score six engines ->
fuse at a validation-frozen operating point -> calibrate attack category -> explain
and correlate -> quarantine safe adaptation.

## 5. Synthetic data and taxonomy

CHR 30,851 events; VLD 9,147; HLD 8,934. HLD contains 156 malicious events across
75 campaigns plus 20 label-negative drift events. Exact identity, campaign, device,
fingerprint, IP, resource, and command identifiers are disjoint.

## 6. Architecture

FastAPI + SQLite + Streamlit; modular preprocessing; rules, Isolation Forest, GRU,
graph, Random Forest; versioned configs; persisted predictions and evidence.

## 7. Hybrid detection

Validation-selected weights are 75% sequence and 5% for each other path. Missing
engines renormalize rather than silently contributing zero. The score is a ranking
score, not a probability.

## 8. Sequence and graph intelligence

The GRU consumes ordered 10-event histories and is the strongest individual engine.
The graph is updated only after current-event features are recorded. Peer semantic
resource types protect unseen namespaces from universal novelty.

## 9. Cold start and drift

Unseen -> peer/global -> probation -> established. FPR drops from 32.35% on first
events to 2.95% in probation and 0.041% when established. Drift traits require ten
approved observations; malicious IDs never enter adaptation.

## 10. Explainable risk alert

Every live alert can show engine scores, rules, historical comparisons, sequence
context, calibrated category confidence, local SHAP influences, recommended action,
profile source/confidence, threshold, and unavailable engines.

## 11. SOC console

Seven views: Overview, Alert Queue, Investigation, Entity History, Relationship
Graph, Model/Drift Monitoring, Analyst Feedback.

## 12. Verified evaluation

Balanced HLD: precision 53.64%, recall 37.82%, F1 44.36%, PR-AUC 0.4438,
ROC-AUC 0.8960, FPR 0.581%. Top 1%: 57.78% precision, 33.33% event recall,
37.33% campaign recall.

## 13. Scalability and Honeywell relevance

Measured API p95 is 144.2 ms and explanation p95 is 13.2 ms. The modular design
supports Honeywell identity, cloud, and OT event sources; batching/model serving are
the next scale step.

## 14. Limitations and roadmap

Improve device spoofing, lateral movement, unknown rejection, first-event cold
start, real telemetry validation, and streaming throughput. Current status: ready
with documented limitations.
