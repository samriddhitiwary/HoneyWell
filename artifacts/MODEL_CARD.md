# CyVerSec Model Card

## Intended use

Rank behavioral security events for analyst review and provide evidence-rich
investigation context. Not intended for autonomous account termination.

## Components

Rules, observed deviations, Isolation Forest, CPU GRU, graph heuristic, resource
criticality, and a sigmoid-calibrated Random Forest attack classifier.

## Training and selection

- Isolation Forest: 10,183 trusted-normal CHR training events.
- GRU and classifier base model: CHR train.
- Classifier calibration, fusion weights, thresholds: identity-disjoint VLD only.
- Final evidence: untouched identity-disjoint HLD.

## Operating point

Balanced threshold 0.529335 offline / 52.9335 on the API 0-100 scale. Holdout
precision 0.5364, recall 0.3782, F1 0.4436, FPR 0.00581.

## Safety

Missing engines are removed and weights renormalized. Alerts expose degraded mode.
Profile updates exclude malicious/high-risk observations and use quarantine gates.

## Known failure modes

See `artifacts/LIMITATIONS.md`, especially device spoofing, lateral movement,
unknown routing, and first-event cold start.
