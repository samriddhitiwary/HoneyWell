# Implementation Plan - CyVerSec (Final Version)

CyVerSec is an explainable behavioral threat detection platform built for the Honeywell Hackathon. It models normal behavioral baselines for users, service accounts, and edge devices, processes sequential events, and flags anomalous behaviors in near real-time, outputting calibrated risk scores (0-100) and explainable risk factor breakdowns.

---

## 1. Functional MVP vs. Advanced Feature Boundary

To manage risk and ensure a fully runnable, complete prototype, we define clear boundaries for implementation depth:

### Mandatory Functional MVP
These components must work end-to-end:
1. **Synthetic-Data Generator**: Generating baseline and attack records with configurations.
2. **Attack Injectors**: Brute force, impossible travel, credential stuffing, credential misuse, lateral movement, device spoofing, low-and-slow exfiltration, insider drift.
3. **Feature Engineering**: Modular features (temporal, geo, auth, device, resource, rolling, network/source-IP, graph, and sequence builder).
4. **Hierarchical Baselines**: Entity, peer-group, and global behavioral profiles.
5. **Rule Engine**: Threshold-based deterministic checks with config-driven thresholds.
6. **Isolation Forest**: Unsupervised model trained on normal profile events.
7. **Attack Classifier**: Tree-based classifier mapping events to attack categories.
8. **Risk Fusion**: 0-100 risk score calculation using weighted inputs.
9. **Explainability Level 1 & 3**: Human-readable reason codes and historical comparisons.
10. **FastAPI Scoring Endpoints**: Sync event and batch scoring.
11. **Streamlit SOC Console**: All 7 pages (Overview, Alert Queue, Alert Investigation, Entity History, Relationship Graph, Model/Drift Monitoring, Analyst Feedback).
12. **Top-1% Alert Budget Evaluation**: Metrics calculations and figures.
13. **Cold-Start Evaluation**: Separate split and statistics.
14. **Concept-Drift Demonstration**: Adapt profile and record change in false positive rate.
15. **Submission ZIP**: Fully packaging script and verifying content completeness.

### Required Lightweight Advanced Components
These components must exist but use computationally lightweight configurations:
* **GRU Sequence Model**: PyTorch GRU using small sequences (length 10) and low epoch count (2-5 epochs).
* **NetworkX Graph Detector**: Light feature extractor calculating node degrees and new edges.
* **SHAP Explanations**: Approximate/fast tree SHAP on the multiclass classifier.
* **Real-time Event Simulator**: Fast event generator publishing to the API scoring endpoint.
* **Analyst Feedback Integration**: Update profile boundaries or accelerate quarantine transition when feedback is logged.

### Production-Design-Only Components (Documentation Only)
The system will document but NOT implement:
* Streaming message bus (Kafka/Event Hubs)
* Distributed scheduling (Kubernetes/YARN)
* Production-grade feature store (Feast)
* Distributed caching (Redis cluster)
* SIEM or SOAR integrations
* Automatic destructive actions (e.g., locking Active Directory accounts automatically)

---

## 2. Modular Preprocessing Architecture

To ensure testability and prevent an oversized preprocessing module, the pipeline is divided as follows:

* `src/cyversec/preprocessing/cleaner.py` - Standardize values, handle nulls, filter raw events.
* `src/cyversec/preprocessing/temporal_features.py` - Cyclical hour/weekday, off-hours, time-deltas.
* `src/cyversec/preprocessing/geo_features.py` - Haversine distance, speed, concurrent locations.
* `src/cyversec/preprocessing/auth_features.py` - Failure counts, rolling status ratios, source-IP statistics:
  - Number of entities attempted from one IP
  - Number of source IPs used by one entity
  - Failed accounts per source IP
  - Source-IP reputation or rarity
  - New source IP indicator
  - IP fan-out within 5, 15, and 60 minutes
  - Shared fingerprint across many entities
  - Success following cross-account failures
* `src/cyversec/preprocessing/device_features.py` - Mismatches for OS, firmware, MAC hashes.
* `src/cyversec/preprocessing/resource_features.py` - Sensitivity, novelty flags, privilege metrics.
* `src/cyversec/preprocessing/session_features.py` - Session durations, bytes deviations.
* `src/cyversec/preprocessing/rolling_features.py` - Multi-window rolling event and bytes aggregations.
* `src/cyversec/preprocessing/graph_features.py` - NetworkX graph-derived edge/node rarity.
* `src/cyversec/preprocessing/sequence_builder.py` - Windowing and formatting for the GRU model.
* `src/cyversec/preprocessing/pipeline.py` - Orchestrator coordinating all feature modules.

---

## 3. Data Leakage, Label Protection, and Chronological/Campaign Splitting

### Ground-Truth Separation
Fields `label`, `anomaly_type`, and `attack_campaign_id` will be physically separated immediately after generation and saved under `data/ground_truth/event_labels.csv`. Features will be stored in `data/processed/events_features.parquet`.
* We will implement `test_no_ground_truth_columns_in_model_features` which asserts that ground-truth columns are not in the inputs passed to models during training or inference.

### Chronological and Campaign-Level Splitting
To resolve potential conflicts between strict chronological splitting and campaign isolation:
1. Define chronological split boundaries (60/20/20).
2. If an attack campaign crosses a split boundary, move the complete campaign into the split containing its first event, or regenerate the campaign so that it lies entirely within one split.
3. Normal events remain strictly chronological.
4. Verify disjointness of campaign IDs across splits:
   * `train_campaign_ids ∩ validation_campaign_ids = empty`
   * `train_campaign_ids ∩ test_campaign_ids = empty`
   * `validation_campaign_ids ∩ test_campaign_ids = empty`

### Campaign Holdout Testing
We will evaluate model generalization by training on certain attack parameters and testing on modified variants:
* Train brute force at 10–20 attempts per minute, test at 5–10 attempts per minute.
* Train exfiltration over 5 days, test exfiltration over 12 days.
* Train lateral movement with one resource sequence, test with unseen resource sequences.

---

## 4. Class-Imbalance Handling and Model Calibration

* **Isolation Forest**: During offline experimentation, ground-truth labels are used to select trusted normal training events. At inference time, the Isolation Forest receives no labels and scores every event independently.
* **Supervised Models**: Classifier uses class weights to avoid bias.
* **GRU Model**: Trains using class-weighted CrossEntropyLoss.
* **Probability Calibration**:
  * The multiclass classifier output probabilities will be calibrated on validation data using `CalibratedClassifierCV` (Platt scaling or Isotonic regression).
  * The risk score itself will be treated as a **normalized composite risk score** (prioritization score), whereas classification confidence is the calibrated class probability.
* **Evaluation Metrics**: Macro F1, PR-AUC, and Recall-at-Top-1% will be the primary metrics. Overall accuracy will not be presented as the main metric because normal events dominate the dataset.

---

## 5. Unknown Anomaly and Insider Drift Handling

### Unknown-Anomaly Logic
Events with high Isolation Forest or high statistical deviation, but low classifier confidence for known attack categories, are labeled as:
* `anomaly_detected = true`
* `attack_category = "suspicious_unknown"`
* `classification_confidence = low`

### Insider Drift Treatment
Insider drift will be marked as `label = "ambiguous"` and `anomaly_type = "insider_drift"`. It is excluded from the primary attack classifier. Instead, it is used to evaluate false-positive reduction, concept drift adaptation, and quarantine release logic.

---

## 6. Concept Drift, Profile Quarantine, and Analyst Feedback

### Concept Drift Safety
Profiles will prevent baseline poisoning via:
1. **High-Risk Exclusion**: An event can update a behavioral profile only when:
   * `risk_score < configured_profile_update_threshold` (e.g. threshold range 30-40)
   * `anomaly_detected = false`
   * No high-severity rule triggered
   * Classifier confidence for attack categories is below threshold
   * Event is not part of an active investigation
   * Analyst has not marked it suspicious
   * Behavior has repeated safely over the observation window
2. **Quarantine Logic**: Candidate behaviors (e.g., new device or location) go to quarantine first.
3. **Repeated Benign Evidence**: Remains quarantined for a default threshold period/event count, and is only accepted if no anomalies are detected during this period.
4. **Analyst Feedback Integration**: Analyst feedback marked as “Expected Behaviour” may accelerate quarantine review, but the behavior must still pass validation checks, profile-consistency checks, and a minimum observation threshold before entering the trusted baseline.

### Drift Evaluation Metrics
Compare False Positive Rates across four stages:
* Stage 1: Before behavioral change (baseline false-positive rate)
* Stage 2: Immediately after change (temporary false-positive increase)
* Stage 3: After safe adaptation (recovery in false-positive rate)
* Stage 4: Attack mixed with drift (whether malicious behavior remains detected)

---

## 7. Cold-Start Logic and Evaluation

A subset of entities will be held out from training entirely. For these unseen entities:
* Inference uses global and peer-group baselines.
* Profile maturity and confidence scores are set to low.
* Alerts will carry cold-start indicators:
  - `profile_source`: `global` | `peer` | `entity`
  - `profile_maturity`: `new` | `probationary` | `established`
  - `profile_confidence`: `0.0–1.0`
  - `cold_start_applied`: `true` | `false`

Evaluate separately on unseen entities: F1, false-positive rate, and recall for attacks.

---

## 8. Output Contract, SHAP, and API Endpoints

### Risk Score Output Contract
Every inference call must return the following schema:
```json
{
  "event_id": "EVT-001",
  "anomaly_detected": true,
  "anomaly_score": 0.94,
  "risk_score": 91,
  "risk_level": "Critical",
  "attack_category": "impossible_travel",
  "classification_confidence": 0.88,
  "alternative_categories": [
    {"category": "credential_misuse", "confidence": 0.09}
  ],
  "engine_scores": {
    "rules": 0.95,
    "statistical": 0.89,
    "isolation_forest": 0.86,
    "sequence": 0.81,
    "graph": 0.54
  },
  "top_reasons": ["Impossible-travel detected between consecutive locations"],
  "historical_comparisons": [
    {
      "feature": "geo_velocity",
      "current_value": "7,286 km/h",
      "historical_baseline": "Below 900 km/h",
      "deviation_score": 0.98
    }
  ],
  "sequence_context": {
    "sequence_length": 10,
    "rare_transitions": 3,
    "privileged_actions": 2,
    "sequence_summary": [
      "login",
      "resource_discovery",
      "privileged_endpoint_access",
      "device_enumeration"
    ]
  },
  "recommended_action": "Revoke session tokens and initiate step-up authentication.",
  "profile_source": "entity",
  "profile_confidence": 0.93,
  "model_version": "1.0.0",
  "profile_version": "1.0.2",
  "feature_schema_version": "1.0",
  "threshold_version": "1.0",
  "inference_timestamp": "2026-07-25T14:47:00",
  "degraded_mode": false
}
```

### Risk-Fusion Formula
* `Base Risk = 0.20 * Rules + 0.20 * Statistical + 0.20 * Isolation Forest + 0.20 * GRU Sequence Score + 0.10 * Graph Score + 0.10 * Resource Criticality`
* Apply bounded contextual modifiers (e.g. VPN presence reduces impossible-travel weight, success following brute-force increases score).
* Ensure weights sum to 1.0, engine scores are bounded 0 to 1, and the final risk score is scaled to 0-100.

### SHAP vs. Risk Separation
* **SHAP**: Used solely to explain feature influence on the multiclass classifier.
* **Risk Engine Contributions**: Expressed as normalized risk points contributed by each engine (Rules, Statistical, Isolation Forest, GRU, Graph) summing to the final score.

### Graceful Degradation
If GRU or SHAP are missing, degrade gracefully:
* Renormalize weights across available engines.
* Set `degraded_mode = true` in response.

### API Endpoints
* `GET /health` & `GET /ready`
* `POST /api/v1/events/score`
* `POST /api/v1/events/batch-score`
* `POST /api/v1/events/stream-simulate`
* `GET /api/v1/alerts` & `GET /api/v1/alerts/{alert_id}`
* `PATCH /api/v1/alerts/{alert_id}/status`
* `GET /api/v1/entities/{entity_id}` & `GET /api/v1/entities/{entity_id}/timeline` & `GET /api/v1/entities/{entity_id}/profile` & `GET /api/v1/entities/{entity_id}/relationships`
* `POST /api/v1/feedback`
* `GET /api/v1/metrics/overview` & `GET /api/v1/metrics/models` & `GET /api/v1/metrics/drift`
* `POST /api/v1/demo/run-scenario/{scenario}`

---

## 9. Latency and Throughput Targets

* Median inference latency: below 200 ms per event
* P95 inference latency: below 500 ms per event
* Local throughput: at least 10 events per second
* Optimization: All events receive fast scoring. Only alert-worthy events (risk score >= 30) generate full SHAP explanations.

---

## 10. Alert Budget and Ablation Metrics

### Alert Budget Calculations
Evaluate Precision and Recall at top 0.5%, 1%, and 2% highest-risk events.
* `Precision@1% = True anomalies in highest-risk 1% of events ÷ Number of events in highest-risk 1%`
* `Recall@1% = True anomalies in highest-risk 1% of events ÷ Total true anomalies in test set`

### Ablation / Comparison Study
Compare:
1. Rules Only
2. Statistical Baseline Only
3. Isolation Forest Only
4. GRU Only
5. Rules + Isolation Forest
6. Hybrid Without Graph
7. Full Hybrid

---

## 11. Proposed Changes by Component

| Component | Files | Responsibility | Completion evidence |
| :--- | :--- | :--- | :--- |
| **Synthetic generation** | `generator.py`, `attack_injector.py`, `profiles.py` | Normal events, campaign chronological split, all attack injectors. | Dataset validation report, disjoint train/val/test campaigns. |
| **Feature engineering** | `src/cyversec/preprocessing/*` | Modular preprocessing (temporal, geo, auth, device, resource, rolling, IP network, graph, and sequence builder). | Feature matrices containing no label leakage. |
| **Behavioral profiling** | `src/cyversec/profiling/*` | Hierarchical baselines, deviation scoring, cold-start handling. | Profile baseline tests, cold-start metrics. |
| **Detection Engine** | `src/cyversec/detection/*` | Rules, Isolation Forest, PyTorch GRU sequence model, NetworkX graph, risk fusion, calibration. | Evaluated model metrics, ablation results, latency checks. |
| **Explainability** | `src/cyversec/explainability/*` | Reason codes, comparisons list, SHAP extraction, recommendations. | Explanation-quality tests validating top reasons/baselines. |
| **Concept Drift** | `src/cyversec/drift/*` | Quarantine monitoring, safe baseline update rules. | Drift stage false-positive comparison table. |
| **Dashboard** | `src/cyversec/dashboard/*` | 7 dashboard pages, sorting, filtering, demo controls. | Functional UI screens, exported screenshots. |
| **Persistence & API** | `src/cyversec/storage/*`, `src/cyversec/api/*` | FastAPI app, SQLite database tables and indexes. | API unit tests, test coverage results. |
| **Packaging & Reports** | `Makefile`, `scripts/create_submission_zip.py`, `Dockerfile` | Technical reports, slide mapping, Docker support, ZIP packaging. | Generated PDF reports, submission ZIP completeness check. |

---

## 12. Verification Plan

### Automated Tests
- Run `pytest` to verify:
  - Every required attack type exists.
  - No label columns reach models (`test_no_ground_truth_columns_in_model_features`).
  - No campaign overlap across all splits.
  - Risk score is within bounds (0-100).
  - Models persist and reload correctly.
  - GRU handles padding.
  - API rejects invalid events and supports filters.
  - Quarantined profile changes do not update immediately.
- Run the build/smoke checks to guarantee models and databases seed properly.

### Manual Verification
- Test Streamlit pages against running FastAPI app:
  - Open SOC Overview
  - Verify Alert investigation and recommendations display
  - Verify Feedback submits successfully and modifies profile updates
- Verify submission packaging.
- Check that no `TODO`, `pass` placeholders, or `RESULT_PENDING` markers remain in the codebase.
