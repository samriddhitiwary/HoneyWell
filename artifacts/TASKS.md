# CyVerSec Checklist

## Evaluation Remediation Phase

Starting evidence (2026-07-25):

- [x] Recover workspace state; repository has no `.git` metadata.
- [x] Record audited baseline: current holdout has 6,024 rows, 176 malicious events, 25
  label-negative insider-drift rows, and 95 campaigns.
- [x] Record audited baseline metrics at hardcoded threshold 50: precision 87.8%, recall
  20.5%, F1 33.2%, PR-AUC 0.421, ROC-AUC 0.890, FPR 0.085%.
- [x] Record known invalid evidence: overlapping holdout identities, non-strict temporal
  split, uncalibrated classifier, synthetic ablation rows, hardcoded drift rows,
  low-frequency rather than unseen cold-start grouping, and partial latency benchmark.
- [x] Establish persisted baseline test output: 24 passed, 0 failed, 1 warning.

Dependency-aware execution order:

1. [x] Independent population namespaces and strict causal split generation.
2. [x] Automated disjointness, campaign-support, and temporal-boundary evidence.
3. [x] Prior-only graph/rolling/sequence features and observation-learned baselines.
4. [ ] True unseen cold-start population and profile fallback metadata.
5. [x] Lateral-movement training support and explicit insider-drift treatment.
6. [x] Validation-only probability calibration and persisted model metadata.
7. [x] Missing-engine risk-weight renormalization.
8. [ ] Validation-only risk-weight and operating-threshold selection.
9. [ ] One genuine evaluation pipeline with raw predictions and campaign IDs.
10. [ ] Measured ablation, unknown-anomaly, cold-start, drift, and latency studies.
11. [ ] Live explanation integration and application validation.
12. [ ] Expanded tests with saved machine-readable evidence.
13. [ ] Evidence-backed reports, presentation exports, screenshots, and submission ZIP.

Acceptance evidence:

- [x] `reports/tables/dataset_disjointness.csv`
- [ ] `reports/tables/risk_weight_search.csv`
- [ ] `config/selected_risk_weights.yaml`
- [ ] `reports/predictions/*.parquet`
- [ ] genuine calibration, ablation, cold-start, drift, campaign, and latency outputs
- [ ] `artifacts/test_run.txt` and `reports/tables/test_summary.csv`
- [ ] final PDFs and verified ZIP

## Phase 1 — Foundations
- [x] Initialize repository structure and configs
- [x] Setup settings, schema definitions, and SQLAlchemy models
- [x] Establish logging configurations and requirements files
- [x] Setup `requirements.txt` and project configuration settings
- [ ] Create Python environment and verify installation (pip install)

## Phase 2 — Synthetic Data
- [ ] Implement entity profile generator (`profiles.py`)
- [ ] Implement normal baseline behavior generator (`normal_generator.py`)
- [ ] Implement attack campaign injectors (all 8 categories + insider drift)
- [ ] Implement separation of features and ground-truth labels
- [ ] Implement campaign-aware chronological train/val/test splitter
- [ ] Validate schema integrity and properties of generated data

## Phase 3 — Features and Profiles
- [ ] Implement modular preprocessing features:
  - [ ] Temporal features (`temporal_features.py`)
  - [ ] Geographic features (`geo_features.py`)
  - [ ] Authentication features (`auth_features.py`)
  - [ ] Device features (`device_features.py`)
  - [ ] Resource features (`resource_features.py`)
  - [ ] Session features (`session_features.py`)
  - [ ] Rolling window features (`rolling_features.py`)
  - [ ] NetworkX graph features (`graph_features.py`)
  - [ ] Sequence building (`sequence_builder.py`)
- [ ] Integrate features in pipeline Orchestrator (`pipeline.py`)
- [ ] Implement hierarchical baselines (Entity, Peer-group, Global)
- [ ] Implement deviation scoring logic
- [ ] Implement cold-start baselines and probation handling

## Phase 4 — Detection
- [ ] Implement Rule Engine (`rules.py`) with configurable thresholds
- [ ] Train Isolation Forest on normal training split (`isolation_forest.py`)
- [ ] Implement PyTorch GRU sequence model (`sequence_model.py`)
- [ ] Implement NetworkX Graph Detector (`graph_detector.py`)
- [ ] Implement Multiclass Anomaly Classifier (`anomaly_classifier.py`)
- [ ] Implement Unknown Anomaly detection logic
- [ ] Implement calibrated Risk Fusion score calculation (`risk_fusion.py`)

## Phase 5 — Explainability and Adaptation
- [ ] Implement Reason Codes & Historical Comparison generator
- [ ] Implement SHAP feature-influence extractor
- [ ] Implement recommendations engine
- [ ] Implement concept-drift monitoring & quarantine subsystem
- [ ] Integrate analyst feedback updates

## Phase 6 — Application
- [ ] Build FastAPI application with all 13 required endpoints
- [ ] Implement SQLite database persistence (events, alerts, profiles, feedback)
- [ ] Build Streamlit SOC Console dashboard (all 7 screens + demo controls)
- [ ] Implement near-real-time streaming demo simulator

## Phase 7 — Evaluation
- [ ] Evaluate imbalanced metrics (F1, Precision-Recall)
- [ ] Execute Top-1% alert budget evaluation
- [ ] Evaluate cold-start and concept-drift performance
- [ ] Run latency benchmarks & ablation study
- [ ] Export performance tables and plots

## Phase 8 — Submission
- [ ] Generate screenshots of the Streamlit dashboard
- [ ] Draft Technical Report (`TECHNICAL_REPORT.md`)
- [ ] Draft Executive Summary and Presentation Slide Content
- [ ] Set up Docker support and packaging scripts
- [ ] Verify complete submission package ZIP completeness
