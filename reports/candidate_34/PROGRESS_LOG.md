# Candidate 34 Experiment Progress

Candidate 33 remains the official frozen baseline. Candidate 34 work is
isolated on branch `candidate-34-experiments`.

## Family 0 — Candidate 33 protection gate

- **Hypothesis:** Candidate 34 can begin without altering the official baseline.
- **Files changed:** None during protection checks.
- **Populations used:** CHR, VLD, and CLD only.
- **Commands run:**
  - Tagged-manifest SHA-256 verification against `candidate-33-frozen`.
  - Read-only in-memory Candidate 33 VLD/CLD reproduction.
  - `pytest -q tests`
  - `git checkout -b candidate-34-experiments`
- **VLD result:** Exact Candidate 33 reproduction; F1 82.12%, FPR 0.502%.
- **CLD result:** Exact Candidate 33 reproduction; F1 91.56%, FPR 0.204%.
- **DEV results:** Not applicable.
- **Per-class effects:** Frozen Candidate 33 values unchanged.
- **Decision:** Accepted.
- **Reason:** Tag exists, 34/34 tagged hashes match, VLD/CLD reproduce exactly,
  and 37/37 tests pass.
- **Remaining blocker:** Build independent development populations.

## Family 1 — Development population construction

- **Hypothesis:** Multiple identity-disjoint populations with class-specific
  stresses and contextual hard normals will expose cross-population weaknesses
  without reusing the existing HLD.
- **Files changed:**
  - `scripts/candidate_34_generate_dev_populations.py`
  - `artifacts/candidate_34/dev_population_manifest.json`
  - `artifacts/candidate_34/dev_identifier_overlap.csv`
  - Population files under `artifacts/candidate_34/dev_populations/`
- **Populations used:** DEV-A, DEV-B, DEV-C, DEV-D, DEV-E. Existing HLD was not
  opened.
- **Command run:**
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_generate_dev_populations.py`
- **VLD result:** Not scored in this family.
- **CLD result:** Not scored in this family.
- **DEV results:**
  - DEV-A: 12,543 events, 165 malicious events, 75 malicious campaigns,
    156 contextual hard normals.
  - DEV-B: geographic/impossible-travel stress with 40 impossible-travel
    campaigns.
  - DEV-C: graph/lateral stress with 20 lateral-movement campaigns.
  - DEV-D: expanded cold-start and peer/global stress.
  - DEV-E: precision stress with the densest hard-normal coverage.
  - Maximum true identifier overlap across CHR/VLD/CLD and all DEV pairs: 0.
- **Per-class effects:** Every malicious class is represented in every
  population; DEV-B and DEV-C increase class-specific campaign diversity.
- **Decision:** Accepted.
- **Reason:** Unique event IDs, one-to-one raw/label mappings, physical label
  separation, namespaced campaign IDs, and zero true identifier overlap.
- **Remaining blocker:** Generate Candidate 34 causal features and establish
  baseline error diagnostics across all DEV populations.

## Family 2 — Causal feature generation and frozen-baseline diagnosis

- **Hypothesis:** Strictly past-looking geographic, identity-continuity, and
  lateral-expansion features can expose the failure modes that are hidden by
  Candidate 33's aggregate VLD and CLD scores.
- **Files changed:**
  - `src/cyversec/candidate34/features.py`
  - `scripts/candidate_34_build_features.py`
  - `scripts/candidate_34_diagnose_baseline.py`
  - `tests/test_candidate34_features.py`
  - Feature artifacts under `artifacts/candidate_34/features/`
  - Diagnostic reports under `reports/candidate_34/`
- **Populations used:** CHR, VLD, CLD, and DEV-A through DEV-E. Existing HLD
  was not opened.
- **Commands run:**
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_build_features.py`
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_diagnose_baseline.py`
  - `pytest -q tests`
- **Schema and regression result:** All eight feature sets contain the same 133
  columns and dtypes, contain no label columns and no numeric NaNs, and 40/40
  tests pass. A regression test verifies that ASN continuity uses a network
  prefix rather than an individual address.
- **VLD result:** Candidate 33 baseline F1 82.12%, precision 75.00%, recall
  90.74%, FPR 0.502%, and PR-AUC 0.8741.
- **CLD result:** Candidate 33 baseline F1 91.56%, precision 92.16%, recall
  90.97%, FPR 0.204%, and PR-AUC 0.9403.
- **DEV results:**
  - DEV-A: F1 76.76%, FPR 0.574%, PR-AUC 0.8405.
  - DEV-B: F1 74.27%, FPR 0.909%, PR-AUC 0.7305.
  - DEV-C: F1 63.09%, FPR 0.370%, PR-AUC 0.5829.
  - DEV-D: F1 78.81%, FPR 0.293%, PR-AUC 0.8026.
  - DEV-E: F1 62.87%, FPR 0.716%, PR-AUC 0.6881.
- **Per-class effects:** The principal weaknesses are impossible travel and
  lateral movement. Binary/category recall is 70.0%/60.0% and
  72.7%/40.9%, respectively, on VLD. On DEV-C, they fall to 30.0%/30.0%
  and 19.2%/12.8%. Contextual service-account expansion, temporary access,
  operating-system update, and legitimate travel dominate false positives in
  the precision-stress populations.
- **Engine diagnosis:** The statistical score is directionally inverted or
  noisy across multiple populations (for example, DEV-C normal mean 0.425
  versus attack mean 0.210). GRU and isolation-forest scores separate attacks
  but exhibit population-dependent normal-score drift; graph evidence is
  strong but sparse.
- **Decision:** Accepted as the baseline diagnosis.
- **Reason:** The evidence identifies cross-population weaknesses that cannot
  be inferred from VLD/CLD alone and provides concrete targets for classifier
  and fusion experiments.
- **Remaining blocker:** Compare classifier families and then test fusion
  designs that suppress the inverted statistical contribution, exploit the new
  causal signals, and remain below the per-population FPR guardrail.

## Family 3 — Attack-classifier comparison

- **Hypothesis:** A calibrated classifier trained only on CHR can use the new
  causal features to improve cross-population class stability.
- **Files changed:**
  - `scripts/candidate_34_classifier_experiments.py`
  - Models under `models_store/candidate_34/`
  - Raw classifier outputs under
    `artifacts/candidate_34/classifier_predictions/`
  - `reports/candidate_34/classifier_summary.csv`
  - `reports/candidate_34/classifier_per_class.csv`
  - `reports/candidate_34/classifier_selection.csv`
- **Populations used:** CHR train for fitting, CHR validation for calibration,
  and VLD plus DEV-A through DEV-E for selection. CLD was reported but excluded
  from selection. Existing HLD was not opened.
- **Command run:** `$env:PYTHONPATH='src'; python
  scripts/candidate_34_classifier_experiments.py`
- **Families compared:** Four calibrated random-forest configurations and one
  calibrated histogram-gradient-boosting configuration.
- **VLD result:** Selected `rf_02` macro F1 85.34%; impossible-travel category
  recall 70.00% and lateral-movement category recall 59.09%.
- **CLD result:** Selected `rf_02` macro F1 88.31%; impossible-travel category
  recall 75.00% and lateral-movement category recall 65.00%.
- **DEV results:** Selected `rf_02` macro F1 ranges from 75.24% on DEV-E to
  85.51% on DEV-D. Its mean normal misclassification rate over VLD and DEV is
  0.282%.
- **Per-class effects:** `rf_02` has no zero-recall malicious class. Mean
  impossible-travel category recall is 70.67% and mean lateral-movement
  category recall is 56.20% over VLD and DEV.
- **Decision:** Accepted `rf_02`; rejected `rf_01`, `rf_03`, `rf_04`, and
  `hgb_01`.
- **Reason:** `rf_02` has the highest robust classifier objective (0.7469), the
  best mean and worst macro F1 among zero-recall-safe candidates, and materially
  better geographic and lateral recall without excessive normal
  misclassification.
- **Remaining blocker:** Compare full fusion and routing policies.

## Family 4 — Fusion, causal routing, and subgroup validation

- **Hypothesis:** Calibrated classifier probability plus a corroborated lateral
  evidence overlay can improve both binary detection and lateral category
  routing without inheriting the statistical-score inversion or GRU drift.
- **Files changed:**
  - `scripts/candidate_34_fusion_experiments.py`
  - `scripts/candidate_34_validate_subgroups.py`
  - `artifacts/candidate_34/selected_fusion_config.json`
  - Selected raw outputs under `artifacts/candidate_34/fusion_predictions/`
  - Fusion and subgroup reports under `reports/candidate_34/`
- **Populations used:** VLD and DEV-A through DEV-E for policy selection. CHR
  and CLD were report-only. Existing HLD was not opened.
- **Commands run:**
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_fusion_experiments.py`
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_validate_subgroups.py`
- **Families compared:** Frozen Candidate 33, Candidate 34 linear,
  classifier-only, GRU plus classifier, rules plus classifier,
  validation-trained meta-fusion, and classifier plus causal lateral overlay.
- **Selected policy:** `classifier_causal_overlay`, threshold 0.45, lateral
  category cutoff 0.38, lateral score scale 1.1842105263, and legitimate-admin
  context gate below 0.5. No geographic score override was accepted because it
  did not improve the robust objective.
- **VLD result:** Precision 82.45%, recall 95.68%, F1 88.57%, PR-AUC 0.9603,
  ROC-AUC 0.9952, FPR 0.338%, campaign recall 93.33%, impossible-travel binary/
  category recall 75.00%/70.00%, and lateral binary/category recall
  90.91%/81.82%.
- **CLD result:** Precision 83.43%, recall 97.42%, F1 89.88%, PR-AUC 0.9790,
  ROC-AUC 0.9981, FPR 0.510%, impossible-travel binary/category recall
  95.00%/75.00%, and lateral binary/category recall 85.00%/75.00%.
- **DEV results:** F1 is 82.60%, 79.39%, 87.50%, 87.83%, and 76.74% on DEV-A
  through DEV-E. Maximum DEV FPR is 0.877%. Mean Top-1% recall is 65.79% and
  mean campaign recall is 89.07%.
- **Per-class effects:** Mean impossible-travel binary/category recall is
  77.92%/70.67%; mean lateral binary/category recall is 86.74%/80.31%.
  Minimum malicious-class binary recall is 55.00%, with no zero-recall class.
  The remaining weak case is credential misuse on DEV-E.
- **Subgroup effects:** Corporate VPN, new-office, proxy, and
  disaster-recovery subgroups are generally well suppressed. Legitimate travel,
  remote work, service-account expansion, and temporary-resource access remain
  the densest hard-normal error cohorts; their enrichment-set rates are
  reported separately and are not population FPRs.
- **Decision:** Accepted for the Candidate 34 freeze gate.
- **Reason:** Compared with frozen Candidate 33 over the same VLD/DEV selection
  populations, the selected policy improves mean F1, worst F1, mean PR-AUC,
  Top-1% recall, campaign recall, precision, impossible-travel recall, and
  lateral category recall. It has no zero-recall malicious class and remains
  below 1% FPR on every development population.
- **Remaining blocker:** Freeze all selected artifacts, verify fresh-process
  reproduction, and run the complete regression suite before creating HLD2.

## Family 5 — Candidate 34 freeze and reproducibility gate

- **Hypothesis:** The accepted Candidate 34 package can reproduce all VLD, CLD,
  and DEV outputs and metrics from saved artifacts in a fresh process.
- **Files changed:**
  - `scripts/freeze_candidate_34.py`
  - `scripts/verify_frozen_candidate_34.py`
  - Frozen package under `artifacts/frozen_candidate_34/`
- **Populations used:** VLD, CLD, and DEV-A through DEV-E. Existing HLD was not
  opened or rescored.
- **Commands run:**
  - `$env:PYTHONPATH='src'; python scripts/freeze_candidate_34.py`
  - `$env:PYTHONPATH='src'; python scripts/verify_frozen_candidate_34.py`
  - `$env:PYTHONPATH='src'; pytest -q tests
    --junitxml=artifacts/frozen_candidate_34/regression_tests.xml`
- **Hash result:** 30 frozen artifact hashes and 46 dataset/input hashes
  verified exactly with SHA-256.
- **Reproduction result:** VLD, CLD, and all five DEV populations reproduce raw
  classifier/fusion outputs and accepted metrics at absolute tolerance 1e-12.
- **Regression result:** 40 passed, 0 failed, 2 warnings.
- **Decision:** Candidate 34 frozen and accepted for one-time HLD2 evaluation.
- **Reason:** Development acceptance rules passed, label-free raw predictions
  are persisted, all selected artifacts and seeds are frozen, hashes pass, and
  fresh-process reproduction is exact.
- **Remaining blocker:** Generate identity-disjoint HLD2, record pre-score
  hashes, and score it exactly once with the frozen Candidate 34 package.

## Family 6 — One-time independent HLD2 evaluation

- **Hypothesis:** Frozen Candidate 34 will preserve its geographic/lateral
  improvements on a new identity-disjoint holdout without post-holdout tuning.
- **Files changed:** HLD2 evidence under `artifacts/candidate_34/hld2/`,
  `reports/candidate_34/hld_comparison.csv`, and
  `reports/candidate_34/CANDIDATE_34_TECHNICAL_REPORT.md`.
- **Population used:** HLD2 only. Candidate 34 was not changed after scoring.
- **Commands run:**
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_generate_hld2.py`
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_evaluate_hld2.py features`
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_evaluate_hld2.py score`
  - `$env:PYTHONPATH='src'; python scripts/candidate_34_evaluate_hld2.py metrics`
  - `$env:PYTHONPATH='src'; python scripts/finalize_candidate_34_hld2.py`
- **Integrity result:** 17,707 events, 238 malicious events, 96 campaigns, 468
  hard normals, 133 schema-matched features, zero numeric NaNs, and zero true
  identifier overlap with CHR, VLD, CLD, DEV, or the existing HLD.
- **HLD2 result:** Precision 69.93%, recall 84.03%, F1 76.34%, PR-AUC 0.7942,
  ROC-AUC 0.9717, FPR 0.492%, Top-1% precision 79.78%, Top-1% recall 59.66%,
  and campaign recall 79.17%.
- **Per-class effects:** Impossible-travel binary/category recall is
  60.00%/46.67%. Lateral-movement binary/category recall is 80.65%/79.57%.
  Minimum malicious-class binary recall is 60.00%; no class has zero recall.
- **Decision:** Preserve Candidate 34 as a frozen experimental candidate; do
  not promote it unconditionally over Candidate 33.
- **Reason:** Geographic recall, lateral category recall, FPR, and Top-1% recall
  improved descriptively relative to Candidate 33's different HLD, but overall
  recall, F1, PR-AUC, Top-1% precision, and campaign recall did not. Most
  aspirational HLD2 targets were missed.
- **Remaining blocker:** None for Candidate 34. Any further model improvement
  must use a new candidate name and a future untouched holdout.
