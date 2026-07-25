# Requirements Traceability

| ID | Official deliverable | Implementation | Evidence | Status |
|---|---|---|---|---|
| R01 | Synthetic generator | namespaced population generator | dataset stats, generator tests | Satisfied |
| R02 | Attack taxonomy | seven malicious injectors + drift | per-class support, taxonomy | Satisfied |
| R03 | Per-entity profiling | trusted-observation profiles | observed profile JSON | Satisfied |
| R04 | Peer/global fallback | observed peer/global resolvers | cold-start support table | Satisfied |
| R05 | Sequence detection | CPU GRU, ordered/padded histories | checkpoint, history, ablation | Satisfied |
| R06 | Hybrid detection | six bounded engines | engine summary, raw predictions | Satisfied |
| R07 | Attack classification | calibrated weighted RF | classification tables | Satisfied with weak classes |
| R08 | Explainable risk | rules, comparisons, SHAP, actions | live response test, inference code | Satisfied |
| R09 | Cold start | peer/global -> probation -> entity | CLD predictions and tables | Satisfied with high first-event FPR |
| R10 | Concept drift | staged quarantine/adaptation | DRF predictions and table | Satisfied as synthetic mechanism test |
| R11 | Class imbalance | normal-only IF, weighted GRU/RF, PR metrics | training code and metrics | Satisfied |
| R12 | Ranked SOC queue | risk-ranked persisted alerts | alert API/dashboard | Satisfied |
| R13 | Entity/relationship investigation | timeline and graph endpoints/pages | API/dashboard source | Satisfied |
| R14 | Top-1% evaluation | 0.5/1/2% budgets | alert budget CSV | Satisfied |
| R15 | Near-real-time feasibility | warm varied service/API benchmark | raw timing CSV | Satisfied at prototype throughput |
| R16 | Analyst feedback | persisted status/feedback + quarantine | feedback services/tests | Satisfied |
| R17 | Technical report | 39 evidence-backed sections | report Markdown/PDF | Satisfied |
| R18 | Presentation | 14-slide evidence narrative | PPTX/PDF | Satisfied; official template unavailable |
| R19 | Tested reproducible source | 37-test suite, configs, scripts | JUnit/test summary | Satisfied |
| R20 | Final PDFs and ZIP | export/package/verify workflow | `dist/` artifacts | Satisfied after final verifier |

## Critical evaluation controls

| Control | Evidence | Result |
|---|---|---|
| Strict chronology | dataset disjointness CSV + tests | Pass |
| Campaign isolation | generation tests | Pass |
| HLD exact identifier disjointness | dataset disjointness CSV | Pass |
| No target leakage | processed-schema test | Pass |
| Prior-only graph | causality tests | Pass |
| VLD-only calibration/weights/thresholds | model metadata/configs | Pass |
| Missing-engine renormalization | risk test/live metadata | Pass |
| Raw ablation predictions | seven Parquet files | Pass |
| True campaign IDs | budget/campaign tables + test | Pass |
| Unknown anomaly | unknown metrics | Evaluated; failed (0% recall) |
