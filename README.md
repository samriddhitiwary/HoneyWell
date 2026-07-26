# CyVerSec

## Explainable AI for Adaptive Behavioral Threat Detection

> **Learn normal. Detect deviation. Explain risk. Adapt safely.**

CyVerSec is an AI-powered security system built for the Honeywell Hackathon. It
detects suspicious behavior across **users, service accounts, and edge devices**
without depending only on fixed signatures.

Instead of asking only, “Is this login allowed?”, CyVerSec asks:

- Is this normal for this identity?
- Is it normal for similar identities?
- Is the location, device, time, resource, and sequence of actions believable?
- Are several weak warning signs forming one attack campaign?
- Can a security analyst understand and act on the result?

The result is an end-to-end working prototype: telemetry generation, causal
feature engineering, multi-model detection, explainable risk fusion, a FastAPI
service, SQLite evidence storage, and an interactive SOC dashboard.

---

## Why this project matters

Traditional rule-only systems miss new attacks, while black-box anomaly models
often create too many alerts and cannot explain themselves. CyVerSec combines
the strengths of both approaches:

1. **Behavior-aware:** learns separate baselines for each identity and peer group.
2. **Multi-signal:** combines rules, statistics, Isolation Forest, GRU sequence
   learning, relationship-graph novelty, resource sensitivity, and a calibrated
   attack classifier.
3. **Explainable:** every alert includes reasons, contributing signals, entity
   context, and a recommended analyst action.
4. **Poison-resistant:** suspicious events are quarantined and cannot silently
   become the new “normal.”
5. **Cold-start aware:** new identities fall back to peer and global profiles
   until enough personal history is available.
6. **Operational:** alerts are correlated into campaigns and presented through a
   usable SOC investigation workflow.

---

## Results at a glance

### Official frozen model: Candidate 33

Candidate 33 is the official reproducible baseline. Its model files, schema,
configuration, raw predictions, data hashes, and reproduction evidence are
stored in [`artifacts/frozen_candidate_33`](artifacts/frozen_candidate_33).

| Evaluation population | Precision | Recall | F1 | PR-AUC | ROC-AUC | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|
| **VLD — identity-disjoint validation** | **75.00%** | **90.74%** | **82.12%** | **0.8741** | **0.9880** | **0.502%** |
| **CLD — unseen-identity robustness** | **92.16%** | **90.97%** | **91.56%** | **0.9403** | **0.9955** | **0.204%** |
| **HLD — untouched one-time holdout** | **68.50%** | **87.82%** | **76.97%** | **0.8362** | **0.9705** | **0.718%** |

What these numbers mean in simple terms:

- On the unseen-identity CLD population, about **92 of every 100 alerts were
  correct**, while the system found about **91 of every 100 malicious events**.
- On the untouched HLD population, the system found **137 of 156 malicious
  events**.
- At the strictest top-1% review budget on VLD, **97% of reviewed events were
  truly malicious**.
- Campaign recall was **88% on VLD**, **92% on CLD**, and **82.67% on HLD**.
- Every malicious class reached at least **70% recall on VLD**.

### Candidate 33 performance at limited analyst capacity

SOC teams cannot review every event. CyVerSec was therefore measured at strict
review budgets on the untouched HLD population:

| Analyst reviews | Precision | Recall |
|---:|---:|---:|
| Top 0.5% of events | **97.78%** | 28.21% |
| Top 1% of events | **95.56%** | 55.13% |
| Top 2% of events | **73.74%** | **84.62%** |

This shows that risk ranking remains useful even when analyst time is highly
limited.

### Experimental Candidate 34

Candidate 34 is a separately frozen experimental model family. It adds causal
travel context, device and ASN continuity, graph expansion, privileged-resource
progression, and administrative context. Its evidence is preserved at commit
`ab2713b` on branch `candidate-34-experiments`.

| Evaluation population | Precision | Recall | F1 | PR-AUC | ROC-AUC | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|
| VLD development result | **82.45%** | **95.68%** | **88.57%** | **0.9603** | **0.9952** | **0.338%** |
| CLD development result | **83.43%** | **97.42%** | **89.88%** | **0.9790** | **0.9981** | **0.510%** |
| HLD2 untouched one-time holdout | **69.93%** | **84.03%** | **76.34%** | **0.7942** | **0.9717** | **0.492%** |

Candidate 34 reduced its independent holdout false-positive rate to **0.492%**
and detected **76 of 96 attack campaigns**. At the top 0.5% HLD2 review budget,
precision was **94.38%**.

> **Fair-comparison note:** Candidate 33 HLD and Candidate 34 HLD2 contain
> different identity-disjoint populations. Their results are independent
> one-time evaluations, not a same-dataset leaderboard. Candidate 33 remains the
> official baseline because Candidate 34 did not improve every holdout metric.

---

## Improvement over the original prototype

The project was not evaluated only on development data. It progressed through
an original holdout, a frozen Candidate 33 holdout, and a fresh Candidate 34
holdout.

| Project stage | Independent evaluation | Precision | Recall | F1 | PR-AUC | FPR |
|---|---|---:|---:|---:|---:|---:|
| Original remediated prototype | Original HLD | 53.64% | 37.82% | 44.36% | 0.4438 | 0.581% |
| **Frozen Candidate 33** | One-time HLD | **68.50%** | **87.82%** | **76.97%** | **0.8362** | 0.718% |
| Frozen experimental Candidate 34 | One-time HLD2 | **69.93%** | **84.03%** | **76.34%** | **0.7942** | **0.492%** |

Compared with the original prototype, Candidate 33 improved holdout recall by
**50.00 percentage points** and F1 by **32.61 percentage points**.

---

## How CyVerSec works

```mermaid
flowchart LR
    A[Identity and access telemetry] --> B[Validation and chronological ordering]
    B --> C[Causal feature engineering]
    C --> P[Entity, peer, and global profiles]
    C --> R[Rules]
    C --> S[Statistical deviation]
    C --> I[Isolation Forest]
    C --> G[GRU sequence model]
    C --> N[Relationship graph]
    C --> K[Resource sensitivity]
    C --> RF[Calibrated attack classifier]
    P --> F[Risk fusion]
    R --> F
    S --> F
    I --> F
    G --> F
    N --> F
    K --> F
    RF --> F
    F --> X[Explanation and recommended action]
    F --> Q[Campaign correlation and alert queue]
    Q --> DB[(Evidence store)]
    Q --> UI[SOC dashboard]
    UI --> FB[Analyst feedback and quarantine]
    FB --> P
```

### Detection pipeline

1. An event arrives through the API or real-time demo stream.
2. CyVerSec validates it and computes features using only current and past
   information.
3. The event is compared with personal, peer-group, and global behavior.
4. Multiple detection engines produce independent evidence.
5. Frozen fusion weights and a calibrated decision threshold create one risk
   score and attack category.
6. The explanation layer converts technical signals into human-readable reasons
   and response recommendations.
7. Related event alerts are grouped into campaigns to reduce analyst overload.
8. Analyst feedback updates trusted behavior only through quarantine controls.

### Why several models are better than one

| Engine | What it contributes |
|---|---|
| Rules | High-confidence known security patterns |
| Statistical deviation | Distance from observed normal behavior |
| Isolation Forest | Unusual combinations without needing attack signatures |
| GRU sequence model | Suspicious order and timing of actions |
| Relationship graph | New or expanding identity-resource relationships |
| Resource sensitivity | Extra weight for privileged or critical targets |
| Calibrated classifier | Attack probability and likely attack category |

The final decision is based on complementary evidence, not a single opaque
score.

---

## Threats covered

CyVerSec generates and evaluates realistic multi-event campaigns:

| Threat | Example behavior |
|---|---|
| Brute force | A burst of failed logins followed by account access |
| Credential misuse | A valid identity acting at unusual times or accessing novel resources |
| Credential stuffing | One source trying credentials across many identities |
| Device spoofing | Device fingerprint, MAC, OS, or firmware disagreement |
| Impossible travel | Geographically impossible consecutive sessions |
| Lateral movement | Expansion across sensitive systems and privileged resources |
| Low-and-slow exfiltration | Gradual abnormal transfer behavior designed to avoid thresholds |
| Insider drift | Slow behavioral change used as an ambiguous drift-monitoring case |

Insider drift is treated as ambiguous behavior rather than automatically labelled
malicious. This prevents gradual change from being presented as certain ground
truth.

---

## Explainability and safe adaptation

Every surfaced alert can include:

- risk score, severity, and likely attack type;
- triggered rules and model contributions;
- current behavior compared with the entity baseline;
- important SHAP feature contributions;
- profile maturity and the fallback profile used;
- entity history and relationship context;
- a recommended investigation or containment action.

The adaptation loop is deliberately controlled:

```mermaid
flowchart LR
    A[New behavior] --> B{Suspicious?}
    B -- No --> C[Eligible observation]
    B -- Yes --> D[Quarantine]
    D --> E{Analyst decision}
    E -- Confirmed attack --> F[Keep out of baseline]
    E -- Benign --> G[Controlled profile update]
    C --> G
    G --> H[Versioned behavior profile]
```

This design helps prevent a slow attacker from poisoning the learned baseline.

---

## Evaluation designed to prevent leakage

The reported metrics use separated populations:

- **CHR:** chronological training and calibration data;
- **VLD:** identity-disjoint model and threshold selection;
- **CLD:** unseen identities used for cold-start robustness;
- **DEV-A to DEV-E:** Candidate 34 development populations only;
- **HLD:** untouched, one-time Candidate 33 holdout;
- **HLD2:** fresh, untouched, one-time Candidate 34 holdout.

Key safeguards:

- labels are joined only after predictions are produced;
- rolling and graph features use current and prior state only;
- identities, campaigns, devices, IPs, resources, and commands are namespaced
  across populations;
- profiles are learned from observed trusted-normal events, not hidden generator
  intent;
- predictions are persisted before holdout labels are opened;
- one-time scoring guards prevent accidental overwrite;
- SHA-256 manifests bind datasets, checkpoints, schemas, configurations,
  predictions, and preprocessing artifacts;
- Candidate 33 reproduction matched saved metrics within `1e-12`.

These controls are important because a strong metric is meaningful only when
the evaluation is independent and reproducible.

---

## SOC dashboard

The Streamlit console turns model output into an analyst workflow:

- live security overview and risk distribution;
- sortable alert queue with severity and category filters;
- alert investigation with evidence and recommended actions;
- entity timeline and behavioral history;
- identity-resource relationship graph;
- analyst feedback and alert-status controls;
- model health, drift, and profile-maturity monitoring.

The API persists events, alerts, feedback, profiles, and drift evidence in
SQLite, so the demo is more than a static dashboard.

---

## Quick start

### Option A: run with Docker

Requirements: Docker and Docker Compose.

```bash
docker compose up --build -d
docker compose exec api python scripts/generate_data.py
docker compose exec api python scripts/train_models.py
docker compose exec api python scripts/seed_database.py
```

Then open:

- SOC dashboard: <http://localhost:8501>
- API documentation: <http://localhost:8000/docs>
- API health check: <http://localhost:8000/health>

### Option B: run locally

Requirements: Python 3.11 or newer and `make`.

```bash
# Create the virtual environment and install dependencies
make setup

# Generate the synthetic telemetry and train the demo models
make generate-data
make train

# Initialize the database
make seed

# Start the API
make api
```

In a second terminal:

```bash
make dashboard
```

Optional real-time scenario playback:

```bash
make demo
```

### Windows without `make`

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe scripts\generate_data.py
.\venv\Scripts\python.exe scripts\train_models.py
.\venv\Scripts\python.exe scripts\seed_database.py
.\venv\Scripts\python.exe -m uvicorn src.cyversec.api.main:app --host 0.0.0.0 --port 8000
```

In a second PowerShell window:

```powershell
.\venv\Scripts\streamlit.exe run src\cyversec\dashboard\app.py
```

---

## Suggested two-minute judge demo

1. Open the dashboard and show the current SOC overview.
2. Open API documentation at `/docs`.
3. Run a scenario:

   ```bash
   curl -X POST http://localhost:8000/api/v1/demo/run-scenario/impossible_travel
   ```

4. Refresh the alert queue and open the new alert.
5. Show the risk evidence, behavior comparison, explanation, entity timeline,
   and relationship graph.
6. Record analyst feedback and explain how quarantine prevents profile
   poisoning.
7. Finish with the frozen Candidate 33 metrics and artifact manifest.

Other supported demo scenarios include `normal`, `brute_force`,
`credential_misuse`, `lateral_movement`, `device_spoofing`,
`low_and_slow_exfiltration`, and `insider_drift`.

---

## Main API endpoints

| Method and path | Purpose |
|---|---|
| `GET /health` | Service liveness |
| `GET /ready` | Database readiness |
| `POST /api/v1/events/score` | Score and persist an event |
| `GET /api/v1/alerts` | Query the alert queue |
| `PATCH /api/v1/alerts/{alert_id}/status` | Update an alert investigation |
| `GET /api/v1/entities/{entity_id}/profile` | View the current behavior profile |
| `GET /api/v1/entities/{entity_id}/timeline` | View entity history |
| `GET /api/v1/entities/{entity_id}/relationships` | View graph nodes and edges |
| `POST /api/v1/demo/seed` | Seed demo data |
| `POST /api/v1/demo/run-scenario/{scenario}` | Run an attack or normal scenario |

Interactive request and response schemas are available through FastAPI at
`/docs`.

---

## Verification and reproducibility

Run the current regression suite:

```bash
make test
```

Current checkout result:

```text
37 passed
```

Verify the frozen Candidate 33 artifacts and saved predictions:

```bash
.\venv\Scripts\python.exe scripts\verify_frozen_candidate_33.py
```

Useful commands:

| Command | Purpose |
|---|---|
| `make evaluate` | Generate evaluation outputs |
| `make test` | Run the regression suite |
| `make lint` | Check code style |
| `make verify` | Check submission integrity |
| `make package` | Build the submission archive |

Frozen Candidate 33 evidence includes:

- dataset and artifact hashes;
- exact random seeds;
- feature schema and preprocessing state;
- model checkpoints;
- fusion weights and threshold;
- calibration and classifier configuration;
- raw VLD, CLD, and HLD predictions;
- regression output and reproduction log.

---

## Repository guide

```text
src/cyversec/
├── api/              FastAPI routes and request schemas
├── dashboard/        Streamlit SOC console
├── data_generation/  Normal telemetry and attack campaigns
├── detection/        Rules, ML models, graph scoring, and risk fusion
├── drift/            Quarantine, adaptation, and drift monitoring
├── explainability/   SHAP, reason codes, and recommendations
├── preprocessing/    Causal temporal, device, geo, graph, and resource features
├── profiling/        Entity, peer, global, and cold-start profiles
├── services/         Event, alert, feedback, entity, and metric services
└── storage/          SQLite models and database access
```

Additional evidence:

- [Complete project technical report](reports/COMPLETE_PROJECT_TECHNICAL_REPORT.md)
- [Candidate 33 technical report](artifacts/frozen_candidate_33/CyVerSec_Candidate_33_Technical_Report.md)
- [Original technical report](reports/TECHNICAL_REPORT.md)
- [Frozen Candidate 33 metrics](artifacts/frozen_candidate_33/final_metrics.json)
- [Frozen Candidate 33 manifest](artifacts/frozen_candidate_33/manifest.json)

Calibration evidence:

![Reliability diagram comparing VLD and HLD calibration](reports/figures/reliability_diagram.png)

---

## Limitations and next steps

CyVerSec is a hackathon prototype evaluated on controlled synthetic enterprise
telemetry. Before production use, it should be validated on representative
authorized real-world data, integrated with enterprise identity and SIEM
systems, hardened for multi-tenant deployment, and monitored for changing
attack behavior.

The next controlled experiment would compare Candidates 33 and 34 on the same
new identity-disjoint population. Until that experiment is completed, Candidate
33 remains the official baseline and Candidate 34 remains experimental.

---

## Final takeaway

CyVerSec demonstrates that behavioral security can be:

- accurate enough to find **87.82% of malicious events on an untouched holdout**;
- efficient enough to deliver **95.56% precision in the top 1% review budget**;
- robust enough to reach **91.56% F1 on unseen-identity evaluation**;
- transparent enough to explain each decision;
- safe enough to resist automatic baseline poisoning;
- reproducible enough to bind data, code, models, and predictions with hashes.

It is not only an anomaly score. It is a complete, explainable investigation
workflow designed to help a SOC find important attacks faster.
