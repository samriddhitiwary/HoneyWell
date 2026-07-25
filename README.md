# CyVerSec
## Explainable AI for Adaptive Behavioral Threat Detection

**Tagline:** "Learn normal. Detect deviation. Explain risk. Adapt continuously."

CyVerSec is a poison-resistant, multi-entity behavioral threat detection system built for the Honeywell Hackathon. It models normal access behaviors separately for users, service accounts, and edge devices to surface security anomalies with local SHAP explainability and interactive feedback loop controls.

---

## 1. Quick Start Installation

Execute the following commands in sequence to install, train, evaluate, and launch the system:

```bash
# 1. Setup python virtual environment and install dependencies
make setup

# 2. Generate raw synthetic access-log datasets
make generate-data

# 3. Preprocess features and train unsupervised & sequence models
make train

# 4. Run model evaluations and output report tables
make evaluate

# 5. Initialize the SQLite database and seed initial events
make seed

# 6. Start the FastAPI backend server (Runs on port 8000)
make api

# 7. In a separate terminal, launch the SOC Streamlit Console (Runs on port 8501)
make dashboard
```

---

## 2. Shell Command Target Map (Makefile)

| Command Target | Description |
| :--- | :--- |
| `make setup` | Installs virtual environment (`venv`) and copies packages. |
| `make generate-data` | Generates 10,000+ access events and attack profiles. |
| `make train` | Runs preprocessing features extraction and trains models. |
| `make evaluate` | Outputs F1 scores, latency metrics, and PR curves. |
| `make seed` | Seeds SQLite databases with profiles and bootstrap events. |
| `make api` | Launches FastAPI backend uvicorn worker. |
| `make dashboard` | Launches Streamlit SOC Console web service. |
| `make demo` | Streams realtime events playback simulation. |
| `make test` | Runs Pytest unit tests verifying modules. |
| `make verify` | Scans workspace integrity checking stubs or missing files. |
| `make package` | Compiles submission zip distribution package. |

---

## 3. Threat Inject Taxonomy
CyVerSec simulates and detects 8 distinct corporate threat campaigns:
1. **Brute Force Burst**: Rapid login failures followed by lockout.
2. **Impossible Travel**: Geographical velocity shifts (>900 km/h) between consecutive logins.
3. **Credential Misuse**: Logins during atypical hours (e.g. 2:00 AM) using novel resource targets.
4. **Credential Stuffing**: One IP attempting logins across many distinct user IDs.
5. **Lateral Movement**: Traversal across sensitive segmented database servers.
6. **Device Spoofing**: Fabricated edge device fingerprinting and MAC hash mismatches.
7. **Low-and-Slow Exfiltration**: Incremental byte data dumps to external endpoints.
8. **Insider Drift**: Gradual shifts in daily working hours and accessed resources.

---

## 4. API Endpoint Index

- **Health Checks**:
  - `GET /health`: Liveness monitoring.
  - `GET /ready`: Readiness checking (DB connection status).
- **Ingestion & Inferences**:
  - `POST /api/v1/events/score`: Analyzes, rules-checks, and risk-scores incoming events.
- **Alert Queue Operational controls**:
  - `GET /api/v1/alerts`: Returns list of surfaced alerts with filters (min risk, category).
  - `PATCH /api/v1/alerts/{alert_id}/status`: Logs analyst status updates and feedback categories.
- **Entity Behavioral Profiles**:
  - `GET /api/v1/entities/{entity_id}/profile`: Fetches parsed profile details.
  - `GET /api/v1/entities/{entity_id}/timeline`: Chronological events logged.
  - `GET /api/v1/entities/{entity_id}/relationships`: Relationship nodes and edges JSON.
- **Operational Seeding & Demos**:
  - `POST /api/v1/demo/reset`: Wipes local SQLite tables.
  - `POST /api/v1/demo/seed`: Initializes database.
  - `POST /api/v1/demo/run-scenario/{scenario}`: Injects scenario events stream.
