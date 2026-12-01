# LeenatSec

**LeenatSec** is an **AI-powered Intrusion Prevention System** with a Streamlit security-operations dashboard and a FastAPI backend. It uses a trained machine-learning model to score network-flow features, records detection events, raises alerts, and can manage IP blocking through a configurable prevention backend.

> **Safety note:** The default configuration is `DRY_RUN=true`. In dry-run mode, firewall actions are logged rather than applied. Keep dry-run enabled while learning, testing, or demonstrating the project. Real enforcement can change host firewall rules and should only be enabled on systems you own or are explicitly authorized to administer.

## Features

- **Security dashboard:** Streamlit interface for protection status, detection statistics, threat monitoring, traffic history, active blocks, and activity logs.
- **ML-based flow inference:** Loads the model and preprocessing artifacts from `artifacts/` and evaluates submitted flow features.
- **FastAPI service:** Provides endpoints for health, prediction, alerts, IP blocking/unblocking, settings, statistics, and logs.
- **Prevention controls:** Supports automatic prevention, manual IP block/unblock, expiring blocks, allowlisted addresses, and an emergency kill switch.
- **Alert delivery:** Supports console logging, email, Slack, and Discord configuration.
- **Traffic simulator:** `live_loop.py` can generate simulated flow records and send them to the prediction API for demonstrations and testing.
- **SQLite event storage:** Stores detection events, alert-delivery records, block records, settings, and related activity in a local SQLite database.

The included traffic loop is a **simulator**. This repository does not, by itself, establish that live packet capture or a production network sensor is configured.

## Architecture

```text
                 +---------------------------+
                 |    Streamlit Dashboard    |
                 |         app.py            |
                 +-------------+-------------+
                               |
                               | HTTP requests
                               v
                 +---------------------------+
                 |       FastAPI API          |
                 |         main.py            |
                 +-------------+-------------+
                               |
              +----------------+------------------+
              |                |                  |
              v                v                  v
       +-------------+  +-------------+  +----------------+
       | ML Inference|  | Prevention  |  | Alert Delivery |
       | ips/        |  | ips/        |  | ips/alerting.py|
       +-------------+  +-------------+  +----------------+
              |                |                  |
              +----------------+------------------+
                               |
                               v
                      +----------------+
                      | SQLite storage |
                      |   data/ips.db  |
                      +----------------+

     live_loop.py -> simulated flows -> POST /predict
```

## Repository structure

```text
LeenatSec/
├── app.py                   # Streamlit dashboard
├── main.py                  # FastAPI application and API routes
├── run_all.py               # Starts API, dashboard, and optional live simulator
├── live_loop.py             # Sends simulated flows to /predict
├── demo_concurrent.py       # Concurrent/demo utility
├── requirements.txt         # Python dependencies
├── ips/
│   ├── config.py             # Environment-based configuration
│   ├── db.py                 # SQLite persistence
│   ├── inference.py          # Model loading and inference
│   ├── prevention.py         # Prevention and firewall backends
│   ├── alerting.py           # Console/email/Slack/Discord alerts
│   ├── responder.py          # Response coordination
│   └── simulator.py          # Simulated traffic generation
├── artifacts/                # Trained model and preprocessing artifacts
├── data/                     # Runtime SQLite database (created as needed)
├── test_api.py               # API smoke test (requires running API)
└── test_inference.py         # Inference smoke test
```

Do not rename or remove the model files in `artifacts/` unless the inference code and its expected artifact format are updated together.

## Requirements

- Python 3.10 or newer is recommended.
- Windows or Linux for the supported firewall backend implementations.
- The Python packages listed in `requirements.txt`.
- The model and preprocessing files in `artifacts/`.

The project does not require committing a Python virtual environment. Create a fresh `.venv` locally instead.

## Installation

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd LeenatSec
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with the URL of your GitHub repository.

### 2. Create and activate a virtual environment

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Start the application

Start all services (API, Streamlit dashboard, and simulated traffic loop):

```bash
python run_all.py
```

The launcher starts the API, waits for its health endpoint, starts Streamlit, opens the dashboard in a browser, and starts the simulated traffic loop. Press `Ctrl+C` in the terminal to stop the launched processes.

To start the API and dashboard **without** the simulated traffic loop:

```bash
python run_all.py --no-live
```

Optional simulator arguments:

```bash
python run_all.py --interval 1.0 --attack-ratio 0.25
```

- `--interval`: seconds between simulated flows.
- `--attack-ratio`: share of generated flows labelled as attacks (0 to 0.9).

Default local addresses:

- Dashboard: `http://localhost:8501`
- API: `http://127.0.0.1:8000`
- Interactive API documentation: `http://127.0.0.1:8000/docs`
- Health endpoint: `http://127.0.0.1:8000/health`

The API host, port, and dashboard/API connection can be adjusted through the configuration described below.

## Configuration

Configuration is centralized in `ips/config.py`. Values can be supplied as environment variables or in a root `.env` file. The defaults are intended for local development.

| Variable | Default | Purpose |
|---|---|---|
| `IPS_API_HOST` | `127.0.0.1` | API bind address |
| `IPS_API_PORT` | `8000` | API port |
| `IPS_API_URL` | Derived from host/port | API base URL used by dashboard and live loop |
| `IPS_API_KEY` | Empty | Optional API key; when set, protected endpoints require `X-API-Key` |
| `IPS_CORS_ORIGINS` | `http://localhost:8501,http://127.0.0.1:8501` | Allowed browser origins |
| `IPS_RATE_LIMIT` | `600` | Requests per client per minute |
| `IPS_ARTIFACT_DIR` | `artifacts` | Model artifact directory |
| `IPS_DATA_DIR` | `data` | Runtime data directory |
| `IPS_LOG_DIR` | `logs` | Log directory |
| `IPS_ALERT_THRESHOLD` | Model-tuned value | Optional alert threshold override |
| `IPS_BLOCK_THRESHOLD` | Model-tuned value | Optional block threshold override |
| `IPS_MIN_HITS` | `3` | Hits from one source IP required for automatic block eligibility |
| `IPS_HITS_WINDOW` | `60` | Hit aggregation window in seconds |
| `IPS_DRY_RUN` | `true` | Log firewall actions without applying them when true |
| `IPS_BACKEND` | `auto` | Firewall backend selection: `auto`, `windows`, or `linux` |
| `IPS_BLOCK_TTL` | `3600` | Default block lifetime in seconds |
| `IPS_ALLOWLIST` | `127.0.0.1,::1` | Comma-separated IPs/CIDRs that must not be blocked |
| `SMTP_HOST` | `smtp.gmail.com` | SMTP server |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USER` | Empty | SMTP account |
| `SMTP_PASSWORD` | Empty | SMTP credential (use an app password where required) |
| `ALERT_EMAIL_TO` | Empty | Comma-separated alert recipients |
| `SLACK_WEBHOOK_URL` | Empty | Slack incoming webhook |
| `DISCORD_WEBHOOK_URL` | Empty | Discord webhook |
| `IPS_ALERT_COOLDOWN` | `60` | Suppression interval for repeated alerts, in seconds |

### Example `.env`

Create a local `.env` file in the repository root if you need to override defaults:

```dotenv
# Local API settings
IPS_API_HOST=127.0.0.1
IPS_API_PORT=8000
IPS_API_KEY=replace-with-a-long-random-secret

# Safe prevention mode
IPS_DRY_RUN=true
IPS_BACKEND=auto

# Optional alert delivery
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
ALERT_EMAIL_TO=
SLACK_WEBHOOK_URL=
DISCORD_WEBHOOK_URL=
```

Never commit `.env`, real API keys, SMTP passwords, webhook URLs, or other credentials. Keep `.env.example` free of real secrets.

If `IPS_API_KEY` is empty, API-key authentication is disabled. The default API bind address is localhost; do not expose an unauthenticated API to an untrusted network. For any non-local deployment, configure authentication, restrict network access, use HTTPS through an appropriate reverse proxy, and review CORS and rate-limit settings.

## API overview

Protected endpoints use the `X-API-Key` header when `IPS_API_KEY` is configured.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | API and model readiness, dry-run status, uptime |
| `POST` | `/predict` | Submit a flow and receive its threat prediction and response status |
| `POST` | `/alert` | Submit a manual alert |
| `POST` | `/block` | Request an IP block |
| `POST` | `/unblock` | Remove an IP block |
| `GET` | `/logs` | Read event, alert, block, or quarantine records |
| `GET` | `/stats` | Read dashboard statistics and traffic series |
| `GET` | `/settings` | Read prevention settings |
| `POST` | `/settings` | Update supported prevention settings |
| `POST` | `/killswitch` | Disable automatic prevention and lift active blocks |

For request and response schemas, use the interactive API documentation at `/docs` while the API is running.

## Testing

Run the inference smoke test:

```bash
python test_inference.py
```

This loads the model artifacts and evaluates a generated set of simulated flows.

With the API running, run the API smoke test in another terminal:

```bash
python test_api.py
```

The API smoke test checks health, submits simulated flows to `/predict`, then reads statistics and recent block records.

These files are smoke-test scripts rather than a configured pytest suite. The API test requires the backend to be running and reachable using the configured `IPS_API_URL` and API key.

## Security and operational notes

- Keep `IPS_DRY_RUN=true` until you have reviewed and tested the prevention behavior.
- Real firewall enforcement may require elevated operating-system permissions and can affect network connectivity.
- Do not test blocking against systems or addresses you do not own or have permission to administer.
- Review the allowlist before enabling enforcement; preserve trusted management and loopback addresses.
- The API accepts flow features with names expected by `artifacts/feature_columns.json`. Use the API schema and model feature metadata when integrating a real traffic source.
- The simulator produces demonstration traffic; it is not a substitute for deploying and validating a packet/flow collection sensor.
- Treat the SQLite database and log files as operational data. Do not publish real IP addresses, incident records, or sensitive telemetry.

## Technology stack

- Python
- Streamlit
- FastAPI and Uvicorn
- XGBoost
- NumPy and Pandas
- Plotly
- SQLite
- Requests
- Pydantic
- python-dotenv
- psutil

## License

No license file is included in this project archive. Unless a license is added, the source should be treated as all rights reserved; do not assume others have permission to redistribute or reuse it.
