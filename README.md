# HaloTrace

Defensive network threat-detection and incident-response platform for analyzing Linux authentication logs and security events.

HaloTrace is an educational defensive-security project for ingesting Linux SSH authentication logs, detecting suspicious login behavior, correlating alerts into incidents, and giving analysts a small web dashboard for triage.

It is not a replacement for an enterprise SIEM, IDS, EDR, or incident-response platform.

## Features

- SSH brute-force detection from repeated failed logins by source IP.
- Password-spraying detection from one source IP targeting many usernames.
- Deterministic severity and confidence scoring.
- Duplicate alert suppression with configurable cooldowns.
- Incident correlation by source IP, host, close timestamps, and overlapping usernames.
- Incident status management: open, investigating, resolved, false positive.
- Analyst notes, status history, and audit logging.
- REST API with validation, filtering, and safe error responses.
- Responsive vanilla JavaScript dashboard.
- SQLite persistence with SQLAlchemy models and useful indexes.
- Docker, Docker Compose, and GitHub Actions CI.

## Technology Stack

Python 3.12, FastAPI, SQLAlchemy, SQLite, Pydantic, Pytest, vanilla JavaScript, HTML, CSS, Docker, Docker Compose, and GitHub Actions.

## Architecture

```mermaid
flowchart LR
    A[Linux auth.log text or upload] --> B[FastAPI ingestion API]
    B --> C[SSH auth log parser]
    C --> D[(Auth events)]
    C --> E[Detection engine]
    E --> F[Scoring and duplicate suppression]
    F --> G[(Alerts)]
    G --> H[Incident correlation]
    H --> I[(Incidents, notes, history, audit logs)]
    I --> J[REST API]
    G --> J
    J --> K[HaloTrace dashboard]
```

## Installation

Use Python 3.12.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Run locally:

```bash
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000`.

## Docker

```bash
docker compose up --build
```

The Compose stack stores the SQLite database in the `halotrace-data` volume and exposes the dashboard on `http://127.0.0.1:8000`.

Load the sanitized sample log:

```bash
scripts/load_sample.sh
```

## Configuration

Configuration uses environment variables with the `HALOTRACE_` prefix.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HALOTRACE_DATABASE_URL` | `sqlite:///./halotrace.db` | SQLAlchemy database URL |
| `HALOTRACE_MAX_UPLOAD_BYTES` | `1048576` | Maximum uploaded log size |
| `HALOTRACE_MAX_TEXT_BYTES` | `262144` | Maximum direct text submission size |
| `HALOTRACE_INGEST_RATE_LIMIT` | `20` | Ingestion requests per client per minute |
| `HALOTRACE_DETECTION_WINDOW_SECONDS` | `300` | Detection time window |
| `HALOTRACE_FAILURE_THRESHOLD` | `5` | Failed-login threshold for brute-force alerts |
| `HALOTRACE_SPRAY_USER_THRESHOLD` | `5` | Distinct username threshold for spray alerts |
| `HALOTRACE_ALERT_COOLDOWN_SECONDS` | `900` | Duplicate suppression cooldown |

The database is initialized with `Base.metadata.create_all()` at application startup. Migrations are intentionally omitted in this first version to keep the educational setup small; add Alembic before running this against long-lived production data.

## API Overview

- `GET /api/health`
- `POST /api/ingest/text`
- `POST /api/ingest/upload`
- `GET /api/alerts`
- `GET /api/alerts/{alert_id}`
- `GET /api/incidents`
- `GET /api/incidents/{incident_id}`
- `PATCH /api/incidents/{incident_id}/status`
- `POST /api/incidents/{incident_id}/notes`

Alert and incident list endpoints support severity, source IP, search, and time filters. Incident lists also support status filtering.

## Detection Logic

HaloTrace parses common `sshd` syslog-style lines for failed passwords, invalid users, accepted logins, usernames, source IPs, timestamps, and hostnames. Unsupported and malformed lines are ignored safely.

Brute-force rule: one source IP produces at least `HALOTRACE_FAILURE_THRESHOLD` failed SSH logins against a host inside `HALOTRACE_DETECTION_WINDOW_SECONDS`. Multiple usernames may be present, but a pattern where every event targets a distinct username is treated as password spraying instead.

Password-spray rule: one source IP attempts failed SSH authentication against at least `HALOTRACE_SPRAY_USER_THRESHOLD` distinct usernames inside the detection window.

Severity and confidence are deterministic. They are based on event volume, time concentration, and the number of targeted accounts. No random scoring is used.

Example brute-force alert:

```json
{
  "alert_type": "ssh_brute_force",
  "severity": "medium",
  "confidence": 0.68,
  "source_ip": "203.0.113.10",
  "target_hostname": "lab-host",
  "affected_usernames": ["root"],
  "event_count": 5,
  "explanation": "5 failed SSH login attempts from 203.0.113.10 against 1 account(s) within 300 seconds."
}
```

Example password-spray alert:

```json
{
  "alert_type": "password_spray",
  "severity": "medium",
  "confidence": 0.7,
  "source_ip": "198.51.100.25",
  "target_hostname": "lab-host",
  "affected_usernames": ["alice", "bob", "carol", "dave", "erin"],
  "event_count": 5,
  "explanation": "198.51.100.25 attempted failed SSH authentication against 5 distinct usernames within 300 seconds."
}
```

## Testing

```bash
pytest
```

Tests use isolated temporary SQLite databases and cover parsing, malformed lines, IPv4/IPv6 addresses, detection boundaries, duplicate suppression, scoring, incident correlation, API validation, upload limits, unsupported file types, status updates, notes, security headers, and rate limiting.

## Security Controls

- Strict Pydantic validation on request bodies and query inputs.
- Upload file-size limits and direct text body limits.
- Allowed upload extensions: `.log` and `.txt`.
- Uploaded filenames are not trusted or used for storage.
- Uploaded logs are parsed as text only and are never executed.
- Ingestion rate limiting per client.
- Security response headers.
- Safe generic server errors.
- SQLAlchemy query parameterization.
- Environment-based configuration and no hard-coded secrets.
- Audit logging for incident status changes and notes.
- No `eval`, shell interpolation, or subprocess execution in application code.

## Known Limitations

- Only common Linux `sshd` authentication log formats are supported.
- SQLite is suitable for local demos and labs, not high-volume production ingestion.
- Rate limiting is in-memory and resets when the process restarts.
- There is no analyst authentication in this first version.
- Database migrations are documented as future work.

## Ethical Use

HaloTrace is for authorized defensive labs, education, and analysis of logs you are permitted to inspect. Do not use it to support unauthorized access, credential theft, persistence, evasion, destructive actions, malware, or unauthorized scanning.

## Roadmap

- Add Alembic migrations.
- Add analyst authentication and role-based permissions.
- Add CSV/JSON export for alerts and incidents.
- Add richer trend charts and source aggregation.
- Add support for additional Linux distributions and log formats.
- Add optional PostgreSQL deployment profile.

## Screenshots

Threat monitoring dashboard after ingesting the sample authentication log — a
brute-force and a password-spray alert, each correlated into an open incident:

![HaloTrace threat monitoring dashboard](docs/dashboard.png)
