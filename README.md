# AI Security Agent

> AI-powered SOC investigation and incident-analysis platform that correlates security logs, investigates suspicious activity with an LLM agent, maps evidence to MITRE ATT&CK, integrates an ML-based intrusion detection service, and generates analyst-ready incident reports.

**Portfolio / Educational Security Project** - built around synthetic attack scenarios and human-in-the-loop incident review.

## Overview

AI Security Agent simulates a modern Security Operations Center investigation workflow.

The platform ingests security telemetry, normalizes and correlates related events, uses an AI investigation agent to retrieve supporting evidence, grounds critical findings against persisted event data, extracts indicators of compromise, maps observed behavior to MITRE ATT&CK, assigns incident priority, and generates structured PDF reports for analyst review.

A separate XGBoost-based IDS service provides machine-learning classification of network-flow features and can consume Suricata alerts through Redis.

### Highlights

- AI-assisted SOC investigation using **LangGraph + OpenRouter**
- Security event ingestion from **Syslog, Windows Events, JSON, and Elasticsearch**
- Sliding-window and graph-assisted **event correlation**
- Evidence-grounded incident analysis to reduce unsupported AI claims
- **MITRE ATT&CK** technique mapping
- Automated IOC extraction
- Human-in-the-loop review for high-priority incidents
- **XGBoost / ONNX** machine-learning IDS
- Automated **PDF incident reporting**
- Streamlit SOC analyst dashboard
- Dockerized infrastructure with **FastAPI, PostgreSQL, Redis, Elasticsearch, and Kibana**
- Six synthetic attack scenarios covering SSH compromise, lateral movement, web exploitation, ransomware, reconnaissance, and Windows AD activity
- **35 automated tests passing**

## What It Includes

- FastAPI analysis/report API
- Syslog, Windows Event, generic JSON, and Elasticsearch ingestion
- Sliding-window correlation plus graph-assisted cluster merging
- LangGraph/OpenRouter investigation agent with evidence-retrieval tools
- Deterministic evidence grounding for critical SSH counts/status claims
- IOC extraction and MITRE ATT&CK mapping
- Jinja2/WeasyPrint PDF reporting with HTML autoescaping
- Streamlit analyst dashboard
- XGBoost/ONNX IDS API
- PostgreSQL, Redis, Elasticsearch, and Kibana via Docker Compose

## Architecture

```text
Logs / SIEM alerts
        |
        v
Parsers -> Correlator -> AI Agent -> Evidence Grounding -> Incident Report
                         |                              |
                         +---- tools / PostgreSQL -----+

Real flow features -> ML IDS /predict
Suricata alerts    -> Redis -> IDS /classify -> Agent query_ids tool
```

The `/classify` bridge only reports a positive IDS classification when live
Redis/Suricata evidence exists for the requested IP. It does **not** invent a
flow feature vector. Direct ML inference requires real features through
`/predict` or `/predict/batch`.

## Portfolio Demonstration

### AI Security Agent Dashboard

![AI Security Agent Dashboard](docs/screenshots/ai-security-agent-dashboard.png)

The dashboard provides real-time visibility into service health, incident priorities, analyst-review requirements, live alert queues, and generated reports.

### Example AI Security Agent Incident Report

![AI Security Agent Incident Report](docs/screenshots/incident-report.png)

The repository includes six synthetic attack scenarios that exercise different parts of the investigation pipeline.

| Scenario | Simulated Activity |
| --- | --- |
| SSH Compromise | Brute-force attempts, successful login, privilege escalation, payload execution, and cron persistence |
| Lateral Movement | Internal movement followed by simulated data-exfiltration activity |
| Web Exploitation | SQL injection followed by web-shell / remote-command execution behavior |
| Ransomware | Suspicious file and execution activity representing a ransomware-style incident |
| Reconnaissance | Port-scanning and reconnaissance activity |
| Windows AD Attack | Winlogbeat-style Windows events representing Active Directory attack behavior |

All demo fixtures use synthetic data and RFC documentation IP ranges.

### Example Investigation Result

For the SSH compromise scenario, the pipeline identifies:

- 12 failed SSH authentication attempts
- 1 successful SSH login
- privilege escalation through `sudo`
- payload download and execution
- cron-based persistence
- IOC extraction for the source IP and malicious file paths
- P1 incident classification requiring human analyst review

The resulting MITRE ATT&CK mapping includes:

| Tactic | Technique |
| --- | --- |
| Credential Access | T1110.001 - Password Guessing |
| Initial Access | T1078.001 - Valid Accounts: Local Account |
| Privilege Escalation | T1548.003 - Sudo and Sudo Caching |
| Execution | T1059.004 - Unix Shell |
| Persistence | T1053.003 - Scheduled Task/Job: Cron |
| Command and Control | T1105 - Ingress Tool Transfer |

The PDF report presents the correlated timeline, indicators of compromise, ATT&CK techniques, evidence-based priority reasoning, and recommended analyst actions.

### Validation

The current project test suite passes:

```text
35 passed
```

Validation covers parsing, correlation, API schemas, ingestion, report-generation security, and agent-analysis safeguards.

## Quick Start

Requirements: Docker Desktop/Engine with Compose and an OpenRouter API key.
Windows users can follow [WINDOWS_INSTALLATION.md](WINDOWS_INSTALLATION.md).

```bash
cp .env.example .env
# Set OPENROUTER_API_KEY in .env
docker compose up --build -d
```

The Docker Compose ports bind to `127.0.0.1` by default for local-lab use.

| Service | URL |
| --- | --- |
| Dashboard | http://localhost:8501 |
| Agent API docs | http://localhost:8000/docs |
| IDS API docs | http://localhost:8001/docs |
| Kibana | http://localhost:5601 |
| Elasticsearch | http://localhost:9200 |

Health checks:

```bash
curl http://localhost:8000/health
curl http://localhost:8001/health
```

## Analyze a Synthetic Log

Server-side file ingestion is restricted to `ALLOWED_LOG_ROOTS`. Docker
Compose permits `/app/test_logs` by default.

```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"source_type":"syslog","file_path":"/app/test_logs/01_ssh_bruteforce.log"}'
```

For inline JSON events, include the required normalized fields:

```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"source_type":"json","raw_events":[{"timestamp":"2026-06-14T04:00:00Z","source_ip":"203.0.113.77","host":"webserver","event_type":"web_attack","severity":"high","raw_message":"Synthetic suspicious request","source_format":"json"}]}'
```

The response contains a `case_id`. Poll `GET /report/{case_id}` for the
resulting report.

## Synthetic Demo Suite

The fixtures under `test_logs/` use RFC documentation IP ranges and are for
local testing only. The Windows scenario is real Winlogbeat-style JSON and
exercises the Windows parser rather than the syslog adapter.

```bash
bash submit_all_attacks.sh
```

## Project Layout

```text
agent/       LLM agent, tools, prompts, deterministic grounding
ai-ids/      ML IDS service and training pipeline
api/         FastAPI endpoints and pipeline orchestration
correlator/  Sliding-window and graph correlation
db/          SQLAlchemy models/session factory
log_parser/  Syslog, Windows, JSON, and Elastic adapters
reporter/    Escaped HTML + PDF report generation
tests/       Automated pytest suite
ui/          Streamlit dashboard
```

## Configuration and Security

Important settings in `.env`:

- `OPENROUTER_API_KEY`
- `OPENROUTER_PROVIDER` - leave blank for OpenRouter routing
- `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`
- `ALLOWED_LOG_ROOTS`
- `MAX_LOG_FILE_BYTES`

`.env`, private-key formats, generated reports, datasets, caches, and backup
files are excluded from Git. Elasticsearch security is disabled in the local
Docker lab, so the Compose file intentionally binds it to localhost only.

## Tests

```bash
pytest tests/ -v
```

For Docker-based validation after code changes:

```bash
docker compose run --rm agent-api pytest tests/ -v
```

## Scope and Limitations

This is a portfolio/lab prototype, not an autonomous production SOC. LLM
outputs can still be wrong; deterministic grounding is applied to selected
facts, and human review is required when confidence/evidence gates trigger.
The NSL-KDD IDS model should be retrained and independently validated on
representative modern network traffic before operational use.
