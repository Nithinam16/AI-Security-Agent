# AI Security Agent

AI Security Agent is a local SOC investigation prototype that ingests security
logs, correlates related activity, uses an LLM to draft incident analysis, and
generates structured PDF reports for analyst review. The repository also
contains a separate ML IDS API for classifying network-flow feature vectors.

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
 db/         SQLAlchemy models/session factory
log_parser/  Syslog, Windows, JSON, and Elastic adapters
reporter/    Escaped HTML + PDF report generation
tests/       Automated pytest suite
ui/          Streamlit dashboard
```

## Configuration and Security

Important settings in `.env`:

- `OPENROUTER_API_KEY`
- `OPENROUTER_PROVIDER` — leave blank for OpenRouter routing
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
