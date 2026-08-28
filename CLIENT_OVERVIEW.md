# AI Security Agent — Project Overview

## Purpose

AI Security Agent is a SOC investigation **prototype** designed to reduce the
manual work involved in triaging a security incident. It groups related log
events, retrieves evidence with tools, uses an LLM to draft an analysis, and
produces a structured report for analyst review.

It is intended for a lab/portfolio environment. It does not replace a human SOC
analyst and should not be presented as an autonomous production response
system.

## Workflow

```text
Security logs -> Parse -> Correlate -> Investigate -> Ground facts -> Report
```

### 1. Log ingestion

Supported adapters include:

- RFC 3164/5424-style syslog
- Winlogbeat-style Windows Event JSON and EVTX
- Generic normalized JSON
- Elasticsearch

### 2. Correlation

The correlator groups events by a sliding time window, deduplicates repeated
events, and can merge graph-connected clusters that share IP/user nodes.

### 3. AI-assisted investigation

The LangGraph agent uses OpenRouter and calls four tools:

- `search_logs`
- `query_ids`
- `correlate_events`
- `summarise_iocs`

Key facts for the SSH demo, such as failed/successful authentication counts and
historical-status wording, are grounded against persisted database events after
LLM generation.

### 4. IDS integration

The IDS bridge only reports an IP classification when a matching live
Suricata/Redis alert exists. The ML model is invoked separately through
`/predict` or `/predict/batch`, where the caller must supply real network-flow
features.

### 5. Reporting

Reports include:

- executive summary
- attack timeline
- indicators of compromise
- MITRE ATT&CK mapping
- supported IDS evidence when available
- severity reasoning
- recommendations
- a human-review banner when confidence/evidence rules require it

Report content is HTML-escaped before PDF generation.

## Local stack

- FastAPI
- LangChain/LangGraph
- OpenRouter
- PostgreSQL
- Redis
- Elasticsearch/Kibana
- Streamlit
- XGBoost/ONNX IDS service
- Docker Compose

Docker-published services bind to localhost by default. Elasticsearch security
is disabled only for the isolated local lab.

## Demonstration fixtures

Six synthetic scenarios are included:

1. SSH brute force and privilege escalation
2. lateral movement and exfiltration
3. web SQL injection/web shell activity
4. ransomware-like file/recovery activity
5. port scanning/reconnaissance
6. Windows AD credential/persistence activity using Winlogbeat-style JSON

The fixtures use reserved documentation IP ranges rather than third-party public
addresses.

## Validation

Run the current automated suite rather than relying on a hard-coded test count:

```bash
pytest tests/ -v
```

For the full Docker environment:

```bash
docker compose run --rm agent-api pytest tests/ -v
```

## Important limitations

- LLM analysis is probabilistic and still requires verification.
- MITRE mappings are model-generated except for a small set of
  evidence-backed corrections.
- The bundled IDS model shows a material validation-to-test distribution shift
  and should not be treated as production-ready without retraining and
  independent evaluation on representative traffic.
- File ingestion is intentionally restricted to configured log roots.
- This project demonstrates engineering and SOC analysis concepts; production
  deployment would additionally require authentication, authorization, TLS,
  secret management, monitoring, migration tooling, and security review.
