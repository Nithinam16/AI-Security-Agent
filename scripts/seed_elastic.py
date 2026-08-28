"""
Seed local Elasticsearch with normalized sample logs for demo/testing.

Usage:
    python scripts/seed_elastic.py test_logs/01_ssh_bruteforce.log
    python scripts/seed_elastic.py test_logs/*.log
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
from elasticsearch import Elasticsearch, helpers

from log_parser import ingest


def _client() -> Elasticsearch:
    load_dotenv()
    url = os.getenv("ELASTIC_URL", "http://localhost:9200")
    api_key = os.getenv("ELASTIC_API_KEY", "")
    if api_key == "REPLACE_ME_BASE64_KEY":
        api_key = ""
    kwargs = {"request_timeout": 30}
    if api_key:
        kwargs["api_key"] = api_key
    return Elasticsearch(url, **kwargs)


def _shift_to_now(events):
    if not events:
        return events
    latest = max(ev.timestamp for ev in events)
    delta = datetime.now(tz=timezone.utc) - latest
    for ev in events:
        ev.timestamp = ev.timestamp + delta
    return events


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="+", help="Syslog files to seed")
    parser.add_argument("--index", default="ai-security-agent-logs")
    parser.add_argument("--keep-timestamps", action="store_true")
    args = parser.parse_args()

    events = []
    for raw_path in args.paths:
        path = Path(raw_path)
        if not path.exists():
            raise FileNotFoundError(path)
        events.extend(ingest("syslog", path=str(path)))

    if not args.keep_timestamps:
        events = _shift_to_now(events)

    actions = []
    for ev in events:
        doc = ev.to_dict()
        doc["@timestamp"] = doc.pop("timestamp")
        doc["message"] = doc.get("raw_message", "")
        doc["source"] = {"ip": doc.get("source_ip")} if doc.get("source_ip") else {}
        doc["destination"] = {"ip": doc.get("dest_ip")} if doc.get("dest_ip") else {}
        doc["host"] = {"name": doc.get("host")} if doc.get("host") else {}
        doc["event"] = {
            "action": doc.get("event_type"),
            "severity": doc.get("severity"),
            "dataset": doc.get("source_format"),
        }
        actions.append({"_index": args.index, "_source": doc})

    client = _client()
    if actions:
        helpers.bulk(client, actions)
        client.indices.refresh(index=args.index)

    print(f"indexed={len(actions)} index={args.index}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
