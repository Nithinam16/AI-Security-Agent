from datetime import datetime, timezone

import pytest

from log_parser import ingest


def _event_doc() -> dict:
    return {
        "timestamp": datetime(2026, 6, 14, 4, 0, tzinfo=timezone.utc).isoformat(),
        "source_ip": "203.0.113.77",
        "host": "webserver",
        "event_type": "web_attack",
        "severity": "high",
        "raw_message": "GET /login?user=admin'--",
        "source_format": "json",
    }


def test_json_ingest_accepts_inline_docs():
    events = ingest("json", docs=[_event_doc()])

    assert len(events) == 1
    assert events[0].source_ip == "203.0.113.77"
    assert events[0].source_format == "json"


def test_json_ingest_accepts_elastic_hits_inline():
    events = ingest(
        "json",
        docs=[
            {
                "_id": "abc",
                "_index": "logs-test",
                "_source": {
                    "@timestamp": "2026-06-14T04:00:00Z",
                    "source": {"ip": "203.0.113.77"},
                    "host": {"name": "webserver"},
                    "event": {"action": "web_attack", "severity": "high"},
                    "message": "GET /login?user=admin'--",
                },
            }
        ],
    )

    assert len(events) == 1
    assert events[0].source_ip == "203.0.113.77"
    assert events[0].source_format == "elastic"


def test_json_ingest_still_requires_path_or_docs():
    with pytest.raises(FileNotFoundError):
        ingest("json")
