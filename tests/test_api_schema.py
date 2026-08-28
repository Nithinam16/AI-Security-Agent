import pytest
from pydantic import ValidationError

from api.models.schemas import AnalyzeRequest


def test_rejects_raw_events_for_syslog():
    with pytest.raises(ValidationError):
        AnalyzeRequest(
            source_type="syslog",
            raw_events=[{"timestamp": "2026-06-14T00:00:00Z"}],
        )


def test_rejects_file_and_raw_events_together():
    with pytest.raises(ValidationError):
        AnalyzeRequest(
            source_type="json",
            file_path="/app/test_logs/example.jsonl",
            raw_events=[{"timestamp": "2026-06-14T00:00:00Z"}],
        )


def test_elastic_does_not_require_file_input():
    request = AnalyzeRequest(source_type="elastic")
    assert request.file_path is None
    assert request.raw_events is None
