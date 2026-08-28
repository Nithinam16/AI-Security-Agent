"""
Tests 4–5 (plan checklist):
    4. Unit: Correlator — brute-force 100 events/3min → 1 incident cluster
    5. Unit: Chain detector — 3-hop A→B→C→D → 1 connected component
"""
import pytest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, MagicMock
from log_parser.normaliser import NormalisedEvent
from correlator.time_window import correlate, _fingerprint
from correlator.chain_detector import detect_lateral_movement, build_graph


def _make_event(offset_sec: int, src_ip: str = "203.0.113.45", host: str = "dc01") -> NormalisedEvent:
    return NormalisedEvent(
        timestamp=datetime(2026, 6, 13, 14, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_sec),
        source_ip=src_ip,
        host=host,
        event_type="failed_logon",
        severity="high",
        raw_message=f"Failed login from {src_ip}",
        source_format="syslog",
    )


# ─── Brute-force: 100 events in 3 min → 1 cluster ───────────────────────────
class TestTimeWindowCorrelator:

    @patch("correlator.time_window.get_session")
    def test_brute_force_single_cluster(self, mock_get_session):
        """100 failed logins in 3 min → exactly 1 incident_id."""
        # Mock DB session
        mock_session = MagicMock()
        mock_get_session.return_value = mock_session
        mock_session.query.return_value.filter.return_value.first.return_value = None

        events = [_make_event(i) for i in range(0, 180, 2)]  # 90 events over 180s
        events += [_make_event(i) for i in range(0, 20)]      # 20 more = 110 total < 5min

        assert len(events) >= 100

        incident_ids = correlate(events, window_sec=300)
        assert len(incident_ids) == 1, f"Expected 1 cluster, got {len(incident_ids)}"

    @patch("correlator.time_window.get_session")
    def test_two_separate_bursts_two_clusters(self, mock_get_session):
        """Events 10 min apart → 2 separate clusters."""
        mock_session = MagicMock()
        mock_get_session.return_value = mock_session
        mock_session.query.return_value.filter.return_value.first.return_value = None

        burst1 = [_make_event(i) for i in range(0, 60)]          # 0–60s
        burst2 = [_make_event(600 + i) for i in range(0, 60)]    # 600–660s (10min gap)
        events = burst1 + burst2

        incident_ids = correlate(events, window_sec=300)
        assert len(incident_ids) == 2

    def test_deduplication_same_fingerprint(self):
        """Two events with same fingerprint → same fingerprint hash."""
        ev1 = _make_event(0)
        ev2 = _make_event(0)   # same timestamp bucket, same source
        assert _fingerprint(ev1) == _fingerprint(ev2)

    def test_different_events_different_fingerprint(self):
        ev1 = _make_event(0, src_ip="1.2.3.4")
        ev2 = _make_event(0, src_ip="5.6.7.8")
        assert _fingerprint(ev1) != _fingerprint(ev2)


# ─── Chain detector: A→B→C→D = 1 connected component ───────────────────────
class TestChainDetector:

    @patch("correlator.chain_detector.get_session")
    def test_lateral_movement_chain(self, mock_get_session):
        """A→B→C→D: 3 hops → is_lateral_movement=True, 1 connected component."""
        from db.models import EventRecord

        def _rec(src, dst, etype="lateral"):
            r = MagicMock(spec=EventRecord)
            r.source_ip = src
            r.dest_ip   = dst
            r.user      = None
            r.event_type = etype
            r.timestamp  = datetime(2026, 6, 13, tzinfo=timezone.utc)
            r.raw_message = f"{src}->{dst}"
            return r

        mock_session = MagicMock()
        mock_get_session.return_value = mock_session
        mock_session.query.return_value.filter.return_value.all.return_value = [
            _rec("10.0.0.1", "10.0.0.2"),  # A→B
            _rec("10.0.0.2", "10.0.0.3"),  # B→C
            _rec("10.0.0.3", "10.0.0.4"),  # C→D
        ]

        result = detect_lateral_movement("fake-incident-id")

        assert result["is_lateral_movement"] is True
        assert result["hop_count"] >= 2
        assert result["connected_components"] == 1

    @patch("correlator.chain_detector.get_session")
    def test_single_hop_not_lateral(self, mock_get_session):
        from db.models import EventRecord

        mock_session = MagicMock()
        mock_get_session.return_value = mock_session

        r = MagicMock(spec=EventRecord)
        r.source_ip = "1.2.3.4"; r.dest_ip = "5.6.7.8"
        r.user = None; r.event_type = "connection"; r.timestamp = datetime.now(tz=timezone.utc)
        r.raw_message = "conn"
        mock_session.query.return_value.filter.return_value.all.return_value = [r]

        result = detect_lateral_movement("fake-id")
        assert result["is_lateral_movement"] is False


def test_overlap_groups_merges_transitively():
    from correlator.chain_detector import _overlap_groups

    groups = _overlap_groups(
        {
            "a": {"node-1", "node-2"},
            "b": {"node-2", "node-3"},
            "c": {"node-3", "node-4"},
            "d": {"isolated"},
        }
    )

    normalized = {frozenset(group) for group in groups}
    assert frozenset({"a", "b", "c"}) in normalized
    assert frozenset({"d"}) in normalized
