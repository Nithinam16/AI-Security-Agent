"""
P1-T2 — Syslog adapter.

Parses RFC 5424 and RFC 3164 syslog lines into NormalisedEvent objects.
Handles multiline entries by treating continuation lines (no leading '<')
as part of the previous message.

Acceptance criteria:
    50 real syslog lines parsed with <1% field miss rate on timestamp/host.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog

from log_parser.normaliser import NormalisedEvent, SeverityLevel, map_severity

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# RFC 5424:  <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
_RFC5424 = re.compile(
    r"<(?P<pri>\d{1,3})>"               # PRI
    r"(?P<ver>\d)\s+"                   # VERSION
    r"(?P<ts>\S+)\s+"                   # TIMESTAMP (ISO-8601)
    r"(?P<host>\S+)\s+"                 # HOSTNAME
    r"(?P<app>\S+)\s+"                  # APP-NAME
    r"(?P<pid>\S+)\s+"                  # PROCID
    r"(?P<msgid>\S+)\s+"               # MSGID
    r"(?P<sd>-|\[.*?\])\s*"            # STRUCTURED-DATA
    r"(?P<msg>.*)"                      # MSG
)

# RFC 3164:  <PRI>MMM DD HH:MM:SS HOST TAG: MSG
_RFC3164 = re.compile(
    r"<(?P<pri>\d{1,3})>"
    r"(?P<month>\w{3})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<tag>[^:\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)"
)

_RFC3164_NOPRI = re.compile(
    r"(?P<month>\w{3})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<tag>[^:\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)"
)

# Fallback: capture raw message with any leading timestamp-like prefix
_FALLBACK = re.compile(r"(?P<msg>.*)")
_STARTS_EVENT = re.compile(r"^(<\d{1,3}>|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)")

# Extract IPs anywhere in the message
_IP_RE = re.compile(r"\b(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\b")

# Common event-type patterns in syslog messages
_EVENT_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"failed password|authentication failure|invalid user", re.I), "failed_logon"),
    (re.compile(r"accepted password|session opened for user", re.I), "successful_logon"),
    (re.compile(r"sudo:.*command", re.I), "privilege_escalation"),
    (re.compile(r"connection (refused|closed|reset)", re.I), "connection_event"),
    (re.compile(r"(scan|port\s*scan)", re.I), "port_scan"),
    (re.compile(r"(segfault|kernel|panic)", re.I), "system_event"),
]

# ---------------------------------------------------------------------------
# Priority → facility + severity
# ---------------------------------------------------------------------------

def _decode_pri(pri: int) -> SeverityLevel:
    severity_code = pri % 8
    severity_map = {
        0: "critical", 1: "critical", 2: "critical",
        3: "high",     4: "medium",
        5: "low",      6: "low",      7: "info",
    }
    return severity_map.get(severity_code, "unknown")  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Timestamp parsers
# ---------------------------------------------------------------------------

_3164_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def _parse_3164_ts(month: str, day: str, time_str: str) -> datetime:
    now = datetime.now(tz=timezone.utc)
    m = _3164_MONTHS.get(month.lower(), 1)
    d = int(day)
    h, mi, s = map(int, time_str.split(":"))
    return datetime(now.year, m, d, h, mi, s, tzinfo=timezone.utc)


def _parse_5424_ts(ts_str: str) -> datetime:
    if ts_str == "-":
        return datetime.now(tz=timezone.utc)
    # Python 3.11+ supports Z; older needs replace
    ts_str = ts_str.replace("Z", "+00:00")
    return datetime.fromisoformat(ts_str)


# ---------------------------------------------------------------------------
# Event-type and network-field inference
# ---------------------------------------------------------------------------


def _infer_event_type(msg: str, app: str = "") -> str | None:
    text = msg.lower()
    app_l = app.lower()

    if app_l == "sshd" or "sshd:" in text:
        if "failed password" in text or "authentication failure" in text:
            return "failed_logon"
        if "accepted password" in text or "accepted publickey" in text:
            return "successful_logon"
        if "session opened for user" in text:
            return "session_opened"

    if app_l == "sudo" or "sudo:" in text:
        if "user=root" in text or "session opened for user root" in text:
            return "privilege_escalation"

    if app_l == "crontab" or "crontab" in text:
        return "persistence_change"

    if "port scan" in text or "masscan" in text or "nmap signature" in text:
        return "port_scan"

    if app_l in {"nginx", "apache", "httpd"}:
        if any(token in text for token in ("union%20select", "sqlmap", "shell.php")):
            return "web_attack"

    if any(token in text for token in ("ransom_note", ".encrypted", "shadow copies deleted")):
        return "ransomware_activity"

    for pattern, etype in _EVENT_PATTERNS:
        if pattern.search(msg):
            return etype
    return None


def _extract_network_fields(msg: str, app: str = "") -> tuple[str | None, str | None]:
    """Best-effort source/destination IP extraction using message semantics."""
    # Firewall key/value format.
    src_m = re.search(r"\bSRC=((?:\d{1,3}\.){3}\d{1,3})\b", msg, re.I)
    dst_m = re.search(r"\bDST=((?:\d{1,3}\.){3}\d{1,3})\b", msg, re.I)
    if src_m or dst_m:
        return (src_m.group(1) if src_m else None, dst_m.group(1) if dst_m else None)

    # Authentication clients.
    from_m = re.search(r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b", msg, re.I)
    if from_m:
        return from_m.group(1), None

    source_m = re.search(r"\bSource:\s*((?:\d{1,3}\.){3}\d{1,3})\b", msg, re.I)
    if source_m:
        return source_m.group(1), None

    # Explicit scan summary: attacker scanned target.
    scan_m = re.search(
        r"Port scan detected:\s*((?:\d{1,3}\.){3}\d{1,3}).*?\bon\s+((?:\d{1,3}\.){3}\d{1,3})",
        msg,
        re.I,
    )
    if scan_m:
        return scan_m.group(1), scan_m.group(2)

    # Web access logs conventionally start with the client IP.
    access_m = re.match(r"\s*((?:\d{1,3}\.){3}\d{1,3})\s+-\s+-", msg)
    if access_m:
        return access_m.group(1), None

    # Outbound commands: URL/SSH/SCP/Nmap IP is a target, not a source.
    url_m = re.search(r"https?://((?:\d{1,3}\.){3}\d{1,3})", msg, re.I)
    if url_m:
        return None, url_m.group(1)

    ssh_target = re.search(r"\b(?:ssh|scp)\b.*?(?:@|\s)((?:\d{1,3}\.){3}\d{1,3})(?::|\b)", msg, re.I)
    if ssh_target:
        return None, ssh_target.group(1)

    nmap_target = re.search(r"\bnmap\b.*?((?:\d{1,3}\.){3}\d{1,3})(?:/\d+)?", msg, re.I)
    if nmap_target:
        return None, nmap_target.group(1)

    # Generic fallback: retain the first IP as source when semantics are unknown.
    m = _IP_RE.search(msg)
    return (m.group("ip"), None) if m else (None, None)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_line(line: str) -> NormalisedEvent | None:
    """
    Parse a single syslog line.  Returns None if the line is empty or a
    pure continuation / comment line that should be merged upstream.
    """
    line = line.rstrip("\r\n")
    if not line or not line.strip():
        return None

    fields: dict[str, Any] = {
        "source_format": "syslog",
        "raw_message": line,
    }

    m5 = _RFC5424.match(line)
    m3 = _RFC3164.match(line)
    m3_plain = _RFC3164_NOPRI.match(line)

    app = ""
    if m5:
        g = m5.groupdict()
        fields["timestamp"] = _parse_5424_ts(g["ts"])
        fields["host"] = g["host"] if g["host"] != "-" else None
        fields["severity"] = _decode_pri(int(g["pri"]))
        app = g["app"] if g["app"] != "-" else ""
        msg = g["msg"]
    elif m3:
        g = m3.groupdict()
        fields["timestamp"] = _parse_3164_ts(g["month"], g["day"], g["time"])
        fields["host"] = g["host"]
        fields["severity"] = _decode_pri(int(g["pri"]))
        app = g["tag"]
        msg = g["msg"]
    elif m3_plain:
        g = m3_plain.groupdict()
        fields["timestamp"] = _parse_3164_ts(g["month"], g["day"], g["time"])
        fields["host"] = g["host"]
        fields["severity"] = "unknown"
        app = g["tag"]
        msg = g["msg"]
    else:
        # Fallback — no PRI header (plain message line)
        fields["timestamp"] = datetime.now(tz=timezone.utc)
        msg = line

    source_ip, dest_ip = _extract_network_fields(msg, app)
    fields["source_ip"] = source_ip
    fields["dest_ip"] = dest_ip
    fields["event_type"] = _infer_event_type(msg, app)
    fields["extra"] = {"application": app} if app else {}

    try:
        return NormalisedEvent(**fields)
    except Exception as exc:  # noqa: BLE001
        log.warning("syslog_parse_error", line=line[:120], error=str(exc))
        return None


def parse_file(path: str | Path) -> list[NormalisedEvent]:
    """
    Parse a syslog file.  Multiline entries (lines not starting with '<')
    are concatenated to the previous event's raw_message.
    """
    path = Path(path)
    events: list[NormalisedEvent] = []
    pending_lines: list[str] = []

    def _flush(lines: list[str]) -> None:
        combined = " ".join(lines)
        ev = parse_line(combined)
        if ev:
            events.append(ev)

    with path.open(encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            # Continuation line (no '<pri>' prefix)
            if pending_lines and not _STARTS_EVENT.match(raw):
                pending_lines.append(raw.strip())
            else:
                if pending_lines:
                    _flush(pending_lines)
                pending_lines = [raw.strip()]
        if pending_lines:
            _flush(pending_lines)

    log.info("syslog_file_parsed", path=str(path), events=len(events))
    return events


def parse_lines(lines: list[str]) -> list[NormalisedEvent]:
    """Parse a list of syslog strings (e.g., from a stream)."""
    events = []
    for line in lines:
        ev = parse_line(line)
        if ev:
            events.append(ev)
    return events
