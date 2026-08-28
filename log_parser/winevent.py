"""
P1-T3 — Windows Event Log adapter.
Supports Winlogbeat JSON and EVTX XML strings.
Acceptance: EventID 4625, 4688, 7045 → correct event_type.
"""
from __future__ import annotations
import json, re
from datetime import datetime, timezone
from typing import Any
import structlog
from log_parser.normaliser import NormalisedEvent, SeverityLevel

log = structlog.get_logger(__name__)

# EventID catalogue
EVENT_TYPE_MAP: dict[int, str] = {
    4624: "successful_logon",
    4625: "failed_logon",
    4634: "logoff",
    4648: "explicit_credential_logon",
    4672: "special_privilege_logon",
    4720: "user_account_created",
    4732: "local_group_member_added",
    4776: "credential_validation",
    4740: "account_locked_out",
    4688: "process_create",
    4689: "process_exit",
    7045: "service_installed",
    7036: "service_state_changed",
    5156: "network_connection_allowed",
    5157: "network_connection_blocked",
    4663: "object_access",
    4698: "scheduled_task_created",
    4103: "powershell_module_log",
    4104: "powershell_script_block",
}
HIGH_SEVERITY_IDS: set[int]     = {4625, 4648, 4740, 4732, 7045, 4698, 4104}
CRITICAL_SEVERITY_IDS: set[int] = {4720}

def _severity(eid: int) -> SeverityLevel:
    if eid in CRITICAL_SEVERITY_IDS: return "critical"
    if eid in HIGH_SEVERITY_IDS:     return "high"
    return "medium"

def _parse_ts(ts_str: str | None) -> datetime:
    try:
        return datetime.fromisoformat((ts_str or "").replace("Z", "+00:00"))
    except Exception:
        return datetime.now(tz=timezone.utc)

# ---------- Winlogbeat JSON ----------
def parse_json_doc(doc: dict[str, Any]) -> NormalisedEvent | None:
    winlog = doc.get("winlog", {})
    event  = doc.get("event", {})
    try:
        eid = int(winlog.get("event_id") or event.get("code") or 0)
    except (TypeError, ValueError):
        eid = 0

    ts      = _parse_ts(doc.get("@timestamp") or doc.get("timestamp"))
    host_d  = doc.get("host", {})
    host    = host_d.get("hostname") or host_d.get("name") or winlog.get("computer_name")
    evdata  = winlog.get("event_data", {})
    user    = evdata.get("TargetUserName") or evdata.get("SubjectUserName")
    src_ip  = evdata.get("IpAddress") or evdata.get("Workstation")
    if src_ip in ("-", "::1", "127.0.0.1", "LOCAL", None): src_ip = None

    try:
        return NormalisedEvent(
            timestamp=ts, source_ip=src_ip, host=host, user=user,
            event_type=EVENT_TYPE_MAP.get(eid, f"winevent_{eid}"),
            severity=_severity(eid),
            raw_message=json.dumps(doc, default=str)[:2000],
            source_format="winevent",
            extra={"event_id": eid, "event_data": evdata},
        )
    except Exception as exc:
        log.warning("winevent_parse_error", eid=eid, error=str(exc))
        return None

def parse_json_file(path: str) -> list[NormalisedEvent]:
    import pathlib
    text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    events: list[NormalisedEvent] = []
    try:
        docs = json.loads(text)
        if isinstance(docs, list):
            return [e for d in docs if (e := parse_json_doc(d))]
    except json.JSONDecodeError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if not line: continue
        try:
            e = parse_json_doc(json.loads(line))
            if e: events.append(e)
        except json.JSONDecodeError:
            pass
    log.info("winevent_file_parsed", path=path, count=len(events))
    return events

# ---------- EVTX XML ----------
def parse_xml_string(xml_str: str) -> NormalisedEvent | None:
    import xml.etree.ElementTree as ET
    NS = "http://schemas.microsoft.com/win/2004/08/events/event"
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    def _find(parent, tag):
        el = parent.find(f"{{{NS}}}{tag}")
        return el if el is not None else parent.find(tag)

    system = _find(root, "System")
    eid_el = _find(system, "EventID") if system is not None else None
    try:   eid = int(eid_el.text or 0) if eid_el is not None else 0
    except: eid = 0

    tc = (_find(system, "TimeCreated") if system is not None else None)
    ts = _parse_ts(tc.get("SystemTime") if tc is not None else None)
    host_el = _find(system, "Computer") if system is not None else None
    host = host_el.text if host_el is not None else None

    evdata: dict[str, str] = {}
    ed = _find(root, "EventData")
    if ed is not None:
        for d in ed:
            evdata[d.get("Name", "")] = d.text or ""

    src_ip = evdata.get("IpAddress") or evdata.get("Workstation")
    if src_ip in ("-", "::1", "127.0.0.1", "LOCAL", None): src_ip = None
    user = evdata.get("TargetUserName") or evdata.get("SubjectUserName")
    try:
        return NormalisedEvent(
            timestamp=ts, source_ip=src_ip, host=host, user=user,
            event_type=EVENT_TYPE_MAP.get(eid, f"winevent_{eid}"),
            severity=_severity(eid),
            raw_message=xml_str[:2000],
            source_format="winevent",
            extra={"event_id": eid, "event_data": evdata},
        )
    except Exception as exc:
        log.warning("winevent_xml_error", eid=eid, error=str(exc))
        return None

def parse_evtx_file(path: str) -> list[NormalisedEvent]:
    try:
        import Evtx.Evtx as evtx
    except ImportError:
        log.error("python_evtx_not_installed", hint="pip install python-evtx")
        return []
    events = []
    with evtx.Evtx(path) as lf:
        for rec in lf.records():
            e = parse_xml_string(rec.xml())
            if e: events.append(e)
    log.info("evtx_parsed", path=path, count=len(events))
    return events
