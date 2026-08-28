"""
P2-T2 â†’ P2-T5  LangChain tools for the SOC agent.

Tools:
    search_logs      â€” keyword/IP/time-range â†’ normalised events (P2-T2)
    query_ids        â€” IP list â†’ IDS classification (P2-T3)
    correlate_events â€” incident_id â†’ unified timeline (P2-T4)
    summarise_iocs   â€” event list â†’ deduplicated IOCs (P2-T5)
"""
from __future__ import annotations
import json, os, re
from datetime import datetime, timezone, timedelta
from typing import Any
import structlog
from langchain_core.tools import tool

log = structlog.get_logger(__name__)

# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# P2-T2  search_logs
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
@tool
def search_logs(
    incident_id: str,
    keyword: str = "",
    source_ip: str = "",
    minutes_back: int = 60,
    limit: int = 20,
) -> str:
    """
    Search normalised log events store.
    Returns JSON list of up to `limit` matching events.
    At least one of incident_id, keyword, or source_ip must be supplied.
    """
    from db.session import get_session
    from db.models import EventRecord

    session = get_session()
    try:
        q = session.query(EventRecord)
        if incident_id:
            q = q.filter(EventRecord.incident_id == incident_id)
        if source_ip:
            q = q.filter(EventRecord.source_ip == source_ip)
        if keyword:
            q = q.filter(EventRecord.raw_message.ilike(f"%{keyword}%"))
        if minutes_back and not incident_id:
            cutoff = datetime.now(tz=timezone.utc) - timedelta(minutes=minutes_back)
            q = q.filter(EventRecord.timestamp >= cutoff)

        rows = q.order_by(EventRecord.timestamp.desc()).limit(limit).all()
        result = [r.to_dict() for r in rows]
        log.info("search_logs", incident_id=incident_id, returned=len(result))
        return json.dumps(result, default=str)
    finally:
        session.close()


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# P2-T3  query_ids
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
@tool
def query_ids(
    source_ips: list[str],
    incident_id: str = "",
    minutes_back: int = 60,
) -> str:
    """
    Query the AI-IDS /classify endpoint for each source IP.
    Returns JSON list of {host, predicted_class, confidence, attack_detail, source}.
    Degrades gracefully (returns unknown) if IDS API is unavailable.

    IDS service runs at IDS_API_URL (default http://localhost:8001).
    It checks Redis for live Suricata alerts. Without matching live evidence it returns unknown; ML inference requires real flow features via the IDS /predict endpoints.
    """
    import httpx
    ids_url = os.getenv("IDS_API_URL", "http://localhost:8001")
    results = []

    for ip in source_ips:
        try:
            resp = httpx.post(
                f"{ids_url}/classify",
                json={
                    "source_ip": ip,
                    "incident_id": incident_id,
                    "minutes_back": minutes_back,
                },
                timeout=5.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                results.append({
                    "host":            data.get("host", ip),
                    "predicted_class": data.get("predicted_class", "unknown"),
                    "confidence":      data.get("confidence", 0.0),
                    "attack_detail":   data.get("attack_detail", ""),
                    "source":          data.get("source", ""),
                })
            else:
                log.warning("ids_non200", ip=ip, status=resp.status_code)
                results.append({"host": ip, "predicted_class": "unknown", "confidence": 0.0,
                                 "attack_detail": f"HTTP {resp.status_code}", "source": "error"})
        except Exception as exc:
            log.warning("ids_unavailable", ip=ip, error=str(exc))
            results.append({"host": ip, "predicted_class": "unknown", "confidence": 0.0,
                             "attack_detail": str(exc), "source": "unreachable"})

    log.info("query_ids", ips=source_ips, results=len(results))
    return json.dumps(results)



# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# P2-T4  correlate_events
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
@tool
def correlate_events(incident_id: str) -> str:
    """
    Retrieve the unified chronological timeline for an incident cluster.
    Returns JSON with incident metadata + sorted event list.
    """
    from db.session import get_session
    from db.models import EventRecord, IncidentRecord

    session = get_session()
    try:
        incident = session.query(IncidentRecord).filter(
            IncidentRecord.incident_id == incident_id
        ).first()

        events = (
            session.query(EventRecord)
            .filter(EventRecord.incident_id == incident_id)
            .order_by(EventRecord.timestamp.asc())
            .all()
        )

        timeline = {
            "incident_id": incident_id,
            "event_count": len(events),
            "first_seen": events[0].timestamp.isoformat() if events else None,
            "last_seen":  events[-1].timestamp.isoformat() if events else None,
            "hosts": list({e.host for e in events if e.host}),
            "source_ips": list({e.source_ip for e in events if e.source_ip}),
            "event_types": list({e.event_type for e in events if e.event_type}),
            "priority_hint": incident.priority if incident else None,
            "events": [e.to_dict() for e in events],
        }

        log.info("correlate_events", incident_id=incident_id, events=len(events))
        return json.dumps(timeline, default=str)
    finally:
        session.close()


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# P2-T5  summarise_iocs
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

_IP_RE     = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_HASH_RE   = re.compile(r"\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
_DOMAIN_RE = re.compile(r"\b((?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,})\b")
_PATH_RE   = re.compile(r"((?:/[\w.\-]+){2,}|[A-Za-z]:\\(?:[\w.\- ]+\\)+[\w.\-]+)")

_PRIVATE_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                     "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                     "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
                     "127.", "::1", "0.0.0.0")


def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


@tool
def summarise_iocs(incident_id: str) -> str:
    """
    Extract and deduplicate IOCs (IPs, hashes, domains, users, file paths)
    from all events in the incident cluster.
    Returns JSON list of {type, value, frequency}.
    """
    from db.session import get_session
    from db.models import EventRecord

    session = get_session()
    try:
        events = (
            session.query(EventRecord)
            .filter(EventRecord.incident_id == incident_id)
            .all()
        )
    finally:
        session.close()

    counts: dict[tuple[str, str], int] = {}

    def _add(ioc_type: str, value: str) -> None:
        if not value or len(value) < 3:
            return
        key = (ioc_type, value.strip())
        counts[key] = counts.get(key, 0) + 1

    for ev in events:
        msg = ev.raw_message or ""

        # IPs — count each unique IP at most once per event
        event_ips = set(_IP_RE.findall(msg))
        if ev.source_ip:
            event_ips.add(ev.source_ip)
        if ev.dest_ip:
            event_ips.add(ev.dest_ip)

        for ip in event_ips:
            if not _is_private(ip):
                _add("ip", ip)

        # Users
        if ev.user:
            _add("user", ev.user)

        # Hashes
        for h in _HASH_RE.findall(msg):
            _add("hash", h)

        # Domains — exclude filenames that resemble domains
        for d in _DOMAIN_RE.findall(msg):
            if _IP_RE.fullmatch(d):
                continue

            filename_extensions = (
                ".sh", ".exe", ".ps1", ".bat", ".cmd",
                ".dll", ".so", ".py", ".pl", ".rb", ".jar"
            )

            if d.lower().endswith(filename_extensions):
                continue

            _add("domain", d)

        # File paths — exclude URL fragments such as /203.0.113.45/payload.sh
        for fp in _PATH_RE.findall(msg):
            if re.match(r"^/(?:\d{1,3}\.){3}\d{1,3}/", fp):
                continue

            _add("file_path", fp)

    iocs = [
        {"type": t, "value": v, "frequency": cnt}
        for (t, v), cnt in sorted(counts.items(), key=lambda x: -x[1])
    ]

    log.info("summarise_iocs", incident_id=incident_id, ioc_count=len(iocs))
    return json.dumps(iocs)


# Export list for agent_runner
ALL_TOOLS = [search_logs, query_ids, correlate_events, summarise_iocs]
