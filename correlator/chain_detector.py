"""
COR-T2 — IP+user graph clustering via NetworkX.
Detects multi-hop lateral movement chains.

Acceptance: 3-hop A→B→C→D = 1 connected component (not 3 incidents).
"""
from __future__ import annotations
import uuid
from typing import Any

import networkx as nx
import structlog

from db.session import get_session
from db.models import EventRecord, IncidentRecord

log = structlog.get_logger(__name__)


def build_graph(incident_id: str) -> nx.Graph:
    """
    Build an undirected graph from events in an incident cluster.
    Nodes = IPs and usernames.
    Edges = events connecting source_ip → dest_ip or source_ip → user.
    """
    session = get_session()
    try:
        events = (
            session.query(EventRecord)
            .filter(EventRecord.incident_id == incident_id)
            .all()
        )
    finally:
        session.close()

    G = nx.Graph()
    for ev in events:
        src = ev.source_ip
        dst = ev.dest_ip
        usr = ev.user

        if src:
            G.add_node(src, node_type="ip")
        if dst:
            G.add_node(dst, node_type="ip")
        if usr:
            G.add_node(usr, node_type="user")

        if src and dst:
            G.add_edge(src, dst, event_type=ev.event_type, ts=str(ev.timestamp))
        if src and usr:
            G.add_edge(src, usr, event_type=ev.event_type, ts=str(ev.timestamp))

    return G


def detect_lateral_movement(incident_id: str) -> dict[str, Any]:
    """
    Detect multi-hop lateral movement in an incident cluster.
    Returns dict with:
        - is_lateral_movement: bool
        - hop_count: int
        - chain: list of node labels in movement path
        - connected_components: int
    """
    G = build_graph(incident_id)

    if G.number_of_nodes() == 0:
        return {"is_lateral_movement": False, "hop_count": 0, "chain": [], "connected_components": 0}

    components = list(nx.connected_components(G))
    largest    = max(components, key=len)

    # Find longest simple path as proxy for lateral movement chain
    sub = G.subgraph(largest)
    longest_path: list = []
    ip_nodes = [n for n, d in sub.nodes(data=True) if d.get("node_type") == "ip"]

    for src in ip_nodes:
        for dst in ip_nodes:
            if src == dst:
                continue
            try:
                for path in nx.all_simple_paths(sub, src, dst, cutoff=10):
                    if len(path) > len(longest_path):
                        longest_path = path
            except nx.NetworkXNoPath:
                pass

    hop_count = max(0, len(longest_path) - 1)
    is_lateral = hop_count >= 2  # A→B→C = 2 hops = lateral movement

    result = {
        "is_lateral_movement": is_lateral,
        "hop_count": hop_count,
        "chain": longest_path,
        "connected_components": len(components),
        "total_nodes": G.number_of_nodes(),
        "total_edges": G.number_of_edges(),
    }

    log.info("lateral_movement_detection", incident_id=incident_id, **{
        k: v for k, v in result.items() if k != "chain"
    })
    return result


def _overlap_groups(graphs: dict[str, set[str]]) -> list[set[str]]:
    """Return transitive groups of incident IDs whose graphs share nodes."""
    parent = {incident_id: incident_id for incident_id in graphs}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    ids = list(graphs)
    for i, incident_id in enumerate(ids):
        for other_id in ids[i + 1:]:
            if graphs[incident_id] & graphs[other_id]:
                union(incident_id, other_id)

    groups: dict[str, set[str]] = {}
    for incident_id in ids:
        groups.setdefault(find(incident_id), set()).add(incident_id)
    return list(groups.values())


def merge_clusters_by_graph(incident_ids: list[str]) -> list[str]:
    """
    Merge time-window clusters that share IP/user graph nodes.

    Unlike the earlier implementation, this function persists the merge:
    EventRecord rows are reassigned to the representative incident and the
    representative IncidentRecord metadata is recomputed.
    """
    if len(incident_ids) <= 1:
        return incident_ids

    graphs: dict[str, set[str]] = {}
    for incident_id in incident_ids:
        graph = build_graph(incident_id)
        graphs[incident_id] = set(graph.nodes())

    groups = _overlap_groups(graphs)
    representatives: list[str] = []
    session = get_session()

    try:
        for group in groups:
            representative = sorted(group)[0]
            representatives.append(representative)

            if len(group) == 1:
                continue

            events = (
                session.query(EventRecord)
                .filter(EventRecord.incident_id.in_(group))
                .order_by(EventRecord.timestamp.asc())
                .all()
            )

            for event in events:
                event.incident_id = representative

            incident = (
                session.query(IncidentRecord)
                .filter(IncidentRecord.incident_id == representative)
                .first()
            )
            if incident is None:
                raise RuntimeError(
                    f"Representative incident {representative} was not found."
                )

            if events:
                incident.first_seen = min(event.timestamp for event in events)
                incident.last_seen = max(event.timestamp for event in events)
                incident.event_count = len(events)
                incident.source_ips = sorted(
                    {event.source_ip for event in events if event.source_ip}
                )
                incident.hosts = sorted(
                    {event.host for event in events if event.host}
                )
                incident.event_types = sorted(
                    {event.event_type for event in events if event.event_type}
                )

            # SessionLocal uses autoflush=False, so persist event reassignments
            # before deleting the now-empty incident rows.
            session.flush()

            merged_ids = group - {representative}
            if merged_ids:
                session.query(IncidentRecord).filter(
                    IncidentRecord.incident_id.in_(merged_ids)
                ).delete(synchronize_session=False)

            log.info(
                "incident_clusters_merged",
                representative=representative,
                merged_count=len(group),
                event_count=len(events),
            )

        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

    return representatives
