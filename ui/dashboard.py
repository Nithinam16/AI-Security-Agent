"""
P5-T1 — Streamlit real-time monitoring dashboard.

Panels:
    1. Agent status indicator
    2. Priority P0–P3 donut chart
    3. Live alert queue (last 20 incidents, sorted by priority)
    4. Report list with download links
    5. Latency graph
"""
from __future__ import annotations
import os, time
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

st.set_page_config(
    page_title="AI Security Agent — SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── Custom CSS ───────────────────────────────────────────────────────────────
st.markdown("""
<style>
  .main .block-container { padding: 1.5rem 2rem; max-width: 1400px; }
  .metric-card {
    background: linear-gradient(135deg,#1a1a2e,#16213e);
    border-radius: 12px; padding: 1.2rem 1.5rem;
    color: #fff; margin-bottom: 0.5rem;
  }
  .priority-p0 { color: #e63946; font-weight: 700; }
  .priority-p1 { color: #f4722b; font-weight: 700; }
  .priority-p2 { color: #f9a825; font-weight: 700; }
  .priority-p3 { color: #2e7d32; font-weight: 700; }
  h1 { color: #e63946 !important; }
</style>
""", unsafe_allow_html=True)

# ── DB connection ─────────────────────────────────────────────────────────────
@st.cache_resource
def get_engine():
    from sqlalchemy import create_engine
    db_url = os.getenv("DATABASE_URL", "sqlite:///./ai_agent.db")
    return create_engine(db_url, connect_args={"check_same_thread": False} if "sqlite" in db_url else {})


def load_reports(limit: int = 20) -> pd.DataFrame:
    engine = get_engine()
    try:
        df = pd.read_sql(
            f"SELECT case_id, incident_id, priority, generated_at, "
            f"pdf_path, requires_human_review, analyst_reviewed "
            f"FROM reports ORDER BY generated_at DESC LIMIT {limit}",
            engine,
        )
        return df
    except Exception:
        return pd.DataFrame()


def load_incidents(limit: int = 20) -> pd.DataFrame:
    engine = get_engine()
    try:
        df = pd.read_sql(
            f"""
            SELECT
                i.incident_id,
                i.first_seen,
                i.last_seen,
                i.event_count,
                i.source_ips,
                i.hosts,
                COALESCE(
                    i.priority,
                    (
                        SELECT r.priority
                        FROM reports r
                        WHERE r.incident_id = i.incident_id
                          AND r.priority IS NOT NULL
                        ORDER BY r.generated_at DESC
                        LIMIT 1
                    )
                ) AS priority,
                i.status
            FROM incidents i
            ORDER BY i.first_seen DESC
            LIMIT {limit}
            """,
            engine,
        )
        return df
    except Exception:
        return pd.DataFrame()


# ── Header ──────────────────────────────────────────────────────────────────
col_logo, col_status = st.columns([3, 1])
with col_logo:
    st.title("🛡️ AI Security Agent")
    st.caption("Autonomous Log Analysis & Incident Report Generation — SOC Dashboard")

with col_status:
    agent_url = os.getenv("AGENT_API_URL", "http://localhost:8000")
    try:
        import httpx
        h = httpx.get(f"{agent_url}/health", timeout=2).json()
        components = h.get("components", {})
        overall = h.get("status", "unknown")
        color = "🟢" if overall == "ok" else "🟡"
        st.markdown(f"**Agent Status**: {color} `{overall.upper()}`")
        for k, v in components.items():
            icon = "✅" if v == "ok" or "key" in v else "❌"
            st.caption(f"{icon} {k}: `{v}`")
    except Exception:
        st.markdown("**Agent Status**: 🔴 `UNREACHABLE`")

st.divider()

# ── Auto-refresh ─────────────────────────────────────────────────────────────
refresh_sec = st.sidebar.slider("Auto-refresh (sec)", 10, 120, 30)
if st.sidebar.button("🔄 Refresh Now"):
    st.cache_data.clear()

placeholder = st.empty()

# ── Main content ─────────────────────────────────────────────────────────────
reports_df  = load_reports(20)
incidents_df = load_incidents(20)

# Panel 1: KPI metrics
k1, k2, k3, k4 = st.columns(4)
with k1:
    total = len(reports_df) if not reports_df.empty else 0
    st.metric("Total Reports", total)
with k2:
    p0 = len(reports_df[reports_df["priority"] == "P0"]) if not reports_df.empty else 0
    st.metric("🔴 Critical (P0)", p0)
with k3:
    review_needed = len(reports_df[reports_df["requires_human_review"] == True]) if not reports_df.empty else 0
    st.metric("⚠️ Needs Review", review_needed)
with k4:
    reviewed = len(reports_df[reports_df["analyst_reviewed"] == True]) if not reports_df.empty else 0
    st.metric("✅ Reviewed", reviewed)

st.divider()

# Panel 2: Priority donut chart
chart_col, queue_col = st.columns([1, 2])

with chart_col:
    st.subheader("Priority Breakdown")
    if not reports_df.empty and "priority" in reports_df.columns:
        priority_counts = reports_df["priority"].value_counts()
        colors = {"P0": "#e63946", "P1": "#f4722b", "P2": "#f9a825", "P3": "#2e7d32"}
        fig = go.Figure(go.Pie(
            labels=priority_counts.index.tolist(),
            values=priority_counts.values.tolist(),
            hole=0.55,
            marker_colors=[colors.get(p, "#888") for p in priority_counts.index],
            textinfo="label+percent",
        ))
        fig.update_layout(
            showlegend=False,
            margin=dict(t=20, b=20, l=20, r=20),
            height=280,
            paper_bgcolor="rgba(0,0,0,0)",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No reports yet.")

# Panel 3: Live alert queue
with queue_col:
    st.subheader("Live Alert Queue (last 20)")
    if not incidents_df.empty:
        def _priority_badge(p):
            cls = {"P0": "priority-p0", "P1": "priority-p1",
                   "P2": "priority-p2", "P3": "priority-p3"}.get(p or "", "")
            return f'<span class="{cls}">{p or "—"}</span>'

        display_df = (
            incidents_df[
                [
                    "incident_id",
                    "priority",
                    "first_seen",
                    "event_count",
                    "status",
                ]
            ]
            .rename(
                columns={
                    "incident_id": "Incident",
                    "priority": "Priority",
                    "first_seen": "First Seen",
                    "event_count": "Events",
                    "status": "Status",
                }
            )
            .copy()
        )

        display_df["Priority"] = display_df["Priority"].apply(
            _priority_badge
        )

        st.markdown(
            display_df.to_html(
                escape=False,
                index=False,
            ),
            unsafe_allow_html=True,
        )
    else:
        st.info("No incidents in DB yet. Trigger an analysis via POST /analyze.")

st.divider()

# Panel 4: Report downloads
st.subheader("📄 Recent Reports")
if not reports_df.empty:
    for _, row in reports_df.iterrows():
        col_id, col_pri, col_ts, col_link = st.columns([3, 1, 2, 1])
        with col_id:
            st.code(row["case_id"][:18] + "…", language=None)
        with col_pri:
            st.write(row.get("priority", "—"))
        with col_ts:
            st.write(str(row.get("generated_at", "—"))[:19])
        with col_link:
            if row.get("pdf_path"):
                st.markdown(f"[View Report]({agent_url}/report/{row['case_id']})")
else:
    st.info("No reports generated yet.")

# ── Auto-refresh timer ───────────────────────────────────────────────────────
time.sleep(refresh_sec)
st.rerun()
