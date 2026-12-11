"""
AI-Driven Dynamic Honeypot Streamlit Dashboard

Interactive 9-page cybersecurity monitoring and analytics console backed
exclusively by local SQLite storage, Q-Cowrie Q-table snapshots, and
evaluated Random Forest metrics.
"""

from __future__ import annotations

import html
import json
import os
import sys
import time
from pathlib import Path

# Ensure project root is importable when launched via `streamlit run dashboard/app.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ml_engine.evaluate_model import load_evaluation_report
from reports.report_generator import generate_honeypot_report
from storage.database import HoneypotDatabase

DEFAULT_DB_PATH = os.getenv("DATABASE_PATH", str(PROJECT_ROOT / "storage/honeypot.db"))
DEFAULT_METRICS_PATH = str(PROJECT_ROOT / "ml_engine/models/evaluation_metrics.json")
DEFAULT_Q_TABLE_PATH = os.getenv(
    "QCOWRIE_Q_TABLE_PATH", str(PROJECT_ROOT / "qcowrie/models/q_table.json")
)
DEFAULT_REPORT_PATH = str(PROJECT_ROOT / "reports/generated/honeypot_security_report.pdf")

PAGES = [
    "Overview",
    "Live Attack Monitoring",
    "Attacker Sessions",
    "Attack Classification",
    "Machine Learning Performance",
    "Q-Learning Analysis",
    "Dynamic Deception Activity",
    "Attack Timeline",
    "Reports and Analytics",
]

# ─── Custom CSS ──────────────────────────────────────────────────────────────
CUSTOM_CSS = """
<style>
/* ─── Theme Variables ─── */
:root {
    --bg-primary: #0b1220;
    --bg-secondary: #111827;
    --bg-card: #1e293b;
    --bg-hover: #27344a;
    --border: #2d3a50;
    --text-primary: #f1f5f9;
    --text-secondary: #94a3b8;
    --text-muted: #64748b;
    --accent-cyan: #06b6d4;
    --accent-green: #22c55e;
    --accent-amber: #f59e0b;
    --accent-red: #ef4444;
    --accent-purple: #a855f7;
    --accent-blue: #3b82f6;
}

/* ─── Global Overrides ─── */
.stApp {
    background: var(--bg-primary);
    color: var(--text-primary);
}

[data-testid="stSidebar"] {
    background: var(--bg-secondary);
    border-right: 1px solid var(--border);
}

[data-testid="stSidebar"] .stRadio > label {
    color: var(--text-primary) !important;
    font-weight: 500;
}

[data-testid="stSidebar"] .stRadio [role="radiogroup"] label[data-selected="true"] {
    background: var(--bg-card);
    border-left: 3px solid var(--accent-cyan);
    padding-left: 0.75rem;
}

/* ─── Header / Title ─── */
.dashboard-title {
    font-size: 1.5rem;
    font-weight: 700;
    background: linear-gradient(90deg, var(--accent-cyan), var(--accent-blue));
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
    margin-bottom: 0.25rem;
}

.dashboard-subtitle {
    color: var(--text-secondary);
    font-size: 0.875rem;
    margin-bottom: 1.5rem;
}

/* ─── Metric Cards ─── */
.metric-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.25rem;
    transition: all 0.2s ease;
}

.metric-card:hover {
    border-color: var(--accent-cyan);
    box-shadow: 0 4px 20px rgba(6, 182, 212, 0.15);
    transform: translateY(-2px);
}

.metric-label {
    color: var(--text-secondary);
    font-size: 0.75rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 0.5rem;
}

.metric-value {
    font-size: 2rem;
    font-weight: 700;
    color: var(--text-primary);
    line-height: 1.2;
}

.metric-delta {
    font-size: 0.75rem;
    margin-top: 0.25rem;
}

.metric-delta.positive { color: var(--accent-green); }
.metric-delta.negative { color: var(--accent-red); }

/* ─── Section Headers ─── */
.section-header {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    margin: 1.5rem 0 1rem;
    padding-bottom: 0.5rem;
    border-bottom: 1px solid var(--border);
}

.section-header h2 {
    margin: 0;
    font-size: 1.25rem;
    font-weight: 600;
}

.section-icon {
    width: 32px;
    height: 32px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: 8px;
    background: linear-gradient(135deg, var(--accent-cyan), var(--accent-blue));
}

/* ─── DataFrames ─── */
.stDataFrame {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
}

.stDataFrame [data-testid="stTable"] {
    background: transparent;
}

.stDataFrame th {
    background: var(--bg-secondary) !important;
    color: var(--text-primary) !important;
    font-weight: 600;
    text-transform: uppercase;
    font-size: 0.7rem;
    letter-spacing: 0.05em;
    border-bottom: 2px solid var(--border) !important;
}

.stDataFrame td {
    color: var(--text-primary) !important;
    border-bottom: 1px solid var(--border) !important;
}

.stDataFrame tr:hover td {
    background: var(--bg-hover) !important;
}

/* ─── Styled HTML Tables ─── */
.table-scroll {
    width: 100%;
    overflow-x: auto;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 1rem;
}

.styled-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.82rem;
}

.styled-table th {
    background: var(--bg-secondary);
    color: var(--text-primary);
    font-weight: 600;
    text-transform: uppercase;
    font-size: 0.7rem;
    letter-spacing: 0.05em;
    padding: 0.65rem 0.75rem;
    text-align: left;
    border-bottom: 2px solid var(--border);
    white-space: nowrap;
}

.styled-table td {
    color: var(--text-primary);
    padding: 0.55rem 0.75rem;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
}

.styled-table tr:hover td {
    background: var(--bg-hover);
}

/* ─── Risk Badges ─── */
.risk-badge {
    display: inline-flex;
    align-items: center;
    padding: 0.25rem 0.625rem;
    border-radius: 9999px;
    font-size: 0.7rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.025em;
}

.risk-critical { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.3); }
.risk-high { background: rgba(234, 88, 12, 0.2); color: #fdba74; border: 1px solid rgba(234, 88, 12, 0.3); }
.risk-medium { background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.3); }
.risk-low { background: rgba(34, 197, 94, 0.2); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.3); }

/* ─── Response Mode Badges ─── */
.mode-badge {
    display: inline-flex;
    align-items: center;
    padding: 0.2rem 0.5rem;
    border-radius: 6px;
    font-size: 0.65rem;
    font-weight: 600;
    text-transform: uppercase;
}

.mode-allow { background: rgba(34, 197, 94, 0.2); color: #86efac; }
.mode-block { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
.mode-delay { background: rgba(234, 179, 8, 0.2); color: #fde047; }
.mode-insult { background: rgba(168, 85, 247, 0.2); color: #d8b4fe; }

/* ─── Empty State ─── */
.empty-state {
    text-align: center;
    padding: 3rem 2rem;
    background: var(--bg-card);
    border: 1px dashed var(--border);
    border-radius: 12px;
    margin: 1rem 0;
}

.empty-state-icon {
    font-size: 3rem;
    margin-bottom: 1rem;
    opacity: 0.5;
}

.empty-state-title {
    font-size: 1.125rem;
    font-weight: 600;
    color: var(--text-primary);
    margin-bottom: 0.5rem;
}

.empty-state-detail {
    color: var(--text-secondary);
    font-size: 0.875rem;
    max-width: 400px;
    margin: 0 auto;
}

/* ─── Buttons ─── */
.stButton > button {
    background: linear-gradient(135deg, var(--accent-cyan), var(--accent-blue)) !important;
    color: var(--bg-primary) !important;
    border: none !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
    transition: all 0.2s ease !important;
}

.stButton > button:hover {
    box-shadow: 0 4px 20px rgba(6, 182, 212, 0.4) !important;
    transform: translateY(-1px) !important;
}

.stButton > button[kind="secondary"] {
    background: var(--bg-card) !important;
    color: var(--text-primary) !important;
    border: 1px solid var(--border) !important;
}

/* ─── Plotly Charts ─── */
.js-plotly-plot {
    background: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 12px !important;
    padding: 1rem !important;
}

/* ─── Tabs ─── */
.stTabs [data-baseweb="tab-list"] {
    gap: 0.5rem;
    background: var(--bg-secondary);
    border-radius: 8px;
    padding: 0.25rem;
}

.stTabs [data-baseweb="tab"] {
    background: transparent !important;
    color: var(--text-secondary) !important;
    border-radius: 6px !important;
    font-weight: 500 !important;
}

.stTabs [aria-selected="true"] {
    background: var(--bg-card) !important;
    color: var(--accent-cyan) !important;
}

/* ─── Selectbox / Multiselect ─── */
.stSelectbox > div > div,
.stMultiSelect > div > div {
    background: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px !important;
    color: var(--text-primary) !important;
}

/* ─── Expander ─── */
.streamlit-expanderHeader {
    background: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px !important;
    color: var(--text-primary) !important;
}

.streamlit-expanderContent {
    background: var(--bg-secondary) !important;
    border: 1px solid var(--border) !important;
    border-top: none !important;
    border-radius: 0 0 8px 8px !important;
}

/* ─── Scrollbar ─── */
::-webkit-scrollbar {
    width: 8px;
    height: 8px;
}

::-webkit-scrollbar-track {
    background: var(--bg-secondary);
}

::-webkit-scrollbar-thumb {
    background: var(--border);
    border-radius: 4px;
}

::-webkit-scrollbar-thumb:hover {
    background: var(--accent-cyan);
}

/* ─── Animations ─── */
@keyframes pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.5; }
}

.live-indicator {
    display: inline-flex;
    align-items: center;
    gap: 0.375rem;
    font-size: 0.75rem;
    font-weight: 600;
    color: var(--accent-green);
}

.live-dot {
    width: 8px;
    height: 8px;
    background: var(--accent-green);
    border-radius: 50%;
    animation: pulse 1.5s ease-in-out infinite;
}

/* ─── Responsive ─── */
@media (max-width: 768px) {
    .metric-value { font-size: 1.5rem; }
    .section-header h2 { font-size: 1.125rem; }
}
</style>
"""

# ─── Plotly Template ─────────────────────────────────────────────────────────
PLOTLY_TEMPLATE = {
    "layout": {
        "paper_bgcolor": "#1e293b",
        "plot_bgcolor": "#1e293b",
        "font": {"color": "#f1f5f9", "family": "Inter, system-ui, sans-serif"},
        "title": {"font": {"size": 16, "color": "#f1f5f9"}},
        "xaxis": {
            "gridcolor": "#2d3a50",
            "zerolinecolor": "#2d3a50",
            "linecolor": "#2d3a50",
            "tickfont": {"color": "#94a3b8", "size": 11},
            "title": {"font": {"color": "#94a3b8", "size": 12}},
        },
        "yaxis": {
            "gridcolor": "#2d3a50",
            "zerolinecolor": "#2d3a50",
            "linecolor": "#2d3a50",
            "tickfont": {"color": "#94a3b8", "size": 11},
            "title": {"font": {"color": "#94a3b8", "size": 12}},
        },
        "legend": {
            "bgcolor": "rgba(30, 41, 59, 0.8)",
            "bordercolor": "#2d3a50",
            "borderwidth": 1,
            "font": {"color": "#f1f5f9", "size": 11},
        },
        "colorway": ["#06b6d4", "#3b82f6", "#a855f7", "#22c55e", "#f59e0b", "#ef4444", "#ec4899", "#14b8a6"],
        "hoverlabel": {
            "bgcolor": "#0b1220",
            "bordercolor": "#2d3a50",
            "font": {"color": "#f1f5f9", "size": 12},
        },
    }
}

px.defaults.template = PLOTLY_TEMPLATE


# ─── Helpers ─────────────────────────────────────────────────────────────────
def load_df(db: HoneypotDatabase, query: str, params: tuple = ()) -> pd.DataFrame:
    rows = db.fetch_all(query, params)
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def render_empty_state(title: str, detail: str, icon: str = "🛡️") -> None:
    st.markdown(
        f"""
        <div class="empty-state">
            <div class="empty-state-icon">{icon}</div>
            <div class="empty-state-title">{title}</div>
            <div class="empty-state-detail">{detail}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: str, delta: str | None = None, delta_type: str = "positive") -> str:
    delta_html = ""
    if delta:
        delta_html = f'<div class="metric-delta {delta_type}">{delta}</div>'
    return f"""
    <div class="metric-card">
        <div class="metric-label">{label}</div>
        <div class="metric-value">{value}</div>
        {delta_html}
    </div>
    """


def section_header(icon: str, title: str) -> None:
    st.markdown(
        f"""
        <div class="section-header">
            <div class="section-icon">{icon}</div>
            <h2>{title}</h2>
        </div>
        """,
        unsafe_allow_html=True,
    )


def risk_badge(risk: object) -> str:
    risk_str = "Low" if risk is None or (isinstance(risk, float) and pd.isna(risk)) else str(risk).strip()
    if not risk_str or risk_str.lower() == "none":
        risk_str = "Low"
    risk_lower = risk_str.lower()
    cls = f"risk-{risk_lower}" if risk_lower in ("critical", "high", "medium", "low") else "risk-low"
    return f'<span class="risk-badge {cls}">{html.escape(risk_str.capitalize())}</span>'


def mode_badge(mode: object) -> str:
    mode_str = "ALLOW" if mode is None or (isinstance(mode, float) and pd.isna(mode)) else str(mode).strip()
    mode_lower = mode_str.lower()
    cls = f"mode-{mode_lower}" if mode_lower in ("allow", "block", "delay", "insult") else "mode-allow"
    return f'<span class="mode-badge {cls}">{html.escape(mode_str.upper())}</span>'


def _fmt_pct(val: object) -> str:
    if val is None or pd.isna(val):
        return "0.0%"
    return f"{float(val):.1%}"


def _fmt_float(val: object, decimals: int = 1, suffix: str = "", prefix: str = "") -> str:
    if val is None or pd.isna(val):
        return f"{prefix}{0.0:.{decimals}f}{suffix}"
    return f"{prefix}{float(val):.{decimals}f}{suffix}"


def render_html_table(df: pd.DataFrame, html_cols: set[str] | None = None, max_rows: int = 100) -> None:
    """Safely renders a DataFrame as an HTML table, escaping all non-badge cells."""
    if df.empty:
        return
    trusted_cols = html_cols or set()
    safe_df = df.head(max_rows).copy()
    for col in safe_df.columns:
        if col not in trusted_cols:
            safe_df[col] = safe_df[col].apply(
                lambda v: "" if v is None or (isinstance(v, float) and pd.isna(v)) else html.escape(str(v))
            )
    table_html = safe_df.to_html(escape=False, index=False, classes="styled-table")
    st.markdown(f'<div class="table-scroll">{table_html}</div>', unsafe_allow_html=True)


# ─── Page Functions ──────────────────────────────────────────────────────────

def page_overview(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">AI-Driven Dynamic Honeypot</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Q-Cowrie + Random Forest + SQLite | Real-time Threat Intelligence</div>', unsafe_allow_html=True)

    # Live indicator
    st.markdown('<div class="live-indicator"><span class="live-dot"></span>LIVE MONITORING</div>', unsafe_allow_html=True)

    metrics = db.get_overview_metrics()

    # ─── Metric Cards Row 1 ───
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(metric_card("Total Sessions", f"{metrics['total_sessions']:,}"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("Unique Attacker IPs", f"{metrics['unique_attacker_ips']:,}"), unsafe_allow_html=True)
    with c3:
        st.markdown(metric_card("Executed Commands", f"{metrics['total_commands']:,}"), unsafe_allow_html=True)
    with c4:
        st.markdown(metric_card("Cumulative Q-Reward", f"{metrics['total_q_reward']:.1f}"), unsafe_allow_html=True)

    # ─── Metric Cards Row 2 ───
    c5, c6, c7, c8 = st.columns(4)
    with c5:
        st.markdown(metric_card("ML Predictions", f"{metrics['total_predictions']:,}"), unsafe_allow_html=True)
    with c6:
        st.markdown(metric_card("Avg ML Confidence", f"{metrics['avg_confidence']:.1%}"), unsafe_allow_html=True)
    with c7:
        st.markdown(metric_card("Q-Learning Decisions", f"{metrics['total_q_decisions']:,}"), unsafe_allow_html=True)
    with c8:
        st.markdown(metric_card("Adaptive Responses", f"{metrics['total_adaptive_responses']:,}"), unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ─── Charts ───
    sessions_df = load_df(
        db,
        """
        SELECT session_id, src_ip, start_time, total_commands, predicted_category,
               risk_level, prediction_confidence, q_state, total_reward
        FROM sessions ORDER BY start_time DESC
        """,
    )

    if sessions_df.empty:
        render_empty_state(
            "No Honeypot Sessions Recorded",
            "Start the honeypot daemon or ingest Cowrie JSON logs via `python -m backend.main --mode ingest --logs <logfile>` to populate analytics.",
            "📊",
        )
        return

    col_left, col_right = st.columns([1.2, 1])

    with col_left:
        section_header("📊", "Sessions by Predicted Attack Category")
        cat_counts = sessions_df["predicted_category"].value_counts().reset_index()
        cat_counts.columns = ["Attack Category", "Sessions"]
        fig_cat = px.bar(
            cat_counts,
            x="Attack Category",
            y="Sessions",
            color="Attack Category",
            text="Sessions",
        )
        fig_cat.update_traces(textposition="outside", textfont_size=11)
        fig_cat.update_layout(
            showlegend=False,
            xaxis_tickangle=-30,
            margin=dict(l=40, r=20, t=40, b=80),
            height=380,
        )
        st.plotly_chart(fig_cat, width='stretch')

    with col_right:
        section_header("⚠️", "Risk Level Distribution")
        risk_counts = sessions_df["risk_level"].fillna("Low").value_counts().reset_index()
        risk_counts.columns = ["Risk Level", "Sessions"]
        risk_order = ["Critical", "High", "Medium", "Low"]
        risk_counts["Risk Level"] = risk_counts["Risk Level"].where(
            risk_counts["Risk Level"].isin(risk_order), "Low"
        )
        risk_counts = risk_counts.groupby("Risk Level", as_index=False)["Sessions"].sum()
        risk_counts["Risk Level"] = pd.Categorical(risk_counts["Risk Level"], categories=risk_order, ordered=True)
        risk_counts = risk_counts.sort_values("Risk Level").reset_index(drop=True)

        fig_risk = px.pie(
            risk_counts,
            names="Risk Level",
            values="Sessions",
            color="Risk Level",
            color_discrete_map={
                "Critical": "#ef4444",
                "High": "#f97316",
                "Medium": "#eab308",
                "Low": "#22c55e",
            },
            hole=0.55,
        )
        fig_risk.update_traces(
            textposition="inside",
            textinfo="percent+label",
            textfont_size=12,
            pull=[0.05 if i == 0 else 0 for i in range(len(risk_counts))],
        )
        fig_risk.update_layout(
            showlegend=False,
            margin=dict(l=20, r=20, t=40, b=20),
            height=380,
            annotations=[dict(text="RISK", x=0.5, y=0.5, font=dict(size=16, weight=700, color="#94a3b8"), showarrow=False)],
        )
        st.plotly_chart(fig_risk, width='stretch')

    # ─── Recent Sessions Table ───
    section_header("🕐", "Recent Attacker Sessions")
    display_df = sessions_df.head(15).copy()
    display_df["risk_level"] = display_df["risk_level"].apply(risk_badge)
    display_df["prediction_confidence"] = display_df["prediction_confidence"].apply(_fmt_pct)
    display_df["total_reward"] = display_df["total_reward"].apply(lambda x: _fmt_float(x, 1, prefix="+"))
    render_html_table(display_df, html_cols={"risk_level"})


def page_live_monitoring(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Live Attack Monitoring</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Real-time command stream and adaptive deception responses</div>', unsafe_allow_html=True)
    st.markdown('<div class="live-indicator"><span class="live-dot"></span>STREAMING</div>', unsafe_allow_html=True)

    recent_cmds = load_df(
        db,
        """
        SELECT c.timestamp, c.session_id, c.src_ip, c.command_text, c.qcowrie_state,
               c.technique_id, c.is_malicious_indicator,
               s.predicted_category, s.risk_level
        FROM commands c
        LEFT JOIN sessions s ON c.session_id = s.session_id
        ORDER BY c.command_id DESC LIMIT 100
        """,
    )
    recent_resp = load_df(
        db,
        """
        SELECT timestamp, session_id, src_ip, command_text, response_mode,
               deception_strategy, description
        FROM adaptive_responses ORDER BY response_id DESC LIMIT 50
        """,
    )

    if recent_cmds.empty and recent_resp.empty:
        render_empty_state(
            "No Live Attack Events",
            "Once attackers connect or Cowrie logs are ingested, real-time commands and adaptive responses will appear here.",
            "📡",
        )
        return

    # Auto-refresh toggle
    col_refresh, col_count = st.columns([1, 3])
    with col_refresh:
        auto_refresh = st.checkbox("Auto-refresh (5s)", value=False)
    with col_count:
        st.caption(f"Commands: {len(recent_cmds)} | Responses: {len(recent_resp)}")

    # ─── Command Stream ───
    section_header("⌨️", "Recent Command Stream")
    if not recent_cmds.empty:
        cmd_display = recent_cmds.copy()
        cmd_display["risk_level"] = cmd_display["risk_level"].apply(risk_badge)
        cmd_display["is_malicious_indicator"] = cmd_display["is_malicious_indicator"].apply(
            lambda x: "🔴 MALICIOUS" if x else "✅ Clean"
        )
        render_html_table(cmd_display, html_cols={"risk_level"})
    else:
        st.caption("No command executions recorded (login-only sessions may still appear below).")

    # ─── Adaptive Responses ───
    section_header("🛡️", "Latest Adaptive Deception Actions")
    if not recent_resp.empty:
        resp_display = recent_resp.copy()
        resp_display["response_mode"] = resp_display["response_mode"].apply(mode_badge)
        render_html_table(resp_display, html_cols={"response_mode"})

    if auto_refresh:
        time.sleep(5)
        st.rerun()


def page_attacker_sessions(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Attacker Sessions</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Detailed session analysis with commands, Q-learning transitions, and responses</div>', unsafe_allow_html=True)

    sessions_df = load_df(
        db,
        """
        SELECT session_id, src_ip, dst_port, start_time, end_time, duration_seconds,
               failed_logins, success_logins, total_commands, predicted_category,
               risk_level, prediction_confidence, q_state, total_reward, is_closed
        FROM sessions ORDER BY start_time DESC
        """,
    )

    if sessions_df.empty:
        render_empty_state("No Sessions Found", "No attacker sessions are stored in SQLite yet.", "📋")
        return

    # Filter
    ip_filter = st.multiselect(
        "Filter by Attacker IP",
        options=sorted(sessions_df["src_ip"].unique().tolist()),
        placeholder="Select IPs...",
    )
    filtered = sessions_df[sessions_df["src_ip"].isin(ip_filter)] if ip_filter else sessions_df

    # Summary stats
    c1, c2, c3 = st.columns(3)
    with c1:
        st.metric("Filtered Sessions", len(filtered))
    with c2:
        st.metric("Unique IPs", filtered["src_ip"].nunique())
    with c3:
        st.metric("Total Commands", int(filtered["total_commands"].sum()))

    # Session table
    section_header("📋", "Session List")
    display_df = filtered.copy()
    display_df["risk_level"] = display_df["risk_level"].apply(risk_badge)
    display_df["prediction_confidence"] = display_df["prediction_confidence"].apply(_fmt_pct)
    display_df["duration_seconds"] = display_df["duration_seconds"].apply(lambda x: _fmt_float(x, 1, suffix="s"))
    display_df["total_reward"] = display_df["total_reward"].apply(lambda x: _fmt_float(x, 1, prefix="+"))
    render_html_table(display_df, html_cols={"risk_level"})

    # Session Detail
    section_header("🔍", "Session Detail Inspector")
    selected_id = st.selectbox("Select Session", options=filtered["session_id"].tolist(), index=0 if len(filtered) > 0 else None)
    if selected_id:
        cmds = load_df(
            db,
            """
            SELECT timestamp, command_text, qcowrie_state, qcowrie_action,
                   technique_id, is_malicious_indicator
            FROM commands WHERE session_id = ? ORDER BY command_id ASC
            """,
            (selected_id,),
        )
        decs = load_df(
            db,
            """
            SELECT timestamp, previous_state, next_state, observed_action,
                   selected_action, q_value_before, q_value_after, reward
            FROM q_learning_decisions WHERE session_id = ? ORDER BY decision_id ASC
            """,
            (selected_id,),
        )
        resps = load_df(
            db,
            """
            SELECT timestamp, command_text, response_mode, deception_strategy,
                   mutations_json, description
            FROM adaptive_responses WHERE session_id = ? ORDER BY response_id ASC
            """,
            (selected_id,),
        )

        tab1, tab2, tab3 = st.tabs(["⌨️ Commands", "🧠 Q-Learning Transitions", "🛡️ Adaptive Responses"])

        with tab1:
            if cmds.empty:
                render_empty_state("No Commands", "No commands recorded in this session.", "⌨️")
            else:
                cmd_display = cmds.copy()
                cmd_display["is_malicious_indicator"] = cmd_display["is_malicious_indicator"].apply(
                    lambda x: "🔴" if x else "✅"
                )
                render_html_table(cmd_display)

        with tab2:
            if decs.empty:
                render_empty_state("No Q-Learning Data", "No Q-learning transitions recorded.", "🧠")
            else:
                dec_display = decs.copy()
                dec_display["q_value_before"] = dec_display["q_value_before"].apply(lambda x: _fmt_float(x, 3))
                dec_display["q_value_after"] = dec_display["q_value_after"].apply(lambda x: _fmt_float(x, 3))
                dec_display["reward"] = dec_display["reward"].apply(lambda x: _fmt_float(x, 1, prefix="+"))
                render_html_table(dec_display)

        with tab3:
            if resps.empty:
                render_empty_state("No Responses", "No adaptive responses recorded.", "🛡️")
            else:
                resp_display = resps.copy()
                resp_display["response_mode"] = resp_display["response_mode"].apply(mode_badge)
                render_html_table(resp_display, html_cols={"response_mode"})


def page_attack_classification(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Attack Classification</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">ML prediction analysis with confidence distributions and category breakdowns</div>', unsafe_allow_html=True)

    preds_df = load_df(
        db,
        """
        SELECT prediction_id, session_id, src_ip, timestamp, predicted_category,
               raw_top_category, risk_level, confidence, is_low_confidence
        FROM attack_predictions ORDER BY prediction_id DESC
        """,
    )

    if preds_df.empty:
        render_empty_state("No Attack Classifications", "Run log ingestion or the honeypot daemon to generate ML predictions.", "🎯")
        return

    # Metrics row
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.metric("Total Predictions", len(preds_df))
    with c2:
        st.metric("Avg Confidence", f"{preds_df['confidence'].mean():.1%}")
    with c3:
        low_conf = preds_df["is_low_confidence"].sum()
        st.metric("Low Confidence", int(low_conf), delta=f"{low_conf/len(preds_df):.1%}" if len(preds_df) > 0 else "0%")
    with c4:
        high_risk = (preds_df["risk_level"].isin(["Critical", "High"])).sum()
        st.metric("High/Critical Risk", int(high_risk))

    # Charts
    col1, col2 = st.columns(2)

    with col1:
        section_header("📈", "ML Prediction Confidence Distribution")
        fig_conf = px.histogram(
            preds_df,
            x="confidence",
            color="predicted_category",
            nbins=20,
            marginal="box",
        )
        fig_conf.update_layout(height=400, bargap=0.1)
        st.plotly_chart(fig_conf, width='stretch')

    with col2:
        section_header("📊", "Predictions by Category and Risk Level")
        summary = (
            preds_df.groupby(["predicted_category", "risk_level"], as_index=False)
            .agg(count=("prediction_id", "count"), avg_confidence=("confidence", "mean"))
        )
        fig_sun = px.bar(
            summary,
            x="predicted_category",
            y="count",
            color="risk_level",
            color_discrete_map={
                "Critical": "#ef4444",
                "High": "#f97316",
                "Medium": "#eab308",
                "Low": "#22c55e",
            },
            text="count",
        )
        fig_sun.update_traces(textposition="outside")
        fig_sun.update_layout(height=400, xaxis_tickangle=-30)
        st.plotly_chart(fig_sun, width='stretch')

    # Confidence vs Risk scatter
    section_header("🎯", "Confidence vs Risk Analysis")
    fig_scatter = px.scatter(
        preds_df,
        x="confidence",
        y="risk_level",
        color="predicted_category",
        symbol="risk_level",
        hover_data=["session_id", "src_ip", "raw_top_category"],
        category_orders={"risk_level": ["Low", "Medium", "High", "Critical"]},
    )
    fig_scatter.update_layout(height=400)
    st.plotly_chart(fig_scatter, width='stretch')

    # Prediction Records
    section_header("📋", "Prediction Records")
    display_df = preds_df.copy()
    display_df["risk_level"] = display_df["risk_level"].apply(risk_badge)
    display_df["confidence"] = display_df["confidence"].apply(_fmt_pct)
    display_df["is_low_confidence"] = display_df["is_low_confidence"].apply(lambda x: "⚠️ LOW" if x else "✅ OK")
    render_html_table(display_df, html_cols={"risk_level"})


def page_ml_performance(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Machine Learning Performance</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Random Forest classifier evaluation on held-out test split</div>', unsafe_allow_html=True)

    metrics = load_evaluation_report(DEFAULT_METRICS_PATH)
    if not metrics:
        render_empty_state(
            "ML Evaluation Metrics Not Found",
            "Run `python -m ml_engine.train_model` to train the Random Forest model and generate evaluation metrics.",
            "🤖",
        )
        return

    # Top metrics
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(metric_card("Accuracy", f"{metrics['accuracy']:.2%}"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("Weighted Precision", f"{metrics['precision_weighted']:.2%}"), unsafe_allow_html=True)
    with c3:
        st.markdown(metric_card("Weighted Recall", f"{metrics['recall_weighted']:.2%}"), unsafe_allow_html=True)
    with c4:
        st.markdown(metric_card("Weighted F1-Score", f"{metrics['f1_weighted']:.2%}"), unsafe_allow_html=True)

    st.caption(
        f"Dataset: `{metrics.get('dataset_path', 'N/A')}` | "
        f"Train Samples: {metrics.get('train_samples', 'N/A')} | "
        f"Test Samples: {metrics.get('sample_count', 0)} | "
        f"Trained At: {metrics.get('trained_at', 'N/A')}"
    )

    # Confusion Matrix
    section_header("🔢", "Confusion Matrix (Held-Out Test Split)")
    labels = metrics["labels"]
    cm = metrics["confusion_matrix"]
    fig_cm = px.imshow(
        cm,
        x=labels,
        y=labels,
        text_auto=True,
        color_continuous_scale="Blues",
        labels=dict(x="Predicted Label", y="True Label", color="Count"),
        aspect="auto",
    )
    fig_cm.update_layout(height=580, coloraxis_showscale=False)
    st.plotly_chart(fig_cm, width='stretch')

    # Per-class metrics & Feature Importance
    col_a, col_b = st.columns(2)

    with col_a:
        section_header("📋", "Per-Class Evaluation Metrics")
        report = metrics.get("classification_report", {})
        per_class = [
            {
                "Category": lbl,
                "Precision": round(float(report.get(lbl, {}).get("precision", 0.0)), 4),
                "Recall": round(float(report.get(lbl, {}).get("recall", 0.0)), 4),
                "F1-Score": round(float(report.get(lbl, {}).get("f1-score", 0.0)), 4),
                "Support": int(report.get(lbl, {}).get("support", 0)),
            }
            for lbl in labels
        ]
        pc_df = pd.DataFrame(per_class)
        render_html_table(pc_df)

    with col_b:
        section_header("⭐", "Top 12 Feature Importances")
        importances = metrics.get("feature_importances", {})
        if importances:
            imp_df = pd.DataFrame(
                [{"Feature": k, "Importance": v} for k, v in list(importances.items())[:12]]
            )
            fig_imp = px.bar(
                imp_df,
                x="Importance",
                y="Feature",
                orientation="h",
                text="Importance",
            )
            fig_imp.update_traces(texttemplate="%{text:.3f}", textposition="outside")
            fig_imp.update_layout(
                yaxis=dict(autorange="reversed"),
                height=500,
                margin=dict(l=160, r=20, t=40, b=40),
            )
            st.plotly_chart(fig_imp, width='stretch')


def page_q_learning_analysis(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Q-Learning Analysis</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Q-Cowrie Q-table heatmap, policy visualization, and runtime decision log</div>', unsafe_allow_html=True)

    q_path = Path(DEFAULT_Q_TABLE_PATH)
    if q_path.exists():
        try:
            q_data = json.loads(q_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            q_data = {}
            st.warning(f"Unable to read Q-table from `{q_path}`: {exc}")
        q_matrix = q_data.get("q_table", [])
        states = q_data.get("state_labels", [])
        actions = q_data.get("action_labels", [])
        if q_matrix and states and actions:
            section_header("🔥", "Learned Q-Table Heatmap Q(State, Action)")
            fig_q = px.imshow(
                q_matrix,
                x=actions,
                y=states,
                text_auto=".2f",
                color_continuous_scale="Viridis",
                labels=dict(x="Action (A1-A6)", y="State (S0-S7)", color="Q-Value"),
                aspect="auto",
            )
            fig_q.update_layout(height=450)
            st.plotly_chart(fig_q, width='stretch')

            # Optimal Policy
            section_header("🎯", "Optimal Policy π*(s) = argmaxₐ Q(s, a)")
            policy = q_data.get("optimal_policy", {})
            if policy:
                policy_df = pd.DataFrame(
                    [{"State": s, "Optimal Action": a} for s, a in policy.items()]
                )
                render_html_table(policy_df)
    else:
        st.warning(f"Q-table file not found at `{q_path}`.")

    # Runtime Q-Learning Decisions
    q_df = load_df(
        db,
        """
        SELECT decision_id, session_id, timestamp, previous_state, next_state,
               observed_action, selected_action, q_value_before, q_value_after,
               reward, technique_id
        FROM q_learning_decisions ORDER BY decision_id DESC
        """,
    )

    if q_df.empty:
        render_empty_state(
            "No Runtime Q-Learning Decisions",
            "Process honeypot sessions to observe live state transitions, action selections, and online Q-value updates.",
            "🧠",
        )
        return

    # Summary metrics
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.metric("Total Decisions", len(q_df))
    with c2:
        st.metric("Total Reward", f"{q_df['reward'].sum():.1f}")
    with c3:
        st.metric("Avg Q-Value Δ", f"{(q_df['q_value_after'] - q_df['q_value_before']).mean():.4f}")
    with c4:
        st.metric("Unique Sessions", q_df["session_id"].nunique())

    # Charts
    col1, col2 = st.columns(2)

    with col1:
        section_header("📊", "Selected Action Distribution")
        act_dist = q_df["selected_action"].value_counts().reset_index()
        act_dist.columns = ["Selected Action", "Count"]
        fig_act = px.bar(act_dist, x="Selected Action", y="Count", color="Selected Action", text="Count")
        fig_act.update_traces(textposition="outside")
        fig_act.update_layout(showlegend=False, height=350)
        st.plotly_chart(fig_act, width='stretch')

    with col2:
        section_header("🔄", "Observed MITRE Q-State Distribution")
        state_dist = q_df["next_state"].value_counts().reset_index()
        state_dist.columns = ["Q-State", "Transitions"]
        fig_st = px.pie(state_dist, names="Q-State", values="Transitions", hole=0.4)
        fig_st.update_traces(textposition="inside", textinfo="percent+label")
        fig_st.update_layout(height=350, showlegend=False)
        st.plotly_chart(fig_st, width='stretch')

    # State Transition Sankey (bipartite From -> To nodes prevents self-loop cycles)
    section_header("🔗", "State Transition Flow")
    if len(q_df) > 1:
        transitions = q_df.groupby(["previous_state", "next_state"]).size().reset_index(name="count")
        src_labels = sorted({f"From: {s}" for s in transitions["previous_state"]})
        dst_labels = sorted({f"To: {t}" for t in transitions["next_state"]})
        node_labels = src_labels + dst_labels
        node_index = {lbl: idx for idx, lbl in enumerate(node_labels)}
        fig_sankey = go.Figure(data=[go.Sankey(
            node=dict(
                pad=15,
                thickness=20,
                line=dict(color="#2d3a50", width=1),
                label=node_labels,
                color="#06b6d4",
            ),
            link=dict(
                source=[node_index[f"From: {s}"] for s in transitions["previous_state"]],
                target=[node_index[f"To: {t}"] for t in transitions["next_state"]],
                value=transitions["count"].tolist(),
                color="rgba(6, 182, 212, 0.3)",
            ),
        )])
        fig_sankey.update_layout(height=400, font=dict(color="#f1f5f9", size=11))
        st.plotly_chart(fig_sankey, width='stretch')

    # Decision Log
    section_header("📋", "Q-Learning Decision Log")
    display_df = q_df.copy()
    display_df["reward"] = display_df["reward"].apply(lambda x: _fmt_float(x, 1, prefix="+"))
    display_df["q_value_before"] = display_df["q_value_before"].apply(lambda x: _fmt_float(x, 3))
    display_df["q_value_after"] = display_df["q_value_after"].apply(lambda x: _fmt_float(x, 3))
    render_html_table(display_df)


def page_dynamic_deception(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Dynamic Deception Activity</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Adaptive filesystem mutations, shell responses, and deception strategies</div>', unsafe_allow_html=True)

    resp_df = load_df(
        db,
        """
        SELECT response_id, session_id, src_ip, timestamp, command_text,
               response_mode, deception_strategy, mutations_json,
               applies_to_active_session, requires_new_cowrie_session,
               delay_seconds, description
        FROM adaptive_responses ORDER BY response_id DESC
        """,
    )

    if resp_df.empty:
        render_empty_state(
            "No Dynamic Deception Activity",
            "Adaptive filesystem and shell responses will appear here once sessions are analyzed.",
            "🎭",
        )
        return

    # Summary
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.metric("Total Responses", len(resp_df))
    with c2:
        active = resp_df["applies_to_active_session"].sum()
        st.metric("Active Session", int(active))
    with c3:
        new_session = resp_df["requires_new_cowrie_session"].sum()
        st.metric("New Cowrie Session", int(new_session))
    with c4:
        avg_delay = resp_df["delay_seconds"].mean()
        st.metric("Avg Delay", f"{avg_delay:.2f}s")

    # Charts
    col1, col2 = st.columns(2)

    with col1:
        section_header("🎮", "Q-Cowrie Response Modes Applied")
        mode_counts = resp_df["response_mode"].value_counts().reset_index()
        mode_counts.columns = ["Response Mode", "Count"]
        fig_m = px.bar(mode_counts, x="Response Mode", y="Count", color="Response Mode", text="Count")
        fig_m.update_traces(textposition="outside")
        fig_m.update_layout(showlegend=False, height=350)
        st.plotly_chart(fig_m, width='stretch')

    with col2:
        section_header("🎯", "Adaptive Deception Strategies Triggered")
        strat_counts = resp_df["deception_strategy"].value_counts().reset_index()
        strat_counts.columns = ["Strategy", "Count"]
        fig_s = px.bar(strat_counts, x="Count", y="Strategy", orientation="h", text="Count")
        fig_s.update_traces(textposition="outside")
        fig_s.update_layout(height=350, yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig_s, width='stretch')

    # Response History
    section_header("📋", "Adaptive Response History")
    display_df = resp_df.copy()
    display_df["response_mode"] = display_df["response_mode"].apply(mode_badge)
    display_df["delay_seconds"] = display_df["delay_seconds"].apply(lambda x: _fmt_float(x, 2, suffix="s"))
    display_df["applies_to_active_session"] = display_df["applies_to_active_session"].apply(lambda x: "✅" if x else "❌")
    display_df["requires_new_cowrie_session"] = display_df["requires_new_cowrie_session"].apply(lambda x: "✅" if x else "❌")
    render_html_table(display_df, html_cols={"response_mode"})


def page_attack_timeline(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Attack Timeline</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Chronological attacker activity with MITRE ATT&CK mapping</div>', unsafe_allow_html=True)

    timeline_df = load_df(
        db,
        """
        SELECT c.timestamp, c.session_id, c.src_ip, c.command_text,
               c.qcowrie_state, c.technique_id, s.predicted_category, s.risk_level
        FROM commands c
        LEFT JOIN sessions s ON c.session_id = s.session_id
        ORDER BY c.timestamp ASC
        """,
    )

    if timeline_df.empty:
        render_empty_state(
            "No Attack Timeline Events",
            "Ingest Cowrie logs or run live SSH sessions to plot attack progression over time.",
            "📅",
        )
        return

    timeline_df["predicted_category"] = timeline_df["predicted_category"].fillna("Unknown")
    timeline_df["risk_level"] = timeline_df["risk_level"].fillna("Low")
    timeline_df["qcowrie_state"] = timeline_df["qcowrie_state"].fillna("S0_RECONNAISSANCE")
    timeline_df["parsed_ts"] = pd.to_datetime(
        timeline_df["timestamp"], format="ISO8601", utc=True, errors="coerce"
    )
    valid = timeline_df.dropna(subset=["parsed_ts"]).copy()

    if not valid.empty:
        section_header("📈", "Chronological Attacker Activity Timeline")
        fig_tl = px.scatter(
            valid,
            x="parsed_ts",
            y="src_ip",
            color="predicted_category",
            symbol="risk_level",
            hover_data=["session_id", "command_text", "qcowrie_state", "technique_id"],
        )
        fig_tl.update_traces(marker=dict(size=10, opacity=0.8, line=dict(width=1, color="#0b1220")))
        fig_tl.update_layout(height=500, hovermode="closest")
        st.plotly_chart(fig_tl, width='stretch')

        # Timeline by session
        section_header("🔄", "Attack Progression by Session")
        session_order = valid.groupby("session_id")["parsed_ts"].min().sort_values().index.tolist()
        valid["session_id"] = pd.Categorical(valid["session_id"], categories=session_order, ordered=True)

        fig_sessions = px.scatter(
            valid,
            x="parsed_ts",
            y="session_id",
            color="qcowrie_state",
            symbol="risk_level",
            hover_data=["command_text", "technique_id", "src_ip"],
        )
        fig_sessions.update_traces(marker=dict(size=10, opacity=0.8))
        fig_sessions.update_layout(height=400, yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig_sessions, width='stretch')

    # Event Table
    section_header("📋", "Chronological Event Table")
    display_df = timeline_df.drop(columns=["parsed_ts"], errors="ignore").copy()
    display_df["risk_level"] = display_df["risk_level"].apply(risk_badge)
    render_html_table(display_df, html_cols={"risk_level"})


def page_reports_and_analytics(db: HoneypotDatabase) -> None:
    st.markdown('<div class="dashboard-title">Reports and Analytics</div>', unsafe_allow_html=True)
    st.markdown('<div class="dashboard-subtitle">Generate PDF security reports and view system audit events</div>', unsafe_allow_html=True)

    metrics = db.get_overview_metrics()

    # Summary Cards
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(metric_card("Total Sessions", f"{metrics['total_sessions']:,}"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("Unique Attacker IPs", f"{metrics['unique_attacker_ips']:,}"), unsafe_allow_html=True)
    with c3:
        st.markdown(metric_card("Executed Commands", f"{metrics['total_commands']:,}"), unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # PDF Generation
    section_header("📄", "Security Report Generation")
    col_gen, col_dl = st.columns([1, 2])

    with col_gen:
        if st.button("Generate Security PDF Report", type="primary", width='stretch'):
            with st.spinner("Generating PDF report..."):
                out_path = generate_honeypot_report(
                    db=db,
                    output_path=DEFAULT_REPORT_PATH,
                    metrics_path=DEFAULT_METRICS_PATH,
                )
            st.success(f"Generated PDF report at `{out_path}`.")

    with col_dl:
        report_file = Path(DEFAULT_REPORT_PATH)
        if report_file.exists():
            with report_file.open("rb") as fh:
                st.download_button(
                    label="Download Latest PDF Report",
                    data=fh.read(),
                    file_name=report_file.name,
                    mime="application/pdf",
                    width='stretch',
                )
        else:
            st.info("No report generated yet. Click 'Generate Security PDF Report' to create one.")

    # System Events
    section_header("📋", "System Audit Events")
    sys_events = load_df(
        db,
        "SELECT event_id, timestamp, component, severity, message FROM system_events ORDER BY event_id DESC LIMIT 50",
    )

    if sys_events.empty:
        render_empty_state("No System Events", "No system audit events recorded yet.", "📝")
    else:
        sev_colors = {
            "INFO": "#06b6d4",
            "WARNING": "#f59e0b",
            "ERROR": "#ef4444",
            "CRITICAL": "#a855f7",
        }
        display_events = sys_events.copy()
        display_events["severity"] = display_events["severity"].apply(
            lambda s: (
                f'<span style="color:{sev_colors.get(str(s), "#94a3b8")};font-weight:600;">'
                f'{html.escape(str(s))}</span>'
            )
        )
        render_html_table(display_events, html_cols={"severity"})


# ─── Main ────────────────────────────────────────────────────────────────────

def main() -> None:
    st.set_page_config(
        page_title="AI-Driven Dynamic Honeypot (Q-Cowrie + ML)",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    # Inject custom CSS
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

    # Sidebar
    with st.sidebar:
        st.markdown(
            """
            <div style="text-align:center;padding:1rem 0;border-bottom:1px solid #2d3a50;margin-bottom:1rem;">
                <div style="font-size:1.5rem;font-weight:700;background:linear-gradient(90deg,#06b6d4,#3b82f6);-webkit-background-clip:text;-webkit-text-fill-color:transparent;">Q-Cowrie</div>
                <div style="color:#94a3b8;font-size:0.75rem;margin-top:0.25rem;">AI Honeypot Dashboard</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        db_path = st.text_input("SQLite Database Path", value=DEFAULT_DB_PATH)
        page = st.radio("Navigation", PAGES, label_visibility="collapsed")

        st.markdown("<hr style='border-color:#2d3a50;margin:1rem 0;'>", unsafe_allow_html=True)

        if st.button("Refresh Data", width='stretch'):
            st.rerun()

        # Quick stats in sidebar
        db: HoneypotDatabase | None = None
        db_error: str | None = None
        try:
            db = HoneypotDatabase(db_path=db_path, schema_path=str(PROJECT_ROOT / "storage/schema.sql"))
            metrics = db.get_overview_metrics()
            st.caption(f"Sessions: {metrics['total_sessions']} | IPs: {metrics['unique_attacker_ips']} | CMDS: {metrics['total_commands']}")
        except Exception as exc:
            db_error = str(exc)
            st.caption("Database not connected")

        st.markdown("<hr style='border-color:#2d3a50;margin:1rem 0;'>", unsafe_allow_html=True)
        st.caption("v1.0.0 | Q-Cowrie + Random Forest + SQLite")

    if db is None:
        st.error(f"Unable to connect to SQLite database at `{db_path}`: {db_error}")
        return

    # Route to page
    page_map = {
        "Overview": page_overview,
        "Live Attack Monitoring": page_live_monitoring,
        "Attacker Sessions": page_attacker_sessions,
        "Attack Classification": page_attack_classification,
        "Machine Learning Performance": page_ml_performance,
        "Q-Learning Analysis": page_q_learning_analysis,
        "Dynamic Deception Activity": page_dynamic_deception,
        "Attack Timeline": page_attack_timeline,
        "Reports and Analytics": page_reports_and_analytics,
    }

    page_map[page](db)


if __name__ == "__main__":
    main()