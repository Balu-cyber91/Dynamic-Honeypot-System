"""
AI-Driven Dynamic Honeypot Streamlit Dashboard

Interactive 9-page cybersecurity monitoring and analytics console backed
exclusively by local SQLite storage, Q-Cowrie Q-table snapshots, and
evaluated Random Forest metrics.
"""

from __future__ import annotations

import json
import os
import sys
import sqlite3
from pathlib import Path

# Ensure project root is importable when launched via `streamlit run dashboard/app.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.monitoring import RISK, page_live_monitoring, page_overview, response_history, session_precautions, table
from ml_engine.evaluate_model import load_evaluation_report
from reports.report_generator import INLINE_SOURCE, SOURCE_NOTE, generate_honeypot_report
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

CUSTOM_CSS = """
<style>
.block-container {max-width: 1440px; padding-top: 4rem;}
[data-testid="stMetric"] {background:rgba(56,165,157,.07); border:1px solid rgba(94,150,163,.32);
    border-top:3px solid #32ad9c; padding:.85rem 1rem; border-radius:10px;
    font-variant-numeric:tabular-nums;}
[data-testid="stMetricLabel"] p {font-size:.86rem; font-weight:500;}
[data-testid="stMetricValue"] {font-size:clamp(1.4rem,2vw,1.9rem); font-weight:650;}
[data-testid="stMain"] [data-testid="stPlotlyChart"] {border-radius:10px; overflow:hidden;}
[data-testid="stSidebar"] [role="radiogroup"] {gap:.25rem;}
[data-testid="stSidebar"] [role="radiogroup"] label {padding:.55rem; border-radius:8px;}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
    background:rgba(50,173,156,.16); box-shadow:inset 3px 0 #32ad9c; font-weight:600;}
[data-testid="stMain"] h1 {font-size:clamp(1.65rem,3vw,2.2rem); letter-spacing:-.04em; padding-bottom:0;}
[data-testid="stMain"] h3 {font-size:1.15rem; letter-spacing:-.02em; padding-bottom:.35rem;}
</style>
"""

px.defaults.labels = {
    'src_ip': 'Source IP', 'session_id': 'Session', 'parsed_ts': 'Time (UTC)',
    'predicted_category': 'Classification', 'risk_level': 'Risk', 'confidence': 'Confidence',
    'qcowrie_state': 'Q-Cowrie state', 'command_text': 'Command', 'technique_id': 'Technique',
    'raw_top_category': 'Top prediction', 'count': 'Predictions',
}
px.defaults.color_discrete_sequence = ['#55D6BB', '#75AEFF', '#B39AFF', '#FFAB76', '#FF7585', '#F5CF69', '#84CFED', '#ED99C0', '#ACD88A', '#9EAABB']


def render_empty_state(title: str, detail: str, icon: str = '') -> None:
    st.info(f'**{title}**\n\n{detail}')


def load_df(db: HoneypotDatabase, query: str, params: tuple = ()) -> pd.DataFrame:
    rows = db.fetch_all(query, params)
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def _fmt_pct(val: object) -> str:
    if val is None or pd.isna(val):
        return "0.0%"
    return f"{float(val):.1%}"


def _fmt_float(val: object, decimals: int = 1, suffix: str = "", prefix: str = "") -> str:
    if val is None or pd.isna(val):
        return f"{prefix}{0.0:.{decimals}f}{suffix}"
    return f"{prefix}{float(val):.{decimals}f}{suffix}"


def page_attacker_sessions(db: HoneypotDatabase) -> None:
    st.title('Attacker Sessions')
    st.caption('Session history · Filter by source, then select a session to review evidence and precautions.')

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
    st.subheader("Session List")
    priority = ['src_ip', 'failed_logins', 'success_logins', 'total_commands', 'risk_level', 'predicted_category']
    display_df = filtered[priority + [c for c in filtered if c not in priority]].copy()
    display_df["prediction_confidence"] = display_df["prediction_confidence"].apply(_fmt_pct)
    display_df["duration_seconds"] = display_df["duration_seconds"].apply(lambda x: _fmt_float(x, 1, suffix="s"))
    display_df["total_reward"] = display_df["total_reward"].apply(lambda x: _fmt_float(x, 1, prefix="+"))
    table(display_df)

    # Session Detail
    st.subheader("Session Detail Inspector")
    selected_id = st.selectbox("Select Session", options=filtered["session_id"].tolist(), index=0 if len(filtered) > 0 else None)
    if selected_id:
        selected = filtered.loc[filtered['session_id'] == selected_id].iloc[0].to_dict()
        with st.container(border=True):
            st.subheader('Recommended precautions')
            for evidence, advice in session_precautions(selected):
                st.markdown(f'**{evidence}**')
                st.write(advice)
            st.caption('Advisory only. A honeypot login does not prove access to a real host. See Live Attack Monitoring → Precautions for cross-session patterns.')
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

        tab1, tab2, tab3 = st.tabs(["Commands", "Q-Learning", "Responses"])

        with tab1:
            if cmds.empty:
                render_empty_state("No Commands", "No commands recorded in this session.", "⌨️")
            else:
                cmd_display = cmds.copy()
                cmd_display["is_malicious_indicator"] = cmd_display["is_malicious_indicator"].apply(
                    lambda x: "🔴" if x else "✅"
                )
                table(cmd_display)

        with tab2:
            if decs.empty:
                render_empty_state("No Q-Learning Data", "No Q-learning transitions recorded.", "🧠")
            else:
                dec_display = decs.copy()
                dec_display["q_value_before"] = dec_display["q_value_before"].apply(lambda x: _fmt_float(x, 3))
                dec_display["q_value_after"] = dec_display["q_value_after"].apply(lambda x: _fmt_float(x, 3))
                dec_display["reward"] = dec_display["reward"].apply(lambda x: _fmt_float(x, 1, prefix="+"))
                table(dec_display)

        with tab3:
            if resps.empty:
                render_empty_state("No Responses", "No adaptive responses recorded.", "🛡️")
            else:
                st.caption(SOURCE_NOTE)
                table(response_history(resps))


def page_attack_classification(db: HoneypotDatabase) -> None:
    st.title('Attack Classification')
    st.caption('Prediction history · A session can have multiple predictions. Risk is a model estimate.')

    preds_df = load_df(
        db,
        """
        SELECT prediction_id, session_id, src_ip, timestamp, predicted_category,
               raw_top_category, risk_level, confidence, is_low_confidence
        FROM attack_predictions ORDER BY prediction_id DESC
        """,
    )

    if preds_df.empty:
        render_empty_state("No Attack Classifications", "Classifications appear when the backend records predictions for SSH sessions.", "🎯")
        return

    # Metrics row
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.metric("Total Predictions", len(preds_df))
    with c2:
        st.metric("Avg Confidence", f"{preds_df['confidence'].mean():.1%}")
    with c3:
        low_conf = preds_df["is_low_confidence"].sum()
        st.metric("Low Confidence", int(low_conf))
    with c4:
        high_risk = (preds_df["risk_level"].isin(["Critical", "High"])).sum()
        st.metric("High/Critical Risk", int(high_risk))

    # Charts
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("ML Prediction Confidence Distribution")
        fig_conf = px.histogram(
            preds_df,
            x="confidence",
            color="predicted_category",
            nbins=20,
            marginal="box",
        )
        fig_conf.update_layout(height=400, bargap=0.1)
        st.plotly_chart(fig_conf)

    with col2:
        st.subheader("Predictions by Category and Risk Level")
        summary = (
            preds_df.groupby(["predicted_category", "risk_level"], as_index=False)
            .agg(count=("prediction_id", "count"), avg_confidence=("confidence", "mean"))
        )
        fig_sun = px.bar(
            summary,
            x="predicted_category",
            y="count",
            color="risk_level",
            color_discrete_map=RISK,
            text="count",
        )
        fig_sun.update_traces(textposition="outside")
        fig_sun.update_layout(height=400, xaxis_tickangle=-30)
        st.plotly_chart(fig_sun)

    # Confidence vs Risk scatter
    st.subheader("Confidence vs Risk Analysis")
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
    st.plotly_chart(fig_scatter)

    # Prediction Records
    st.subheader("Prediction Records")
    display_df = preds_df.copy()
    display_df["confidence"] = display_df["confidence"].apply(_fmt_pct)
    display_df["is_low_confidence"] = display_df["is_low_confidence"].apply(lambda x: "⚠️ LOW" if x else "✅ OK")
    table(display_df)


def page_ml_performance(db: HoneypotDatabase) -> None:
    st.title('Machine Learning Performance')
    st.caption('Saved Random Forest evaluation · These scores describe the held-out test set, not live traffic.')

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
        st.metric("Accuracy", f"{metrics['accuracy']:.2%}")
    with c2:
        st.metric("Weighted Precision", f"{metrics['precision_weighted']:.2%}")
    with c3:
        st.metric("Weighted Recall", f"{metrics['recall_weighted']:.2%}")
    with c4:
        st.metric("Weighted F1-Score", f"{metrics['f1_weighted']:.2%}")

    st.caption(
        f"Dataset: `{metrics.get('dataset_path', 'N/A')}` | "
        f"Train Samples: {metrics.get('train_samples', 'N/A')} | "
        f"Test Samples: {metrics.get('sample_count', 0)} | "
        f"Trained At: {metrics.get('trained_at', 'N/A')}"
    )

    # Confusion Matrix
    st.subheader("Confusion Matrix (Held-Out Test Split)")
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
    st.plotly_chart(fig_cm)

    # Per-class metrics & Feature Importance
    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("Per-Class Evaluation Metrics")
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
        table(pc_df)

    with col_b:
        st.subheader("Top 12 Feature Importances")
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
            st.plotly_chart(fig_imp)


def page_q_learning_analysis(db: HoneypotDatabase) -> None:
    st.title('Q-Learning Analysis')
    st.caption('Q-Cowrie · Saved Q-table and policy, followed by recorded decisions across sessions.')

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
            st.subheader("Learned Q-Table Heatmap Q(State, Action)")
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
            st.plotly_chart(fig_q)

            # Optimal Policy
            st.subheader("Optimal Policy π*(s) = argmaxₐ Q(s, a)")
            policy = q_data.get("optimal_policy", {})
            if policy:
                policy_df = pd.DataFrame(
                    [{"State": s, "Optimal Action": a} for s, a in policy.items()]
                )
                table(policy_df)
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
            "Recorded state transitions, selected actions and Q-value updates will appear here.",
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
        st.subheader("Selected Action Distribution")
        act_dist = q_df["selected_action"].value_counts().reset_index()
        act_dist.columns = ["Selected Action", "Count"]
        fig_act = px.bar(act_dist, x="Selected Action", y="Count", color="Selected Action", text="Count")
        fig_act.update_traces(textposition="outside")
        fig_act.update_layout(showlegend=False, height=350)
        st.plotly_chart(fig_act)

    with col2:
        st.subheader("Observed MITRE Q-State Distribution")
        state_dist = q_df["next_state"].value_counts().reset_index()
        state_dist.columns = ["Q-State", "Transitions"]
        fig_st = px.pie(state_dist, names="Q-State", values="Transitions", hole=0.4)
        fig_st.update_traces(textposition="inside", textinfo="percent+label")
        fig_st.update_layout(height=350, showlegend=False)
        st.plotly_chart(fig_st)

    # State Transition Sankey (bipartite From -> To nodes prevents self-loop cycles)
    st.subheader("State Transition Flow")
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
        fig_sankey.update_layout(height=400, font=dict(size=12))
        st.plotly_chart(fig_sankey)

    # Decision Log
    st.subheader("Q-Learning Decision Log")
    display_df = q_df.copy()
    display_df["reward"] = display_df["reward"].apply(lambda x: _fmt_float(x, 1, prefix="+"))
    display_df["q_value_before"] = display_df["q_value_before"].apply(lambda x: _fmt_float(x, 3))
    display_df["q_value_after"] = display_df["q_value_after"].apply(lambda x: _fmt_float(x, 3))
    table(display_df)


def page_dynamic_deception(db: HoneypotDatabase) -> None:
    st.title('Dynamic Deception Activity')
    st.caption(SOURCE_NOTE)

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

    resp_df = response_history(resp_df)
    live = resp_df['Source'].eq(INLINE_SOURCE)
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.metric("Recorded responses", len(resp_df))
    with c2:
        st.metric("Live replies generated", int(live.sum()))
    with c3:
        st.metric("Historical / analysis", int((~live).sum()))
    with c4:
        avg_delay = resp_df["delay_seconds"].mean()
        st.metric("Avg planned delay", f"{avg_delay:.2f}s")

    st.caption('Charts include all recorded plans. Delay and session flags describe intent, not observed effects.')
    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Q-Cowrie response modes")
        mode_counts = resp_df["response_mode"].value_counts().reset_index()
        mode_counts.columns = ["Response Mode", "Count"]
        fig_m = px.bar(mode_counts, x="Response Mode", y="Count", color="Response Mode", text="Count")
        fig_m.update_traces(textposition="outside")
        fig_m.update_layout(showlegend=False, height=350)
        st.plotly_chart(fig_m)

    with col2:
        st.subheader("Selected deception strategies")
        strat_counts = resp_df["deception_strategy"].value_counts().reset_index()
        strat_counts.columns = ["Strategy", "Count"]
        fig_s = px.bar(strat_counts, x="Count", y="Strategy", orientation="h", text="Count")
        fig_s.update_traces(textposition="outside")
        fig_s.update_layout(height=350, yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig_s)

    # Response History
    st.subheader("Adaptive Response History")
    new_session = int(resp_df['requires_new_cowrie_session'].sum())
    st.caption(f'Legacy new-session flag: {new_session:,} records. This is not an AsyncSSH reconnect requirement.')
    priority = ['Source', 'timestamp', 'src_ip', 'command_text', 'response_mode', 'deception_strategy']
    display_df = resp_df[priority + [c for c in resp_df if c not in priority]].copy()
    display_df["delay_seconds"] = display_df["delay_seconds"].apply(lambda x: _fmt_float(x, 2, suffix="s"))
    display_df["applies_to_active_session"] = display_df["applies_to_active_session"].apply(lambda x: "✅" if x else "❌")
    display_df["requires_new_cowrie_session"] = display_df["requires_new_cowrie_session"].apply(lambda x: "✅" if x else "❌")
    table(display_df)


def page_attack_timeline(db: HoneypotDatabase) -> None:
    st.title('Attack Timeline')
    st.caption('Recorded command history · UTC timeline with MITRE ATT&CK mapping')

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
            "The timeline needs recorded SSH commands. Login-only sessions appear in Attacker Sessions.",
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
        st.subheader("Chronological Attacker Activity Timeline")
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
        st.plotly_chart(fig_tl)

        # Timeline by session
        st.subheader("Attack Progression by Session")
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
        st.plotly_chart(fig_sessions)

    # Event Table
    st.subheader("Chronological Event Table")
    display_df = timeline_df.drop(columns=["parsed_ts"], errors="ignore").copy()
    table(display_df)


def page_reports_and_analytics(db: HoneypotDatabase) -> None:
    st.title('Reports and Analytics')
    st.caption('SQLite history and saved model metrics · Generate a new PDF to include the latest records.')

    metrics = db.get_overview_metrics()

    # Summary Cards
    c1, c2, c3 = st.columns(3)
    with c1:
        st.metric("Total Sessions", f"{metrics['total_sessions']:,}")
    with c2:
        st.metric("Unique Attacker IPs", f"{metrics['unique_attacker_ips']:,}")
    with c3:
        st.metric("Recorded Commands", f"{metrics['total_commands']:,}")


    # PDF Generation
    st.subheader("Security Report Generation")
    col_gen, col_dl = st.columns([1, 2])

    with col_gen:
        if st.button("Generate Security PDF Report", type="primary"):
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
                )
        else:
            st.info("No report generated yet. Click 'Generate Security PDF Report' to create one.")

    # System Events
    st.subheader("System Audit Events")
    sys_events = load_df(
        db,
        "SELECT event_id, timestamp, component, severity, message FROM system_events ORDER BY event_id DESC LIMIT 50",
    )

    if sys_events.empty:
        render_empty_state("No System Events", "No system audit events recorded yet.", "📝")
    else:
        table(sys_events)


def main() -> None:
    st.set_page_config(
        page_title="AI-Driven Dynamic Honeypot (Q-Cowrie + ML)",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    # Inject custom CSS
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

    with st.sidebar:
        st.subheader('Q-Cowrie')
        st.caption('SSH SECURITY CONSOLE')
        st.markdown('**AsyncSSH** · TCP `2222`')
        st.divider()
        page = st.radio('Navigation', PAGES, label_visibility='collapsed')
        st.divider()
        st.button('Refresh data')
        st.caption('SQLite history · Refresh reloads records, not listener status.')

    try:
        db = HoneypotDatabase(db_path=DEFAULT_DB_PATH, schema_path=PROJECT_ROOT / 'storage/schema.sql')
    except (OSError, sqlite3.Error):
        st.error('Cannot open the dashboard database. Check DATABASE_PATH and storage permissions.')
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

    try:
        page_map[page](db)
    except sqlite3.Error:
        st.error('Unable to read session data. Check the backend and refresh.')


if __name__ == "__main__":
    main()