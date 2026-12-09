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


def load_df(db: HoneypotDatabase, query: str, params: tuple = ()) -> pd.DataFrame:
    rows = db.fetch_all(query, params)
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def render_empty_state(title: str, detail: str) -> None:
    st.info(f"**{title}**\n\n{detail}")


def page_overview(db: HoneypotDatabase) -> None:
    st.header("Overview")
    metrics = db.get_overview_metrics()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Sessions", metrics["total_sessions"])
    c2.metric("Unique Attacker IPs", metrics["unique_attacker_ips"])
    c3.metric("Total Executed Commands", metrics["total_commands"])
    c4.metric("Cumulative Q-Reward", f"{metrics['total_q_reward']:.1f}")

    c5, c6, c7, c8 = st.columns(4)
    c5.metric("ML Predictions", metrics["total_predictions"])
    c6.metric("Avg ML Confidence", f"{metrics['avg_confidence']:.1%}")
    c7.metric("Q-Learning Decisions", metrics["total_q_decisions"])
    c8.metric("Adaptive Responses", metrics["total_adaptive_responses"])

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
            "No honeypot sessions recorded yet",
            "Start the honeypot daemon or ingest Cowrie JSON logs via `python -m backend.main --mode ingest --logs <logfile>` to populate analytics.",
        )
        return

    col_left, col_right = st.columns(2)
    with col_left:
        cat_counts = sessions_df["predicted_category"].value_counts().reset_index()
        cat_counts.columns = ["Attack Category", "Sessions"]
        fig_cat = px.bar(
            cat_counts,
            x="Attack Category",
            y="Sessions",
            color="Attack Category",
            title="Sessions by Predicted Attack Category",
        )
        fig_cat.update_layout(showlegend=False)
        st.plotly_chart(fig_cat, use_container_width=True)

    with col_right:
        risk_counts = sessions_df["risk_level"].value_counts().reset_index()
        risk_counts.columns = ["Risk Level", "Sessions"]
        fig_risk = px.pie(
            risk_counts,
            names="Risk Level",
            values="Sessions",
            color="Risk Level",
            color_discrete_map={
                "Critical": "#dc2626",
                "High": "#ea580c",
                "Medium": "#eab308",
                "Low": "#22c55e",
            },
            title="Risk Level Distribution",
        )
        st.plotly_chart(fig_risk, use_container_width=True)

    st.subheader("Recent Attacker Sessions")
    st.dataframe(sessions_df.head(15), use_container_width=True, hide_index=True)


def page_live_monitoring(db: HoneypotDatabase) -> None:
    st.header("Live Attack Monitoring")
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
            "No live attack events recorded yet",
            "Once attackers connect or Cowrie logs are ingested, real-time commands and adaptive responses will appear here.",
        )
        return

    st.subheader("Recent Command Stream")
    if not recent_cmds.empty:
        st.dataframe(recent_cmds, use_container_width=True, hide_index=True)
    else:
        st.caption("No command executions recorded (login-only sessions may still appear below).")

    st.subheader("Latest Adaptive Deception Actions")
    if not recent_resp.empty:
        st.dataframe(recent_resp, use_container_width=True, hide_index=True)


def page_attacker_sessions(db: HoneypotDatabase) -> None:
    st.header("Attacker Sessions")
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
        render_empty_state("No sessions found", "No attacker sessions are stored in SQLite yet.")
        return

    ip_filter = st.multiselect(
        "Filter by Attacker IP",
        options=sorted(sessions_df["src_ip"].unique().tolist()),
    )
    filtered = sessions_df[sessions_df["src_ip"].isin(ip_filter)] if ip_filter else sessions_df
    st.dataframe(filtered, use_container_width=True, hide_index=True)

    selected_id = st.selectbox("Inspect Session Details", options=filtered["session_id"].tolist())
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
        c1, c2 = st.columns(2)
        with c1:
            st.subheader("Session Commands")
            if cmds.empty:
                st.caption("No commands recorded in this session.")
            else:
                st.dataframe(cmds, use_container_width=True, hide_index=True)
        with c2:
            st.subheader("Session Q-Learning Transitions")
            if decs.empty:
                st.caption("No Q-learning transitions recorded.")
            else:
                st.dataframe(decs, use_container_width=True, hide_index=True)

        st.subheader("Session Adaptive Responses")
        if resps.empty:
            st.caption("No adaptive responses recorded.")
        else:
            st.dataframe(resps, use_container_width=True, hide_index=True)


def page_attack_classification(db: HoneypotDatabase) -> None:
    st.header("Attack Classification")
    preds_df = load_df(
        db,
        """
        SELECT prediction_id, session_id, src_ip, timestamp, predicted_category,
               raw_top_category, risk_level, confidence, is_low_confidence
        FROM attack_predictions ORDER BY prediction_id DESC
        """,
    )
    if preds_df.empty:
        render_empty_state("No attack classifications yet", "Run log ingestion or the honeypot daemon to generate ML predictions.")
        return

    col1, col2 = st.columns(2)
    with col1:
        fig_conf = px.histogram(
            preds_df,
            x="confidence",
            color="predicted_category",
            nbins=20,
            title="ML Prediction Confidence Distribution",
        )
        st.plotly_chart(fig_conf, use_container_width=True)

    with col2:
        summary = (
            preds_df.groupby(["predicted_category", "risk_level"], as_index=False)
            .agg(count=("prediction_id", "count"), avg_confidence=("confidence", "mean"))
        )
        fig_sun = px.bar(
            summary,
            x="predicted_category",
            y="count",
            color="risk_level",
            title="Predictions by Category and Risk Level",
        )
        st.plotly_chart(fig_sun, use_container_width=True)

    st.subheader("Prediction Records")
    st.dataframe(preds_df, use_container_width=True, hide_index=True)


def page_ml_performance() -> None:
    st.header("Machine Learning Performance")
    metrics = load_evaluation_report(DEFAULT_METRICS_PATH)
    if not metrics:
        render_empty_state(
            "ML evaluation metrics not found",
            "Run `python -m ml_engine.train_model` to train the Random Forest model and generate evaluation metrics.",
        )
        return

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Accuracy", f"{metrics['accuracy']:.2%}")
    c2.metric("Weighted Precision", f"{metrics['precision_weighted']:.2%}")
    c3.metric("Weighted Recall", f"{metrics['recall_weighted']:.2%}")
    c4.metric("Weighted F1-Score", f"{metrics['f1_weighted']:.2%}")

    st.caption(
        f"Dataset: `{metrics.get('dataset_path', 'N/A')}` | "
        f"Train Samples: {metrics.get('train_samples', 'N/A')} | "
        f"Test Samples: {metrics.get('sample_count', 0)} | "
        f"Trained At: {metrics.get('trained_at', 'N/A')}"
    )

    labels = metrics["labels"]
    cm = metrics["confusion_matrix"]
    fig_cm = px.imshow(
        cm,
        x=labels,
        y=labels,
        text_auto=True,
        color_continuous_scale="Blues",
        labels=dict(x="Predicted Label", y="True Label", color="Count"),
        title="Random Forest Confusion Matrix (Held-Out Test Split)",
    )
    fig_cm.update_layout(height=580)
    st.plotly_chart(fig_cm, use_container_width=True)

    col_a, col_b = st.columns(2)
    with col_a:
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
        st.subheader("Per-Class Evaluation Metrics")
        st.dataframe(pd.DataFrame(per_class), use_container_width=True, hide_index=True)

    with col_b:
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
                title="Top 12 Feature Importances",
            )
            fig_imp.update_layout(yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig_imp, use_container_width=True)


def page_q_learning_analysis(db: HoneypotDatabase) -> None:
    st.header("Q-Learning Analysis")
    q_path = Path(DEFAULT_Q_TABLE_PATH)
    if q_path.exists():
        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        q_matrix = q_data.get("q_table", [])
        states = q_data.get("state_labels", [])
        actions = q_data.get("action_labels", [])
        if q_matrix and states and actions:
            fig_q = px.imshow(
                q_matrix,
                x=actions,
                y=states,
                text_auto=".2f",
                color_continuous_scale="Viridis",
                title="Q-Cowrie Learned Q-Table Heatmap Q(State, Action)",
            )
            st.plotly_chart(fig_q, use_container_width=True)
    else:
        st.warning(f"Q-table file not found at `{q_path}`.")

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
            "No runtime Q-Learning decisions recorded yet",
            "Process honeypot sessions to observe live state transitions, action selections, and online Q-value updates.",
        )
        return

    c1, c2 = st.columns(2)
    with c1:
        act_dist = q_df["selected_action"].value_counts().reset_index()
        act_dist.columns = ["Selected Action", "Count"]
        fig_act = px.bar(act_dist, x="Selected Action", y="Count", color="Selected Action", title="Q-Learning Selected Action Distribution")
        fig_act.update_layout(showlegend=False)
        st.plotly_chart(fig_act, use_container_width=True)

    with c2:
        state_dist = q_df["next_state"].value_counts().reset_index()
        state_dist.columns = ["Q-State", "Transitions"]
        fig_st = px.pie(state_dist, names="Q-State", values="Transitions", title="Observed MITRE Q-State Distribution")
        st.plotly_chart(fig_st, use_container_width=True)

    st.subheader("Q-Learning Decision Log")
    st.dataframe(q_df, use_container_width=True, hide_index=True)


def page_dynamic_deception(db: HoneypotDatabase) -> None:
    st.header("Dynamic Deception Activity")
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
        render_empty_state("No dynamic deception activity recorded yet", "Adaptive filesystem and shell responses will appear here once sessions are analyzed.")
        return

    c1, c2 = st.columns(2)
    with c1:
        mode_counts = resp_df["response_mode"].value_counts().reset_index()
        mode_counts.columns = ["Response Mode", "Count"]
        fig_m = px.bar(mode_counts, x="Response Mode", y="Count", color="Response Mode", title="Q-Cowrie Response Modes Applied")
        fig_m.update_layout(showlegend=False)
        st.plotly_chart(fig_m, use_container_width=True)

    with c2:
        strat_counts = resp_df["deception_strategy"].value_counts().reset_index()
        strat_counts.columns = ["Strategy", "Count"]
        fig_s = px.bar(strat_counts, x="Count", y="Strategy", orientation="h", title="Adaptive Deception Strategies Triggered")
        st.plotly_chart(fig_s, use_container_width=True)

    st.subheader("Adaptive Response History")
    st.dataframe(resp_df, use_container_width=True, hide_index=True)


def page_attack_timeline(db: HoneypotDatabase) -> None:
    st.header("Attack Timeline")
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
        render_empty_state("No attack timeline events yet", "Ingest Cowrie logs or run live SSH sessions to plot attack progression over time.")
        return

    timeline_df["parsed_ts"] = pd.to_datetime(timeline_df["timestamp"], errors="coerce")
    valid = timeline_df.dropna(subset=["parsed_ts"])
    if not valid.empty:
        fig_tl = px.scatter(
            valid,
            x="parsed_ts",
            y="src_ip",
            color="predicted_category",
            symbol="risk_level",
            hover_data=["session_id", "command_text", "qcowrie_state", "technique_id"],
            title="Chronological Attacker Activity Timeline",
        )
        st.plotly_chart(fig_tl, use_container_width=True)

    st.subheader("Chronological Event Table")
    st.dataframe(timeline_df.drop(columns=["parsed_ts"], errors="ignore"), use_container_width=True, hide_index=True)


def page_reports_and_analytics(db: HoneypotDatabase) -> None:
    st.header("Reports and Analytics")
    metrics = db.get_overview_metrics()
    st.write(
        f"Database currently contains **{metrics['total_sessions']}** sessions, "
        f"**{metrics['unique_attacker_ips']}** unique attacker IPs, and "
        f"**{metrics['total_commands']}** executed commands."
    )

    if st.button("Generate Security PDF Report", type="primary"):
        out_path = generate_honeypot_report(
            db=db,
            output_path=DEFAULT_REPORT_PATH,
            metrics_path=DEFAULT_METRICS_PATH,
        )
        st.success(f"Generated PDF report at `{out_path}`.")

    report_file = Path(DEFAULT_REPORT_PATH)
    if report_file.exists():
        with report_file.open("rb") as fh:
            st.download_button(
                label="Download Latest PDF Report",
                data=fh.read(),
                file_name=report_file.name,
                mime="application/pdf",
            )

    sys_events = load_df(
        db,
        "SELECT event_id, timestamp, component, severity, message FROM system_events ORDER BY event_id DESC LIMIT 50",
    )
    st.subheader("System Audit Events")
    if sys_events.empty:
        st.caption("No system audit events recorded yet.")
    else:
        st.dataframe(sys_events, use_container_width=True, hide_index=True)


def main() -> None:
    st.set_page_config(
        page_title="AI-Driven Dynamic Honeypot (Q-Cowrie + ML)",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.sidebar.title("Q-Cowrie AI Honeypot")
    db_path = st.sidebar.text_input("SQLite Database Path", value=DEFAULT_DB_PATH)
    page = st.sidebar.radio("Navigation", PAGES)

    if st.sidebar.button("Refresh Data"):
        st.rerun()

    db = HoneypotDatabase(db_path=db_path, schema_path=str(PROJECT_ROOT / "storage/schema.sql"))

    if page == "Overview":
        page_overview(db)
    elif page == "Live Attack Monitoring":
        page_live_monitoring(db)
    elif page == "Attacker Sessions":
        page_attacker_sessions(db)
    elif page == "Attack Classification":
        page_attack_classification(db)
    elif page == "Machine Learning Performance":
        page_ml_performance()
    elif page == "Q-Learning Analysis":
        page_q_learning_analysis(db)
    elif page == "Dynamic Deception Activity":
        page_dynamic_deception(db)
    elif page == "Attack Timeline":
        page_attack_timeline(db)
    elif page == "Reports and Analytics":
        page_reports_and_analytics(db)


if __name__ == "__main__":
    main()
