"""Session history and refreshable SQLite activity views for AsyncSSH."""

from datetime import datetime, timezone

import sqlite3

import pandas as pd
import plotly.express as px
import streamlit as st

from reports.report_generator import SOURCE_NOTE, response_source
from storage.database import HoneypotDatabase

RISK = {'Critical': '#FF7585', 'High': '#FFAB76', 'Medium': '#F5CF69', 'Low': '#55D6BB'}


def response_history(frame: pd.DataFrame) -> pd.DataFrame:
    history = frame.copy()
    history.insert(0, 'Source', history['description'].map(response_source))
    return history


def table(frame: pd.DataFrame) -> None:
    if frame.empty:
        st.caption('No matching records yet.')
        return
    labels = {key: key.replace('_', ' ').title().replace(' Id', ' ID') for key in frame.columns}
    labels.update(src_ip='Source IP', predicted_category='Classification', command_text='Command',
                  risk_level='Risk', response_mode='Mode', prediction_confidence='Confidence',
                  duration_seconds='Duration', total_commands='Commands', timestamp='Time',
                  qcowrie_state='Q-Cowrie state', qcowrie_action='Q-Cowrie action',
                  applies_to_active_session='Active session (plan)', delay_seconds='Planned delay',
                  requires_new_cowrie_session='New session (legacy flag)', dst_port='Destination port')
    st.dataframe(frame, hide_index=True, column_config=labels, height=min(405, 38 + 35 * len(frame)))


def page_overview(db: HoneypotDatabase) -> None:
    st.title('Security overview')
    st.caption('All recorded sessions · Includes historical and sample data when present. Refresh to reload SQLite.')
    totals = db.get_overview_metrics()
    counts = db.fetch_all('''SELECT COALESCE(SUM(failed_logins), 0) AS failures,
        COUNT(CASE WHEN risk_level IN ('High', 'Critical') THEN 1 END) AS elevated FROM sessions''')[0]
    for col, (label, value) in zip(st.columns(4), [
        ('Sessions', totals['total_sessions']), ('Source IPs', totals['unique_attacker_ips']),
        ('Failed logins', counts['failures']), ('High / critical sessions', counts['elevated'])
    ]):
        col.metric(label, f'{value:,}')
    if not totals['total_sessions']:
        st.markdown('### No Honeypot Sessions Recorded')
        st.caption('Open Live Attack Monitoring to watch for the first login.')
        return

    left, right = st.columns([3, 2])
    with left.container(border=True):
        st.subheader('Session classification')
        categories = pd.DataFrame(db.fetch_all('''SELECT predicted_category AS Category, COUNT(*) AS Sessions
            FROM sessions GROUP BY predicted_category ORDER BY Sessions'''))
        fig = px.bar(categories, y='Category', x='Sessions', orientation='h', text='Sessions',
                     color_discrete_sequence=['#55D6BB'])
        fig.update_traces(textposition='outside', cliponaxis=False, hovertemplate='%{y}: %{x}<extra></extra>')
        fig.update_layout(bargap=.42, xaxis_visible=False, yaxis_title=None, height=290,
                          margin=dict(l=5, r=45, t=12, b=12))
        st.plotly_chart(fig)
    with right.container(border=True):
        st.subheader('Risk distribution')
        risks = pd.DataFrame(db.fetch_all('SELECT risk_level AS Risk, COUNT(*) AS Sessions FROM sessions GROUP BY risk_level'))
        fig = px.pie(risks, names='Risk', values='Sessions', color='Risk', color_discrete_map=RISK, hole=.72)
        fig.update_traces(textinfo='none', hovertemplate='%{label}: %{value} (%{percent})<extra></extra>')
        fig.update_layout(height=290, margin=dict(l=5, r=5, t=12, b=5),
                          legend=dict(orientation='h', x=.5, xanchor='center', y=-.04),
                          annotations=[dict(text=f"<b>{totals['total_sessions']:,}</b><br>sessions", showarrow=False)])
        st.plotly_chart(fig)
    st.subheader('Recently updated sessions')
    st.caption('Latest 15 updates · Last event shows recorded activity, not connection status.')
    table(pd.DataFrame(db.fetch_all('''SELECT end_time AS last_event, src_ip, failed_logins, total_commands,
        risk_level, predicted_category, session_id FROM sessions ORDER BY updated_at DESC LIMIT 15''')))
    with st.expander('Model and response totals'):
        st.write(f"{totals['total_commands']:,} commands · {totals['total_predictions']:,} predictions · "
                 f"{totals['avg_confidence']:.1%} mean confidence · {totals['total_q_decisions']:,} decisions · "
                 f"{totals['total_q_reward']:.1f} reward · {totals['total_adaptive_responses']:,} responses")


PRECAUTIONS = {
    'Reconnaissance': 'Review exposed services and remove unnecessary public access.',
    'Brute Force': 'Check real SSH authentication logs. Verify key-based access and rate limits.',
    'Initial Access': 'Compare successful sign-ins on real hosts with authorized accounts and times.',
    'Privilege Escalation': 'Audit privileged accounts, sudo permissions and recent privilege changes.',
    'Tool Transfer': 'Review outbound connections. Keep downloaded files isolated and do not execute them.',
    'Malware Deployment': 'Preserve logs and verify containment before inspecting suspicious files.',
    'Persistence': 'Compare authorized keys, scheduled tasks and services with a trusted baseline.',
    'Resource Hijacking': 'Check real CPU usage and outbound traffic; verify container resource limits.',
    'Data Exfiltration': 'Review outbound transfers and access to sensitive data. Verify that decoys contain no real secrets.',
    'Benign or Unknown Activity': 'Check the session history before dismissing uncertain activity.',
}


def session_precautions(row: dict) -> list[tuple[str, str]]:
    """Keep observed authentication patterns independent of the model's latest label."""
    findings = []
    failed = int(row['failed_logins'])
    successes = int(row['success_logins'])
    if failed >= 3 or (failed and successes):
        findings.append((f'{failed} failed and {successes} successful honeypot logins in this session',
                         PRECAUTIONS['Brute Force']))
    if row.get('failure_sessions', 0) > 1 and row['window_failures'] >= 3:
        findings.append((f"{row['window_failures']} failures across {row['failure_sessions']} sessions from this IP",
                         'Compare timestamps and usernames across sessions. Rule out shared networks before restricting access.'))
    category = row['predicted_category']
    if category in PRECAUTIONS and not (findings and category == 'Benign or Unknown Activity'):
        advice = PRECAUTIONS[category]
        if not any(tip == advice for _, tip in findings):
            findings.append((f'Model: {category}', advice))
    return findings


FEEDS = {
    'Logins': '''SELECT end_time AS last_event, src_ip, failed_logins, success_logins, usernames_tried,
                 session_id FROM sessions WHERE failed_logins + success_logins > 0 ORDER BY updated_at DESC''',
    'Precautions': '''SELECT * FROM (
        SELECT end_time AS last_event, src_ip, failed_logins, success_logins, predicted_category,
               risk_level, session_id, updated_at,
               SUM(failed_logins) OVER recent AS window_failures,
               COUNT(*) FILTER (WHERE failed_logins > 0) OVER recent AS failure_sessions
        FROM sessions
        WINDOW recent AS (PARTITION BY src_ip,
            CASE WHEN src_ip = '0.0.0.0' OR julianday(end_time) IS NULL THEN session_id END
            ORDER BY ROUND(julianday(end_time) * 86400000) RANGE BETWEEN 600000 PRECEDING AND CURRENT ROW)
        ) WHERE failed_logins >= 3 OR (failed_logins > 0 AND success_logins > 0)
           OR (failed_logins > 0 AND window_failures >= 3 AND failure_sessions > 1)
           OR predicted_category != 'Benign or Unknown Activity'
        ORDER BY updated_at DESC, session_id DESC''',
    'Commands': '''SELECT c.timestamp, c.src_ip, c.command_text, s.risk_level, s.predicted_category,
                   c.technique_id, c.is_malicious_indicator, c.qcowrie_state, c.session_id FROM commands c
                   LEFT JOIN sessions s ON s.session_id = c.session_id ORDER BY c.command_id DESC''',
    'Responses': '''SELECT timestamp, src_ip, response_mode, command_text, deception_strategy, description,
                    session_id FROM adaptive_responses ORDER BY response_id DESC''',
}


def page_live_monitoring(db: HoneypotDatabase) -> None:
    st.title('Live attack monitoring')
    st.caption('Auto-refresh reads SQLite, not the SSH listener. Earlier sessions and sample records can appear here.')
    controls, refresh = st.columns([3, 2])
    feed = controls.radio('Activity', list(FEEDS), horizontal=True, label_visibility='collapsed')
    enabled = refresh.toggle('Refresh every 5 seconds', value=True)

    source_ip = st.text_input('Source IP', placeholder='All sources — enter an exact IP to filter').strip()

    @st.fragment(run_every=5 if enabled else None)
    def activity() -> None:
        query = FEEDS[feed]
        params = ()
        if source_ip:
            if feed == 'Precautions':
                query = query.replace('FROM sessions', 'FROM sessions WHERE src_ip = ?')
            else:
                query = f'SELECT * FROM ({query}) AS activity WHERE src_ip = ?'
            params = (source_ip,)
        try:
            frame = pd.DataFrame(db.fetch_all(query + ' LIMIT 100', params))
        except sqlite3.Error:
            st.error('Cannot read activity. Check the database and refresh.')
            return
        mode = 'Auto-refresh' if enabled else 'Manual refresh'
        st.caption(f"{mode} · SQLite checked {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC · "
                   f"{len(frame)} records shown (limit 100)")
        if feed == 'Responses':
            st.caption(SOURCE_NOTE)
            if not frame.empty:
                frame = response_history(frame)
        if feed == 'Commands':
            st.caption('Recorded command input · Not evidence of execution on the host.')
        if feed == 'Logins':
            st.caption('One row per SSH session. Last event is the most recent session activity, not the time of each password attempt.')
            if not frame.empty:
                a, b, c = st.columns(3)
                a.metric('Failed attempts', int(frame.failed_logins.sum()))
                b.metric('Successful logins', int(frame.success_logins.sum()))
                c.metric('Sessions shown', len(frame))
                if (frame.failed_logins >= 3).any():
                    st.warning('Repeated failures detected. Open Precautions for evidence and recommended checks.')
        if feed == 'Precautions':
            st.subheader('Behavior-based precautions')
            st.caption('Recommendations only. No IPs are blocked. Cross-session counts use sessions whose last events fall within 10 minutes of each other, not individual attempt times.')
            if frame.empty:
                st.info('No matching sessions triggered a precaution.')
            for row in frame.to_dict('records'):
                with st.expander(f"{row['src_ip']} · {row['predicted_category']} · {row['last_event']}",
                                 expanded=row['session_id'] == frame.iloc[0]['session_id']):
                    st.caption(f"Session {row['session_id']} · Model risk: {row['risk_level']}")
                    for evidence, advice in session_precautions(row):
                        st.markdown(f'**{evidence}**')
                        st.write(advice)
            return
        table(frame)

    activity()
