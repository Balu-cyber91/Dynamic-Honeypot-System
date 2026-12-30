"""Session summaries and refreshable Cowrie activity views."""

from datetime import datetime, timezone

import sqlite3

import pandas as pd
import plotly.express as px
import streamlit as st

from storage.database import HoneypotDatabase

RISK = {'Critical': '#FF7585', 'High': '#FFAB76', 'Medium': '#F5CF69', 'Low': '#55D6BB'}


def table(frame: pd.DataFrame) -> None:
    if frame.empty:
        st.caption('No matching records yet.')
        return
    labels = {key: key.replace('_', ' ').title().replace(' Id', ' ID') for key in frame.columns}
    labels.update(src_ip='Source IP', predicted_category='Classification', command_text='Command',
                  risk_level='Risk', response_mode='Mode', prediction_confidence='Confidence',
                  duration_seconds='Duration', total_commands='Commands', timestamp='Time')
    st.dataframe(frame, hide_index=True, column_config=labels, height=min(405, 38 + 35 * len(frame)))


def page_overview(db: HoneypotDatabase) -> None:
    st.title('Security overview')
    st.caption('All recorded SSH sessions · Refresh for the latest snapshot')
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
        st.plotly_chart(fig, theme=None)
    with right.container(border=True):
        st.subheader('Risk distribution')
        risks = pd.DataFrame(db.fetch_all('SELECT risk_level AS Risk, COUNT(*) AS Sessions FROM sessions GROUP BY risk_level'))
        fig = px.pie(risks, names='Risk', values='Sessions', color='Risk', color_discrete_map=RISK, hole=.72)
        fig.update_traces(textinfo='none', marker_line_width=2, marker_line_color='#0B111A')
        fig.update_layout(height=290, margin=dict(l=5, r=5, t=12, b=5),
                          legend=dict(orientation='h', x=.5, xanchor='center', y=-.04),
                          annotations=[dict(text=f"<b>{totals['total_sessions']:,}</b><br>sessions", showarrow=False)])
        st.plotly_chart(fig, theme=None)
    st.subheader('Recent sessions')
    table(pd.DataFrame(db.fetch_all('''SELECT end_time AS last_event, src_ip, failed_logins, total_commands,
        risk_level, predicted_category, session_id FROM sessions ORDER BY updated_at DESC LIMIT 15''')))
    with st.expander('Model and response totals'):
        st.write(f"{totals['total_commands']:,} commands · {totals['total_predictions']:,} predictions · "
                 f"{totals['avg_confidence']:.1%} mean confidence · {totals['total_q_decisions']:,} decisions · "
                 f"{totals['total_q_reward']:.1f} reward · {totals['total_adaptive_responses']:,} responses")


FEEDS = {
    'Logins': '''SELECT end_time AS last_event, src_ip, failed_logins, success_logins, usernames_tried,
                 session_id FROM sessions WHERE failed_logins + success_logins > 0 ORDER BY updated_at DESC''',
    'Commands': '''SELECT c.timestamp, c.src_ip, c.command_text, s.risk_level, s.predicted_category,
                   c.technique_id, c.is_malicious_indicator, c.qcowrie_state, c.session_id FROM commands c
                   LEFT JOIN sessions s ON s.session_id = c.session_id ORDER BY c.command_id DESC''',
    'Responses': '''SELECT timestamp, src_ip, response_mode, command_text, deception_strategy, description,
                    session_id FROM adaptive_responses ORDER BY response_id DESC''',
}


def page_live_monitoring(db: HoneypotDatabase) -> None:
    st.title('Live attack monitoring')
    controls, refresh = st.columns([3, 2])
    feed = controls.radio('Activity', list(FEEDS), horizontal=True, label_visibility='collapsed')
    enabled = refresh.toggle('Refresh every 5 seconds', value=True)

    source_ip = st.text_input('Source IP', placeholder='All sources — enter an exact IP to filter').strip()

    @st.fragment(run_every=5 if enabled else None)
    def activity() -> None:
        query = FEEDS[feed]
        params = ()
        if source_ip:
            query = f'SELECT * FROM ({query}) AS activity WHERE src_ip = ?'
            params = (source_ip,)
        try:
            frame = pd.DataFrame(db.fetch_all(query + ' LIMIT 100', params))
        except sqlite3.Error:
            st.error('Cannot read activity. Check the database and refresh.')
            return
        st.caption(f"Last checked {datetime.now(timezone.utc):%H:%M:%S} UTC · Latest 100 records")
        if feed == 'Logins':
            st.caption('One row per SSH session. Last event is the most recent session activity, not the time of each password attempt.')
            if not frame.empty:
                a, b, c = st.columns(3)
                a.metric('Failed attempts', int(frame.failed_logins.sum()))
                b.metric('Successful logins', int(frame.success_logins.sum()))
                c.metric('Sessions shown', len(frame))
        table(frame)

    activity()
