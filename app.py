'''LeenatSec security operations dashboard for the AI-powered Intrusion Prevention System.
The Streamlit UI reads and updates state through the existing FastAPI backend.
'''
from datetime import datetime
from html import escape

import pandas as pd
import plotly.graph_objects as go
import requests
import streamlit as st

from ips import config

st.set_page_config(page_title='LeenatSec | Security Operations', page_icon='🛡️', layout='wide',
                   initial_sidebar_state='expanded')
st.session_state.setdefault('api_url', config.API_URL)
st.session_state.setdefault('api_key', config.API_KEY)
st.session_state.setdefault('flash', None)
st.session_state.setdefault('kill_confirm', False)
st.session_state.setdefault('active_section', 'Overview')

# A restrained dark security-operations visual system. Streamlit widgets remain native and accessible.
st.markdown('''
<style>
:root {
  --ls-bg: #08111f; --ls-panel: #101d2e; --ls-panel-2: #142338;
  --ls-line: #24364d; --ls-text: #e8f0fa; --ls-muted: #91a4bb;
  --ls-cyan: #38c6d9; --ls-green: #35c48d; --ls-amber: #f2b85b; --ls-red: #f07178;
}
.stApp { background: radial-gradient(ellipse at 75% 0%, #132942 0%, #08111f 46%); color: var(--ls-text); }
[data-testid="stHeader"] { background: rgba(8,17,31,.82); }
[data-testid="stSidebar"] { background: #0b1727; border-right: 1px solid var(--ls-line); }
[data-testid="stSidebar"] > div:first-child { padding-top: 1.25rem; }
.block-container { max-width: 1560px; padding-top: 1.6rem; padding-bottom: 3rem; }
h1, h2, h3 { color: var(--ls-text) !important; letter-spacing: -.025em; }
[data-testid="stMetric"] { background: linear-gradient(145deg, #14243a, #101d2e); border: 1px solid var(--ls-line); padding: 17px 18px; border-radius: 13px; min-height: 112px; }
[data-testid="stMetricLabel"] { color: var(--ls-muted) !important; font-size: .82rem; }
[data-testid="stMetricValue"] { color: var(--ls-text) !important; font-weight: 700; }
[data-testid="stMetricDelta"] { color: var(--ls-muted) !important; }
.stButton > button, .stFormSubmitButton > button { border-radius: 9px; border: 1px solid #2b4560; font-weight: 600; min-height: 2.55rem; }
.stButton > button[kind="primary"], .stFormSubmitButton > button[kind="primary"] { background: #b83e4a; border-color: #d45c67; color: white; }
.stTextInput input, .stNumberInput input, .stSelectbox div[data-baseweb="select"] { border-radius: 8px; }
[data-testid="stDataFrame"] { border: 1px solid var(--ls-line); border-radius: 10px; overflow: hidden; }
[data-testid="stExpander"] { border: 1px solid var(--ls-line); border-radius: 10px; background: rgba(16,29,46,.55); }
[data-testid="stAlert"] { border-radius: 10px; }
hr { border-color: var(--ls-line); }
.ls-brand { display:flex; align-items:center; gap:11px; margin: 0 0 5px 0; }
.ls-mark { width:39px; height:39px; display:grid; place-items:center; border-radius:12px; color:#06131d; font-size:20px; font-weight:900; background:linear-gradient(145deg,#65e2e8,#25a9c6); box-shadow:0 5px 22px #22b8ce33; }
.ls-brand-name { font-size:1.28rem; font-weight:800; letter-spacing:-.04em; color:#eef7ff; }
.ls-eyebrow { color:#70d6e3; font-size:.7rem; font-weight:800; letter-spacing:.15em; text-transform:uppercase; }
.ls-hero { border:1px solid #28435d; border-radius:16px; padding:22px 24px; background:linear-gradient(110deg,rgba(20,43,66,.96),rgba(14,29,46,.82)); margin-bottom:18px; }
.ls-hero h1 { margin:4px 0 5px 0; font-size:1.9rem; }
.ls-hero p { margin:0; color:#a9bbcf; font-size:.93rem; }
.ls-pill { display:inline-flex; align-items:center; gap:7px; border:1px solid #2c4a61; background:#12283a; color:#b8d4e8; border-radius:99px; padding:5px 10px; font-size:.75rem; font-weight:700; }
.ls-dot { width:7px; height:7px; display:inline-block; border-radius:50%; background:#35c48d; box-shadow:0 0 10px #35c48d88; }
.ls-section-note { color:var(--ls-muted); font-size:.83rem; margin-top:-8px; margin-bottom:14px; }
.ls-panel { background:linear-gradient(145deg,rgba(20,35,56,.92),rgba(14,27,43,.92)); border:1px solid var(--ls-line); border-radius:13px; padding:15px 17px; }
.ls-panel-label { color:var(--ls-muted); font-size:.72rem; text-transform:uppercase; letter-spacing:.1em; font-weight:700; }
.ls-panel-value { color:var(--ls-text); font-size:1.05rem; font-weight:700; margin-top:5px; }
.ls-muted { color:var(--ls-muted); font-size:.82rem; }
@media (max-width: 700px) { .block-container { padding:1rem .8rem 2rem; } .ls-hero { padding:17px; } .ls-hero h1 { font-size:1.5rem; } }
</style>
''', unsafe_allow_html=True)


def api(method, path, **kwargs):
    """Call the existing backend and return (decoded data, error message)."""
    url = st.session_state.api_url.rstrip('/') + path
    headers = {'X-API-Key': st.session_state.api_key} if st.session_state.api_key else {}
    try:
        reply = requests.request(method, url, headers=headers, timeout=8, **kwargs)
    except requests.RequestException as exc:
        return None, f'Cannot reach the API ({type(exc).__name__}). Check that the backend is running.'
    if reply.status_code >= 400:
        try:
            detail = reply.json().get('detail', reply.text)
        except ValueError:
            detail = reply.text
        return None, f'{reply.status_code}: {detail}'
    try:
        return reply.json(), None
    except ValueError:
        return None, 'The API returned an unreadable response.'


def show_table(frame, **kwargs):
    try:
        st.dataframe(frame, width='stretch', hide_index=True, **kwargs)
    except TypeError:
        st.dataframe(frame, use_container_width=True, hide_index=True, **kwargs)


def show_plot(figure):
    try:
        st.plotly_chart(figure, width='stretch', config={'displayModeBar': False})
    except TypeError:
        st.plotly_chart(figure, use_container_width=True, config={'displayModeBar': False})


def on_auto_toggle():
    data, err = api('POST', '/settings', json={'auto_prevention': st.session_state.auto_toggle})
    st.session_state.flash = ('error', err) if err else (
        'success', f"Automatic prevention is now {'ON' if data['auto_prevention'] else 'OFF'}.")


def on_kill():
    data, err = api('POST', '/killswitch')
    st.session_state.auto_toggle = False
    st.session_state.kill_confirm = False
    st.session_state.flash = ('error', err) if err else (
        'warning', f"Emergency stop executed. Automatic prevention is OFF; {len(data.get('lifted', []))} block(s) lifted.")


def severity_for(score, settings):
    if score >= float(settings.get('block_threshold', 1.0)):
        return 'Critical'
    if score >= float(settings.get('alert_threshold', 1.0)):
        return 'High'
    return 'Elevated'


def format_time(value):
    if not value:
        return '—'
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone().strftime('%Y-%m-%d %H:%M:%S')
    except (TypeError, ValueError):
        return str(value)


# ---------------- navigation and operational controls ----------------
with st.sidebar:
    st.markdown('''<div class="ls-brand"><div class="ls-mark">L</div><div><div class="ls-brand-name">LeenatSec</div><div class="ls-eyebrow">Security operations</div></div></div>''', unsafe_allow_html=True)
    st.caption('AI-powered Intrusion Prevention System')
    st.divider()
    st.markdown('**WORKSPACE**')
    section = st.radio('Dashboard sections', ['Overview', 'Threat monitoring', 'Protection controls', 'Activity log'],
                       key='active_section', label_visibility='collapsed')
    st.divider()
    with st.expander('API connection', expanded=False):
        st.text_input('API URL', key='api_url')
        st.text_input('API key', key='api_key', type='password', help='Leave empty only when the backend is configured without API-key authentication.')
        st.caption('Changes apply to the next dashboard refresh.')
    live = st.toggle('Live refresh', value=True, help='Refresh dashboard data automatically.')
    refresh = st.slider('Refresh interval', 2, 15, 5, format='%d sec')
    st.divider()

    settings, settings_err = api('GET', '/settings')
    if settings_err:
        st.error('Backend unavailable')
        st.caption(settings_err)
    else:
        st.markdown('**PROTECTION**')
        st.session_state.auto_toggle = bool(settings['auto_prevention'])
        st.toggle('Automatic prevention', key='auto_toggle', on_change=on_auto_toggle,
                  help='When disabled, threats are still detected and alerts are sent, but automatic blocking is disabled.')
        if settings['dry_run']:
            st.info('DRY-RUN · Firewall actions are logged, not applied.')
        else:
            st.error('ENFORCING · Real firewall rules may be changed.')
        st.caption(f"Alert threshold {settings['alert_threshold']:.3f} · Block threshold {settings['block_threshold']:.3f}")

    st.divider()
    with st.expander('Emergency stop', expanded=False):
        st.warning('Lifts active blocks and disables automatic prevention.')
        st.checkbox('I understand this action', key='kill_confirm')
        st.button('Execute kill switch', type='primary', on_click=on_kill,
                  disabled=not st.session_state.kill_confirm, use_container_width=True)
    with st.expander('Manual IP controls', expanded=False):
        with st.form('manual_ip_controls', clear_on_submit=False):
            ip = st.text_input('IP address', placeholder='e.g. 192.0.2.10')
            reason = st.text_input('Reason', value='manual block from the dashboard')
            minutes = st.number_input('Block duration (minutes)', min_value=1, max_value=10080, value=60)
            block_col, unblock_col = st.columns(2)
            do_block = block_col.form_submit_button('Block IP', use_container_width=True)
            do_unblock = unblock_col.form_submit_button('Unblock IP', use_container_width=True)
        if do_block or do_unblock:
            if not ip.strip():
                st.warning('Enter an IP address first.')
            elif do_block:
                result, err = api('POST', '/block', json={'ip': ip.strip(), 'reason': reason,
                                                           'ttl_seconds': int(minutes) * 60})
                st.error(err) if err else st.success(result.get('detail', 'Block request completed.'))
            else:
                result, err = api('POST', '/unblock', json={'ip': ip.strip()})
                st.error(err) if err else st.success(result.get('detail', 'Unblock request completed.'))

st.markdown('''<div class="ls-hero"><div class="ls-eyebrow">AI-powered Intrusion Prevention System</div><h1>Security operations center</h1><p>Monitor network activity, investigate threats and manage prevention from one live workspace.</p></div>''', unsafe_allow_html=True)
flash = st.session_state.pop('flash', None)
if flash:
    getattr(st, flash[0])(flash[1])


def live_panel():
    stats, stats_err = api('GET', '/stats')
    health, health_err = api('GET', '/health')
    if stats_err:
        st.error(stats_err)
        st.info('Start the FastAPI service, then check the API URL and key in the sidebar.')
        return

    events_data, events_err = api('GET', '/logs', params={'kind': 'events', 'limit': 100})
    blocks_data, blocks_err = api('GET', '/logs', params={'kind': 'blocks', 'limit': 50})
    alerts_data, alerts_err = api('GET', '/logs', params={'kind': 'alerts', 'limit': 50})
    events = events_data.get('rows', []) if events_data else []
    blocks = blocks_data.get('rows', []) if blocks_data else []
    alerts = alerts_data.get('rows', []) if alerts_data else []
    settings_data, settings_err = api('GET', '/settings')
    settings_data = settings_data or {}

    if section == 'Overview':
        st.subheader('Live protection overview')
        st.markdown('<div class="ls-section-note">Operational totals reported by the IPS database.</div>', unsafe_allow_html=True)
        m1, m2, m3, m4 = st.columns(4)
        m1.metric('Flows analysed', f"{stats['events_total']:,}")
        m2.metric('Threats detected', f"{stats['threats_total']:,}")
        m3.metric('Active blocks', f"{stats['active_blocks']:,}")
        m4.metric('Alerts recorded', f"{stats['alerts_total']:,}")

        status_cols = st.columns(3)
        with status_cols[0]:
            backend_ok = bool(health and health.get('status') == 'ok')
            model_ok = bool(health and health.get('model_loaded'))
            st.markdown(f'''<div class="ls-panel"><div class="ls-panel-label">Backend status</div><div class="ls-panel-value">{'● Online' if backend_ok else '● Unavailable'}</div><div class="ls-muted">{'API responding' if backend_ok else 'Health check failed'}</div></div>''', unsafe_allow_html=True)
        with status_cols[1]:
            st.markdown(f'''<div class="ls-panel"><div class="ls-panel-label">Detection model</div><div class="ls-panel-value">{'● Loaded' if model_ok else '● Not ready'}</div><div class="ls-muted">Model readiness from /health</div></div>''', unsafe_allow_html=True)
        with status_cols[2]:
            mode = 'DRY-RUN' if stats.get('dry_run') else 'ENFORCING'
            st.markdown(f'''<div class="ls-panel"><div class="ls-panel-label">Prevention mode</div><div class="ls-panel-value">{mode}</div><div class="ls-muted">Automatic prevention {'enabled' if stats.get('auto_prevention') else 'disabled'}</div></div>''', unsafe_allow_html=True)

        left, right = st.columns([1.15, 1])
        with left:
            st.subheader('Threat level')
            level = max(0.0, min(100.0, float(stats.get('gauge', 0)) * 100))
            gauge_color = '#35c48d' if level < 40 else ('#f2b85b' if level < 70 else '#f07178')
            gauge = go.Figure(go.Indicator(mode='gauge+number', value=round(level, 1), number={'suffix': '%', 'font': {'color': '#e8f0fa'}},
                title={'text': 'Highest score across the last 20 flows', 'font': {'color': '#a9bbcf', 'size': 13}},
                gauge={'axis': {'range': [0, 100], 'tickcolor': '#91a4bb'}, 'bar': {'color': gauge_color},
                       'bgcolor': '#101d2e', 'bordercolor': '#24364d', 'steps': [
                           {'range': [0, 40], 'color': '#15352f'}, {'range': [40, 70], 'color': '#44351f'},
                           {'range': [70, 100], 'color': '#48272e'}]}))
            gauge.update_layout(height=260, margin=dict(l=20, r=20, t=55, b=10), paper_bgcolor='rgba(0,0,0,0)',
                                font_color='#e8f0fa')
            show_plot(gauge)
        with right:
            st.subheader('Traffic · last 30 minutes')
            series = pd.DataFrame(stats.get('series', []))
            if series.empty:
                st.info('No traffic recorded in the last 30 minutes. Start the live loop or send traffic to /predict.')
            else:
                traffic = go.Figure()
                traffic.add_trace(go.Bar(x=series['minute'], y=series['benign'], name='Benign', marker_color='#35c48d'))
                traffic.add_trace(go.Bar(x=series['minute'], y=series['threats'], name='Threats', marker_color='#f07178'))
                traffic.update_layout(barmode='stack', height=260, margin=dict(l=10, r=10, t=20, b=10),
                    paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font_color='#a9bbcf',
                    legend=dict(orientation='h', y=1.12, x=0), xaxis_title=None, yaxis_title='Flows',
                    xaxis=dict(gridcolor='#24364d'), yaxis=dict(gridcolor='#24364d'))
                show_plot(traffic)

        st.subheader('Latest threat signals')
        threats = [event for event in events if event.get('is_threat')]
        if threats:
            for event in threats[:5]:
                severity = severity_for(float(event.get('threat_score', 0)), settings_data)
                st.markdown(f"`{severity.upper()}` · **{escape(str(event.get('attack_type', 'Unknown')))}** · `{escape(str(event.get('src_ip', '—')))}` · {float(event.get('threat_score', 0)):.1%} · {escape(str(event.get('action', '—')))} · {escape(format_time(event.get('ts')))}")
        else:
            st.success('No threat events recorded yet.')

    elif section == 'Threat monitoring':
        st.subheader('Threat monitoring')
        st.markdown('<div class="ls-section-note">Investigate recorded detections. Severity is derived from the configured alert and block thresholds.</div>', unsafe_allow_html=True)
        threats = [event for event in events if event.get('is_threat')]
        severity_filter = st.selectbox('Severity filter', ['All severities', 'Critical', 'High', 'Elevated'], key='severity_filter')
        action_filter = st.selectbox('Response filter', ['All actions', 'blocked', 'would_block', 'observed', 'pending', 'none'], key='action_filter')
        filtered = []
        for event in threats:
            severity = severity_for(float(event.get('threat_score', 0)), settings_data)
            if severity_filter != 'All severities' and severity != severity_filter:
                continue
            if action_filter != 'All actions' and event.get('action') != action_filter:
                continue
            filtered.append({**event, 'severity': severity, 'timestamp': format_time(event.get('ts'))})
        if filtered:
            frame = pd.DataFrame(filtered)
            cols = ['timestamp', 'severity', 'src_ip', 'dst_ip', 'dst_port', 'attack_type', 'threat_score', 'action']
            show_table(frame[[col for col in cols if col in frame.columns]], column_config={
                'threat_score': st.column_config.ProgressColumn('Threat score', min_value=0.0, max_value=1.0, format='%.2f')})
        else:
            st.info('No threat events match these filters. This is an empty result, not an indication that monitoring is offline.')
        st.caption(f'{len(filtered)} matching threat event(s) · {len(threats)} threat event(s) in the latest 100 records')

    elif section == 'Protection controls':
        st.subheader('Protection posture')
        st.markdown('<div class="ls-section-note">Review backend-reported enforcement mode and active block records. Controls remain available in the sidebar.</div>', unsafe_allow_html=True)
        c1, c2, c3 = st.columns(3)
        c1.metric('Automatic prevention', 'Enabled' if stats.get('auto_prevention') else 'Disabled')
        c2.metric('Execution mode', 'Dry-run' if stats.get('dry_run') else 'Enforcing')
        c3.metric('Active IP blocks', f"{stats['active_blocks']:,}")
        if settings_err:
            st.warning(f'Could not load detailed protection settings: {settings_err}')
        else:
            st.markdown('**Configured thresholds**')
            st.write(f"Alert threshold: `{settings_data.get('alert_threshold', '—')}` · Block threshold: `{settings_data.get('block_threshold', '—')}` · Consecutive hits required: `{settings_data.get('min_hits_to_block', '—')}` · Block TTL: `{settings_data.get('block_ttl_seconds', '—')}` seconds")
            st.write(f"Prevention backend: `{settings_data.get('backend', 'Unavailable')}`")
        st.subheader('Active blocked IPs')
        active = [block for block in blocks if block.get('active')]
        if active:
            frame = pd.DataFrame(active)
            cols = ['ip', 'attack_type', 'mode', 'ts', 'expires_at', 'reason']
            show_table(frame[[col for col in cols if col in frame.columns]])
        else:
            st.info('There are no active IP blocks in the latest block records.')

    else:  # Activity log
        st.subheader('Activity log')
        st.markdown('<div class="ls-section-note">Recent event records and alert-delivery outcomes returned by the backend.</div>', unsafe_allow_html=True)
        if events_err:
            st.warning(f'Event log unavailable: {events_err}')
        elif events:
            frame = pd.DataFrame(events)
            if 'ts' in frame.columns:
                frame['ts'] = frame['ts'].map(format_time)
            cols = ['ts', 'src_ip', 'dst_ip', 'dst_port', 'attack_type', 'threat_score', 'is_threat', 'action']
            show_table(frame[[col for col in cols if col in frame.columns]].head(100))
        else:
            st.info('No event records are available yet.')
        st.subheader('Alert delivery')
        if alerts_err:
            st.warning(f'Alert log unavailable: {alerts_err}')
        elif alerts:
            frame = pd.DataFrame(alerts)
            if 'ts' in frame.columns:
                frame['ts'] = frame['ts'].map(format_time)
            cols = ['ts', 'channel', 'status', 'detail']
            show_table(frame[[col for col in cols if col in frame.columns]])
        else:
            st.info('No alert delivery records are available yet.')
        if blocks_err:
            st.warning(f'Block log unavailable: {blocks_err}')

    if events_err and section != 'Activity log':
        st.caption(f'Event feed is temporarily unavailable: {events_err}')
    if blocks_err and section == 'Protection controls':
        st.caption(f'Block records are temporarily unavailable: {blocks_err}')
    st.divider()
    updated = datetime.now().astimezone().strftime('%H:%M:%S %Z')
    health_text = 'API online' if health and health.get('status') == 'ok' else 'API health unknown'
    st.caption(f'{health_text} · Last refreshed {updated}' + (f' · Health check: {health_err}' if health_err else ''))


run_every = refresh if live else None
st.fragment(run_every=run_every)(live_panel)()
