'''Alerting: e-mail and console. Both channels are fired at the same moment from a thread pool.'''
import logging
import smtplib
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from email.message import EmailMessage

from . import config, db

log = logging.getLogger('ips.alerting')
console_log = logging.getLogger('ips.ALERT')
NL = '\n'                          # a newline, kept in one place
_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix='alert')
_last_sent = {}                   # (src_ip, attack_type) -> time of the last e-mail
_cooldown_lock = threading.Lock()


def build_message(event):
    # turn an event dict into a (subject, body) pair; it never contains secrets
    attack = event.get('attack_type', 'unknown')
    src = event.get('src_ip', 'n/a')
    score = float(event.get('threat_score', 0.0))
    dst = event.get('dst_ip') or 'n/a'
    port = event.get('dst_port') if event.get('dst_port') is not None else 'n/a'
    mode = 'DRY-RUN (no real blocking)' if config.DRY_RUN else 'ENFORCING'
    auto = 'ON' if event.get('auto_prevention', True) else 'OFF'
    subject = f'[IPS ALERT] {attack} from {src} (score {score:.2f})'
    lines = [
        f'Attack type  : {attack}',
        f'Source IP    : {src}',
        f'Destination  : {dst}:{port}',
        f'Threat score : {score:.3f}',
        f'Auto response: auto-prevention {auto}, mode {mode}',
    ]
    note = event.get('note')
    if note:
        lines.append(f'Note         : {note}')
    lines.append(f'Time (UTC)   : {db.now_iso()}')
    return subject, NL.join(lines)


# ---- the two channels: each returns (status, detail) and never raises ----
def send_console(subject, body):
    console_log.warning('%s%s%s', subject, NL, body)
    return 'sent', 'written to the console and logs/ips.log'


def send_email(subject, body):
    if not (config.SMTP_USER and config.SMTP_PASSWORD and config.ALERT_EMAIL_TO):
        return 'skipped', 'e-mail not configured (SMTP_USER, SMTP_PASSWORD, ALERT_EMAIL_TO)'
    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = config.SMTP_USER
    message['To'] = ', '.join(config.ALERT_EMAIL_TO)
    message.set_content(body)
    try:
        if config.SMTP_PORT == 465:
            server = smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
        else:
            server = smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
            server.starttls()                      # encrypt the connection BEFORE sending the password
        with server:
            server.login(config.SMTP_USER, config.SMTP_PASSWORD)
            server.send_message(message)
        return 'sent', 'to ' + ', '.join(config.ALERT_EMAIL_TO)
    except Exception as exc:
        return 'failed', f'{type(exc).__name__}: {exc}'


def _run_channel(channel, func, event_id, subject, body):
    # runs inside a worker thread: always records the outcome in the database
    try:
        status, detail = func(subject, body)
    except Exception as exc:
        status, detail = 'failed', f'{type(exc).__name__}: {exc}'
    try:
        db.insert_alert(event_id, channel, status, detail)
    except Exception:
        log.exception('could not record the alert result')
    log.info('alert channel=%s status=%s detail=%s', channel, status, detail)
    return channel, status


def fire_alerts(event, event_id=None, force=False):
    # start the console and e-mail channels at the same moment; returns a list of Futures WITHOUT waiting for them
    subject, body = build_message(event)
    key = (event.get('src_ip'), event.get('attack_type'))
    now = time.monotonic()
    with _cooldown_lock:
        if len(_last_sent) > 1000:                    # keep the dictionary small
            for old in [k for k, t in _last_sent.items() if now - t > 3600]:
                del _last_sent[old]
        recently = (now - _last_sent.get(key, -1e9)) < config.ALERT_COOLDOWN_SECONDS
        suppressed = recently and not force
        if not suppressed:
            _last_sent[key] = now

    # the console line is never suppressed
    futures = [_POOL.submit(_run_channel, 'console', send_console, event_id, subject, body)]
    if suppressed:
        detail = f'cooldown {config.ALERT_COOLDOWN_SECONDS}s for {key[0]} / {key[1]}'
        db.insert_alert(event_id, 'email', 'suppressed', detail)    # at most one e-mail per cooldown period
        return futures
    futures.append(_POOL.submit(_run_channel, 'email', send_email, event_id, subject, body))
    return futures


if __name__ == '__main__':
    # python -m ips.alerting   ->   sends ONE test alert through the console and e-mail channels
    config.setup_logging()
    db.init_db()
    test_event = {'attack_type': 'TEST-ALERT', 'src_ip': '203.0.113.200', 'dst_ip': '192.0.2.10',
                  'dst_port': 80, 'threat_score': 0.99, 'note': 'This is a test alert from ips.alerting'}
    done, _ = wait(fire_alerts(test_event, force=True), timeout=30)
    for future in done:
        print(future.result())