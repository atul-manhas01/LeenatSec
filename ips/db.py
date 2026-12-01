'''SQLite persistence for events, alerts, blocks, quarantine records and settings.'''
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from . import config

_WRITE_LOCK = threading.Lock()                         # one writer at a time keeps SQLite happy
_TABLES = ('events', 'alerts', 'blocks', 'quarantine')  # whitelist used by fetch()

SCHEMA = '''
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT,
    dst_port INTEGER,
    threat_score REAL NOT NULL,
    is_threat INTEGER NOT NULL,
    attack_type TEXT NOT NULL,
    action TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event_id INTEGER,
    channel TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    ip TEXT NOT NULL,
    reason TEXT,
    attack_type TEXT,
    mode TEXT NOT NULL,
    expires_at TEXT,
    active INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blocks_ip ON blocks(ip, active);
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    ip TEXT NOT NULL,
    flow_json TEXT,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
'''


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _connect():
    conn = sqlite3.connect(str(config.DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL')            # readers never block the writer
    conn.execute('PRAGMA busy_timeout=15000')
    return conn


@contextmanager
def _db(write=False):
    # open a connection; for writes also take the lock, commit on success, roll back on error
    if write:
        _WRITE_LOCK.acquire()
    try:
        conn = _connect()
        try:
            yield conn
            if write:
                conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    finally:
        if write:
            _WRITE_LOCK.release()


def init_db():
    with _db(write=True) as conn:
        conn.executescript(SCHEMA)
        conn.execute('INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)', ('auto_prevention', 'on'))


# ---------------- events ----------------
def insert_event(src_ip, dst_ip, dst_port, threat_score, is_threat, attack_type, action='none'):
    with _db(write=True) as conn:
        cur = conn.execute(
            'INSERT INTO events(ts, src_ip, dst_ip, dst_port, threat_score, is_threat, attack_type, action) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            (now_iso(), src_ip, dst_ip, dst_port, float(threat_score), int(bool(is_threat)), attack_type, action))
        return cur.lastrowid


def update_event_action(event_id, action):
    if event_id is None:
        return
    with _db(write=True) as conn:
        conn.execute('UPDATE events SET action = ? WHERE id = ?', (action, event_id))


# ---------------- alerts ----------------
def insert_alert(event_id, channel, status, detail=''):
    with _db(write=True) as conn:
        conn.execute('INSERT INTO alerts(ts, event_id, channel, status, detail) VALUES (?, ?, ?, ?, ?)',
                     (now_iso(), event_id, channel, status, str(detail)[:500]))


# ---------------- blocks ----------------
def insert_block(ip, reason, attack_type, mode, ttl_seconds):
    expires = None
    if ttl_seconds:
        expires = (datetime.now(timezone.utc) + timedelta(seconds=int(ttl_seconds))).isoformat(timespec='seconds')
    with _db(write=True) as conn:
        cur = conn.execute(
            'INSERT INTO blocks(ts, ip, reason, attack_type, mode, expires_at, active) VALUES (?, ?, ?, ?, ?, ?, 1)',
            (now_iso(), ip, str(reason)[:300], attack_type, mode, expires))
        return cur.lastrowid


def deactivate_blocks(ip):
    with _db(write=True) as conn:
        cur = conn.execute('UPDATE blocks SET active = 0 WHERE ip = ? AND active = 1', (ip,))
        return cur.rowcount


def active_blocks():
    with _db() as conn:
        rows = conn.execute('SELECT * FROM blocks WHERE active = 1 ORDER BY id DESC').fetchall()
        return [dict(r) for r in rows]


def is_blocked(ip):
    with _db() as conn:
        row = conn.execute(
            'SELECT 1 FROM blocks WHERE ip = ? AND active = 1 AND (expires_at IS NULL OR expires_at > ?) LIMIT 1',
            (ip, now_iso())).fetchone()
        return row is not None


def expired_blocks():
    with _db() as conn:
        rows = conn.execute(
            'SELECT * FROM blocks WHERE active = 1 AND expires_at IS NOT NULL AND expires_at <= ?',
            (now_iso(),)).fetchall()
        return [dict(r) for r in rows]


# ---------------- quarantine ----------------
def insert_quarantine(ip, flow, status='held'):
    text = json.dumps(flow, default=str)[:20000]       # cap the size of what we store
    with _db(write=True) as conn:
        conn.execute('INSERT INTO quarantine(ts, ip, flow_json, status) VALUES (?, ?, ?, ?)',
                     (now_iso(), ip, text, status))


# ---------------- settings ----------------
def get_setting(key, default=None):
    with _db() as conn:
        row = conn.execute('SELECT value FROM settings WHERE key = ?', (key,)).fetchone()
        return row['value'] if row else default


def set_setting(key, value):
    with _db(write=True) as conn:
        conn.execute('INSERT INTO settings(key, value) VALUES (?, ?) '
                     'ON CONFLICT(key) DO UPDATE SET value = excluded.value', (key, str(value)))


# ---------------- reading for the API and dashboard ----------------
def fetch(kind, limit=100, after_id=0):
    if kind not in _TABLES:                            # only whitelisted names ever reach the SQL text
        raise ValueError(f'unknown log kind: {kind}')
    sql = f'SELECT * FROM {kind} WHERE id > ? ORDER BY id DESC LIMIT ?'
    with _db() as conn:
        return [dict(r) for r in conn.execute(sql, (int(after_id), int(limit))).fetchall()]


def stats():
    since = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat(timespec='seconds')
    with _db() as conn:
        def scalar(sql, args=()):
            return conn.execute(sql, args).fetchone()[0]

        recent = [r[0] for r in conn.execute('SELECT threat_score FROM events ORDER BY id DESC LIMIT 20')]
        series = [dict(r) for r in conn.execute(
            'SELECT substr(ts, 1, 16) AS minute, SUM(is_threat) AS threats, '
            'COUNT(*) - SUM(is_threat) AS benign FROM events WHERE ts >= ? GROUP BY minute ORDER BY minute',
            (since,))]
        by_attack = {r[0]: r[1] for r in conn.execute(
            'SELECT attack_type, COUNT(*) FROM events WHERE is_threat = 1 GROUP BY attack_type')}
        return {
            'events_total': scalar('SELECT COUNT(*) FROM events'),
            'threats_total': scalar('SELECT COUNT(*) FROM events WHERE is_threat = 1'),
            'alerts_total': scalar('SELECT COUNT(*) FROM alerts'),
            'active_blocks': scalar('SELECT COUNT(*) FROM blocks WHERE active = 1'),
            'by_attack': by_attack,
            'series': series,
            'gauge': max(recent) if recent else 0.0,                       # drives the live threat gauge
            'recent_avg': (sum(recent) / len(recent)) if recent else 0.0,
        }