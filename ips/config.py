'''Central configuration. Every value can be overridden with an environment variable or a line in .env.
Safe defaults: dry-run ON, API on localhost only, authentication optional for local use.'''
import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / '.env')      # read the .env file in the project root if it exists
except ImportError:                     # python-dotenv is optional; real environment variables still work
    pass


def _bool(name, default):
    value = os.getenv(name)
    if value is None or value.strip() == '':
        return default
    return value.strip().lower() in ('1', 'true', 'yes', 'on')


def _int(name, default):
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _float_or_none(name):
    value = os.getenv(name, '').strip()
    try:
        return float(value) if value else None
    except ValueError:
        return None


def _list(name, default=''):
    return [item.strip() for item in os.getenv(name, default).split(',') if item.strip()]


# ---- folders ----
ARTIFACT_DIR = Path(os.getenv('IPS_ARTIFACT_DIR', str(BASE_DIR / 'artifacts')))
DATA_DIR = Path(os.getenv('IPS_DATA_DIR', str(BASE_DIR / 'data')))
LOG_DIR = Path(os.getenv('IPS_LOG_DIR', str(BASE_DIR / 'logs')))
for _folder in (DATA_DIR, LOG_DIR):
    _folder.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / 'ips.db'

# ---- API ----
API_HOST = os.getenv('IPS_API_HOST', '127.0.0.1')          # localhost only by default
API_PORT = _int('IPS_API_PORT', 8000)
API_URL = os.getenv('IPS_API_URL', f'http://{API_HOST}:{API_PORT}')   # where the dashboard and live loop find the API
API_KEY = os.getenv('IPS_API_KEY', '')                     # empty = no authentication (fine on localhost only)
CORS_ORIGINS = _list('IPS_CORS_ORIGINS', 'http://localhost:8501,http://127.0.0.1:8501')
RATE_LIMIT_PER_MIN = _int('IPS_RATE_LIMIT', 600)           # max requests per client per minute

# ---- detection ----
ALERT_THRESHOLD_OVERRIDE = _float_or_none('IPS_ALERT_THRESHOLD')   # empty = use the value tuned in Colab
BLOCK_THRESHOLD_OVERRIDE = _float_or_none('IPS_BLOCK_THRESHOLD')
MIN_HITS_TO_BLOCK = _int('IPS_MIN_HITS', 3)                # attack flows from one IP inside the window before a block
HITS_WINDOW_SECONDS = _int('IPS_HITS_WINDOW', 60)

# ---- prevention ----
DRY_RUN = _bool('IPS_DRY_RUN', True)                       # True = log the firewall commands, never run them
BACKEND = os.getenv('IPS_BACKEND', 'auto').lower()         # auto | windows | linux
BLOCK_TTL_SECONDS = _int('IPS_BLOCK_TTL', 3600)            # blocks lift themselves after this long
ALLOWLIST = _list('IPS_ALLOWLIST', '127.0.0.1,::1')        # IPs or CIDR ranges that are NEVER blocked

# ---- alerting ----
SMTP_HOST = os.getenv('SMTP_HOST', 'smtp.gmail.com')
SMTP_PORT = _int('SMTP_PORT', 587)
SMTP_USER = os.getenv('SMTP_USER', '')
SMTP_PASSWORD = os.getenv('SMTP_PASSWORD', '')             # for Gmail this is an APP password, not your login password
ALERT_EMAIL_TO = _list('ALERT_EMAIL_TO')
SLACK_WEBHOOK_URL = os.getenv('SLACK_WEBHOOK_URL', '')
DISCORD_WEBHOOK_URL = os.getenv('DISCORD_WEBHOOK_URL', '')
ALERT_COOLDOWN_SECONDS = _int('IPS_ALERT_COOLDOWN', 60)    # repeat alerts for the same IP + attack are suppressed


def setup_logging(level=logging.INFO):
    # console + rotating file (logs/ips.log). Safe to call more than once.
    root = logging.getLogger()
    if getattr(root, '_ips_ready', False):
        return
    fmt = logging.Formatter('%(asctime)s | %(levelname)-7s | %(threadName)-12s | %(name)s | %(message)s')
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    logfile = RotatingFileHandler(LOG_DIR / 'ips.log', maxBytes=2_000_000, backupCount=3, encoding='utf-8')
    logfile.setFormatter(fmt)
    root.setLevel(level)
    root.addHandler(console)
    root.addHandler(logfile)
    root._ips_ready = True