'''FastAPI backend of the AI-Powered IPS.
Endpoints: /health /predict /alert /block /unblock /logs /stats /settings /killswitch'''
import hmac
import logging
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Dict, List, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Security
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field, field_validator

from ips import alerting, config, db
from ips.inference import IPSEngine
from ips.prevention import PreventionEngine, validate_ip
from ips.responder import respond

config.setup_logging()
log = logging.getLogger('ips.api')
START_TIME = time.time()


class State:
    # the long-lived objects, created once at start-up
    engine = None
    prevention = None


state = State()


@asynccontextmanager
async def lifespan(app):
    db.init_db()
    state.engine = IPSEngine()              # fails fast with a clear message if the model files are missing
    state.prevention = PreventionEngine()
    stop = threading.Event()

    def sweeper():
        # every 30 seconds lift the blocks whose time-to-live has run out
        while not stop.wait(30):
            try:
                lifted = state.prevention.sweep_expired()
                if lifted:
                    log.info('expired blocks lifted: %s', lifted)
            except Exception:
                log.exception('sweeper error')

    threading.Thread(target=sweeper, name='sweeper', daemon=True).start()
    if not config.API_KEY:
        log.warning('IPS_API_KEY is empty: authentication is OFF. Acceptable on 127.0.0.1 only.')
    log.info('API ready | dry-run=%s | backend=%s', config.DRY_RUN, state.prevention.backend.name)
    yield
    stop.set()


app = FastAPI(title='LeenatSec', version='1.0.0', lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS,
                   allow_methods=['GET', 'POST'], allow_headers=['X-API-Key', 'Content-Type'])

# ---------------- security: API key + rate limit ----------------
api_key_header = APIKeyHeader(name='X-API-Key', auto_error=False)
_rate_hits = defaultdict(deque)
_rate_lock = threading.Lock()


def require_key(key: Optional[str] = Security(api_key_header)):
    if not config.API_KEY:
        return                                   # authentication disabled (local use)
    if not key or not hmac.compare_digest(key.encode(), config.API_KEY.encode()):
        raise HTTPException(status_code=401, detail='invalid or missing X-API-Key header')


def rate_limit(request: Request):
    # sliding window: at most RATE_LIMIT_PER_MIN requests per client per minute
    client = request.client.host if request.client else 'unknown'
    now = time.monotonic()
    with _rate_lock:
        hits = _rate_hits[client]
        while hits and now - hits[0] > 60:
            hits.popleft()
        if len(hits) >= config.RATE_LIMIT_PER_MIN:
            raise HTTPException(status_code=429, detail='rate limit exceeded, slow down')
        hits.append(now)


GUARD = [Depends(rate_limit), Depends(require_key)]


# ---------------- request / response models ----------------
class FlowIn(BaseModel):
    src_ip: str
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = Field(default=None, ge=0, le=65535)
    features: Dict[str, float]                   # {feature name: value}, same names as feature_columns.json

    @field_validator('src_ip')
    @classmethod
    def check_src(cls, value):
        return validate_ip(value)                # a bad address raises ValueError -> HTTP 422

    @field_validator('dst_ip')
    @classmethod
    def check_dst(cls, value):
        return validate_ip(value) if value else None

    @field_validator('features')
    @classmethod
    def check_features(cls, value):
        if not 1 <= len(value) <= 300:
            raise ValueError('features must contain between 1 and 300 entries')
        return value


class PredictOut(BaseModel):
    event_id: int
    threat: bool
    threat_score: float
    confidence: float
    attack_type: str
    block_eligible: bool
    auto_prevention: bool
    dry_run: bool
    actions_started: List[str]
    latency_ms: float


class AlertIn(BaseModel):
    message: str = Field(min_length=1, max_length=500)
    severity: Literal['info', 'warning', 'critical'] = 'warning'


class BlockIn(BaseModel):
    ip: str
    reason: str = Field(default='manual block', max_length=200)
    ttl_seconds: Optional[int] = Field(default=None, ge=60, le=604800)

    @field_validator('ip')
    @classmethod
    def check_ip(cls, value):
        return validate_ip(value)


class UnblockIn(BaseModel):
    ip: str

    @field_validator('ip')
    @classmethod
    def check_ip(cls, value):
        return validate_ip(value)


class SettingsIn(BaseModel):
    auto_prevention: Optional[bool] = None


# ---------------- endpoints ----------------
@app.get('/health')
def health():
    return {'status': 'ok', 'model_loaded': state.engine is not None, 'dry_run': config.DRY_RUN,
            'uptime_s': int(time.time() - START_TIME)}


@app.post('/predict', response_model=PredictOut, dependencies=GUARD)
def predict(flow: FlowIn):
    try:
        result = state.engine.predict_one(flow.features)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        log.exception('inference failed')
        raise HTTPException(status_code=500, detail='inference failed')

    auto_on = state.prevention.auto_enabled
    event_id = db.insert_event(flow.src_ip, flow.dst_ip, flow.dst_port, result['threat_score'],
                               result['threat'], result['attack_type'],
                               'pending' if result['threat'] else 'none')
    started = []
    if result['threat']:
        event = {'src_ip': flow.src_ip, 'dst_ip': flow.dst_ip, 'dst_port': flow.dst_port,
                 'threat_score': result['threat_score'], 'attack_type': result['attack_type'],
                 'block_eligible': result['block_eligible'], 'auto_prevention': auto_on,
                 'features': flow.features}
        respond(event, event_id, state.prevention)   # alert AND prevention start together; we do not wait
        started = ['alert', 'prevent']
    return PredictOut(event_id=event_id, threat=result['threat'], threat_score=result['threat_score'],
                      confidence=result['confidence'], attack_type=result['attack_type'],
                      block_eligible=result['block_eligible'], auto_prevention=auto_on,
                      dry_run=config.DRY_RUN, actions_started=started, latency_ms=result['latency_ms'])


@app.post('/alert', dependencies=GUARD)
def manual_alert(body: AlertIn):
    event = {'attack_type': 'MANUAL-' + body.severity.upper(), 'src_ip': 'n/a', 'threat_score': 0.0,
             'note': body.message, 'auto_prevention': state.prevention.auto_enabled}
    alerting.fire_alerts(event, None, force=True)
    return {'status': 'queued', 'channels': ['console', 'email', 'slack', 'discord']}


@app.post('/block', dependencies=GUARD)
def block(body: BlockIn):
    result = state.prevention.block_ip(body.ip, body.reason, 'manual', ttl=body.ttl_seconds, source='manual')
    if result['action'] == 'refused':
        raise HTTPException(status_code=403, detail=result['detail'])
    if not result['ok']:
        raise HTTPException(status_code=500, detail=result['detail'])
    return result


@app.post('/unblock', dependencies=GUARD)
def unblock(body: UnblockIn):
    return state.prevention.unblock_ip(body.ip, source='manual')


@app.get('/logs', dependencies=GUARD)
def logs(kind: Literal['events', 'alerts', 'blocks', 'quarantine'] = 'events',
         limit: int = Query(100, ge=1, le=500), after_id: int = Query(0, ge=0)):
    return {'kind': kind, 'rows': db.fetch(kind, limit, after_id)}


@app.get('/stats', dependencies=GUARD)
def stats():
    data = db.stats()
    data['auto_prevention'] = state.prevention.auto_enabled
    data['dry_run'] = config.DRY_RUN
    return data


def _settings():
    return {'auto_prevention': state.prevention.auto_enabled, 'dry_run': config.DRY_RUN,
            'backend': state.prevention.backend.name,
            'alert_threshold': state.engine.alert_threshold, 'block_threshold': state.engine.block_threshold,
            'min_hits_to_block': config.MIN_HITS_TO_BLOCK, 'block_ttl_seconds': config.BLOCK_TTL_SECONDS}


@app.get('/settings', dependencies=GUARD)
def get_settings():
    return _settings()


@app.post('/settings', dependencies=GUARD)
def set_settings(body: SettingsIn):
    if body.auto_prevention is not None:         # dry-run is deliberately NOT changeable here
        state.prevention.set_auto(body.auto_prevention)
        log.warning('auto-prevention set to %s', body.auto_prevention)
    return _settings()


@app.post('/killswitch', dependencies=GUARD)
def killswitch():
    return state.prevention.kill_switch()