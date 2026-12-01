'''Runs the alert branch and the prevention branch at the SAME time.'''
import logging
from concurrent.futures import ThreadPoolExecutor

from . import alerting

log = logging.getLogger('ips.responder')
_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix='respond')


def respond(event, event_id, prevention):
    # submit prevention and alerting together and return at once; the caller never waits for them.
    # alerting.fire_alerts then starts its own channel threads (email, Slack, Discord, console).
    prevent_future = _POOL.submit(prevention.prevent, event, event_id)
    alert_future = _POOL.submit(alerting.fire_alerts, event, event_id)
    return prevent_future, alert_future