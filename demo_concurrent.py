'''Phase 5 demo: prevention does NOT wait for a slow alert channel.
It uses a documentation IP (203.0.113.77) so nothing real can be affected, even with IPS_DRY_RUN=false.'''
import time
from concurrent.futures import wait

from ips import alerting, config, db
from ips.prevention import PreventionEngine
from ips.responder import respond

config.setup_logging()
db.init_db()


def slow_email(subject, body):
    time.sleep(3)                                   # pretend the SMTP server is slow
    return 'sent', 'simulated slow SMTP server (3 s)'


alerting.send_email = slow_email                    # swap the real e-mail sender for the slow fake
config.MIN_HITS_TO_BLOCK = 1                        # block on the first hit so the demo is short
db.set_setting('auto_prevention', 'on')

engine = PreventionEngine()
event = {'src_ip': '203.0.113.77', 'dst_ip': '192.0.2.10', 'dst_port': 80, 'threat_score': 0.99,
         'attack_type': 'DDoS', 'block_eligible': True, 'auto_prevention': True}
start = time.perf_counter()
event_id = db.insert_event(event['src_ip'], event['dst_ip'], event['dst_port'], 0.99, True, 'DDoS', 'pending')
prevent_future, alert_future = respond(event, event_id, engine)


def report(future):
    channel, status = future.result()
    print(f'ALERT {channel:<8} {status:<9} finished after {time.perf_counter() - start:.2f} s')


outcome = prevent_future.result()                   # waits for prevention only
action = outcome['action']
print(f'PREVENTION finished after {time.perf_counter() - start:.2f} s -> {action}')

channel_futures = alert_future.result()             # the alert channels, already running in parallel
for future in channel_futures:
    future.add_done_callback(report)
wait(channel_futures)
time.sleep(0.3)                                     # let the callbacks print
print('done. Re-running this demo says already_blocked until the block expires; run python -m ips.prevention to unblock tests.')