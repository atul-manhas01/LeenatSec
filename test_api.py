'''Phase 6 smoke test: send simulated flows to the running API and show what happened.'''
import requests

from ips import config
from ips.simulator import traffic_stream

BASE = config.API_URL.rstrip('/')
HEADERS = {'X-API-Key': config.API_KEY} if config.API_KEY else {}

print('health:', requests.get(BASE + '/health', timeout=10).json())
print()
stream = traffic_stream(interval=0, attack_ratio=0.6, max_events=15, seed=3)
for n, event in enumerate(stream, start=1):
    body = {'src_ip': event['src_ip'], 'dst_ip': event['dst_ip'], 'dst_port': event['dst_port'],
            'features': event['features']}
    reply = requests.post(BASE + '/predict', json=body, headers=HEADERS, timeout=10)
    reply.raise_for_status()
    out = reply.json()
    src = event['src_ip']
    truth = event['true_label']
    verdict = out['attack_type']
    score = out['threat_score']
    started = ','.join(out['actions_started']) or '-'
    print(f'{n:>2}  {src:<15} true={truth:<11} verdict={verdict:<11} score={score:.3f}  started={started}')

print()
print('stats :', requests.get(BASE + '/stats', headers=HEADERS, timeout=10).json())
blocks = requests.get(BASE + '/logs', params={'kind': 'blocks', 'limit': 5}, headers=HEADERS, timeout=10).json()
print('blocks:', blocks['rows'])