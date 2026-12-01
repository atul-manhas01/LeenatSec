'''Live-inference loop: streams flows (simulated for now) to the backend /predict endpoint.'''
import argparse
import logging
import time

import requests

from ips import config
from ips.simulator import traffic_stream

log = logging.getLogger('ips.live')


def main():
    parser = argparse.ArgumentParser(description='Send simulated live traffic to the IPS API')
    parser.add_argument('--interval', type=float, default=1.0, help='seconds between flows (default 1.0)')
    parser.add_argument('--attack-ratio', type=float, default=0.25,
                        help='share of attack flows, 0 to 0.9 (default 0.25)')
    parser.add_argument('--max-events', type=int, default=None, help='stop after this many flows')
    args = parser.parse_args()

    config.setup_logging()
    url = config.API_URL.rstrip('/') + '/predict'
    headers = {'X-API-Key': config.API_KEY} if config.API_KEY else {}
    session = requests.Session()
    backoff = 1.0
    log.info('live loop -> %s every %.2fs, attack ratio %.2f', url, args.interval, args.attack_ratio)

    stream = traffic_stream(interval=args.interval, attack_ratio=args.attack_ratio, max_events=args.max_events)
    for event in stream:
        body = {'src_ip': event['src_ip'], 'dst_ip': event['dst_ip'], 'dst_port': event['dst_port'],
                'features': event['features']}
        try:
            reply = session.post(url, json=body, headers=headers, timeout=10)
            reply.raise_for_status()
            out = reply.json()
            backoff = 1.0
            src = event['src_ip']
            truth = event['true_label']
            verdict = out['attack_type']
            score = out['threat_score']
            started = ','.join(out['actions_started']) or '-'
            print(f'{src:<15} true={truth:<11} verdict={verdict:<11} score={score:.3f}  {started}')
        except requests.RequestException as exc:
            log.warning('API not reachable (%s); retrying in %.0fs', type(exc).__name__, backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, 15.0)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass