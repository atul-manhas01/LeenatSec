'''Fake live traffic: replays real CICIDS2017 test flows with made-up IP addresses.
Every IP comes from the documentation ranges (RFC 5737), which never exist on the real internet,
so blocking one of them can never hurt a real device.'''
import random
import time
from pathlib import Path

import pandas as pd

from . import config

SERVER_IP = '192.0.2.10'                                           # TEST-NET-1: the pretend victim server
CLIENT_POOL = [f'198.51.100.{n}' for n in range(10, 40)]           # TEST-NET-2: pretend normal users
ATTACKER_POOL = [f'203.0.113.{n}' for n in (11, 23, 47, 58, 99)]   # TEST-NET-3: pretend attackers
AVG_BURST = 7.5                                                    # average attack-burst length in flows


def load_demo_flows(path=None):
    path = Path(path) if path else config.ARTIFACT_DIR / 'demo_flows.csv.gz'
    if not path.exists():
        raise FileNotFoundError(f'{path} not found. It is part of ips_artifacts.zip from Colab (Phase 2).')
    return pd.read_csv(path)


def traffic_stream(interval=1.0, attack_ratio=0.25, max_events=None, seed=None, demo_path=None):
    # yield one flow every `interval` seconds. Attacks arrive as bursts from one attacker IP,
    # and the 3rd event always starts the first burst so a demo shows an attack quickly.
    rng = random.Random(seed)
    demo = load_demo_flows(demo_path)
    feature_cols = [c for c in demo.columns if c != 'label']
    by_label = {label: group[feature_cols].to_dict('records') for label, group in demo.groupby('label')}
    benign_rows = by_label.get('BENIGN')
    attack_labels = [label for label in by_label if label != 'BENIGN']
    if not benign_rows or not attack_labels:
        raise ValueError('demo_flows.csv.gz must contain BENIGN and attack rows')

    ratio = min(max(attack_ratio, 0.0), 0.9)
    p_start = ratio / ((1.0 - ratio) * AVG_BURST) if ratio > 0 else 0.0   # chance that a new burst begins
    burst_left, burst_ip, burst_label = 0, None, None
    sent = 0
    while max_events is None or sent < max_events:
        if interval > 0:
            time.sleep(interval)
        sent += 1
        if burst_left == 0 and ratio > 0 and (rng.random() < p_start or sent == 3):
            burst_left = rng.randint(5, 10)
            burst_ip = rng.choice(ATTACKER_POOL)
            burst_label = rng.choice(attack_labels)
        if burst_left > 0:
            burst_left -= 1
            label, src_ip, row = burst_label, burst_ip, rng.choice(by_label[burst_label])
        else:
            label, src_ip, row = 'BENIGN', rng.choice(CLIENT_POOL), rng.choice(benign_rows)
        try:
            dst_port = int(row.get('Destination Port', 80))
        except (TypeError, ValueError):
            dst_port = 80
        yield {'src_ip': src_ip, 'dst_ip': SERVER_IP, 'dst_port': max(0, min(65535, dst_port)),
               'features': row, 'true_label': label}