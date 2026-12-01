'''Phase 3 smoke test: score 40 simulated flows and compare the verdicts with the true labels.'''
from ips import config
from ips.inference import IPSEngine
from ips.simulator import traffic_stream

config.setup_logging()
engine = IPSEngine()
print('alert threshold:', engine.alert_threshold, '| block threshold:', engine.block_threshold)
print()
print('  #  source IP        true label   verdict       score      ms  result')

correct = 0
total = 0
stream = traffic_stream(interval=0.1, attack_ratio=0.4, max_events=40, seed=7)
for n, event in enumerate(stream, start=1):
    result = engine.predict_one(event['features'])
    truth = event['true_label']
    ok = result['threat'] == (truth != 'BENIGN')
    status = 'OK' if ok else 'MISS'
    correct += int(ok)
    total += 1
    src = event['src_ip']
    verdict = result['attack_type']
    score = result['threat_score']
    ms = result['latency_ms']
    print(f'{n:>3}  {src:<15}  {truth:<11}  {verdict:<12} {score:>6.3f}  {ms:>6.2f}  {status}')

print()
print(f'threat/benign verdict correct on {correct} of {total} flows')