"""Deterministic labeled security telemetry; labels never reach the engines."""
import argparse
import hashlib
import json
import random
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'python'))
from analyzer import HEADER


def generate(path, count, seed=42, cardinality=1000):
    rng = random.Random(seed)
    labels = []
    samples = []
    event_id = 0
    rows = 0
    with open(path, 'w', encoding='ascii', newline='') as target:
        target.write(HEADER + '\n')

        def emit(t, source, action, ip='192.0.2.10', user='victim', session='attack', critical=0, approved=0, expected=(), malicious=False):
            nonlocal event_id, rows
            event_id += 1
            rows += 1
            fields = [event_id, t, source, action, ip, user, 'server01', session, critical, approved]
            target.write('\t'.join(map(str, fields)) + '\n')
            for rule in expected:
                labels.append({'rule': rule, 'event_id': event_id, 'ts': t, 'malicious': malicious})
            if expected or session == 'attack':
                if len(samples) < 120:
                    samples.append(dict(zip(HEADER.split('\t'), fields)))

        while rows < count:
            # Each independent block is longer than all state TTLs.
            block = rows // 10000
            t = block * 1200 + 100
            # A brute-force -> login -> privilege -> sensitive read chain.
            for i in range(20):
                emit(t+i, 'auth', 'fail', expected=('D1',) if i == 19 else (), malicious=True)
            emit(t+20, 'auth', 'login', expected=('D4',), malicious=True)
            emit(t+21, 'endpoint', 'privilege', expected=('C1',), malicious=True)
            emit(t+22, 'web', 'read', critical=1, expected=('D5','C2'), malicious=True)
            for i in range(10):
                emit(t+30+i, 'auth', 'fail', ip='198.51.100.20', user='spray'+str(i), session='spray', expected=('D2',) if i == 9 else (), malicious=True)
            for i in range(10):
                emit(t+50+i, 'auth', 'fail', ip='203.0.113.'+str(i+1), user='distributed', session='dist', expected=('D3',) if i == 9 else (), malicious=True)
            # Benign but suspicious activity: detector cannot infer intent.
            for i in range(20):
                emit(t+70+i, 'auth', 'fail', ip='192.0.2.99', user='forgetful', session='legitimate', expected=('D1',) if i == 19 else ())
            # Authorized administration must not create C1/C2/D5.
            emit(t+90, 'endpoint', 'privilege', user='operator', session='maintenance', approved=1)
            emit(t+91, 'web', 'read', user='operator', session='maintenance', critical=1, approved=1)
            # Deliberately slow guessing falls outside our 60s D1 window: known blind spot.
            for i in range(6):
                emit(t+100+i*70, 'auth', 'fail', ip='203.0.113.200', user='slow', session='slow')
            labels.append({'rule':'D1','event_id':event_id,'ts':t+450,'malicious':True,'miss_expected':True})
            # Noise at the end of the block, monotonic timestamp; one benign failure per entity.
            end = min(count, (block+1)*10000)
            while rows < end:
                identity = rng.randrange(cardinality)
                emit(t+500+(rows % 10000)//25, 'auth', 'login', ip='10.0.'+str(identity//250)+'.'+str(identity%250+1), user='user'+str(identity), session='normal')
    with open(path, 'rb') as binary:
        digest = hashlib.file_digest(binary, 'sha256').hexdigest()
    truth = {'schema':1,'seed':seed,'cardinality':cardinality,'rows':rows,'labels':labels,'sample_events':samples,'sha256':digest}
    Path(str(path)+'.truth.json').write_text(json.dumps(truth, indent=2), encoding='utf-8')
    return truth


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output', type=Path)
    parser.add_argument('--events', type=int, default=100000)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--cardinality', type=int, default=1000)
    args = parser.parse_args()
    if args.events < 100 or args.events % 10000 or args.cardinality < 1:
        parser.error('events must be a positive multiple of 10000; cardinality >= 1')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    truth = generate(args.output, args.events, args.seed, args.cardinality)
    print(json.dumps({k:v for k,v in truth.items() if k not in ('labels','sample_events')}))
