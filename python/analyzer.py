"""Streaming security correlator. Standard library only; see docs/SPEC.md."""
import collections
import ctypes
import heapq
import json
import os
import re
import sys

HEADER = 'id\tts\tsource\taction\tip\tuser\thost\tsession\tcritical\tapproved'
ACTIONS = {'auth': {'fail', 'login'}, 'endpoint': {'privilege'}, 'web': {'read'}}
FIELD = re.compile(r'[A-Za-z0-9._:-]+', re.ASCII)


def peak_memory():
    if os.name == 'nt':
        class Counters(ctypes.Structure):
            _fields_ = [('cb', ctypes.c_ulong), ('faults', ctypes.c_ulong)] + [(n, ctypes.c_size_t) for n in ('peak', 'working', 'pp', 'p', 'pn', 'n', 'page', 'peakpage')]
        c = Counters()
        c.cb = ctypes.sizeof(c)
        api = ctypes.WinDLL('psapi')
        api.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
        if not api.GetProcessMemoryInfo(ctypes.c_void_p(-1), ctypes.byref(c), c.cb):
            raise ctypes.WinError()
        return c.peak
    if sys.platform == 'linux':
        with open('/proc/self/status', encoding='ascii') as status:
            return next(int(line.split()[1]) * 1024 for line in status if line.startswith('VmHWM:'))
    import resource
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform == 'darwin' else value * 1024


def parse(line):
    p = line.rstrip('\r\n').split('\t')
    if len(p) != 10 or any(FIELD.fullmatch(v) is None for v in p):
        raise ValueError('invalid fields')
    if not p[0].isdigit() or not p[1].isdigit() or len(p[0]) > 15 or len(p[1]) > 15 or int(p[0]) == 0:
        raise ValueError('invalid integers')
    if p[2] not in ACTIONS or p[3] not in ACTIONS[p[2]] or p[8] not in ('0', '1') or p[9] not in ('0', '1'):
        raise ValueError('invalid schema')
    return (int(p[1]), int(p[0]), p)


class Engine:
    def __init__(self):
        self.failures = collections.deque()
        self.short = collections.deque()
        self.pair = collections.Counter()
        self.pair60 = collections.Counter()
        self.ipusers = {}
        self.userips = {}
        self.sessions = {}
        self.cooldowns = {}
        self.seen = {}
        self.alerts = []
        self.stats = dict(rows=0, malformed=0, duplicate=0, late=0, processed=0)
        self.max_state = 0

    @staticmethod
    def decrement(counter, key):
        counter[key] -= 1
        if not counter[key]:
            del counter[key]

    def expire(self, t):
        while self.short and self.short[0][0] < t - 60:
            _, _, ip, user = self.short.popleft()
            self.decrement(self.pair60, (ip, user))
        while self.failures and self.failures[0][0] < t - 300:
            _, _, ip, user = self.failures.popleft()
            self.decrement(self.pair, (ip, user))
            for mapping, a, b in ((self.ipusers, ip, user), (self.userips, user, ip)):
                self.decrement(mapping[a], b)
                if not mapping[a]:
                    del mapping[a]

    def alert(self, rule, e, evidence, entity):
        t, eid, p = e
        key = rule + ':' + entity
        if key in self.cooldowns:
            return
        end = t + 600
        self.cooldowns[key] = end
        # expiry queue is a heap: session refreshes and rule windows can interleave.
        heapq.heappush(self.timers, (end, 1, key))
        self.alerts.append(dict(rule=rule, ts=t, event_id=eid, user=p[5], ip=p[4], host=p[6], session=p[7], evidence=evidence))

    def process(self, e):
        t, eid, p = e
        self.expire(t)
        while self.timers and self.timers[0][0] < t:
            end, kind, key = heapq.heappop(self.timers)
            mapping = (self.seen, self.cooldowns, self.sessions)[kind]
            if key in mapping and (mapping[key][0] if kind == 2 else mapping[key]) == end:
                del mapping[key]
        if eid in self.seen:
            self.stats['duplicate'] += 1
            return
        self.seen[eid] = t + 600
        heapq.heappush(self.timers, (t + 600, 0, eid))
        self.stats['processed'] += 1
        action, ip, user, host, session = p[3:8]
        pair = (ip, user)
        skey = user + '|' + host + '|' + session
        if action == 'fail':
            f = (t, eid, ip, user)
            self.short.append(f)
            self.failures.append(f)
            self.pair[pair] += 1
            self.pair60[pair] += 1
            self.ipusers.setdefault(ip, collections.Counter())[user] += 1
            self.userips.setdefault(user, collections.Counter())[ip] += 1
            if self.pair60[pair] >= 20:
                self.alert('D1', e, [f[1] for f in self.short if f[2:] == pair][-20:], ip + '|' + user)
            if len(self.ipusers[ip]) >= 10:
                self.alert('D2', e, [f[1] for f in self.failures if f[2] == ip][-20:], ip)
            if len(self.userips[user]) >= 10:
                self.alert('D3', e, [f[1] for f in self.failures if f[3] == user][-20:], user)
        elif action == 'login' and self.pair.get(pair, 0) >= 10:
            evidence = [f[1] for f in self.failures if f[2:] == pair][-10:] + [eid]
            self.alert('D4', e, evidence, ip + '|' + user)
            self.sessions[skey] = (t + 600, eid, 0)
            heapq.heappush(self.timers, (t + 600, 2, skey))
        elif action == 'privilege' and p[9] == '0' and skey in self.sessions:
            end, login, _ = self.sessions[skey]
            self.alert('C1', e, [login, eid], skey)
            self.sessions[skey] = (end, login, eid)
        if action == 'read' and p[8:] == ['1', '0']:
            self.alert('D5', e, [eid], user + '|' + host)
            if skey in self.sessions and self.sessions[skey][2]:
                _, login, privilege = self.sessions[skey]
                self.alert('C2', e, [login, privilege, eid], skey)
        self.max_state = max(self.max_state, len(self.seen) + len(self.failures) + len(self.short) + len(self.sessions) + len(self.cooldowns))

    def run(self, path):
        self.timers = []
        pending = []
        maximum = -1
        watermark = -1
        with open(path, encoding='ascii', errors='replace') as source:
            if source.readline().rstrip('\r\n') != HEADER:
                raise ValueError('invalid header')
            for line in source:
                self.stats['rows'] += 1
                try:
                    e = parse(line)
                except ValueError:
                    self.stats['malformed'] += 1
                    continue
                if e[0] <= watermark:
                    self.stats['late'] += 1
                    continue
                maximum = max(maximum, e[0])
                heapq.heappush(pending, e)
                watermark = maximum - 5
                while pending and pending[0][0] <= watermark:
                    self.process(heapq.heappop(pending))
            while pending:
                self.process(heapq.heappop(pending))
        return dict(schema=1, stats=self.stats, max_state=self.max_state, alerts=self.alerts)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: analyzer.py INPUT.tsv OUTPUT.json')
    result = Engine().run(sys.argv[1])
    with open(sys.argv[2], 'w', encoding='utf-8') as target:
        json.dump(result, target, separators=(',', ':'))
    print(json.dumps({'peak_rss_bytes': peak_memory()}), file=sys.stderr)
