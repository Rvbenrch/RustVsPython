import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'python'))
from analyzer import Engine, HEADER
RUST = ROOT / 'rust/target/release' / ('security-analyzer.exe' if sys.platform == 'win32' else 'security-analyzer')


def event(i, t, action='fail', ip='192.0.2.1', user='alice', session='s1', host='h1', critical=0, approved=0):
    source = {'fail':'auth','login':'auth','privilege':'endpoint','read':'web'}[action]
    return '\t'.join(map(str, (i,t,source,action,ip,user,host,session,critical,approved)))


class EnginesTest(unittest.TestCase):
    def run_both(self, rows):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'events.tsv'
            path.write_text(HEADER+'\n'+'\n'.join(rows)+'\n', encoding='ascii')
            py = Engine().run(path)
            subprocess.run([str(RUST),str(path),str(Path(d)/'out.json')], check=True, capture_output=True)
            rust = json.loads((Path(d)/'out.json').read_text())
            self.assertEqual(py, rust)
            self.assertEqual(py['stats']['rows'], sum(py['stats'][k] for k in ('malformed','duplicate','late','processed')))
            return py

    def test_chain(self):
        rows = [event(i,i) for i in range(1,21)] + [event(21,21,'login'),event(22,22,'privilege'),event(23,23,'read',critical=1)]
        result = self.run_both(rows)
        self.assertEqual([a['rule'] for a in result['alerts']], ['D1','D4','C1','D5','C2'])
        self.assertEqual(result['alerts'][-1]['evidence'], [21,22,23])

    def test_window_boundaries(self):
        for final, expected in ((60,True),(61,False)):
            rows=[event(i,0) for i in range(1,20)]+[event(20,final)]
            result=self.run_both(rows)
            self.assertEqual(any(a['rule']=='D1' for a in result['alerts']),expected)

    def test_distinct_entities(self):
        spray=[event(i,i,user='u'+str(i)) for i in range(1,11)]
        dist=[event(i+10,i+20,ip='198.51.100.'+str(i),user='target') for i in range(1,11)]
        self.assertEqual([a['rule'] for a in self.run_both(spray+dist)['alerts']],['D2','D3'])

    def test_session_host_and_approval(self):
        base=[event(i,i) for i in range(1,11)]+[event(11,11,'login')]
        for kwargs in ({'session':'other'},{'host':'other'},{'approved':1}):
            result=self.run_both(base+[event(12,12,'privilege',**kwargs),event(13,13,'read',critical=1,approved=1)])
            self.assertEqual([a['rule'] for a in result['alerts']],['D4'])

    def test_expiration(self):
        rows=[event(i,i) for i in range(1,11)]+[event(11,311,'login'),event(12,312,'privilege')]
        self.assertEqual(self.run_both(rows)['alerts'],[])
        rows=[event(i,i) for i in range(1,11)]+[event(11,11,'login'),event(12,612,'privilege')]
        self.assertEqual([a['rule'] for a in self.run_both(rows)['alerts']],['D4'])

    def test_duplicate_late_malformed_reordering(self):
        rows=[event(1,10),event(2,8),event(1,10),'broken',event(3,30),event(4,20)]
        result=self.run_both(rows)
        self.assertEqual(result['stats'],dict(rows=6,malformed=1,duplicate=1,late=1,processed=3))

    def test_cooldown_and_id_ttl(self):
        rows=[event(i,10) for i in range(1,21)]+[event(i,611) for i in range(1,21)]
        self.assertEqual([a['rule'] for a in self.run_both(rows)['alerts']],['D1','D1'])

    def test_randomized_equivalence(self):
        rng=random.Random(778)
        rows=[]
        for i in range(1,5001):
            rows.append(event(i,i//20,action=rng.choice(['fail']*8+['login','privilege','read']),ip='192.0.2.'+str(rng.randrange(12)),user='u'+str(rng.randrange(12)),session='s'+str(rng.randrange(3)),critical=rng.randrange(2),approved=rng.randrange(2)))
        self.run_both(rows)

    def test_invalid_input_and_delimiter_collision(self):
        rows=[event(1,1).replace('192.0.2.1','bad"value'),event(2,2).replace('auth','unknown'),event(3,3).replace('\t0\t0','\t2\t0')]
        self.assertEqual(self.run_both(rows)['stats']['malformed'],3)

    def test_non_ascii_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'invalid.tsv';out=Path(d)/'out.json'
            path.write_bytes(HEADER.encode()+b'\n'+event(1,1).encode().replace(b'alice',b'\xff')+b'\n'+event(2,2).encode()+b'\n')
            py=Engine().run(path)
            subprocess.run([str(RUST),str(path),str(out)],check=True,capture_output=True)
            self.assertEqual(py,json.loads(out.read_text()))
            self.assertEqual(py['stats']['malformed'],1)

    def test_distinct_counts_and_reorder_ties(self):
        rows=[event(i,1,user='same') for i in range(1,20)]
        self.assertEqual(self.run_both(rows)['alerts'],[])
        rows=[event(i,1) for i in reversed(range(1,21))]
        result=self.run_both(rows)
        self.assertEqual(result['alerts'][0]['evidence'],list(range(1,21)))

    def test_session_window_inclusive(self):
        base=[event(i,i) for i in range(1,11)]+[event(11,11,'login')]
        for ts,expected in ((611,True),(612,False)):
            result=self.run_both(base+[event(12,ts,'privilege')])
            self.assertEqual(any(a['rule']=='C1' for a in result['alerts']),expected)

    def test_temporal_state_expires(self):
        rows=[event(i,1) for i in range(1,1001)]+[event(1001,10000,'login')]
        self.run_both(rows)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'events.tsv';path.write_text(HEADER+'\n'+'\n'.join(rows)+'\n')
            engine=Engine();engine.run(path)
            self.assertEqual(len(engine.seen),1)
            self.assertEqual(len(engine.failures),0)
            self.assertEqual(len(engine.short),0)
            self.assertEqual(len(engine.ipusers),0)
            self.assertEqual(len(engine.userips),0)

    def test_peak_memory_excludes_launcher(self):
        # Make the launcher's RSS much larger than either empty analyzer.
        # Linux wait4.ru_maxrss can retain that pre-exec floor.
        balloon=bytearray(80*1024*1024)
        for offset in range(0,len(balloon),4096):
            balloon[offset]=1
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'empty.tsv';path.write_text(HEADER+'\\n',encoding='ascii')
            for command in ([sys.executable,str(ROOT/'python/analyzer.py')],[str(RUST)]):
                p=subprocess.run(command+[str(path),str(Path(d)/'out.json')],check=True,capture_output=True)
                peak=json.loads(p.stderr)['peak_rss_bytes']
                self.assertGreater(peak,0)
                self.assertLess(peak,64*1024*1024,'memory measurement inherited launcher RSS')
        del balloon


if __name__ == '__main__':
    unittest.main()
