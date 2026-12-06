"""Windows/Linux benchmark: external wall/CPU time, child-specific OS peak RSS."""
import argparse
import ctypes
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from generate import generate


def cpu_seconds(process):
    class FileTime(ctypes.Structure):
        _fields_=[('low',ctypes.c_ulong),('high',ctypes.c_ulong)]
        def seconds(self): return ((self.high<<32)|self.low)/10_000_000
    times=[FileTime() for _ in range(4)]
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.GetProcessTimes.argtypes=[ctypes.c_void_p]+[ctypes.POINTER(FileTime)]*4
    if not api.GetProcessTimes(int(process._handle),*(ctypes.byref(t) for t in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    return times[2].seconds()+times[3].seconds()


def run(command,output):
    start=time.perf_counter()
    p=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if os.name == 'nt':
        _,err=p.communicate()
        cpu=cpu_seconds(p)
        peak=json.loads(err)['peak_rss_bytes'] if p.returncode==0 else 0
    else:
        _,status,usage=os.wait4(p.pid,0)
        p.returncode=os.waitstatus_to_exitcode(status)
        _,err=p.communicate()
        cpu=usage.ru_utime+usage.ru_stime
        # wait4 ru_maxrss can include the pre-exec high-water mark inherited from
        # the Python launcher. Read the child's own post-exec VmHWM instead.
        peak=json.loads(err)['peak_rss_bytes'] if p.returncode==0 else 0
    wall=time.perf_counter()-start
    if p.returncode: raise RuntimeError(err.decode(errors='replace'))
    result=json.loads(output.read_text())
    canonical=json.dumps(result,sort_keys=True,separators=(',',':')).encode()
    return dict(wall_s=wall,cpu_s=cpu,peak_rss_bytes=peak,output_sha256=hashlib.sha256(canonical).hexdigest()),result


def quality(result,truth):
    actual={(a['rule'],a['event_id']) for a in result['alerts']}
    malicious={(a['rule'],a['event_id']) for a in truth['labels'] if a['malicious']}
    benign={(a['rule'],a['event_id']) for a in truth['labels'] if not a['malicious']}
    tp=len(actual&malicious); fp=len(actual-malicious); fn=len(malicious-actual)
    return dict(tp=tp,fp=fp,fn=fn,precision=tp/(tp+fp) if tp+fp else 0,recall=tp/(tp+fn) if tp+fn else 0,expected_benign_alerts=len(actual&benign),unexpected_alerts=len(actual-malicious-benign),scope='synthetic rule-event labels; includes intentional slow-guessing blind spot')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--sizes',nargs='+',type=int,default=[100000,1000000,3000000])
    parser.add_argument('--repeats',type=int,default=5)
    args=parser.parse_args()
    if os.name!='nt' and sys.platform!='linux':parser.error('supported platforms: Windows and Linux')
    if args.repeats<3 or any(n<10000 or n%10000 for n in args.sizes):parser.error('at least 3 repeats and sizes divisible by 10000 required')
    generated=ROOT/'data/generated';generated.mkdir(parents=True,exist_ok=True)
    runs=ROOT/'results/runs';runs.mkdir(parents=True,exist_ok=True)
    binary='security-analyzer.exe' if os.name=='nt' else 'security-analyzer'
    commands={'python':[sys.executable,str(ROOT/'python/analyzer.py')], 'rust':[str(ROOT/'rust/target/release'/binary)]}
    rustc=shutil.which('rustc') or str(Path.home()/'.cargo/bin/rustc.exe')
    rust_version=subprocess.check_output([rustc]+(['+stable-gnu'] if os.name=='nt' else [])+['--version'],text=True).strip()
    cpu_name=platform.processor()
    if sys.platform=='linux':
        cpu_name=next((line.split(':',1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')),cpu_name)
    report={'schema':2,'created_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'environment':{'platform':platform.platform(),'cpu':cpu_name,'logical_cpus':os.cpu_count(),'runner':'GitHub Actions VM' if os.getenv('GITHUB_ACTIONS') else 'local','python':sys.version,'rust':rust_version,'rustflags':os.getenv('RUSTFLAGS',''),'commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'source_hashes':{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'python/analyzer.py',ROOT/'rust/src/main.rs',ROOT/'tools/generate.py',ROOT/'tools/benchmark.py')}},'methodology':{'repeats':args.repeats,'warmups_per_language_per_size':1,'order':'alternating Python/Rust then Rust/Python','scope':'process start through output file close and process exit; dataset generation and compilation excluded','memory':'child-specific OS peak after serialization: Linux /proc/self/status VmHWM, Windows PeakWorkingSetSize; excludes inherited launcher ru_maxrss','cpu':'Windows GetProcessTimes or Unix wait4 user + kernel','cache':'warm filesystem cache; not a cold disk benchmark','threads':1},'datasets':[],'runs':[],'summary':[]}
    for size in args.sizes:
        path=generated/f'events-{size}.tsv';print(f'Generating {size:,} events',flush=True)
        truth=generate(path,size)
        dataset={'events':size,'sha256':truth['sha256'],'bytes':path.stat().st_size}
        report['datasets'].append(dataset)
        reference=None
        for rep in range(-1,args.repeats):
            order=['python','rust'] if rep%2==0 else ['rust','python']
            for language in order:
                output=runs/f'{size}-{language}-{rep}.json'
                measurement,result=run(commands[language]+[str(path),str(output)],output)
                if reference is None: reference=measurement['output_sha256']
                if reference!=measurement['output_sha256']:raise AssertionError('engine output mismatch')
                if result['stats']!={'rows':size,'malformed':0,'duplicate':0,'late':0,'processed':size}:raise AssertionError('unexpected event accounting')
                q=quality(result,truth)
                if q['unexpected_alerts'] or q['tp']!=7*(size//10000) or q['fp']!=size//10000 or q['fn']!=size//10000:raise AssertionError(f'quality mismatch: {q}')
                if rep>=0:
                    measurement.update(language=language,events=size,repeat=rep,events_per_s=size/measurement['wall_s'])
                    report['runs'].append(measurement)
                print(f'{size:,} {language} {rep}: {measurement["wall_s"]:.3f}s, {measurement["peak_rss_bytes"]/1048576:.1f} MiB',flush=True)
        dataset['quality']=quality(result,truth)
        for language in commands:
            subset=[r for r in report['runs'] if r['events']==size and r['language']==language]
            summary={'events':size,'language':language}
            for key in ('wall_s','cpu_s','peak_rss_bytes','events_per_s'):
                values=[r[key] for r in subset]
                summary[key]={'median':statistics.median(values),'min':min(values),'max':max(values)}
            report['summary'].append(summary)
        # Checkpoint after each size. Readers never mistake partial output for complete.
        report['complete']=False
        (ROOT/'results/benchmark.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    report['complete']=True
    (ROOT/'results/benchmark.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    (ROOT/'results/demo.json').write_text(json.dumps({'events':truth['sample_events'],'analysis':result['alerts'][:18],'quality':dataset['quality']},indent=2),encoding='utf-8')
    print('All outputs equivalent; benchmark complete.',flush=True)


if __name__=='__main__':main()
