use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};

const HEADER: &str = "id\tts\tsource\taction\tip\tuser\thost\tsession\tcritical\tapproved";
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct Event { t: u64, id: u64, p: Vec<String> }
fn parse(line: &str) -> Option<Event> {
    let p: Vec<String> = line.trim_end_matches(['\r', '\n']).split('\t').map(String::from).collect();
    if p.len() != 10 || p.iter().any(|v| v.is_empty() || !v.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))) { return None; }
    if p[0].len()>15 || p[1].len()>15 || !p[0].bytes().all(|c|c.is_ascii_digit()) || !p[1].bytes().all(|c|c.is_ascii_digit()) { return None; }
    if !matches!((p[2].as_str(),p[3].as_str()),("auth","fail"|"login")|("endpoint","privilege")|("web","read")) || !["0","1"].contains(&p[8].as_str()) || !["0","1"].contains(&p[9].as_str()) { return None; }
    let id=p[0].parse().ok()?; if id==0 {return None;}
    Some(Event {t:p[1].parse().ok()?, id, p})
}
type Failure = (u64,u64,String,String);
type Pair = (String,String);
struct Alert {rule:String, t:u64, id:u64, user:String, ip:String, host:String, session:String, evidence:Vec<u64>}
#[derive(Default)]
struct Engine {
    failures:VecDeque<Failure>, short:VecDeque<Failure>, pair:HashMap<Pair,u64>, pair60:HashMap<Pair,u64>,
    ipusers:HashMap<String,HashMap<String,u64>>, userips:HashMap<String,HashMap<String,u64>>,
    sessions:HashMap<String,(u64,u64,u64)>, cooldowns:HashMap<String,u64>, seen:HashMap<u64,u64>,
    timers:BinaryHeap<Reverse<(u64,u8,String)>>, alerts:Vec<Alert>,
    rows:u64, malformed:u64, duplicate:u64, late:u64, processed:u64, max_state:usize,
}
fn decrement<K:std::hash::Hash+Eq>(map:&mut HashMap<K,u64>, key:&K) {
    let v=map.get_mut(key).unwrap(); *v-=1; if *v==0 {map.remove(key);}
}
fn nested_dec(map:&mut HashMap<String,HashMap<String,u64>>,a:&String,b:&String) {
    let sub=map.get_mut(a).unwrap(); decrement(sub,b); if sub.is_empty() {map.remove(a);}
}
impl Engine {
    fn expire(&mut self,t:u64) {
        while self.short.front().is_some_and(|f| f.0+60<t) {
            let f=self.short.pop_front().unwrap(); decrement(&mut self.pair60,&(f.2,f.3));
        }
        while self.failures.front().is_some_and(|f|f.0+300<t) {
            let f=self.failures.pop_front().unwrap(); decrement(&mut self.pair,&(f.2.clone(),f.3.clone()));
            nested_dec(&mut self.ipusers,&f.2,&f.3); nested_dec(&mut self.userips,&f.3,&f.2);
        }
        while self.timers.peek().is_some_and(|x|x.0.0<t) {
            let Reverse((end,kind,key))=self.timers.pop().unwrap();
            match kind {
                0=>{let id=key.parse().unwrap(); if self.seen.get(&id)==Some(&end) {self.seen.remove(&id);}},
                1=>{if self.cooldowns.get(&key)==Some(&end) {self.cooldowns.remove(&key);}},
                _=>{if self.sessions.get(&key).is_some_and(|x|x.0==end) {self.sessions.remove(&key);}}
            }
        }
    }
    fn alert(&mut self,rule:&str,e:&Event,evidence:Vec<u64>,entity:String) {
        let key=format!("{rule}:{entity}"); if self.cooldowns.contains_key(&key) {return;}
        self.cooldowns.insert(key.clone(),e.t+600); self.timers.push(Reverse((e.t+600,1,key)));
        self.alerts.push(Alert {rule:rule.into(),t:e.t,id:e.id,user:e.p[5].clone(),ip:e.p[4].clone(),host:e.p[6].clone(),session:e.p[7].clone(),evidence});
    }
    fn evidence(&self,ip:Option<&str>,user:Option<&str>,short:bool,n:usize)->Vec<u64> {
        let q=if short {&self.short} else {&self.failures};
        let mut ids:Vec<u64>=q.iter().rev().filter(|f|ip.is_none_or(|v|v==f.2)&&user.is_none_or(|v|v==f.3)).take(n).map(|f|f.1).collect(); ids.reverse(); ids
    }
    fn process(&mut self,e:Event) {
        self.expire(e.t); if self.seen.contains_key(&e.id) {self.duplicate+=1;return;}
        self.seen.insert(e.id,e.t+600); self.timers.push(Reverse((e.t+600,0,e.id.to_string()))); self.processed+=1;
        let p=&e.p; let (ip,user,host,session)=(&p[4],&p[5],&p[6],&p[7]); let pair=(ip.clone(),user.clone()); let skey=format!("{user}|{host}|{session}");
        match p[3].as_str() {
            "fail"=>{
                let f=(e.t,e.id,ip.clone(),user.clone()); self.short.push_back(f.clone()); self.failures.push_back(f);
                *self.pair.entry(pair.clone()).or_default()+=1; *self.pair60.entry(pair.clone()).or_default()+=1;
                *self.ipusers.entry(ip.clone()).or_default().entry(user.clone()).or_default()+=1;
                *self.userips.entry(user.clone()).or_default().entry(ip.clone()).or_default()+=1;
                if self.pair60[&pair]>=20 {self.alert("D1",&e,self.evidence(Some(ip),Some(user),true,20),format!("{ip}|{user}"));}
                if self.ipusers[ip].len()>=10 {self.alert("D2",&e,self.evidence(Some(ip),None,false,20),ip.clone());}
                if self.userips[user].len()>=10 {self.alert("D3",&e,self.evidence(None,Some(user),false,20),user.clone());}
            },
            "login" if self.pair.get(&pair).copied().unwrap_or(0)>=10=>{
                let mut ids=self.evidence(Some(ip),Some(user),false,10); ids.push(e.id);
                self.alert("D4",&e,ids,format!("{ip}|{user}")); self.sessions.insert(skey.clone(),(e.t+600,e.id,0)); self.timers.push(Reverse((e.t+600,2,skey.clone())));
            },
            "privilege" if p[9]=="0"=>{
                if let Some((end,login,_))=self.sessions.get(&skey).copied() {self.alert("C1",&e,vec![login,e.id],skey.clone());self.sessions.insert(skey.clone(),(end,login,e.id));}
            }, _=>{}
        }
        if p[3]=="read" && p[8]=="1" && p[9]=="0" {
            self.alert("D5",&e,vec![e.id],format!("{user}|{host}"));
            if let Some((_,login,privilege))=self.sessions.get(&skey).copied() {if privilege!=0 {self.alert("C2",&e,vec![login,privilege,e.id],skey);}}
        }
        self.max_state=self.max_state.max(self.seen.len()+self.failures.len()+self.short.len()+self.sessions.len()+self.cooldowns.len());
    }
    fn run(&mut self,path:&str)->io::Result<()> {
        let mut reader=BufReader::new(File::open(path)?);let mut buffer=Vec::new();
        reader.read_until(b'\n',&mut buffer)?;
        if String::from_utf8_lossy(&buffer).trim_end_matches(['\r','\n'])!=HEADER {return Err(io::Error::other("invalid header"));}
        let mut pending:BinaryHeap<Reverse<Event>>=BinaryHeap::new(); let mut maximum:i64=-1; let mut watermark:i64=-1;
        loop {buffer.clear();if reader.read_until(b'\n',&mut buffer)?==0 {break;}
            self.rows+=1; let line=String::from_utf8_lossy(&buffer); let Some(e)=parse(&line) else {self.malformed+=1;continue;};
            if e.t as i64<=watermark {self.late+=1;continue;}
            maximum=maximum.max(e.t as i64);pending.push(Reverse(e));watermark=maximum-5;
            while pending.peek().is_some_and(|e|e.0.t as i64<=watermark) {self.process(pending.pop().unwrap().0);}
        }
        while let Some(Reverse(e))=pending.pop() {self.process(e);} Ok(())
    }
    fn save(&self,path:&str)->io::Result<()> {
        let mut w=BufWriter::new(File::create(path)?);
        write!(w,"{{\"schema\":1,\"stats\":{{\"rows\":{},\"malformed\":{},\"duplicate\":{},\"late\":{},\"processed\":{}}},\"max_state\":{},\"alerts\":[",self.rows,self.malformed,self.duplicate,self.late,self.processed,self.max_state)?;
        for (i,a) in self.alerts.iter().enumerate() {
            if i>0 {write!(w,",")?;}
            // Input strings are restricted to ASCII alphanumerics and ._:- by parse().
            write!(w,"{{\"rule\":\"{}\",\"ts\":{},\"event_id\":{},\"user\":\"{}\",\"ip\":\"{}\",\"host\":\"{}\",\"session\":\"{}\",\"evidence\":{:?}}}",a.rule,a.t,a.id,a.user,a.ip,a.host,a.session,a.evidence)?;
        }
        write!(w,"]}}")?;w.flush()
    }
}
#[cfg(windows)]
fn peak_memory()->usize {
    #[repr(C)] struct Counters {cb:u32,faults:u32,peak:usize,working:usize,pp:usize,p:usize,pn:usize,n:usize,page:usize,peakpage:usize}
    #[link(name="psapi")] extern "system" {fn GetProcessMemoryInfo(process:isize,counters:*mut Counters,size:u32)->i32;}
    let mut c:Counters=unsafe{std::mem::zeroed()};c.cb=std::mem::size_of::<Counters>() as u32;
    if unsafe{GetProcessMemoryInfo(-1,&mut c,std::mem::size_of::<Counters>() as u32)}==0 {panic!("memory measurement failed");} c.peak
}
#[cfg(target_os="linux")]
fn peak_memory()->usize {
    let status=std::fs::read_to_string("/proc/self/status").expect("read process status");
    status.lines().find(|line|line.starts_with("VmHWM:"))
        .and_then(|line|line.split_whitespace().nth(1))
        .and_then(|kb|kb.parse::<usize>().ok()).expect("read VmHWM")*1024
}
#[cfg(not(any(windows,target_os="linux")))]
fn peak_memory()->usize {0} // Benchmark runner supports Windows and Linux only.
fn main()->io::Result<()> {
    let args:Vec<String>=std::env::args().collect();if args.len()!=3 {return Err(io::Error::other("usage: security-analyzer INPUT.tsv OUTPUT.json"));}
    let mut engine=Engine::default();engine.run(&args[1])?;engine.save(&args[2])?;
    eprintln!("{{\"peak_rss_bytes\":{}}}",peak_memory());Ok(())
}

