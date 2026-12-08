#!/usr/bin/env python3
"""R57：口令→EVM 地址→eth_getBalance 批量反查（stdin: "word\\t0xaddr"）
   用法: rpcscan57.py [RPC] [BATCH] [THREADS]   ← 本机与 GitHub runner 同一份
   输出: stdout = 命中 "word\\taddr\\twei"；stderr = 进度 + 最后一行 SUMMARY {json}"""
import sys, json, time, threading, queue, http.client, urllib.parse, random
RPC = sys.argv[1] if len(sys.argv)>1 else "https://ethereum-rpc.publicnode.com"
BATCH = int(sys.argv[2]) if len(sys.argv)>2 else 1000
NTH = int(sys.argv[3]) if len(sys.argv)>3 else 2
u = urllib.parse.urlparse(RPC); HOST = u.netloc; PATH = u.path or "/"
q = queue.Queue(maxsize=NTH*3)
lock = threading.Lock()
stat = dict(n=0, err=0, retry=0, gaveup=0, hits=0, batch=0, t0=time.time())
HITS=[]

def reader():
    b=[]
    for line in sys.stdin:
        t=line.rstrip("\n").split("\t")
        if len(t)<2 or not t[1].startswith("0x"): continue
        b.append((t[0], t[1]))
        if len(b)>=BATCH:
            while True:
                try: q.put(b, timeout=5); b=[]; break
                except queue.Full: continue
    if b: q.put(b)
    for _ in range(NTH): q.put(None)

def post(c, body):
    c.request("POST", PATH, body=body,
              headers={"Content-Type":"application/json","User-Agent":"hunt57/1.0","Accept":"application/json"})
    r=c.getresponse(); raw=r.read().decode(); return r.status, raw

def sender():
    c=http.client.HTTPSConnection(HOST, timeout=120)
    cool=0.0
    for k in range(NTH): time.sleep(0.25*random.random())
    while True:
        try: item=q.get(timeout=60)
        except queue.Empty: continue
        if item is None: break
        body=json.dumps([{"jsonrpc":"2.0","id":i,"method":"eth_getBalance","params":[a,"latest"]} for i,(w,a) in enumerate(item)])
        got=None
        for attempt in range(12):   # R58：公共 RPC 会持续限流，退避要够久（宁可慢，不要 gaveup 漏数据）
            try:
                st, raw = post(c, body)
                if st in (408,429,500,502,503,504) or "Rate limit" in raw[:200] or '"error"' in raw[:120]:
                    with lock: stat['retry']+=1
                    cool=min(30.0, 2.0*(attempt+1)); time.sleep(cool); continue
                got=json.loads(raw); break
            except Exception:
                with lock: stat['err']+=1
                try: c.close()
                except Exception: pass
                c=http.client.HTTPSConnection(HOST, timeout=120); time.sleep(1.0*(attempt+1))
        if got is None:
            with lock: stat['gaveup']+=len(item)
            continue
        idx={int(x['id']):x for x in got if isinstance(x,dict) and 'id' in x}
        loc=[]
        for i,(w,a) in enumerate(item):
            x=idx.get(i)
            if not x or 'result' not in x:
                with lock: stat['err']+=1; continue
            try: v=int(x['result'],16)
            except Exception:
                with lock: stat['err']+=1; continue
            if v>0: loc.append((w,a,v))
        with lock:
            stat['n']+=len(item); stat['batch']+=1
            if loc:
                stat['hits']+=len(loc); HITS.extend(loc)
                for w,a,v in loc: print(f"{w}\t{a}\t{v}", flush=True)
        if stat['batch']%100==0:
            dt=time.time()-stat['t0']
            sys.stderr.write(f"  {stat['n']:,} 条 {dt/60:.1f}min {stat['n']/max(dt,1):.0f} addr/s hits={stat['hits']} err={stat['err']} retry={stat['retry']} gaveup={stat['gaveup']}\n"); sys.stderr.flush()

r=threading.Thread(target=reader); ws=[threading.Thread(target=sender) for _ in range(NTH)]
r.start()
for t in ws: t.start()
r.join()
for t in ws: t.join()
dt=time.time()-stat['t0']
HITS.sort(key=lambda t:-t[2])
print("SUMMARY "+json.dumps(dict(rpc=RPC,batch=BATCH,threads=NTH,checked=stat['n'],
      minutes=round(dt/60,2),addr_per_s=round(stat['n']/max(dt,1),1),hits=stat['hits'],
      err=stat['err'],retry=stat['retry'],gaveup=stat['gaveup'],
      hit_list=[{"word":w,"addr":a,"wei":str(v)} for w,a,v in HITS[:300]]),ensure_ascii=False))
