#!/usr/bin/env python3
"""R60/R61：BTC 单词口令全量余额扫描（blockchain.info 批量接口，runner 版）
   输入（stdin 或 --in）：word<TAB>P2PKH压缩<TAB>P2PKH非压缩<TAB>P2WPKH(bech32)   ← dump57 b58b
   接口：GET https://blockchain.info/balance?active=A|B|…（竖线分隔，≤100 个）
        → {"<addr>":{"final_balance":sat,"n_tx":N,"total_received":sat}}
   已知坑：一个坏地址会让整批 400 ⇒ 400 时二分定位并丢弃；429 按 Retry-After 退避
   命中口径：final_balance>0 ⇒ HIT；n_tx>0 且余额 0 ⇒ used（只计数）
   任何 HIT 都必须回本机单条复核（bug #139/#140 的教训）。
"""
import argparse, json, os, random, sys, threading, time, urllib.error, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument('--inp', default='-')
ap.add_argument('--threads', type=int, default=6)
ap.add_argument('--batch', type=int, default=100)
ap.add_argument('--kinds', default='cub', help='c=P2PKH压缩 u=P2PKH非压缩 b=P2WPKH 的任意子集')
ap.add_argument('--hits', default='-')
ap.add_argument('--used', default='', help='非空则把「用过但余额 0」的地址也写盘（这是口令用名地图，R62 起必须有）')
ap.add_argument('--state', default='')
ap.add_argument('--maxbatches', type=int, default=0)
A = ap.parse_args()

def log(*x): print(time.strftime('%m-%d %H:%M:%S'), *x, flush=True)

KI = {'c': 1, 'u': 2, 'b': 3}
cols = [0] + [KI[k] for k in A.kinds if k in KI]

def rows(path):
    f = sys.stdin if path == '-' else open(path, encoding='utf8')
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        if len(p) < 4: continue
        out = []
        for c in cols:
            if c < len(p) and p[c]: out.append((p[0], c, p[c]))
        if out: yield out
    if f is not sys.stdin: f.close()

def pairs_stream(path, bs):
    """把 (word,3 地址) 摊平成 (word,kind,addr)，再按 bs 切批；批号确定性 ⇒ 可续跑"""
    buf = []; bi = 0
    for r in rows(path):
        buf.extend(r)
        while len(buf) >= bs:
            yield bi, buf[:bs]; bi += 1; buf = buf[bs:]
    if buf: yield bi, buf

def get(url, tries=14):
    last = None
    for k in range(tries):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'hunt60/1.0', 'Accept': 'application/json'})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
            if e.code == 400: raise
            ra = e.headers.get('Retry-After') if e.headers else None
            try: wait = float(ra)
            except Exception: wait = min(60, 2.0 * (k + 1))
            time.sleep(wait * (0.8 + 0.4 * random.random()))
        except Exception as e:
            last = type(e).__name__
            time.sleep(min(45, 1.2 * (k + 1)))
    raise RuntimeError('retry-exhausted ' + str(last))

def ask(batch):
    """返回 dict；400 时二分剔坏地址（坏地址通常是 word 里含非法字符导致 base58 畸形）"""
    url = 'https://blockchain.info/balance?active=' + '|'.join(a for _, _, a in batch)
    try:
        return get(url), []
    except urllib.error.HTTPError as e:
        if e.code != 400 or len(batch) == 1:
            return None, batch
        mid = len(batch) // 2
        d1, b1 = ask(batch[:mid]); d2, b2 = ask(batch[mid:])
        d = {}; d.update(d1 or {}); d.update(d2 or {})
        return d, b1 + b2

start = 0
if A.state and os.path.exists(A.state):
    try: start = int(open(A.state).read().strip() or '0')
    except Exception: pass

fhit = sys.stdout if A.hits == '-' else open(A.hits, 'w', encoding='utf8')
fused = open(A.used, 'w', encoding='utf8') if A.used else None
lock = threading.Lock()
cnt = {'req': 0, 'done': 0, 'fail': 0, 'bad': 0, 'used': 0, 'hit': 0, 'sat': 0}
t0 = time.time(); hits = []

def work(item):
    bi, batch = item
    d, bad = ask(batch)
    with lock:
        cnt['bad'] += len(bad)
        if d is None:
            cnt['fail'] += 1
        else:
            cnt['req'] += 1
            for w, k, a in batch:
                v = d.get(a)
                if not isinstance(v, dict): continue
                bal = int(v.get('final_balance', 0) or 0); ntx = int(v.get('n_tx', 0) or 0)
                rec = int(v.get('total_received', 0) or 0)
                if bal > 0:
                    cnt['hit'] += 1; cnt['sat'] += bal; hits.append((w, k, a, bal, ntx, rec))
                    line = f"HIT\t{w}\t{k}\t{a}\tsat={bal}\tn_tx={ntx}\treceived={rec}"
                    fhit.write(line + "\n"); fhit.flush(); log('  *HIT ' + line)
                elif ntx > 0:
                    cnt['used'] += 1
                    if fused is not None:
                        fused.write(f"used\t{w}\t{k}\t{a}\tn_tx={ntx}\treceived={rec}\n")
        cnt['done'] += 1
        if cnt['done'] % 200 == 0:
            if fused is not None: fused.flush()
            el = time.time() - t0
            log(f"  进度 {cnt['done']} 批 · {cnt['req']/el:.2f} req/s · 用过 {cnt['used']} · 有钱 {cnt['hit']} · 坏批 {cnt['fail']} · 坏地址 {cnt['bad']} · {(cnt['done']-start)*A.batch*len(cols)/el:.0f} addr/s")
        if A.state:
            open(A.state, 'w').write(str(bi + 1))

items = list(pairs_stream(A.inp, A.batch))
log(f"待查批次 {len(items)}（从 {start} 起）· 每批 {A.batch} · 线程 {A.threads} · kinds={A.kinds}")
items = items[start:]
if A.maxbatches: items = items[:A.maxbatches]
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(max_workers=A.threads) as ex:
    list(ex.map(work, items))
el = time.time() - t0
log(f"SUMMARY 批 {cnt['done']} 请求 {cnt['req']} 坏批 {cnt['fail']} 坏地址 {cnt['bad']} "
    f"用过 {cnt['used']} 有钱 {cnt['hit']} 合计 {cnt['sat']/1e8:.8f} BTC · {el:.0f}s · {cnt['done']*A.batch*max(1,len(cols))/max(1,el):.0f} addr/s")
for h in hits: log(f"HITLIST {h[0]!r} kind={h[1]} {h[2]} {h[3]/1e8:.8f} BTC n_tx={h[4]}")
if fused is not None:
    fused.flush(); fused.close()
    log(f"USED 写了 {cnt['used']} 条 -> {A.used}")
if cnt['fail']: log(f"WARN 仍有 {cnt['fail']} 个坏批未查（记在日志里，需复跑）")
