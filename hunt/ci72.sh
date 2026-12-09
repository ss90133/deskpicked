#!/usr/bin/env bash
# 第 72 轮：GitHub Actions 免费肉鸡扫描器。CI 上没有节点 ⇒ 只吐候选 HIT 行，回本机用 hit69.py 验真。
# 口径与本机完全一致：priv = SHA256(口令) 的大端整数；命中判据 = hash160(公钥) ∈ 靶表。
# 由 workflow_dispatch 传：FAM（家族）/ NSH（总片数）/ TABLE（靶表文件名，走 Release 资产下载）/ J（本 job 序号）
set -uo pipefail
cd "$(dirname "$0")"
J=${J:?需要 J=job 序号}; NSH=${NSH:?需要 NSH}; FAM=${FAM:-w3_1000_us}; TABLE=${TABLE:-d72u.ht}
# RELBASE 可指向别的号上的 public repo（第二个号的 CI 直接复用第一个号的靶表，不必再传 320MB）
REL=${RELBASE:-https://github.com/ss90133/deskpicked/releases/download/hunt72}
mkdir -p out; t0=$(date +%s)
[ -s "$TABLE" ] || curl -sSL --retry 5 --retry-all-errors -o "$TABLE" "$REL/$TABLE"
echo "表 $TABLE $(stat -c %s "$TABLE")B 准备用时 $(( $(date +%s)-t0 ))s  CPU=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2-)"
nproc; ldd p68ci | grep -i "crypto\|not found" || true
chmod +x p68ci; ./p68ci test | tail -1
case "$FAM" in
  w3_1000_us)   set -- w3 w/top1000.txt w/top1000.txt w/top1000.txt '_' ;;
  w3_1000_sp)   set -- w3 w/top1000.txt w/top1000.txt w/top1000.txt ' ' ;;
  w3_1000_dash) set -- w3 w/top1000.txt w/top1000.txt w/top1000.txt '-' ;;
  w3_2000_us)   set -- w3 w/top2000.txt w/top2000.txt w/top2000.txt '_' ;;
  w3_2000_sp)   set -- w3 w/top2000.txt w/top2000.txt w/top2000.txt ' ' ;;
  *) echo "未知家族: $FAM"; exit 2 ;;
esac
MODE=$1; W1=$2; W2=$3; W3f=$4; SEP=$5
for c in 0 1; do   # ubuntu-latest 是 2 核 ⇒ 一个 job 开 2 片
  S=$(( J*2 + c ))
  nice -n 0 ./p68ci $MODE "$TABLE" "$W1" "$W2" "$W3f" "$SEP" $S $NSH 16 2000000 > out/run_${S}.log 2>&1 &
done
wait
grep -h '^HIT' out/run_*.log > out/hits_${J}.txt 2>/dev/null || true
for f in out/run_*.log; do
  s=$(basename "$f" .log); s=${s#run_}
  keys=$(awk '/本片刻=/{gsub(/.*本片刻=/,"");gsub(/ .*/,"");print;exit}' "$f")
  secs=$(awk '/SUMMARY/{gsub(/.*秒=/,"");gsub(/ .*/,"");print;exit}' "$f")
  rate=$(awk '/SUMMARY/{gsub(/.*速率=/,"");print;exit}' "$f")
  nh=$(grep -c '^HIT' "$f" 2>/dev/null; true); nh=${nh:-0}
  printf "ci72\t%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\n" "$FAM" "$TABLE" "$s" "$NSH" "${keys:-0}" "${secs:-0}" "${rate:-0}" "$nh"
done >> out/cover_ci.tsv
tail -2 out/cover_ci.tsv
