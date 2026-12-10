#!/usr/bin/env bash
# 第 73 轮：CI 肉鸡扫描器 v2。相对 ci72.sh 的三处升级：
#  (1) 新增 w4（四词组）⇒ BTC 表建好后 1e12 级别的空间终于能切片外包
#  (2) PER = 每个核槽连做几片 ⇒ 一次 dispatch 覆盖的钥匙数可按 6h/job 上限自由放大
#      覆盖条件：NSH == 2 * 20 * PER（20 job × 2 核）
#  (3) 靶表按 TABLE 名从任意 public repo 的 Release 资产拉（BTC 表将挂在 ss90133/deskpicked）
# 口径不变：priv = SHA256(口令) 大端整数；命中判据 = hash160(公钥) ∈ 靶表；CI 只吐候选，回本机验真。
set -uo pipefail
cd "$(dirname "$0")"
J=${J:?需要 J=job 序号}; NSH=${NSH:?需要 NSH}
PER=${PER:-1}; FAM=${FAM:-w3_1000_us}; TABLE=${TABLE:-d72u.ht}
REL=${RELBASE:-https://github.com/ss90133/deskpicked/releases/download/hunt72}
mkdir -p out; t0=$(date +%s)
# bug#241：repo 里 commit 了旧的 hunt/out/run_*.log ⇒ 收尾的 `for f in out/run_*.log` 会把
# 别家 job 的旧日志也写成 0 把的行，收集端"先见即保留"于是把真行挤掉（CI 少记 ~40%）。
rm -f out/run_*.log out/cover_ci.tsv out/hits_all.txt
# bug#231：TABLE 支持逗号分隔的多表（union）⇒ 一轮 EC 同时查 5 条链的链顶靶表。
#   依据：p68.c 的 load_list() 本来就按逗号切、hts[16]；瓶颈是 EC 乘法不是查表 ⇒ 多挂表几乎不加钱。
#   逐张下载缺的资产；任何一张下不到就整体退出（绝不许"少挂几张表却宣称扫过 union"）。
TABLIST=""
IFS=',' read -ra TBS <<< "$TABLE"
for tb in "${TBS[@]}"; do
  tb=${tb## }; tb=${tb%% }
  [ -n "$tb" ] || continue
  # bug#233：GitHub release 资产硬上限 2,147,483,648 B ⇒ 2.5GB 的 DOGE 表只能以 <名>.gz 传。
  #   所以下载顺序：先试原名，失败再试 .gz 并就地解压（两张都不到才判失败）。
  if [ ! -s "$tb" ]; then
    curl -fL --retry 6 --retry-all-errors -sS -o "$tb" "$REL/$tb" 2>>out/dl.err || true
    if [ ! -s "$tb" ]; then
      rm -f "$tb"
      curl -fL --retry 6 --retry-all-errors -sS -o "$tb.gz" "$REL/$tb.gz" 2>>out/dl.err || true
      [ -s "$tb.gz" ] && { gunzip -f "$tb.gz" || true; }
    fi
  fi
  [ -s "$tb" ] || { echo "★ 靶表下载失败/为空: $tb（放弃本 job，不做半套 union）"; exit 4; }
  if [ -n "$TABLIST" ]; then TABLIST="$TABLIST,$tb"; else TABLIST="$tb"; fi
done
[ -n "$TABLIST" ] || { echo "★ TABLE 解析为空: '$TABLE'"; exit 4; }
TABLE="$TABLIST"
TB_BYTES=0; for tb in ${TABLE//,/ }; do TB_BYTES=$((TB_BYTES + $(stat -c %s "$tb"))); done
echo "表 $TABLE ${TB_BYTES}B 准备 $(( $(date +%s)-t0 ))s CPU=$(grep -m1 'model name' /proc/cpuinfo|cut -d: -f2-) nproc=$(nproc) FAM=$FAM NSH=$NSH PER=$PER"
chmod +x p68ci; ./p68ci test | tail -1
case "$FAM" in
  w3_1000_us)    set -- w3 w/top1000.txt w/top1000.txt w/top1000.txt '_' ;;
  w3_1000_sp)    set -- w3 w/top1000.txt w/top1000.txt w/top1000.txt ' ' ;;
  w3_1000_dash)  set -- w3 w/top1000.txt w/top1000.txt w/top1000.txt '-' ;;
  w3_2000_us)    set -- w3 w/top2000.txt w/top2000.txt w/top2000.txt '_' ;;
  w3_2000_sp)    set -- w3 w/top2000.txt w/top2000.txt w/top2000.txt ' ' ;;
  w3_2000_dash)  set -- w3 w/top2000.txt w/top2000.txt w/top2000.txt '-' ;;
  w4_1000_us)    set -- w4 w/top1000.txt w/top1000.txt w/top1000.txt w/top1000.txt '_' ;;
  w4_1000_sp)    set -- w4 w/top1000.txt w/top1000.txt w/top1000.txt w/top1000.txt ' ' ;;
  w4_500_us)     set -- w4 w/top500.txt  w/top500.txt  w/top500.txt  w/top500.txt  '_' ;;
  w4_500_sp)     set -- w4 w/top500.txt  w/top500.txt  w/top500.txt  w/top500.txt  ' ' ;;
  w4_300_us)     set -- w4 w/top300.txt  w/top300.txt  w/top300.txt  w/top300.txt  '_' ;;
  w4_300_sp)     set -- w4 w/top300.txt  w/top300.txt  w/top300.txt  w/top300.txt  ' ' ;;
  w3_3000_us)    set -- w3 w/top3000.txt w/top3000.txt w/top3000.txt '_' ;;
  w3_3000_sp)    set -- w3 w/top3000.txt w/top3000.txt w/top3000.txt ' ' ;;
  w3_3000_dash)  set -- w3 w/top3000.txt w/top3000.txt w/top3000.txt '-' ;;
  w2_10k_sp)     set -- w2 w/top10k.txt w/top10k.txt ' ' ;;
  # 第 90 轮扩充：把"未跑过的分隔符/尺寸"变成可直接排队的名字（9 表 ⇒ 每一行都顺带顶 BTC/DASH 两条薄链）。
  # 注意：cat（无分隔符）会被下面 `for v in "$W1" "$W2" "$SEP"` 的非空校验拦掉 ⇒ 这里只加非空分隔符。
  w2_10k_us)     set -- w2 w/top10k.txt w/top10k.txt '_' ;;
  w2_10k_dash)   set -- w2 w/top10k.txt w/top10k.txt '-' ;;
  w2_10k_dot)    set -- w2 w/top10k.txt w/top10k.txt '.' ;;
  w3_1000_dot)   set -- w3 w/top1000.txt w/top1000.txt w/top1000.txt '.' ;;
  w3_2000_dot)   set -- w3 w/top2000.txt w/top2000.txt w/top2000.txt '.' ;;
  w3_3000_dot)   set -- w3 w/top3000.txt w/top3000.txt w/top3000.txt '.' ;;
  w4_500_dot)    set -- w4 w/top500.txt  w/top500.txt  w/top500.txt  w/top500.txt  '.' ;;
  w4_500_dash)   set -- w4 w/top500.txt  w/top500.txt  w/top500.txt  w/top500.txt  '-' ;;
  w4_1000_dot)   set -- w4 w/top1000.txt w/top1000.txt w/top1000.txt w/top1000.txt '.' ;;
  # 第 92 轮：穷举"短密码"全空间（引擎新模式 enum）⇒ APART 这一列对 enum 的含义变成 KRANGE=k/n
  ex_cs36_l6)    set -- enum 6 cs36 ;;
  ex_cs95_l5)    set -- enum 5 cs95 ;;
  ex_cs26_l7)    set -- enum 7 cs26 ;;
  ex_cs36_l7)    set -- enum 7 cs36 ;;
  ex_cs62_l6)    set -- enum 6 cs62 ;;
  ex_cs95_l6)    set -- enum 6 cs95 ;;
  *) echo "未知家族: $FAM"; exit 2 ;;
esac
# bug#200：位置参数必须按 mode 各自解包，错一位就会把 shard/nsh/WW 串到别处
# （实测串位后 WW=2000000 ⇒ TSZ=1<<2000000 溢出成 1、NW=0 ⇒ EC 多乘被整体跳过 ⇒ 速率假 326×10^4/s、命中恒 0）
# APART=k/n ⇒ 只取第一个词表 A 的第 k 段（0-based，共 n 段）。GitHub job 上限 6 h ⇒
# 一次 dispatch 最多 40 核 × 6 h × 52k ≈ 1.25×10^10 把；更大的族必须靠 APART 分段派。
APART=${APART:-1/1}
# 一个 job 用满 runner 的核（ubuntu-latest 实测 nproc=4；免费档限的是"20 个并发 job"不是核数）
# ⇒ 单号吞吐从 40 核升到 80 核，一次 dispatch 覆盖同样的族但只用一半时间
NC=${NC:-$(nproc)}; [ "${NC:-2}" -ge 1 ] || NC=2
echo "每 job 并行核槽 NC=$NC（NSH 必须 = NC*20*PER）"
MODE=$1
case "$MODE" in
  w2) W1=$2; W2=$3; SEP=$4; W3f=""; W4f="" ;;
  w3) W1=$2; W2=$3; W3f=$4; SEP=$5; W4f="" ;;
  w4) W1=$2; W2=$3; W3f=$4; W4f=$5; SEP=$6 ;;
  enum) LEN=$2; CS=$3; W1=""; W2=""; W3f=""; W4f=""; SEP="" ;;
esac
if [ "$MODE" = enum ]; then
  [ -n "$LEN" ] && [ -n "$CS" ] || { echo "参数解包错: MODE=enum ⇒ LEN='$LEN' CS='$CS'"; exit 2; }
else
  for v in "$W1" "$W2" "$SEP"; do [ -n "$v" ] || { echo "参数解包错: MODE=$MODE ⇒ W1='$W1' W2='$W2' SEP='$SEP'"; exit 2; }; done
fi
[ "$MODE" = w3 ] && { [ -n "$W3f" ] || { echo "w3 缺第三个词表"; exit 2; }; }
[ "$MODE" = w4 ] && { [ -n "$W4f" ] || { echo "w4 缺第四个词表"; exit 2; }; }
# —— 埋点自检（每 job 一开跑就做一次）：21 MB 小靶表里埋了 alpha_beta_gamma / alpha_beta_gamma_delta，
#    扫不到就说明参数、ABI 或指令集在 runner 上出问题，绝不许再往下跑（bug#200 就是"错得很安静"）
ST=selftest/plant2.ht; SW=selftest/words.txt; STE=selftest/plant_enum.ht
case "$MODE" in
  w2) STA="w2 $ST $SW $SW _" ;;
  w4) STA="w4 $ST $SW $SW $SW $SW _" ;;
  enum) [ -s "$STE" ] || { echo "★ 缺 $STE（enum 埋点表）"; exit 3; }; STA="enum $STE 0 1 3 cs26 16" ;;
  *)  STA="w3 $ST $SW $SW $SW _" ;;
esac
sout=$(./p68ci $STA 0 1 16 500 2>&1; echo "__rc=$?")   # GitHub 用 bash -e ⇒ 不能裸 `cmd; rc=$?`（否则一失败就先 abort，诊断全丢）
src=${sout##*__rc=}; sout=${sout%__rc=*}
sn=$(printf '%s\n' "$sout" | grep -c '^HIT' || true)
if [ "${sn:-0}" -lt 1 ]; then
  echo "★ 自检失败：$MODE 在小表里找不到埋点 rc=$src 命中=${sn:-0}"
  ls -la selftest/ 2>&1 | sed 's/^/    /'
  printf '%s\n' "$sout" | tail -6 | sed 's/^/    /'
  exit 3
fi
echo "自检 OK（$MODE 找到埋点 $sn 个）"
# APART=k/n ⇒ 只取 A 词表的一段（GitHub job 6 h 上限 ⇒ 一次 dispatch 封顶 = 40 核 × 21600 s × 52k ≈ 4.5×10^10 把）
mkdir -p /tmp/parts
mk(){ local f=$1 o=$2; if [ "$APART" = "1/1" ]; then cp "$f" "$o"; else
  local tot=$(wc -l < "$f"); local k=${APART%%/*}; local n=${APART##*/}; local per=$(( (tot+n-1)/n ))
  local a=$(( k*per+1 )); local b=$(( a+per-1 )); if [ $a -le $tot ]; then sed -n "${a},${b}p" "$f" > "$o"; else : > "$o"; fi; fi; }
if [ "$MODE" != enum ]; then W1P=/tmp/parts/A_${J}.txt; mk "$W1" "$W1P"; W1="$W1P"; fi
FAMT="${FAM}[${APART}]"
need=$(( NC * 20 * PER ))
[ "$NSH" != "$need" ] && echo "警告 NSH=$NSH != NC*20*PER=$need ⇒ 分片集合要么不覆盖、要么大量重复（覆盖账会错）"
: > out/cover_ci.tsv; : > out/hits_all.txt
for p in $(seq 0 $(( PER - 1 ))); do
  for c in $(seq 0 $(( NC - 1 ))); do
    S=$(( J * NC * PER + p * NC + c ))
    [ "$S" -lt "$NSH" ] || continue
    # bug#202：原来 else 分支把 w3 的第三个词表 $W3f 漏了 ⇒ w3 少一个参数 ⇒ 参数整体串位
    #   （和 bug#200 同一类，只是这次被 WW 护栏当场拦成 "0 把"，覆盖账没被骗）
    case "$MODE" in
      enum) ./p68ci enum "$TABLE" $S $NSH $LEN $CS 16 "${APART:-1/1}" > out/run_${S}.log 2>&1 & ;;
      w4) ./p68ci w4 "$TABLE" "$W1" "$W2" "$W3f" "$W4f" "$SEP" $S $NSH 16 4000000 > out/run_${S}.log 2>&1 & ;;
      w3) ./p68ci w3 "$TABLE" "$W1" "$W2" "$W3f" "$SEP" $S $NSH 16 2000000 > out/run_${S}.log 2>&1 & ;;
      *)  ./p68ci w2 "$TABLE" "$W1" "$W2" "$SEP" $S $NSH 16 2000000 > out/run_${S}.log 2>&1 & ;;
    esac
  done
  wait
  grep -h '^HIT' out/run_*.log >> out/hits_all.txt 2>/dev/null || true
done
grep -h '^HIT' out/run_*.log > out/hits_${J}.txt 2>/dev/null || true
for f in out/run_*.log; do
  s=$(basename "$f" .log); s=${s#run_}
  keys=$(awk '/SUMMARY/{gsub(/.*条=/,"");gsub(/ .*/,"");print;exit}' "$f")
  secs=$(awk '/SUMMARY/{gsub(/.*秒=/,"");gsub(/ .*/,"");print;exit}' "$f")
  rate=$(awk '/SUMMARY/{gsub(/.*速率=/,"");gsub(/\/s/,"");print;exit}' "$f")
  nh=$(grep -c '^HIT' "$f" || true); nh=${nh:-0}
  printf "ci73\t%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\n" "$FAMT" "$TABLE" "$s" "$NSH" "${keys:-0}" "${secs:-0}" "${rate:-0}" "$nh" >> out/cover_ci.tsv
done
tail -2 out/cover_ci.tsv
tot=$(awk -F'\t' '{k+=$5}END{printf "%d", k}' out/cover_ci.tsv)
echo "本 job 合计 ${tot} 把钥匙"
[ "${tot:-0}" -gt 0 ] || { echo "★ 本 job 一把都没扫（0 把）⇒ 参数/表有问题，判失败"; head -3 out/run_*.log | sed 's/^/    /'; exit 4; }
