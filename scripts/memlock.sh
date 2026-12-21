#!/usr/bin/env bash
# memlock.sh — 本机重命令的内存锁(2026-12-21 所有者令「我需要一个内存锁来管理子 agent 的数量避免卡死 wsl」)。
#
# 为什么:子 agent 数量和内存不是线性关系——12 路各跑轻命令时内存很空,而 2 路同时跑全量 pytest /
# keyed-scorecard / vitest 就能把 9.7G 打满、3G swap 用光、load 46(2026-12-21 11:22 实发)。
# 所以限「路数」不够,要限「同时在跑的重命令数 + 起跑时的可用内存」。
#
# 用法(所有重命令都必须包在里面跑):
#   ~/.pi/agent/scripts/memlock.sh -- pytest tests -q --durations=15
#   ~/.pi/agent/scripts/memlock.sh --min-avail 3000 -- python -m ipdb._eval --keyed-scorecard
# 选项:--slots N     机器级同时最多几个重命令(缺省 2)
#       --min-avail M 起跑前要求 MemAvailable ≥ M MB(缺省 3500;keyed-scorecard 单进程实测 3.0G,这类要 --min-avail 4500),不够就每 10 秒再看
#       --wait S      等锁 + 等内存的最长秒数(缺省 3600),超时退出码 75(不是命令本身的错,回主会话)
#       --name 文本   日志里显示的名字(缺省取命令前两个词)
# 退出码 = 被包命令的退出码;75 = 等锁/等内存超时;76 = 等锁孤儿自动退出(等锁超 orphan-exit-min 分钟
#       且父进程已死——父死了没人读它的输出,拿到槽也是白跑,2026-12-21 13:10 手工清过 7 个);
#       77 = 参数错。
# 不需要包的:git、gh、cat/grep/sed、单文件 pytest -k、小脚本、curl。拿不准就包(代价只是多等一会儿)。
#
# 等锁孤儿清单(2026-12-21,#memlock-orphans):
#   ~/.pi/agent/scripts/memlock.sh --clean-orphans          # 只打印清单与判定依据
#   ~/.pi/agent/scripts/memlock.sh --clean-orphans --kill   # 杀掉判定为孤儿的等锁进程
# 孤儿判定 = ①还在等锁(状态文件 status=waiting,没拿到槽——在跑中的命令永不杀)且 ②其直接父进程已死
# (kill -0 $ppid 失败;父进程死了 = 它所属的子代理会话/工具调用已经不在,机器上可验证的就是这一条)。
# 判定依据逐条打印(ppid、父进程存活、状态、已等秒数),不猜父链上更远的会话。
#
# 选项(只对 --clean-orphans):--kill;--orphan-exit-min N 同时也是等锁模式的孤儿自动退出阈值(分钟,缺省 60)。
set -u
slots=2; min_avail=3500; wait_s=3600; name=""
orphan_exit_min=60
clean_mode=0; kill_orphans=0
while [ $# -gt 0 ]; do
  case "$1" in
    --slots) slots="$2"; shift 2;;
    --min-avail) min_avail="$2"; shift 2;;
    --wait) wait_s="$2"; shift 2;;
    --name) name="$2"; shift 2;;
    --orphan-exit-min) orphan_exit_min="$2"; shift 2;;
    --clean-orphans) clean_mode=1; shift;;
    --kill) kill_orphans=1; shift;;
    --) shift; break;;
    *) echo "memlock: 参数不认识: $1(选项都要放在 -- 之前)" >&2; exit 77;;
  esac
done

dir=/tmp/ipradar-memlock; mkdir -p "$dir"
log() { echo "[memlock $(date +%H:%M:%S)] $*" >&2; }
avail_mb() { awk '/^MemAvailable:/ {printf "%d", $2/1024}' /proc/meminfo; }

# ---------- 子命令:等锁孤儿清单 ----------
if [ "$clean_mode" -eq 1 ]; then
  if [ $# -gt 0 ]; then echo "memlock: --clean-orphans 不包命令" >&2; exit 77; fi
  # 只看「第一条 cmdline 参数以 memlock.sh 结尾」的进程——排除恰好把 memlock.sh 写进命令行文本的
  # bash -c 调用(pgrep -f 会连它们一起匹配,把正在跑的 --clean-orphans 自己也列进来)。
  pids=$(pgrep -f 'memlock\.sh' || true)
  found_any=0
  for pid in $pids; do
    [ -r /proc/$pid/cmdline ] || continue   # pgrep 与读取之间进程可能刚退出
    first_arg=$(tr '\0' '\n' < /proc/$pid/cmdline 2>/dev/null | head -2 | grep -c 'memlock\.sh$') || first_arg=0
    [ "$first_arg" -ge 1 ] || continue
    [ "$pid" = "$$" ] && continue
    st="$dir/waiter.$pid"
    st_status="waiting"; ppid=""; start_ep=""
    if [ -r "$st" ]; then
      status="waiting"; . "$st" 2>/dev/null || true; st_status=$status
    else
      st_status="unknown"   # 没有(还认得出的)状态文件:可能是极老版本起的进程,不判孤儿、只列出
    fi
    found_any=1
    if [ "$st_status" = "acquired" ]; then
      verdict="在跑(已拿到槽)——永不杀"
    elif [ "$st_status" = "unknown" ]; then
      verdict="无状态文件(老版本起的)——不判孤儿,人工看"
    else
      if [ -n "$ppid" ] && kill -0 "$ppid" 2>/dev/null; then par="父进程 $ppid 存活"; else par="父进程 ${ppid:-?} 已死"; fi
      now=$(date +%s); el=$((now - ${start_ep:-now}))
      if [ -n "$ppid" ] && ! kill -0 "$ppid" 2>/dev/null; then
        verdict="孤儿(等锁中 + $par + 已等 ${el}s)"
      else
        verdict="不是孤儿(等锁中 + $par + 已等 ${el}s)"
      fi
    fi
    [ -r /proc/$pid/cmdline ] && cmd=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null) || cmd="?"
    echo "pid=$pid  $verdict"
    echo "    cmd: $cmd"
    if [ "$kill_orphans" -eq 1 ] && [ "$st_status" = "waiting" ] && [ -n "$ppid" ] && ! kill -0 "$ppid" 2>/dev/null; then
      kill "$pid" && echo "    → 已 kill" || echo "    → kill 失败"
    fi
  done
  [ "$found_any" -eq 1 ] || echo "memlock: 当前没有等锁/在跑的 memlock 进程"
  exit 0
fi

# ---------- 等锁模式 ----------
[ $# -gt 0 ] || { echo "memlock: -- 后面没有命令" >&2; exit 77; }
[ -n "$name" ] || name="$1 ${2:-}"
start=$(date +%s)
deadline=$((start + wait_s))
state="$dir/waiter.$$"
cat > "$state" <<EOF
ppid=$PPID
start_ep=$start
status=waiting
name=$name
EOF
cleanup() { rm -f "$state"; }
trap 'cleanup' EXIT
parent_alive() { kill -0 "$PPID" 2>/dev/null; }

# 1) 抢槽位(非阻塞轮询,避免 flock -w 把整段时间只花在一个槽上)
fd=""
while :; do
  for i in $(seq 1 "$slots"); do
    exec {newfd}>"$dir/slot.$i"
    if flock -n "$newfd"; then fd=$newfd; break 2; fi
    exec {newfd}>&-
  done
  # 防呆:等锁太久且父进程已死 → 自动退出(父死了拿到槽也是白跑,没人读输出)
  if ! parent_alive && [ $(( $(date +%s) - start )) -ge $(( orphan_exit_min * 60 )) ]; then
    log "$name: 等锁孤儿自动退出(父进程 $PPID 已死 + 已等 $(( $(date +%s) - start ))s > ${orphan_exit_min}min),退出 76"
    exit 76
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then log "$name: 等槽位超时(${wait_s}s),退出 75"; exit 75; fi
  sleep 5
done
echo "status=acquired" > "$state"
log "$name: 拿到槽位($i/$slots)"
# 2) 等可用内存
while :; do
  a=$(avail_mb)
  [ "$a" -ge "$min_avail" ] && break
  if [ "$(date +%s)" -ge "$deadline" ]; then log "$name: 等内存超时(可用 ${a}MB < ${min_avail}MB,${wait_s}s),退出 75"; exit 75; fi
  sleep 10
done
log "$name: 可用内存 ${a}MB ≥ ${min_avail}MB,开跑(等了 $(( $(date +%s) - start ))s)"
"$@"
rc=$?
log "$name: 结束 rc=$rc"
exit $rc
