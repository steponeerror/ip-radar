#!/usr/bin/env bash
# memlock.sh — 本机重命令的内存锁(2026-12-21 所有者令「我需要一个内存锁来管理子 agent 的数量避免卡死 wsl」)。
#
# 本文件是只读副本,真身在本机 ~/.pi/agent/scripts/memlock.sh;改真身后把真身拷到这里
# (两处字节级一致由 scripts/test_memlock_copy.py 的 cmp 检查把关;真身不在的机器上该检查自动跳过)。
#
# 为什么:子 agent 数量和内存不是线性关系——12 路各跑轻命令时内存很空,而 2 路同时跑全量 pytest /
# keyed-scorecard / vitest 就能把 9.7G 打满、3G swap 用光、load 46(2026-12-21 11:22 实发)。
# 所以限「路数」不够,要限「同时在跑的重命令数 + 起跑时的可用内存」。
#
# 槽位为什么跟总内存走(2027-01-02 所有者令「可以改为跟总内存走不要写死跟紧实际情况」):缺省 2 是
# 12-20 OOM 事故后按 8 GB 机器定的;机器扩到 16 GB 后各车道在任务书里手写 --slots 3 绕,上限散在各处。
# 重命令峰值实测 1–4.6 GB(#2336 代码 67 源峰 1545 MB),每 4000 MB 一个槽(四舍五入到最近的整槽:
# (total_mb + 2000) / 4000 整数除法)、夹在 [2, 5] 对齐这两个数;16 GB 机 MemTotal 实测 15993 MB,
# floor 会算出 3,四舍五入才是 4(2027-01-02 与所有者约定的口径「每 4 GB 一个槽,16 GB 机器 = 4」);
# T40-Q4 v6 臂在 16 GB 机上排队 401 秒是直接导火索。
#
# 用法(所有重命令都必须包在里面跑):
#   ~/.pi/agent/scripts/memlock.sh -- pytest tests -q --durations=15
#   ~/.pi/agent/scripts/memlock.sh --min-avail 3000 -- python -m ipdb._eval --keyed-scorecard
# 选项:--slots N     机器级同时最多几个重命令(缺省按总内存推算:(total_mb + 2000) / 4000 整数除法 =
#                     四舍五入到最近的整槽,夹在 [2, 5];16 GB(实测 15993 MB)→ 4、8 GB → 2、
#                     32 GB → 5(夹住);显式给出则覆盖推算,< 1(含 0)退 77)
#       --print-slots 只打印算出的槽数就退 0(不包命令、不拿锁),给测试与对数用
#       --min-avail M 起跑前要求 MemAvailable ≥ M MB(缺省 3500;keyed-scorecard 单进程实测 3.0G,这类要 --min-avail 4500),不够就每 10 秒再看
#       --wait S      等锁 + 等内存的最长秒数(缺省 3600),超时退出码 75(不是命令本身的错,回主会话)
#       --name 文本   日志里显示的名字(缺省取命令前两个词)
#       --lane 文本   车道名(缺省 default):同一车道同时只拿一个槽,见下面「车道上限」
#       --watchdog M  运行期内存看门狗模式:kill(缺省)/ alert(只告警不杀)/ off(#1952)
#       --kill-below K  看门狗阈值,MemAvailable 低于它(KB,缺省 350000)连续 3 次(约 6 秒)就动手
#       --free-bytes  只打印真实盘余量(字节)就退,不包命令;WSL 下读的是虚拟盘文件所在的 Windows 盘
#       --min-free-gb G:起跑前真实盘余量下限(GB,缺省 20;0 = 关掉盘门)
#       --reserve-gb R:本车道预计写入量(GB,缺省 0),加到下限上
# 环境变量 MEMLOCK_MEMINFO_FILE:注入 meminfo 路径(缺省 /proc/meminfo),只给测试用(#1952)。
# 环境变量 MEMLOCK_DIR:锁目录(缺省 /tmp/ipradar-memlock),只给测试用,让测试不碰真车道的状态文件。
# 环境变量 MEMLOCK_FREE_PATH:--free-bytes 与盘门共用的探针目录(非 WSL 下要查的目录,缺省 $PWD);WSL 下不生效(设计 §4.6,读的是 vhdx 所在盘)。
# 环境变量 MEMLOCK_FREE_FILE:--free-bytes 与盘门共用的注入读数文件(缺省不设,真读盘),只给测试用。
# 盘门(#2040):包命令起跑之前查两次真实盘余量——进等锁模式、排队之前,和等到内存以后、setsid 之前。
# 盘门不排队等:没有人会自动腾盘,等一小时再拒绝只是白占槽,所以非 WSL 立刻判;WSL 下 reg.exe 最多重试 3 次(review-2081 OCR-2:最坏约 47 秒)。
# 退出码 = 被包命令的退出码;75 = 等锁/等内存超时;77 = 参数错;78 = 看门狗运行期杀掉被包命令(#1952);3 = --free-bytes 读不到真实盘余量;79 = 起跑前真实盘余量不够或读不到,不起跑(#2040)。
# stdin / tty(review-1969 P2-5):被包命令以非交互后台起,stdin 恒被 bash 换成 /dev/null
# (POSIX:无 job control 的异步命令;CI 实测管道输入进不去),要喂 stdin 的命令在自己那侧显式重定向;
# 新会话没有控制终端,需要 /dev/tty 的程序(ssh 口令、pinentry)不可用。
# 不需要包的:git、gh、cat/grep/sed、单文件 pytest -k、小脚本、curl。拿不准就包(代价只是多等一会儿)。
#
# 车道上限(2026-12-25 correct,#2005 错类 2):机器级槽帽(缺省按总内存推算,夹在 2–5)之外,再加一条「同一车道同时只拿一个槽」。
# 为什么:12-25 11:28 两个槽被同一路的后台驱动(事实车道每批两个并行,跑了几个小时)和另一路的
# key_replay 对比占满,实现车道的全量门在队列里排到超时帽被杀;12-23 21:42 同样四路饿死。槽是机器级
# 的,「一路别开两个重命令」原先只写在任务书里,没人拦。现在拿槽之前先拿本车道的锁(flock 在
# lane.<车道名> 上,进程退出自动放),同一车道的第二条重命令等第一条结束才去拿槽;不同车道互不影响。
# 车道名就是票号或角色名(impl-1998、facts-1996、main),缺省 default 的调用彼此互斥。
#
# 等锁进程清单(2026-12-21,#memlock-orphans;评审 review-1776 P0-1 改口径):
#   ~/.pi/agent/scripts/memlock.sh --clean-orphans               # 只列清单,不判定归属、不杀
#   ~/.pi/agent/scripts/memlock.sh --clean-orphans --kill <pid>… # 只杀显式给出的 pid(逐条打印该 pid 包的命令行原文供人工核对)
# 为什么不做「孤儿」判定:本项目规定的后台起法(nohup … &)里,memlock 的直接父进程(bash 工具那条
# bash -c)从第 0 秒起就是死的,而子代理会话还活着在轮询日志——「父死 = 孤儿」恒真,按它杀会误杀活
# 实现者的排队门。进程层面区分不了「会话死」与「会活在轮询」,归属要看票号日志(/tmp/<票号>-*.log)
# 人工确认。清单只给证据(状态、父进程是否存活、已等秒数、命令行原文),杀不杀、杀哪条由人定,
# 且只接受显式 pid,没有批量 kill。在跑中(状态 acquired,已拿到槽)的进程永不杀。
#
# 运行期内存看门狗(#1952,#1876 原型收尾报告第五节、#1941):起跑前的一次 MemAvailable 检查拦不住
# 跑起来才涨的进程。被包命令用 setsid 起成独立进程组,看门狗子壳每 2 秒读一次 MemAvailable,
# 连续 3 次(约 6 秒)低于阈值就 kill -- -<pgid> 杀被包命令的进程组(只杀自己包的:setsid 的
# 新会话 pgid 只属于本条命令),退出码 78;alert 模式只打告警不杀、每 30 秒重复一次;off 不起看门狗。
# 看门狗子壳以「被包命令 pid 是否还活着 && memlock 父进程是否还活着」为循环条件,命令结束或父死
# 它自己就退出,不留孤儿(P1-2:父死即退,不留无锁的被包命令)。缺省模式所有者 2026-12-24 裁定 kill;
# 要只告警用 --watchdog alert(#1952 Q13),改下面一行即可。杀时先 SIGTERM、5 秒不退升级 SIGKILL(P1-3)。
# 状态文件用逐行 read + case 解析,不 source(2026-12-21 review-1776 P1-1:source 会把 name 里的
# 第二个词当命令执行,绕开锁跑被包命令)。
set -u
MEMLOCK_WATCHDOG_DEFAULT=kill   # 运行期看门狗缺省模式(#1952 Q13 所有者 2026-12-24 裁 kill,一行可改;只告警用 --watchdog alert)
slots=""; min_avail=3500; wait_s=3600; name=""; lane="default"   # slots 缺省空 = 按总内存推算(derive_slots);显式 --slots 覆盖(2027-01-02 所有者令)
watchdog="$MEMLOCK_WATCHDOG_DEFAULT"; kill_below=350000
min_free_gb=20; reserve_gb=0
exit_disk=79  # 盘门拒绝起跑的退出码(#2040);只在这一处定(disk_gate 的两个 return、提示文案、测试文件顶上的常量都读这个数)
meminfo_file=${MEMLOCK_MEMINFO_FILE:-/proc/meminfo}
clean_mode=0; kill_orphans=0; collecting_kill=0; kill_pids=""
free_mode=0; print_slots=0
while [ $# -gt 0 ]; do
  case "$1" in
    --slots) slots="$2"; shift 2;;
    --min-avail) min_avail="$2"; shift 2;;
    --wait) wait_s="$2"; shift 2;;
    --name) name="$2"; shift 2;;
    --lane) lane="$2"; shift 2;;
    --watchdog) watchdog="$2"; shift 2;;
    --kill-below) kill_below="$2"; shift 2;;
    --min-free-gb) min_free_gb="$2"; shift 2;;
    --reserve-gb) reserve_gb="$2"; shift 2;;
    --free-bytes) free_mode=1; shift;;
    --print-slots) print_slots=1; shift;;
    --clean-orphans) clean_mode=1; shift;;
    --kill) kill_orphans=1; collecting_kill=1; shift;;
    --) shift; break;;
    *)
      if [ "$collecting_kill" -eq 1 ]; then
        case "$1" in *[!0-9]*) echo "memlock: --kill 的参数必须是数字 pid: $1" >&2; exit 77;; esac
        kill_pids="$kill_pids $1"; shift
      else
        echo "memlock: 参数不认识: $1(选项都要放在 -- 之前)" >&2; exit 77
      fi;;
  esac
done
# 参数校验(review-1776 P2-6):--kill 只在 --clean-orphans 下合法
if [ "$kill_orphans" -eq 1 ] && [ "$clean_mode" -eq 0 ]; then
  echo "memlock: --kill 只能跟 --clean-orphans 一起用" >&2; exit 77
fi

case "$watchdog" in kill|alert|off) ;; *) echo "memlock: --watchdog 只接受 kill|alert|off: $watchdog" >&2; exit 77;; esac
case "$kill_below" in ""|*[!0-9]*) echo "memlock: --kill-below 的参数必须是数字(KB): $kill_below" >&2; exit 77;; esac
case "$min_free_gb" in ''|*[!0-9]*) echo "memlock: --min-free-gb 的参数必须是整数 GB(0 = 关掉盘门): $min_free_gb" >&2; exit 77;; esac
case "$reserve_gb" in ''|*[!0-9]*) echo "memlock: --reserve-gb 的参数必须是非负整数 GB: $reserve_gb" >&2; exit 77;; esac
# 前导零防呆(review-2081 P2-3 / OCR-1):case 校验放行 010,$(( )) 会按八进制判成 8,绕过盘门;强制按十进制重读
min_free_gb=$((10#$min_free_gb)); reserve_gb=$((10#$reserve_gb))
# 显式 --slots 必须是正整数;空串(缺省)留给 derive_slots 按总内存推算。
# 0 也拒(OCR-2351-1:0 会伪装成「1 个槽都没有」的假超时,而不是立刻参数错)
if [ -n "$slots" ]; then
  case "$slots" in *[!0-9]*) echo "memlock: --slots 的参数必须是正整数槽数: $slots" >&2; exit 77;; esac
  [ "$slots" -ge 1 ] || { echo "memlock: --slots 的参数必须是正整数槽数(≥ 1): $slots" >&2; exit 77; }
fi

dir=${MEMLOCK_DIR:-/tmp/ipradar-memlock}; mkdir -p "$dir"
log() { echo "[memlock $(date +%H:%M:%S)] $*" >&2; }
avail_kb() { awk '/^MemAvailable:/ {printf "%d", $2}' "$meminfo_file"; }
avail_mb() { awk '/^MemAvailable:/ {printf "%d", $2/1024}' "$meminfo_file"; }
total_mem_mb() { awk '/^MemTotal:/ {printf "%d", $2/1024}' "$meminfo_file"; }

# 缺省槽位按总内存推算(2027-01-02 所有者令;为什么与出处写在文件头):每 4000 MB 一个槽,
# 四舍五入到最近的整槽(+ 2000 再整除),夹在 [2, 5];16 GB(实测 15993 MB)floor 只有 3,约成 4。
# --slots 未显式给值(slots 为空)时才推算;显式给值原样保留。读不到 MemTotal 按 0 推算 → 下限夹住 2(fail-safe)。
derive_slots() {
  [ -n "$slots" ] && return 0
  local total_mb
  total_mb=$(total_mem_mb)
  case "$total_mb" in ''|*[!0-9]*) total_mb=0;; esac
  slots=$(( (total_mb + 2000) / 4000 ))
  [ "$slots" -lt 2 ] && slots=2
  [ "$slots" -gt 5 ] && slots=5
  log "槽位缺省按总内存取 $slots(MemTotal ${total_mb} MB,每 4000 MB 一个,四舍五入,夹在 2–5)"
}

# ---- 真实盘余量(#2040):WSL 里 df / 报的是虚拟盘的上限,宿主盘满了它也不会红,
# 所以问注册表要 ext4.vhdx 所在的 Windows 盘;不是 WSL 就读要查的目录所在的盘 ----
GB=1000000000
gb_fmt() { LC_ALL=C awk -v b="$1" 'BEGIN{printf "%.1fG", b/1e9}'; }  # LC_ALL 钉小数点(review-2081:小数逗号 locale 会打 10,0G)
lxss_basepath() { # stdin = reg.exe query 的输出;$1 = 发行版名 → stdout:BasePath;找不到 → 退 1
  tr -d '\r' | awk -v distro="$1" '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    /^[^ \t]/ { guid = ($0 ~ /\}[ \t]*$/) ? $0 : ""; next }
    guid != "" && /DistributionName/ { name[guid] = trim(substr($0, index($0, "REG_SZ") + 6)) }
    guid != "" && /BasePath/ { base[guid] = trim(substr($0, index($0, "REG_SZ") + 6)) }
    END {
      for (g in base) if (name[g] == distro) { print base[g]; exit 0 }
      n = 0; for (g in base) n++
      if (n == 1) { for (g in base) print base[g]; exit 0 }
      exit 1
    }'
}
host_disk_free() { # stdout:要查的目录(WSL = vhdx 所在目录;否则 MEMLOCK_FREE_PATH 或当前目录);读不到 → 退 1
  local p="${MEMLOCK_FREE_PATH:-$PWD}"
  [ -n "${WSL_DISTRO_NAME:-}" ] || { printf '%s\n' "$p"; return 0; }
  local out base i
  out=""
  for i in 1 2 3; do
    [ "$i" -gt 1 ] && sleep 1  # 两次尝试之间歇 1 秒:照搬原型 dev_scratch.py _wsl_vhdx_mount 的算法(重试三次 × 15 秒超时 + 间隔),「机器忙的时候会偶发起不来」,瞬间连打三次正好撞上
    out=$(timeout 15 reg.exe query 'HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss' /s 2>/dev/null | tr -d '\r' | lxss_basepath "$WSL_DISTRO_NAME") && [ -n "$out" ] && break
    out=""
  done
  [ -n "$out" ] || return 1
  base=$(wslpath -u "$out" 2>/dev/null) || return 1
  [ -d "$base" ] || return 1
  printf '%s\n' "$base"
}
free_bytes() { # stdout:真实可用字节数(非 root 可用,同 df 的 avail);读不到 → 退 1、不输出
  local out a s
  if [ -n "${MEMLOCK_FREE_FILE:-}" ]; then
    out=$(cat -- "$MEMLOCK_FREE_FILE" 2>/dev/null) || return 1
  else
    local p; p=$(host_disk_free) || return 1
    read -r a s < <(stat -f -c '%a %S' -- "$p" 2>/dev/null) || return 1
    case "$a$s" in ''|*[!0-9]*) return 1;; esac
    out=$((a * s))
  fi
  case "$out" in ''|*[!0-9]*) return 1;; esac
  printf '%s\n' "$out"
}

disk_hint() {
  echo "  先回收一次性数据(在主检出根跑):" >&2
  echo "    python3 scripts/dev_scratch.py plan          # 只看不删" >&2
  echo "    python3 scripts/dev_scratch.py apply --yes   # 删 plan 判「可回收」的;先看过 plan" >&2
  echo "  确认要跑:--min-free-gb <更小的数>;预计写入量用 --reserve-gb 加;关掉盘门:--min-free-gb 0" >&2
}
disk_gate() { # $1 = 阶段名。够 → 退 0;不够或读不到 → 打完提示退 "$exit_disk",不起跑(不排队等:没有人会自动腾盘)
  [ "$min_free_gb" -gt 0 ] || return 0
  local n need
  if ! n=$(free_bytes) || [ -z "$n" ]; then
    echo "memlock: $name:读不到真实盘余量,不起跑(退出 $exit_disk;$1)。" >&2
    disk_hint; return "$exit_disk"
  fi
  need=$(( (min_free_gb + reserve_gb) * GB ))
  if [ "$n" -lt "$need" ]; then
    echo "memlock: $name:盘余量不够($1):可用 $(gb_fmt "$n") < 下限 $(gb_fmt "$need")(其中预计写入 $(gb_fmt $((reserve_gb * GB)))),不起跑(退出 $exit_disk)。" >&2
    disk_hint; return "$exit_disk"
  fi
  log "$name: 盘余量 $(gb_fmt "$n") ≥ 下限 $(gb_fmt "$need")($1)"
}

# 从状态文件里按 key 取一行值(不 source:P1-1,name 字段可能含被包命令的空格分词,source 会执行它)
state_get() { # $1=文件 $2=key → stdout:值(没有则空)
  [ -r "$1" ] || return 0
  while IFS='=' read -r k rest; do
    case "$k" in
      "$2") printf '%s' "$rest"; return 0;;
    esac
  done < "$1"
}

# ---------- 子命令:--print-slots(只读,不碰锁) ----------
if [ "$print_slots" -eq 1 ]; then
  [ $# -eq 0 ] || { echo "memlock: --print-slots 不包命令" >&2; exit 77; }
  derive_slots
  printf '%s\n' "$slots"
  exit 0
fi

# ---------- 子命令:--free-bytes(只读模式,不碰锁) ----------
if [ "$free_mode" -eq 1 ]; then
  [ $# -eq 0 ] || { echo "memlock: --free-bytes 不包命令" >&2; exit 77; }
  if n=$(free_bytes); then printf '%s\n' "$n"; exit 0; fi
  echo "memlock: 读不到真实盘余量(退出 3)" >&2; exit 3
fi

# ---------- 子命令:等锁进程清单 ----------
if [ "$clean_mode" -eq 1 ]; then
  if [ $# -gt 0 ]; then echo "memlock: --clean-orphans 不包命令" >&2; exit 77; fi
  if [ "$kill_orphans" -eq 1 ]; then
    [ -n "$(echo "$kill_pids" | tr -d ' ')" ] || { echo "memlock: --kill 需要显式 pid(--kill <pid>…),没有批量杀(评审 review-1776 P0-1)" >&2; exit 77; }
  fi
  # 只看「cmdline 里前 10 个参数有以 memlock.sh 结尾」的进程——排除恰好把 memlock.sh 写进命令行
  # 文本的 bash -c 调用(pgrep -f 会连它们一起匹配,把正在跑的 --clean-orphans 自己也列进来);
  # 取前 10 个参数是为了连 `timeout 900 memlock.sh …`、`env X=1 memlock.sh …` 这类前缀形态也列进来
  # (review-1776 P2-5)。
  pids=$(pgrep -f 'memlock\.sh' || true)
  found_any=0; listed=""
  for pid in $pids; do
    [ -r /proc/$pid/cmdline ] || continue   # pgrep 与读取之间进程可能刚退出
    first_arg=$(tr '\0' '\n' < /proc/$pid/cmdline 2>/dev/null | head -10 | grep -c 'memlock\.sh$') || first_arg=0
    [ "$first_arg" -ge 1 ] || continue
    [ "$pid" = "$$" ] && continue
    found_any=1; listed="$listed $pid"
    st="$dir/waiter.$pid"
    st_status=$(state_get "$st" status); [ -n "$st_status" ] || st_status="unknown"
    st_lane=$(state_get "$st" lane); [ -n "$st_lane" ] || st_lane="default"
    ppid=$(state_get "$st" ppid)
    start_ep=$(state_get "$st" start_ep)
    [ -r /proc/$pid/cmdline ] && cmd=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null) || cmd="?"
    if [ "$st_status" = "acquired" ]; then
      verdict="在跑(已拿到槽)——永不杀"
    elif [ "$st_status" = "unknown" ]; then
      verdict="无状态文件(老版本起的)——人工看"
    else
      now=$(date +%s); el=$((now - ${start_ep:-now}))
      if [ -n "$ppid" ] && kill -0 "$ppid" 2>/dev/null; then
        verdict="等锁中(状态 waiting,父进程 $ppid 存活,已等 ${el}s)"
      else
        # 不判「孤儿」:后台起法(nohup … &)的直接父进程从第 0 秒起就是死的,父死不代表会话死
        verdict="等锁中(状态 waiting,父进程 ${ppid:-?} 已死——后台起法的常态,归属要看票号日志,已等 ${el}s)"
      fi
    fi
    echo "pid=$pid  [车道 $st_lane]  $verdict"
    echo "    cmd: $cmd"
    case " $kill_pids " in
      *" $pid "*)
        # TOCTOU 防呆(review-1776 P2-3):kill 前再读一次状态,仍为 waiting 才杀
        now_status=$(state_get "$st" status)
        if [ "$now_status" != "waiting" ]; then
          echo "    → 拒绝:状态已是 $now_status(可能刚拿到槽),不杀" >&2
          exit 77
        fi
        echo "    → kill(人工指定的 pid;上面 cmd 是它包的命令行原文)"
        kill "$pid" || { echo "    → kill 失败" >&2; exit 77; }
        ;;
    esac
  done
  [ "$found_any" -eq 1 ] || echo "memlock: 当前没有等锁/在跑的 memlock 进程"
  # SIGKILL 杀进程组时 EXIT trap 不跑,会留下无对应进程的状态文件(review-1776 P2-2);这里只列出
  # (review-1969 P3-8:看门狗标记 watchdog.<pid> 同理——SIGKILL 打在「子壳写标记 → 主流程读标记」
  # 窗口会留下,残留清单也要查它)
  for f in "$dir"/waiter.* "$dir"/watchdog.*; do
    [ -e "$f" ] || continue
    p=${f##*.}
    case "$p" in *[!0-9]*) continue;; esac
    [ -d "/proc/$p" ] || echo "memlock: 残留状态文件 waiter.$p(无对应进程,可能是 SIGKILL 留下;确认后可 rm)"
  done
  # 指定了但不在清单里的 kill pid:报出来,一个也没杀(review-1776 P2-6)
  rc=0
  for kp in $kill_pids; do
    case " $listed " in *" $kp "*) ;; *) echo "memlock: --kill $kp 不在 memlock 清单里,没杀" >&2; rc=77;; esac
  done
  exit $rc
fi

# ---------- 等锁模式 ----------
[ $# -gt 0 ] || { echo "memlock: -- 后面没有命令" >&2; exit 77; }
[ -n "$name" ] || name="$1 ${2:-}"
derive_slots   # 缺省槽位按总内存推算(2027-01-02 所有者令),拿槽之前算好、依据落日志
disk_gate "起跑前" || exit $?  # 盘门第一次:排队之前就判(#2040)
start=$(date +%s)
deadline=$((start + wait_s))
state="$dir/waiter.$$"
cat > "$state" <<EOF
ppid=$PPID
start_ep=$start
status=waiting
name=$name
lane=$lane
EOF
cleanup() { rm -f "$state"; }
trap 'cleanup' EXIT

# 0) 车道锁(2026-12-25,#2005 错类 2):同一车道同时只拿一个槽。车道名只留字母数字和 . _ -,别的字符
# 换成 _(文件名安全);空名归 default。锁拿在槽之前、放到进程退出(flock 随 fd 关闭自动释放)。
case "$lane" in ""|*[!A-Za-z0-9._-]*) lane_key=$(printf '%s' "$lane" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-64);; *) lane_key=$lane;; esac
[ -n "$lane_key" ] || lane_key=default
lane_wait_logged=0
while :; do
  exec {lanefd}>"$dir/lane.$lane_key"
  if flock -n "$lanefd"; then break; fi
  exec {lanefd}>&-
  if [ "$lane_wait_logged" -eq 0 ]; then log "$name: 等本车道($lane_key)的另一条重命令让出车道锁"; lane_wait_logged=1; fi
  if [ "$(date +%s)" -ge "$deadline" ]; then log "$name: 等车道锁超时(${wait_s}s),退出 75"; exit 75; fi
  sleep 5
done
# 1) 抢槽位(非阻塞轮询,避免 flock -w 把整段时间只花在一个槽上)
fd=""
while :; do
  for i in $(seq 1 "$slots"); do
    exec {newfd}>"$dir/slot.$i"
    if flock -n "$newfd"; then fd=$newfd; break 2; fi
    exec {newfd}>&-
  done
  if [ "$(date +%s)" -ge "$deadline" ]; then log "$name: 等槽位超时(${wait_s}s),退出 75"; exit 75; fi
  sleep 5
done
# 状态就地翻转(review-1969 没改这里;2026-12-25 #2005:原先整份覆盖成一行 status=acquired,车道名跟着丢,
# --clean-orphans 清单就看不到谁占着槽),ppid / start_ep / name / lane 都留着
sed -i 's/^status=.*/status=acquired/' "$state"
log "$name: 拿到槽位($i/$slots)"
# 2) 等可用内存
while :; do
  a=$(avail_mb)
  [ "$a" -ge "$min_avail" ] && break
  if [ "$(date +%s)" -ge "$deadline" ]; then log "$name: 等内存超时(可用 ${a}MB < ${min_avail}MB,${wait_s}s),退出 75"; exit 75; fi
  sleep 10
done
disk_gate "拿到槽后" || exit $?  # 盘门第二次:等到内存以后、setsid 之前(#2040)
log "$name: 可用内存 ${a}MB ≥ ${min_avail}MB,开跑(等了 $(( $(date +%s) - start ))s)"
# setsid 起成独立进程组(#1952):pgid 只属于本条命令,看门狗 kill -- -pgid 碰不到别人的进程
cmd_pid=""
memlock_pid=$$
# 父进程自己被外层杀时(Ctrl-C / 工具按组超时,review-1969 P1-2),连带杀被包命令的进程组,
# 不留「无锁、无看门狗」的孤儿;看门狗子壳循环条件里另有父死即退,双保险。
trap 'kill -- -"${cmd_pid:-0}" 2>/dev/null' INT TERM HUP
setsid "$@" &
cmd_pid=$!
wd_marker="$dir/watchdog.$$"
rm -f "$wd_marker"
wd_pid=""
if [ "$watchdog" != "off" ]; then
  (
    low=0
    while kill -0 "$cmd_pid" 2>/dev/null && kill -0 "$memlock_pid" 2>/dev/null; do
      # 先睡再读:三次读数落在第 2/4/6 秒,连续 3 次(约 6 秒)低于阈值才动手(#1952 规格)
      sleep 2
      kill -0 "$cmd_pid" 2>/dev/null || break
      # 父死即退(review-1969 P1-2):memlock 被外层杀掉后,子壳不再盯一个已不存在的 pid
      kill -0 "$memlock_pid" 2>/dev/null || break
      a_kb=$(avail_kb)
      # 读不出 MemAvailable 就响亮退出,不静默失效(review-1969 P2-4:与起跑门 fail-closed 同口径)
      [ -n "$a_kb" ] || { echo "memlock: 看门狗读不到 MemAvailable($meminfo_file)" >&2; exit 1; }
      if [ "$a_kb" -lt "$kill_below" ]; then low=$((low+1)); else low=0; fi
      if [ "$low" -ge 3 ]; then
        if [ "$watchdog" = "kill" ]; then
          # setsid 保证 pgid = cmd_pid,不用再 ps 查(review-1969 P3-1,顺带去掉 ps→kill 的 TOCTOU)
          if kill -- -"$cmd_pid" 2>/dev/null; then
            sleep 5   # 给 SIGTERM 优雅收尾的窗口;不退再升级 SIGKILL(review-1969 P1-3)
            kill -0 "$cmd_pid" 2>/dev/null && kill -9 -- -"$cmd_pid" 2>/dev/null
            echo "memlock: 运行期 MemAvailable 低于 ${kill_below} KB 连续 6 秒,已杀被包命令(只杀自己包的进程组;TERM 5 秒不退升级 KILL)" >&2
            echo killed > "$wd_marker"   # 只在 kill 成功时写(review-1969 P3-2:命令同一瞬自行退出的竞态不误标)
            # 顺手打一份内存大头清单到 stderr,省一次 #1978 式归因(review-1969 P3-4)
            ps -eo pid,rss,comm --sort=-rss 2>/dev/null | head -5 >&2
            exit 0
          fi
          # kill 失败 = 命令已在同一瞬自行退出(P3-2 竞态),不写标记、继续盯
          low=0
        else
          echo "memlock: 告警——运行期 MemAvailable 低于 ${kill_below} KB 连续 6 秒(alert 模式,不杀;每 30 秒重复一次)" >&2
          low=0
          sleep 30   # review-1969 P3-3:alert 不再只告警一次就退,继续盯
        fi
      fi
    done
  ) &
  wd_pid=$!
fi
wait "$cmd_pid"
rc=$?
[ -n "$wd_pid" ] && wait "$wd_pid" 2>/dev/null
if [ -f "$wd_marker" ]; then
  wd=$(cat "$wd_marker"); rm -f "$wd_marker"
  if [ "$wd" = "killed" ]; then log "$name: 看门狗已杀被包命令,退出 78"; exit 78; fi
fi
log "$name: 结束 rc=$rc"
exit $rc
