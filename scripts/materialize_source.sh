#!/usr/bin/env bash
# 新源物化编排(Q18,spec 2026-10-12-eval-loop-hardening-design.md §3.2):
# fetch → rebuild → 生效性哨兵 20/20 →(提示)跑 --gate → epoch 清理/回滚指引。
# 只编排既有命令,不发明新数据通路,引擎零改动:
#   - fetch/rebuild:离线驱动源自身 download() + rebuild_with_keys()
#     (ipdb._strkeys.rebuild_with_keys;生产调用点是 _tasks.py 与
#     _rebuild_child.py,UpdateManager 队列是进程内机制,离线物化在独立
#     进程走同一写路径 —— monthly_eval.sh 驱动 python 同款形态)。非键源
#     (has_keys=False)rebuild_with_keys 原样委托给 source.rebuild。
#   - 哨兵:python -m ipdb._eval --sentinel <source>(T2 sentinel.py 的 CLI
#     接线,同分支 Task 9 落地;本脚本只引用,验证范围按计划=语法+dry-run)。
#   - gate 只提示不代跑(测量建言,人裁终局);epoch 清理/回滚只出指引行,
#     本脚本不自动删除任何文件(旧物化产物保留至 gate 过后再清)。
#   - 内存预算门(#1864,所有者 2026-12-22 裁,SOURCE-ADMISSION §1.7):
#     驱动段与哨兵段各包一层 scripts/mem_ticket.py 量进程树三峰(树内单
#     非 shell 进程最大),判线数 = K3'(匿名页与私有脏页取大再加共享脏
#     页,不可回收内存;2026-12-24 所有者裁,rulings 2026-12-24 条目
#     Q3/#1973);VmHWM(内核常驻峰值,文件映射页算在内)照量照记只进
#     台账不判——文件映射页会把线内的不可回收内存抬成误红;
#     超预算以独立退出码 4 结束(与哨兵红的 rc=1 分开),拒绝生效;量具
#     自身量不到(非 shell 进程未被读到过 / smaps_rollup 读不到)以独立退出码 5 结束,
#     fail-closed 同样拒绝生效(#1868 P1-2)。预算解析:IP_RADAR_MEM_BUDGET_MB
#     环境变量 > mem_ticket.LIMITS 限额表 > 源类属性
#     mem_budget_mb(缺省 500,清单外钳到 ≤ 500);IP_RADAR_MEM_TICKET_DIR
#     覆盖小票落盘目录(缺省 <DATA_DIR>/mem-tickets)。
# 自验:bash -n(语法)+ --dry-run(打印将执行的命令不执行,monthly_eval.sh
# 同款);命令序列可用 stub PATH(假 python3 恒 0/定向失败)非 dry-run 走查。
# 同批多候选:逐个串行跑本脚本(后者舰队含先放行者,spec §3.2)。
set -euo pipefail

usage() {
  echo "用法: scripts/materialize_source.sh <source> [--dry-run]"
  echo "  <source>   源名(backend/ipdb/_sources/ 注册名)"
  echo "  --dry-run  只打印将执行的命令,不执行"
  echo "  数据目录默认 <repo>/backend/data(_registry.DATA_DIR 同缺省),"
  echo "  环境变量 IP_RADAR_DATA_DIR 可覆盖;解释器默认 python3,"
  echo "  IP_RADAR_PYTHON 可覆盖(worktree 内用主仓 venv 绝对路径)"
  echo "  内存预算(#1864):IP_RADAR_MEM_BUDGET_MB 可整体覆盖(0 = 关闸),"
  echo "  IP_RADAR_MEM_TICKET_DIR 覆盖小票目录(缺省 <DATA_DIR>/mem-tickets);"
  echo "  超预算独立退出码 4;量不到(非 shell 进程未被读到过 / smaps_rollup 读不到)独立退出码 5"
  echo "  采样周期(#1868 第四轮):量具缺省自适应(头 2 秒 0.1s 密采、之后 0.5s),"
  echo "  只要重建子进程被读到 ≥1 次就量到(时长不进判据,#1868 第五轮);IP_RADAR_MEM_TICKET_INTERVAL_S 可覆盖为固定周期"
}

DRY_RUN=0
SOURCE=""
for a in "$@"; do
  case "$a" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "未知参数: $a" >&2; usage >&2; exit 2 ;;
    *)
      if [ -n "$SOURCE" ]; then
        echo "只需一个 <source>(当前已给 $SOURCE 与 $a)" >&2; exit 2
      fi
      SOURCE="$a" ;;
  esac
done
if [ -z "$SOURCE" ]; then
  usage >&2; exit 2
fi

REPO=$(git rev-parse --show-toplevel)
PY="${IP_RADAR_PYTHON:-python3}"
# 绝对化:注册表缺省 = <repo>/backend/data(_registry.py DATA_DIR),显式导出
# 使 driver 与哨兵两个子进程看到同一存储(epoch/ptr 跨进程即存储契约)。
DATA_DIR="$(realpath -m "${IP_RADAR_DATA_DIR:-$REPO/backend/data}")"
TICKET_DIR="${IP_RADAR_MEM_TICKET_DIR:-$DATA_DIR/mem-tickets}"

echo "repo:   $REPO"
echo "source: $SOURCE"
echo "data:   $DATA_DIR"
echo "python: $PY (dry-run: $DRY_RUN)"

# 并发守卫(提示级,无跨进程锁可查):DATA_DIR 正被运行中服务使用时,离线
# rebuild 与服务侧同源 rebuild 会竞态 —— next_epoch 扫描分同号 epoch,提交
# 后 prune 旧 epoch 互删对方目录(_sources/_lmdb.py)→ 此时改走服务入口。
echo
echo "注意: 若 $DATA_DIR 正被运行中服务使用,改走服务入口(经 UpdateManager"
echo "      队列串行):POST /api/sources/$SOURCE/update,勿与本脚本并发。"

# ── 1/3 fetch + rebuild(离线驱动)──
# driver 内联 -c:未知源具名列出全部注册名防 typo;download 原子发布原始
# 文件;带证据索引的源走 rebuild_with_keys(键库与 IP 库一起换新),非键源原样
# 委托给 source.rebuild。
DRIVER='
import sys
from ipdb import _registry as reg
from ipdb._sources._lmdb import count_path, ptr_path
from ipdb._strkeys import keys_base, rebuild_with_keys
name = sys.argv[1]
src = next((x for x in reg.sources() if x.name == name), None)
if src is None:
    sys.exit("unknown source: " + name + " (known: "
             + ", ".join(sorted(x.name for x in reg.sources())) + ")")
print("source: " + name
      + " category=" + str(getattr(src, "category", "?"))
      + " raw=" + str(src._path))
src.download()
print("fetched: " + str(src._path))
n = rebuild_with_keys(src)
print("rebuild returned: " + str(n) + " (语义随基类而异, 见 add-intel-source skill Phase 4)")
has_keys = bool(getattr(src, "has_keys", False))
kb = keys_base(src)
print("filename=" + str(src.filename))
print("has_keys=" + ("true" if has_keys else "false"))
print("ip_rows=" + ("true" if getattr(src, "ip_rows", True) else "false"))
print("keys_ptr=" + str(ptr_path(kb)))
print("keys_count=" + str(count_path(kb)))
'
# 预算预读(#1864):驱动段开跑前先从源类属性读 mem_budget_mb(缺省 500);
# 注册表导入顺带完成未知源具名防 typo。mem_ticket 侧的解析顺序(env >
# LIMITS > 透传值)不动——这里透传的只是源属性那一档。
BUDGET_PRE='
import sys
from ipdb import _registry as reg
name = sys.argv[1]
src = next((x for x in reg.sources() if x.name == name), None)
if src is None:
    sys.exit("unknown source: " + name + " (known: "
             + ", ".join(sorted(x.name for x in reg.sources())) + ")")
print("mem_budget_mb=" + str(int(getattr(src, "mem_budget_mb", 500))))
'
echo
echo "==> 1/3 fetch+rebuild: mem_ticket -- $PY -c <driver> $SOURCE   # download()+rebuild_with_keys() 经 ipdb._registry;外包内存量具(#1864)"
# 证据索引指针断言(#1057):带证据索引的源 rebuild_with_keys 之后必须有
# <数据文件名>.strkeys.lmdb.ptr(整数纪元)。文件名不按源名猜 —— 由
# 驱动段直接报 src.filename 与真实路径(ransomware_live.jsonl /
# threatfox.csv 等 filename≠源名的源照常命中)。缺失或无效 → 跳过哨兵,
# 先印回滚指引再 rc=1 退出(回滚指引在前、退出码在后)。
FNAME="$SOURCE"
HAS_KEYS="false"
IP_ROWS="true"
KEYS_PTR="$DATA_DIR/$FNAME.strkeys.lmdb.ptr"
KEYS_COUNT="$DATA_DIR/$FNAME.strkeys.lmdb.count"
KEY_PTR_RC=0
if [ "$DRY_RUN" = 1 ]; then
  echo "  [dry-run] 预算预读: cd backend && IP_RADAR_DATA_DIR=$DATA_DIR $PY -c <budget-pre> $SOURCE → mem_budget_mb=<源类属性 mem_budget_mb,缺省 500>"
  echo "  [dry-run] cd backend && IP_RADAR_DATA_DIR=$DATA_DIR \\"
  echo "            $PY scripts/mem_ticket.py --source $SOURCE --segment driver --budget-mb <预读值> \\"
  echo "            --out $TICKET_DIR/driver.json --stdout-file $TICKET_DIR/driver.out \\"
  echo "            -- $PY -c <driver> $SOURCE"
  echo "  [dry-run] 带证据索引的源驱动后校验 <filename>.strkeys.lmdb.ptr 为有效整数纪元并打印 ptr(keys) 与 count(keys);缺失或无效则跳过哨兵、先印回滚指引后以 rc=1 退出"
else
  MEMBUDGET="500"
  _budget_rc=0
  MEMBUDGET_OUT="$(cd "$REPO/backend" && IP_RADAR_DATA_DIR="$DATA_DIR" "$PY" -c "$BUDGET_PRE" "$SOURCE")" || _budget_rc=$?
  if [ "$_budget_rc" -ne 0 ]; then
    printf '%s\n' "$MEMBUDGET_OUT" >&2
    echo "FAIL: 预算预读失败(退出码 $_budget_rc),上面是它的输出" >&2
    exit "$_budget_rc"
  fi
  _mb="$(printf '%s\n' "$MEMBUDGET_OUT" | sed -n 's/^mem_budget_mb=//p' | tail -n 1)"
  [ -n "$_mb" ] && MEMBUDGET="$_mb"
  # 标签写清是哪一档(#1868 P2-6):这是源属性透传值,不是生效值 ——
  # 生效值按 env > LIMITS > 透传(清单外钳到 ≤500)解析,以量具小票
  # budget_mb 与它的摘要行为准(下面起跑后原样印出)。
  echo "mem budget(#1864): 源属性透传=${MEMBUDGET}MB(生效值按 env > LIMITS > 透传解析,见小票 budget_mb;override: IP_RADAR_MEM_BUDGET_MB; tickets: $TICKET_DIR)"
  DRIVER_OUT=""
  _driver_rc=0
  # `|| _driver_rc=$?` 让 set -e 不在这一行直接退出:mem_ticket 的退出码
  # 照常落进变量(#1057 先例同款),下面先把它印出来,再按原退出码中止 ——
  # 长下载 / 重建中途失败时,失败前打出的进度行不会跟着丢。mem_ticket 把
  # 驱动段 stdout+stderr 落 --stdout-file,物化日志不受采样外壳影响(#1864)。
  mkdir -p "$TICKET_DIR"
  export REPO_BACKEND="$REPO/backend" MEM_DRIVER="$DRIVER" PY DATA_DIR SOURCE
  # 上一轮残留的 driver.out 会把旧输出当本轮证据打印与解析(#1868 P2-11),
  # 起跑前删掉(本脚本自建的量具输出件,只删这一个字面路径)。
  rm -f "$TICKET_DIR/driver.out"
  _mt_cmd=("$PY" "$REPO/scripts/mem_ticket.py" --source "$SOURCE" --segment driver
    --budget-mb "$MEMBUDGET" --out "$TICKET_DIR/driver.json"
    --stdout-file "$TICKET_DIR/driver.out"
    -- bash -c 'cd "$REPO_BACKEND" && IP_RADAR_DATA_DIR="$DATA_DIR" "$PY" -c "$MEM_DRIVER" "$SOURCE"')
  _DRIVER_OUTPUT="$("${_mt_cmd[@]}")" && _driver_rc=0 || _driver_rc=$?
  # 驱动段输出真身落 --stdout-file;真 mem_ticket 下 stdout 为空,输出从文件取;
  # 测试桩(假 $IP_RADAR_PYTHON)不写文件,输出走命令替换兜底(#1864 门红修复)。
  DRIVER_OUT="$(cat "$TICKET_DIR/driver.out" 2>/dev/null || true)"
  [ -n "$DRIVER_OUT" ] || DRIVER_OUT="$_DRIVER_OUTPUT"
  printf '%s\n' "$DRIVER_OUT"
  # 量具自己的摘要行([mem_ticket] … k3p= … budget= … rc= …,#1868 P2-6)
  # 在 driver.out 非空时会被命令替换输出覆盖丢弃,这里补印;桩解释器
  # (测试)不会有这行,case 不命中即静默。
  case "$_DRIVER_OUTPUT" in
    "[mem_ticket]"*) printf '%s\n' "$_DRIVER_OUTPUT" ;;
  esac
  _child_rc_of() {  # 小票 JSON 里的 child_rc(#1868 P2-3):FAIL 行带上,别把下载失败读成内存超预算
    local _t="$1" _v=""
    if [ -f "$_t" ]; then
      _v="$(grep -o '"child_rc": *[0-9]*' "$_t" 2>/dev/null | tail -n 1 | grep -o '[0-9]*$')" || true
    fi
    printf '%s' "${_v:--}"
  }
  _ticket_budget_of() {  # 小票里的生效预算 budget_mb(#1868 P2-6):FAIL 行报真实生效值,别把透传档当判线值
    local _t="$1" _v=""
    if [ -f "$_t" ]; then
      _v="$(grep -o '"budget_mb": *[0-9]*' "$_t" 2>/dev/null | tail -n 1 | grep -o '[0-9]*$')" || true
    fi
    printf '%s' "${_v:--}"
  }
  if [ "$_driver_rc" -eq 4 ]; then
    echo "FAIL: 驱动段内存超预算(证据工作进程 K3'(匿名内存)> 生效预算 $(_ticket_budget_of "$TICKET_DIR/driver.json")MB[预读透传 ${MEMBUDGET}MB 按解析链生效];VmHWM 照记不判——文件映射页算在内会把线内的不可回收内存抬成误红,2026-12-24 判线口径改 K3',rulings 2026-12-24 条目 Q3/#1973,见 $TICKET_DIR/driver.json;child_rc=$(_child_rc_of "$TICKET_DIR/driver.json")=被测命令自身退出码,别把命令失败读成超预算):拒绝生效(rc=4,独立超预算码 #1864,与轮数无关);产物保留待人裁" >&2
    exit 4
  fi
  if [ "$_driver_rc" -eq 5 ]; then
    echo "FAIL: 量具量不到驱动段内存(非 shell 进程未被读到过 / smaps_rollup 读不到,见 $TICKET_DIR/driver.json;child_rc=$(_child_rc_of "$TICKET_DIR/driver.json")=被测命令自身退出码,门槛内自己 rc=1 退出会被报成未量,看 child_rc 分辨):无证据即无话,拒绝生效(rc=5,独立未量到码 #1868 P1-2/P1-A)" >&2
    exit 5
  fi
  if [ "$_driver_rc" -ne 0 ]; then
    # #1868 P2-7:小票不存在时 rc 也可能是量具自身失败(env 非整数 /
    # 参数错 / traceback,没跑到写小票)——一行里把两种可能都说清,别
    # 一律标成驱动段失败。
    if [ ! -f "$TICKET_DIR/driver.json" ]; then
      echo "FAIL: 驱动段以退出码 $_driver_rc 结束(小票不存在:也可能是量具自身失败 —— env 非整数/参数错/量具 traceback;见上面输出)" >&2
    else
      echo "FAIL: 驱动段(取数 + 重建)以退出码 $_driver_rc 结束,上面是它截至失败时的输出" >&2
    fi
    exit "$_driver_rc"
  fi
  _fn="$(printf '%s\n' "$DRIVER_OUT" | sed -n 's/^filename=//p' | tail -n 1)"
  _hk="$(printf '%s\n' "$DRIVER_OUT" | sed -n 's/^has_keys=//p' | tail -n 1)"
  _kp="$(printf '%s\n' "$DRIVER_OUT" | sed -n 's/^keys_ptr=//p' | tail -n 1)"
  _kc="$(printf '%s\n' "$DRIVER_OUT" | sed -n 's/^keys_count=//p' | tail -n 1)"
  [ -n "$_fn" ] && FNAME="$_fn"
  [ -n "$_hk" ] && HAS_KEYS="$_hk"
  [ -n "$_kp" ] && KEYS_PTR="$_kp"
  [ -n "$_kc" ] && KEYS_COUNT="$_kc"
  _ir="$(printf '%s\n' "$DRIVER_OUT" | sed -n 's/^ip_rows=//p' | tail -n 1)"
  # 缺行按 true(兼容旧桩 / 旧源,#1859 票 C)
  [ -n "$_ir" ] && IP_ROWS="$_ir"
  if [ "$HAS_KEYS" = "true" ]; then
    KEYS_EPOCH=""
    if [ -f "$KEYS_PTR" ]; then
      KEYS_EPOCH="$(cat "$KEYS_PTR" 2>/dev/null || true)"
    fi
    if [ -f "$KEYS_PTR" ] && [[ "$KEYS_EPOCH" =~ ^[0-9]+$ ]]; then
      KEYS_CNT="$(cat "$KEYS_COUNT" 2>/dev/null || echo -)"
      echo "    证据索引指针校验通过: ptr(keys)=$KEYS_EPOCH   count(keys)=$KEYS_CNT"
    else
      KEY_PTR_RC=1
      echo "FAIL: 带证据索引的源 $SOURCE 缺少有效证据索引指针: $KEYS_PTR (检查 rebuild_with_keys 或 harvest_keys 是否产出 0 行)" >&2
    fi
  fi
fi

# ── 1b/3 键级重合(只报数,#1859 票 C)──
# 把现成的 python -m ipdb._eval --keyed-overlap 接进声明流程:探针按
# keyed_evidence 的 GATE_NOTE 口径只报数、不按重合淘汰,读数由人判;
# 本脚本不许因重合高自动拒。条件:has_keys=true 且指针校验已过。退出码
# 不是 0 = 没出数,无证据即无话 → 跳过哨兵、印回滚指引后按探针 rc 退出
# (rc=2 = 对照闸没过或源池证据索引缺失)。放在哨兵之前:数据目录源在
# 哨兵一步会被拒(#1835),排后就永远走不到。不包 mem_ticket:只读探
# 针,不进内存预算闸(#1864 只包写路径两段)。
OVERLAP_RC=0
if [ "$DRY_RUN" = 1 ]; then
  echo "  [dry-run] 1b/3 键级重合(只报数,#1859 票 C): has_keys=true 且指针校验过才跑 → "
  echo "            cd backend && IP_RADAR_DATA_DIR=$DATA_DIR $PY -m ipdb._eval --keyed-overlap $DATA_DIR/$FNAME --self-source $SOURCE"
  echo "            (只报数不淘汰,读数由人判;退出码不是 0 = 没出数,跳过哨兵按探针 rc 退出)"
elif [ "$HAS_KEYS" = "true" ] && [ "$KEY_PTR_RC" -eq 0 ]; then
  echo
  # --self-source 显式点名自身(review-1909 P2-4):探针默认按候选文件名
  # 词干认自身,filename≠源名的候选物化进池后读数会含自身、独占率读成 0;
  # 显式点名按「宁少算,回声不是印证」扣掉。不在池内时探针自己打提示行。
  echo "==> 1b/3 键级重合(只报数): $PY -m ipdb._eval --keyed-overlap $DATA_DIR/$FNAME --self-source $SOURCE   # GATE_NOTE 口径,读数由人判"
  # #1914:--keyed-overlap 自己要紧跟 FEED_FILE(cli_config.py argparse),
  # 旧顺序 --keyed-overlap --self-source $SOURCE $FNAME 真跑报
  # "expected one argument"(#1859 C.2 演练断在 1b/3 的实证)。
  ( cd "$REPO/backend" && IP_RADAR_DATA_DIR="$DATA_DIR" \
      "$PY" -m ipdb._eval --keyed-overlap "$DATA_DIR/$FNAME" --self-source "$SOURCE" ) || OVERLAP_RC=$?
fi

# ── 2/3 生效性哨兵(spec §3.2「哨兵 20/20」;T9 CLI,geo_asn 标量轴=N/A,
# 键集口径 coverage_check 由 CLI 分派;rc 契约(T9 落地):pass=False→1,
# N/A→0 不中止)。失败不进 set -e 直杀 —— 回滚指引
# 必须先于退出码给出,人裁才有抓手。
SENTINEL_RC=0
echo
echo "==> 2/3 sentinel: mem_ticket -- $PY -m ipdb._eval --sentinel $SOURCE   # 期望 20/20 pass=True;外包内存量具(#1864)"
if [ "$DRY_RUN" = 1 ]; then
  echo "  [dry-run] cd backend && IP_RADAR_DATA_DIR=$DATA_DIR \\"
  echo "            $PY scripts/mem_ticket.py --source $SOURCE --segment sentinel --budget-mb <预读值> \\"
  echo "            --out $TICKET_DIR/sentinel.json -- $PY -m ipdb._eval --sentinel $SOURCE"
  echo "  [dry-run] 带证据索引的混合源(有 IP 行且有域名 / URL / 文件哈希行)同时抽 20 个 IP 与 20 个查询对象回查, 两腿都过才 rc=0"
elif [ "$KEY_PTR_RC" != 0 ]; then
  echo "  (跳过哨兵: 证据索引指针未建出, 见 1/3 的 FAIL 行)"
elif [ "$OVERLAP_RC" -ne 0 ]; then
  echo "  (跳过哨兵: 键级重合没出数, 见 1b 的 FAIL 行)"
else
  ( cd "$REPO" && export REPO_BACKEND="$REPO/backend" && IP_RADAR_DATA_DIR="$DATA_DIR" \
      "$PY" "$REPO/scripts/mem_ticket.py" --source "$SOURCE" --segment sentinel \
        --budget-mb "$MEMBUDGET" \
        --out "$TICKET_DIR/sentinel.json" \
        -- bash -c 'cd "$REPO_BACKEND" && IP_RADAR_DATA_DIR="$DATA_DIR" "$PY" -m ipdb._eval --sentinel "$SOURCE"' ) || SENTINEL_RC=$?
  if [ "$SENTINEL_RC" -eq 4 ]; then
    echo "FAIL: 哨兵段内存超预算(见 $TICKET_DIR/sentinel.json;child_rc=$(_child_rc_of "$TICKET_DIR/sentinel.json")):拒绝生效(rc=4,独立超预算码 #1864)" >&2
  elif [ "$SENTINEL_RC" -eq 5 ]; then
    echo "FAIL: 量具量不到哨兵段内存(非 shell 进程未被读到过 / smaps_rollup 读不到,见 $TICKET_DIR/sentinel.json):拒绝生效(rc=5,独立未量到码 #1868 P1-2/P1-A)" >&2
  fi
fi

# ── 3/3 gate 提示 + epoch 清理/回滚指引(只提示;不代跑,不自动删除)──
echo
if [ "$DRY_RUN" = 1 ]; then
  echo "==> 3/3 gate 提示 + epoch 清理/回滚指引"
  echo "  [dry-run] 哨兵通过分支: 提示 cd backend && IP_RADAR_EVAL_ENV=gate \\"
  echo "            IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror \\"
  echo "            $PY -m ipdb._eval --gate $SOURCE(不代跑)"
  echo "  [dry-run] 指引块: 清理(保留至 gate 过;rebuild 自 prune)/"
  echo "            回滚(停用 PATCH enabled=false 或 IP_RADAR_PRIVATE_SOURCES / 摘除 rm)"
  echo "  [dry-run] 证据索引指针缺失分支: 不进哨兵也不进 gate, 打印回滚指引后以 rc=1 退出"
  echo "  [dry-run] 键级重合没出数分支: 不进哨兵也不进 gate, 打印回滚指引后以探针 rc 退出"
  echo "  [dry-run] 哨兵未过分支: 不进 gate,打印回滚指引后以哨兵 rc 退出"
  echo
  echo "完成(dry-run)。"
  exit 0
fi

if [ "$KEY_PTR_RC" != 0 ]; then
  echo "==> 3/3 证据索引指针缺失(rc=1): 已跳过哨兵, 不进 gate"
  echo "    fail-closed 语义见 1/3 的 FAIL 行: 无证据≠生效, 带证据索引的源没有"
  echo "    证据索引指针就不算物化成功"
elif [ "$OVERLAP_RC" -ne 0 ]; then
  echo "==> 3/3 键级重合没出数(rc=$OVERLAP_RC): 不进 gate"
  echo "    fail-closed 语义: 探针没出数不能读成「通过」, 没有读数就拒绝生效"
  echo "FAIL: 键级重合没出数(rc=$OVERLAP_RC;rc=2 = 对照闸没过(含源池证据索引缺失)或候选文件认不出键 / 读不到,见上面输出)" >&2
elif [ "$SENTINEL_RC" != 0 ]; then
  echo "==> 3/3 哨兵未过(rc=$SENTINEL_RC): 不进 gate"
  echo "    fail-closed 语义见哨兵输出:not-accused=引擎全静默 /"
  echo "    accused-by-others[...]=他源回声、本源缺席 / NO-MEMBERS / NO-ASSET-AXIS /"
  echo "    NO-KEYS=带证据索引的源没建出证据索引(检查上一步是否走了 rebuild_with_keys)"
else
  echo "==> 3/3 哨兵通过: 提示跑接入关(人裁终局,本脚本不代跑)"
  echo "    cd backend && IP_RADAR_EVAL_ENV=gate \\"
  echo "    IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror \\"
  echo "    $PY -m ipdb._eval --gate $SOURCE"
  echo "    (--gate 先对齐生产镜像(S7)再出双口径报告;报告 gate-$SOURCE-<ts>.md 附 PR)"
  if [ "$IP_ROWS" = "false" ]; then
    echo "    本源没有 IP 行:IP 接入关评不了;键级重合读数见 1b,附 PR 请所有者裁"
  fi
  # 走到哨兵通过分支即 OVERLAP_RC=0(≠0 已被前面 elif 截走),所以只写
  # 「已跑」一条,不设不可达的「未出数」臂(review-1909 P2-1)。
  if [ "$HAS_KEYS" = "true" ]; then
    echo "    键级重合(1b): --keyed-overlap 已跑, 读数见上面 keyed-overlap 输出(只报数, 由人判)"
  fi
  echo "    gate 实跑协议: 测量数据目录须指向 .eval-gate-mirror 同步出的镜像目录"
  echo "    (monthly_eval.sh run_step 同款接线) —— 本脚本应以"
  echo "    IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror 运行使候选物化落镜像工作副本;"
  echo "    --gate 的前置 sync 自动保留候选文件(--exclude=$SOURCE / $SOURCE.*,"
  echo "    与候选豁免同口径;仅覆盖 filename==name house style 源,filename≠源名"
  echo "    的老源会被 gate 以 rc=3 拒绝,不支持镜像流);镜像内其他本地改动"
  echo "    (非生产、非候选)仍会被 --delete-after 清除"
fi

cat <<EOF

── epoch 清理/回滚指引(旧物化产物保留至 gate 过后再清;本脚本不自动删除任何文件)──
  清理(gate 过后): 正常无需手动 —— rebuild 提交后自动 prune 旧 epoch 目录
    (_sources/_lmdb.py rebuild_lmdb 尾部 best-effort prune);崩溃残留
    .new.<pid> staging 由下次进程启动 cleanup_stale 回收。
  回滚(gate 未过,人裁后手动执行):
    停用(保留数据,舰队查询即刻剔除):
      PATCH /api/sources/$SOURCE   body {"enabled": false}
      (set_source_enabled 持久化 source_state.json)
      或遮蔽不入舰队查询: IP_RADAR_PRIVATE_SOURCES=$SOURCE
    摘除(确认弃用;按源真实文件名, 由驱动段报出的 filename 对齐):
      rm -rf "$DATA_DIR/$FNAME".lmdb.* "$DATA_DIR/$FNAME".v6.lmdb.* \
             "$DATA_DIR/$FNAME".strkeys.lmdb.* "$DATA_DIR/$FNAME"
      (匹配的文件族: $FNAME.lmdb.* / $FNAME.v6.lmdb.* / $FNAME.strkeys.lmdb.*)
    未合入的候选: 移除 backend/ipdb/_sources/$SOURCE.py 即回滚。
    声明源: 来源页「移除」即回滚(搬进 sources.d.removed/ 并重扫, 仓内的撤下 PR)。
  修复/迭代后重跑本脚本即可(rebuild 自 prune 上一轮 epoch)。
  当前物化产物(只读列出):
EOF
find "$DATA_DIR" -maxdepth 1 \( -name "$FNAME.lmdb.*" -o -name "$FNAME.v6.lmdb.*" -o -name "$FNAME.strkeys.lmdb.*" -o -name "$FNAME" \) 2>/dev/null | sort | sed 's/^/    /' || true
PTR="$DATA_DIR/$FNAME.lmdb.ptr"
if [ -f "$PTR" ]; then
  echo "    ptr(v4)=$(cat "$PTR")   ptr(v6)=$(cat "$DATA_DIR/$FNAME.v6.lmdb.ptr" 2>/dev/null || echo -)"
fi
if [ "$HAS_KEYS" = "true" ] || [ -f "$KEYS_PTR" ]; then
  echo "    ptr(keys)=$(cat "$KEYS_PTR" 2>/dev/null || echo -)   count(keys)=$(cat "$KEYS_COUNT" 2>/dev/null || echo -)"
fi

echo
if [ "$KEY_PTR_RC" != 0 ]; then
  echo "中止: 证据索引指针未建出, 物化产物保留待人裁(回滚见上)。"
  exit "$KEY_PTR_RC"
fi
if [ "$OVERLAP_RC" -ne 0 ]; then
  echo "中止: 键级重合没出数, 物化产物保留待人裁(回滚见上)。"
  exit "$OVERLAP_RC"
fi
if [ "$SENTINEL_RC" -eq 4 ]; then
  echo "中止: 哨兵段内存超预算(#1864 rc=4), 物化产物保留待人裁(回滚见上)。"
  exit 4
fi
if [ "$SENTINEL_RC" != 0 ]; then
  echo "中止: 哨兵未过,物化产物保留待人裁(回滚见上)。"
  exit "$SENTINEL_RC"
fi
echo "完成。gate 报告过审后源即收录;同批多候选逐个串行跑本流程(spec §3.2)。"
