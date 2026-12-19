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
print("keys_ptr=" + str(ptr_path(kb)))
print("keys_count=" + str(count_path(kb)))
'
echo
echo "==> 1/3 fetch+rebuild: $PY -c <driver> $SOURCE   # download()+rebuild_with_keys() 经 ipdb._registry"
# 证据索引指针断言(#1057):带证据索引的源 rebuild_with_keys 之后必须有
# <数据文件名>.strkeys.lmdb.ptr(整数纪元)。文件名不按源名猜 —— 由
# 驱动段直接报 src.filename 与真实路径(ransomware_live.jsonl /
# threatfox.csv 等 filename≠源名的源照常命中)。缺失或无效 → 跳过哨兵,
# 先印回滚指引再 rc=1 退出(回滚指引在前、退出码在后)。
FNAME="$SOURCE"
HAS_KEYS="false"
KEYS_PTR="$DATA_DIR/$FNAME.strkeys.lmdb.ptr"
KEYS_COUNT="$DATA_DIR/$FNAME.strkeys.lmdb.count"
KEY_PTR_RC=0
if [ "$DRY_RUN" = 1 ]; then
  echo "  [dry-run] cd backend && IP_RADAR_DATA_DIR=$DATA_DIR \\"
  echo "            $PY -c <driver> $SOURCE"
  echo "  [dry-run] 带证据索引的源驱动后校验 <filename>.strkeys.lmdb.ptr 为有效整数纪元并打印 ptr(keys) 与 count(keys);缺失或无效则跳过哨兵、先印回滚指引后以 rc=1 退出"
else
  DRIVER_OUT=""
  _driver_rc=0
  # `|| _driver_rc=$?` 让 set -e 不在这一行直接退出:命令替换的输出照常赋给
  # DRIVER_OUT(#1057 评审 P2-3),下面先把它印出来,再按原退出码中止 ——
  # 长下载 / 重建中途失败时,失败前打出的进度行不会跟着丢。
  DRIVER_OUT="$(cd "$REPO/backend" && IP_RADAR_DATA_DIR="$DATA_DIR" "$PY" -c "$DRIVER" "$SOURCE")" || _driver_rc=$?
  printf '%s\n' "$DRIVER_OUT"
  if [ "$_driver_rc" -ne 0 ]; then
    echo "FAIL: 驱动段(取数 + 重建)以退出码 $_driver_rc 结束,上面是它截至失败时的输出" >&2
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

# ── 2/3 生效性哨兵(spec §3.2「哨兵 20/20」;T9 CLI,geo_asn 标量轴=N/A,
# 键集口径 coverage_check 由 CLI 分派;rc 契约(T9 落地):pass=False→1,
# N/A→0 不中止)。失败不进 set -e 直杀 —— 回滚指引
# 必须先于退出码给出,人裁才有抓手。
SENTINEL_RC=0
echo
echo "==> 2/3 sentinel: $PY -m ipdb._eval --sentinel $SOURCE   # 期望 20/20 pass=True"
if [ "$DRY_RUN" = 1 ]; then
  echo "  [dry-run] cd backend && IP_RADAR_DATA_DIR=$DATA_DIR \\"
  echo "            $PY -m ipdb._eval --sentinel $SOURCE"
  echo "  [dry-run] 混合带证据索引的源(有 IP 行且有域名 / URL / 文件哈希行)同时抽 20 个 IP 与 20 个查询对象回查, 两腿都过才 rc=0"
elif [ "$KEY_PTR_RC" != 0 ]; then
  echo "  (跳过哨兵: 证据索引指针未建出, 见 1/3 的 FAIL 行)"
else
  ( cd "$REPO/backend" && IP_RADAR_DATA_DIR="$DATA_DIR" \
      "$PY" -m ipdb._eval --sentinel "$SOURCE" ) || SENTINEL_RC=$?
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
  echo "  [dry-run] 哨兵未过分支: 不进 gate,打印回滚指引后以哨兵 rc 退出"
  echo
  echo "完成(dry-run)。"
  exit 0
fi

if [ "$KEY_PTR_RC" != 0 ]; then
  echo "==> 3/3 证据索引指针缺失(rc=1): 已跳过哨兵, 不进 gate"
  echo "    fail-closed 语义见 1/3 的 FAIL 行: 无证据≠生效, 带证据索引的源没有"
  echo "    证据索引指针就不算物化成功"
elif [ "$SENTINEL_RC" != 0 ]; then
  echo "==> 3/3 哨兵未过(rc=$SENTINEL_RC): 不进 gate"
  echo "    fail-closed 语义见哨兵输出:not-accused=引擎全静默 /"
  echo "    accused-by-others[...]=他源回声、本源缺席 / NO-MEMBERS / NO-ASSET-AXIS /"
  echo "    NO-KEYS=带证据索引的源证据索引没建出来(检查上一步是否走了 rebuild_with_keys)"
else
  echo "==> 3/3 哨兵通过: 提示跑接入关(人裁终局,本脚本不代跑)"
  echo "    cd backend && IP_RADAR_EVAL_ENV=gate \\"
  echo "    IP_RADAR_DATA_DIR=<repo>/.eval-gate-mirror \\"
  echo "    $PY -m ipdb._eval --gate $SOURCE"
  echo "    (--gate 先对齐生产镜像(S7)再出双口径报告;报告 gate-$SOURCE-<ts>.md 附 PR)"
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
if [ "$SENTINEL_RC" != 0 ]; then
  echo "中止: 哨兵未过,物化产物保留待人裁(回滚见上)。"
  exit "$SENTINEL_RC"
fi
echo "完成。gate 报告过审后源即收录;同批多候选逐个串行跑本流程(spec §3.2)。"
