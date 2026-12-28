#!/usr/bin/env bash
# eval 同数据重跑比对(#757 笔 3;可复用 —— 任何 verdict 层改动都要跑它)
#
# 用法(在特性 worktree 根或主检出根跑):
#   scripts/eval_rerun_diff.sh --base-sha <改动前 sha> \
#     [--seed 20261202] [--sources "源名1 源名2 ..."] [--out <输出目录>]
#   --sources 缺省 = 登记表现算的全部公开源(现 97 个),逐源跑、比对慢;
#   只看几个源就显式给 --sources。
#
# 做什么:同一个 seed + 同一份生产镜像数据(.eval-prod-data,只读)上,
# 在「改动前」worktree(.worktrees/base-<sha8>,缺则自动从该 sha 建)与
# 当前仓树各跑一遍 `run_for_source(源, run_seed=seed)`,然后逐源
# diff <(json.tool old) <(json.tool new)。
#
# 注意:两侧行都经 run_for_source 的 run_seed 形参注入,不走 CLI 的
# --run-seed——#757 修批之前旧侧 CLI 会静默丢弃旗标(每次 randbits(64)),
# 而 run_seed 形参在旧侧就已存在,程序化注入对两侧行同样有效。
#
# 期望 diff 形状(verdict 层改动):
#   - 受影响源:diff 只许 verdict 三键(state/insufficient/action)变化
#     + 新增测量条件键;metrics 八键、suspicion_flags、sampling_fingerprint、
#     candidate_n、run_seed、sampling_stats 逐字节相同。多出任何别的行 = 红。
#   - 对照源(不受影响的源):整份相同(或只差新增键)。
#   - --all 腿自 #1422 起接 --run-seed,但逐源跑仍是本脚本的单位。
#
# 输出落 <主检出>/dev/eval-rerun-<时间戳>/(dev/ 是 gitignore 的一次性数据区,
# 不落 /tmp —— 文件放置规范 2026-10-28 / 2026-11-26)。
set -uo pipefail

SEED="20261202"
SRCS=""
BASE_SHA=""
OUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --base-sha) BASE_SHA="$2"; shift 2 ;;
    --seed) SEED="$2"; shift 2 ;;
    --sources) SRCS="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

# 主检出根(worktree 里跑也能定位):git-common-dir 的上级
GIT_COMMON="$(git rev-parse --path-format=absolute --git-common-dir)"
MAIN="$(dirname "$GIT_COMMON")"
PY="$MAIN/backend/.venv/bin/python"
DATA_DIR="$MAIN/.eval-prod-data"
[ -x "$PY" ] || { echo "FATAL: venv 解释器不存在: $PY" >&2; exit 1; }
[ -d "$DATA_DIR" ] || { echo "FATAL: 镜像数据目录不存在: $DATA_DIR" >&2; exit 1; }

if [ -z "$BASE_SHA" ]; then
  echo "FATAL: --base-sha <改动前 sha> 必填(对拍要有一个『改动前』基线)" >&2
  exit 2
fi

# 「改动前」worktree:缺则从该 sha 建 detached 检出(目录名取 sha 前 8 位)
SHA8="$(printf '%s' "$BASE_SHA" | cut -c1-8)"
BASE_WT="$MAIN/.worktrees/base-$SHA8"
if [ ! -d "$BASE_WT" ]; then
  git -C "$MAIN" worktree add "$BASE_WT" --detach "$BASE_SHA" || exit 1
fi

TS="$(date +%Y%m%d-%H%M%S)"
OUT="${OUT:-$MAIN/dev/eval-rerun-$TS}"
mkdir -p "$OUT/old" "$OUT/new"

CUR="$(git rev-parse --show-toplevel)"
NEW_BACKEND="$(cd "$CUR/backend" && pwd)"
OLD_BACKEND="$BASE_WT/backend"

# 缺省源清单现算(#2180):登记表静态派生公开源名;路径指向当前仓树,
# worktree 里跑也取本树的登记面(解释器仍是主检出 venv 的 $PY,静态遍历
# 不 import ipdb,不受两侧仓树差异影响)。
if [ -z "$SRCS" ]; then
  SRCS="$("$PY" - "$CUR" <<'PYEOF'
import sys
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0, str(repo / "scripts"))
from check_source_counts import derive_counts
c = derive_counts(
    sources_dir=repo / "backend/ipdb/_sources",
    tokens_path=repo / "backend/ipdb/_tokens.py",
    declarations_dir=repo / "backend/ipdb/sources.d")
print(" ".join(c["public_names"]))
PYEOF
)" || { echo "FATAL: 源清单现算失败(登记表遍历红,见 check_source_counts.py)" >&2; exit 1; }
  echo "==> 缺省源清单(现算 $(printf '%s\n' "$SRCS" | wc -w) 个公开源;--sources 可覆盖)"
fi

for side in old new; do
  if [ "$side" = old ]; then B="$OLD_BACKEND"; else B="$NEW_BACKEND"; fi
  echo "==> [$side] backend = $B"
  for s in $SRCS; do
    echo "    run $s"
    JS="$(cd "$B" && IP_RADAR_EVAL_ENV=dev IP_RADAR_EVAL_DIR="$OUT/$side" \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      "$PY" -c 'import sys
from ipdb._eval.__main__ import run_for_source, _real_registry
reg = _real_registry()
reg.load_db()   # main() 的无条件前置,这里照做
md, js, v = run_for_source(sys.argv[1], registry=reg, run_seed=int(sys.argv[2]))
print(js)' "$s" "$SEED")" || { echo "FAIL $side $s" | tee -a "$OUT/failures.txt"; continue; }
    cp "$JS" "$OUT/$side/$s.json" || echo "FAIL $side $s (copy)" | tee -a "$OUT/failures.txt"
  done
done

echo ""
echo "==> 逐源 diff(old → new;输出同时存 $OUT/diff.txt)"
: > "$OUT/diff.txt"
rc=0
for s in $SRCS; do
  echo "== $s" | tee -a "$OUT/diff.txt"
  diff <("$PY" -m json.tool "$OUT/old/$s.json") \
       <("$PY" -m json.tool "$OUT/new/$s.json") | tee -a "$OUT/diff.txt"
done
echo ""
echo "结果目录: $OUT(diff 汇总: $OUT/diff.txt;失败清单(如有): $OUT/failures.txt)"
