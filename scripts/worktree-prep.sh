#!/usr/bin/env bash
# worktree-prep.sh — 给特性分支 worktree 补齐 gitignored 运行件(2026-11-15 retro 立)
# 反向指引(#511,2026-11-27):从零接线(backend/.venv 的 venv+pip、docs/ 符号链接、
# 联网 npm ci)归 scripts/worktree_init.sh;本脚本只管把主检出的现成运行件拷过来。
# 用法: scripts/worktree-prep.sh [--overwrite] <worktree-dir>
# 背景:托管/手工 worktree 不带主检出的 untracked 运行件;漏拷会造成大片假红:
#   - ops/node_modules 缺 → e2e spawn agent 崩、v2 测试/管线全崩(2026-11-15 两踩
#     = 双 node_modules 时代旧坑;#412 起单包单根,只剩一处要拷)
#   - frontend/node_modules 缺 → vitest/tsc 跑不了(#420 起纳入拷贝家族)
# backend/.venv 不拷(几 GB,拷不起);跑后端测试用主检出解释器+cwd 切 worktree backend/
# (见 AGENTS.md worktree 规则)。本脚本幂等:内容一致则跳过。
# --overwrite(2026-11-17 #356 delta P2-③):已在件先删再拷=用主检出副本覆写。防候选
# node_modules 投毒:演化循环护栏在候选树内跑,而 node_modules 是 gitignored、
# diff 闸两腿看不见它——驱动器在护栏块前用 --overwrite 重跑本脚本把运行件打回主检出态。
#
# 陈旧自检(#1780,2026-12-21:#1751 依赖升级合入后 11 个工作树全是旧 pi-ai,
# 本脚本对已存在副本只报「OK(已在)」,ops 轮 3 failed + 4 errors 假红):
# 每次拷贝后在状态目录里记双因子指纹:主检出的确定性来源(package-lock.json,
# 退 package.json)与实装清单(node_modules/.package-lock.json,npm 自己写的
# 实装账)两行哈希;后续运行按两档判定(详见 _hash_of 旁注释):
#   实装清单变 → 副本真旧,REFRESHED 删旧拷新;
#   只 lockfile 变 → 主检出拉了新 lockfile 还没 npm ci(自己陈旧),不动副本,
#   报「先在主检出 npm ci」——不把陈旧实装盖成「新鲜」章(P1-3,#1751 同形假红)。
# 指纹文件放 node_modules 外面、且在工作树外(git 管理目录 $(git rev-parse
# --absolute-git-dir)/worktree-prep/,review #1781 P1-2):npm ci 整目录重建
# node_modules 时不会把它抹掉;git status 天然看不见,不污染候选提交、不挡
# git worktree remove;wt 不是 git 仓时(仅测试)退回 $wt/.worktree-prep。
# 工作树内自行 npm ci 后指纹不再对应副本内容(护栏前的 --overwrite 能兜住);
# 要回主检出态用 --overwrite。
# --overwrite 仍保留为无条件强制;主检出手工动过 node_modules 而两处清单都不动的
# 场景(内部漂移)也用它。
#
# 主检出定位:用 --git-common-dir(worktree 里它指向主检出 .git,主检出里等于 --git-dir)
# 上溯主检出根——**不能**用 --show-toplevel:脚本随仓提交,worktree 里也有一份,
# 从 worktree 自调时 show-toplevel 解析成 worktree 自身,主检出件全被误判 SKIP
# (2026-11-15 setup-dedup worker 实锤:两处 node_modules 打 SKIP → e2e 假红)。
# IP_RADAR_PREP_MAIN_ROOT:测试参数缝(#1754 先例),设了就跳过 git 定位直接用,
# 生产不设、行为不变;设了但不像主检出(无 ops/package.json)直接退 2(review
# #1781 P2-5,防环境残留变量把生产路径静默指向错根)。
set -euo pipefail

self_dir="$(cd "$(dirname "$0")" && pwd)"
main_root="${IP_RADAR_PREP_MAIN_ROOT:-}"
if [ -z "$main_root" ]; then
  common_dir="$(git -C "$self_dir" rev-parse --git-common-dir 2>/dev/null || true)"
  case "$common_dir" in
    /*) : ;;
    *) common_dir="$self_dir/$common_dir" ;;  # 相对路径(主检出里 .git 即字面量)
  esac
  main_root="$(cd "$(dirname "$common_dir")" && pwd)"
else
  # P2-5:参数缝设了也要像个主检出才信
  [ -f "$main_root/ops/package.json" ] || { echo "IP_RADAR_PREP_MAIN_ROOT 不像主检出(缺 ops/package.json): $main_root" >&2; exit 2; }
fi
main_root="$(cd "$main_root" && pwd -P)"
wt=""
overwrite=0
for a in "$@"; do
  case "$a" in
    --overwrite) overwrite=1 ;;
    *) wt="$a" ;;
  esac
done
[ -n "$wt" ] || { echo "用法: scripts/worktree-prep.sh [--overwrite] <worktree-dir>" >&2; exit 2; }

[ -d "$wt" ] || { echo "worktree 目录不存在: $wt" >&2; exit 2; }
wt="$(cd "$wt" && pwd -P)"
# wt == 主检出守卫(review #1781 P1-1,同款见 worktree_init.sh,2026-11-03 判例):
# 不拦的话陈旧分支的 rm -rf "$dst" 会把主检出自己的 node_modules 删光,而主检出
# 是所有工作树的唯一拷贝源。
if [ "$wt" = "$main_root" ]; then
  echo "目标就是主检出,拒绝 prep(会删光主检出 node_modules): $wt" >&2
  exit 2
fi

# 状态目录进 git 管理目录(P1-2);不是 git 仓时退回工作树根(仅测试可达)
wt_git_dir="$(git -C "$wt" rev-parse --absolute-git-dir 2>/dev/null || true)"
state_dir="${wt_git_dir:-$wt/.worktree-prep}/worktree-prep"

# _hash_of <file>:文件 sha256,缺文件回 none(哨兵,与空串区分)
_hash_of() {
  if [ -f "$1" ]; then sha256sum "$1" | cut -d' ' -f1; else echo none; fi
}

# 双因子指纹(review #1781 P1-3):state 文件两行 = <确定性来源哈希> <实装清单哈希>。
# 判定分两档:
#   - 实装清单(.package-lock.json,npm 自己写的实装账)哈希变 = 主检出重装过,
#     副本内容确实旧了 → REFRESHED 删旧拷新;
#   - 只 lockfile 变、实装清单没变 = 主检出拉了新 lockfile 还没 npm ci(自己陈旧),
#     此时拷过去的就是陈旧实装 → 不动副本,报「主检出 node_modules 陈旧,先 npm ci」。
# 实装清单缺失时(如 frontend 面)退回 lockfile 单因子,行为同 #1780 初版。

for rel in ops/node_modules frontend/node_modules; do  # #412 单包 + #420 frontend 面(rebase 合并解)
  src="$main_root/$rel"
  dst="$wt/$rel"
  key="$(echo "$rel" | tr / _)"
  state="$state_dir/$key"
  if [ ! -d "$src" ]; then
    echo "SKIP(主检出也没有): $rel"
    continue
  fi
  basis="$main_root/$(dirname "$rel")/package-lock.json"
  [ -f "$basis" ] || basis="$main_root/$(dirname "$rel")/package.json"
  desired_basis="$(_hash_of "$basis")"        # 确定性来源(lockfile,退 package.json)
  desired_hidden="$(_hash_of "$src/.package-lock.json")"  # npm 实装清单
  recorded_basis=""; recorded_hidden=""
  if [ -f "$state" ]; then
    recorded_basis="$(sed -n 1p "$state")"
    recorded_hidden="$(sed -n 2p "$state")"
  fi
  _record() { mkdir -p "$state_dir"; printf '%s\n%s\n' "$desired_basis" "$desired_hidden" > "$state"; }
  if [ "$overwrite" = 1 ] && [ -d "$dst" ]; then
    rm -rf "$dst"
    mkdir -p "$(dirname "$dst")"
    cp -r "$src" "$dst"
    _record
    echo "OVERWRITTEN: $rel -> $dst"
  elif [ ! -d "$dst" ]; then
    mkdir -p "$(dirname "$dst")"
    cp -r "$src" "$dst"
    _record
    echo "COPIED: $rel -> $dst"
  elif [ "$recorded_hidden" != "$desired_hidden" ]; then
    # #1780/#1781:实装清单变(主检出重装过)或无指纹(升级前老副本)→ 删旧拷新
    rm -rf "$dst"
    mkdir -p "$(dirname "$dst")"
    cp -r "$src" "$dst"
    _record
    if [ -z "$recorded_hidden" ]; then
      echo "REFRESHED(无指纹,按陈旧处理): $rel -> $dst"
    else
      echo "REFRESHED(实装清单哈希 $recorded_hidden -> $desired_hidden,主检出重装后自动刷新): $rel -> $dst"
    fi
  elif [ "$recorded_basis" != "$desired_basis" ]; then
    # P1-3:lockfile 变但实装清单没变 = 主检出拉了新 lockfile 还没 npm ci,自己陈旧。
    # 拷过去的就是陈旧实装,会把旧副本盖成「新鲜」——不动副本,报原因。
    echo "主检出 node_modules 陈旧(lockfile 已变但实装清单未变),先在主检出 ops/ 跑 npm ci 再 prep: $rel(未动副本)"
  else
    echo "OK(已在): $rel"
  fi
done
echo "worktree 运行件就绪: $wt(主检出: $main_root)"
# docs 符号链接提醒(#1499 事故,2026-12-20):工作树里的 docs 若指向主检出
# 文档仓,在里面 mv/rm/清理会穿过链接把真文档仓搬走;本脚本不建这个链接,
# 但在场就提醒一句,防后续清理动作误伤。
if [ -L "$wt/docs" ]; then
  echo "提醒: $wt/docs 指向主检出文档仓($(readlink "$wt/docs")),别在里面删改/搬移(#1499 事故)"
elif [ -e "$wt/docs" ]; then
  echo "提醒: $wt/docs 是实体目录(不是文档仓,多半是测试写出的工件,可删)(#1499 事故)"
fi
