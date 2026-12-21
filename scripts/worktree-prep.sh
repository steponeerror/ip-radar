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
# 每次拷贝后在 $wt/.worktree-prep/ 里记一份安装指纹 = 主检出对应 package-lock.json
# 的 sha256;后续运行发现「副本在但指纹缺失或不一致」就自动删旧拷新并打印原因。
# 指纹文件放 node_modules 外面(工作树根下的 .worktree-prep/),npm ci 整目录重建
# node_modules 时不会把它抹掉。--overwrite 仍保留为无条件强制。单文件状态近似:
# 只盯 lockfile 哈希,不追 node_modules 内部漂移——拷贝是整目录快照,lockfile 是
# 它的确定性来源;主检出手工动过 node_modules 而不动 lockfile 的场景用 --overwrite。
#
# 主检出定位:用 --git-common-dir(worktree 里它指向主检出 .git,主检出里等于 --git-dir)
# 上溯主检出根——**不能**用 --show-toplevel:脚本随仓提交,worktree 里也有一份,
# 从 worktree 自调时 show-toplevel 解析成 worktree 自身,主检出件全被误判 SKIP
# (2026-11-15 setup-dedup worker 实锤:两处 node_modules 打 SKIP → e2e 假红)。
# IP_RADAR_PREP_MAIN_ROOT:测试参数缝(#1754 先例),设了就跳过 git 定位直接用,
# 生产不设、行为不变。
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
fi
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

state_dir="$wt/.worktree-prep"

# _desired_id <src-dir>:安装指纹 = 确定性来源(lockfile,退 package.json)的 sha256
_desired_id() {
  local basis="$(dirname "$1")/package-lock.json"  # 确定性来源在 node_modules 旁,不在里面
  [ -f "$basis" ] || basis="$1/package.json"
  if [ -f "$basis" ]; then sha256sum "$basis" | cut -d' ' -f1; else echo "no-basis"; fi
}

for rel in ops/node_modules frontend/node_modules; do  # #412 单包 + #420 frontend 面(rebase 合并解)
  src="$main_root/$rel"
  dst="$wt/$rel"
  key="$(echo "$rel" | tr / _)"
  state="$state_dir/$key"
  if [ ! -d "$src" ]; then
    echo "SKIP(主检出也没有): $rel"
    continue
  fi
  desired="$(_desired_id "$src")"
  recorded=""
  [ -f "$state" ] && recorded="$(cat "$state")"
  if [ "$overwrite" = 1 ] && [ -d "$dst" ]; then
    rm -rf "$dst"
    mkdir -p "$(dirname "$dst")"
    cp -r "$src" "$dst"
    mkdir -p "$state_dir"; printf '%s\n' "$desired" > "$state"
    echo "OVERWRITTEN: $rel -> $dst"
  elif [ ! -d "$dst" ]; then
    mkdir -p "$(dirname "$dst")"
    cp -r "$src" "$dst"
    mkdir -p "$state_dir"; printf '%s\n' "$desired" > "$state"
    echo "COPIED: $rel -> $dst"
  elif [ "$recorded" != "$desired" ]; then
    # #1780:副本在但指纹缺失(升级前拷的老副本)或不一致(依赖升级合入)→ 删旧拷新
    rm -rf "$dst"
    mkdir -p "$(dirname "$dst")"
    cp -r "$src" "$dst"
    mkdir -p "$state_dir"; printf '%s\n' "$desired" > "$state"
    if [ -z "$recorded" ]; then
      echo "REFRESHED(无指纹,按陈旧处理): $rel -> $dst"
    else
      echo "REFRESHED(lockfile 哈希 $recorded -> $desired,依赖升级后自动刷新): $rel -> $dst"
    fi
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
