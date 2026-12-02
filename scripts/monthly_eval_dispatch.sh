#!/usr/bin/env bash
# monthly_eval_dispatch.sh — 月轮派发壳(#752 ③):fetch → 独立 detached
# worktree(.worktrees/monthly-eval)→ 在 worktree 里跑 scripts/monthly_eval.sh。
#
# 为什么独立 detached worktree(2026-12-01 事故的直接教训):月轮在主检出
# 工作区跑时,白天任何未提交改动都会触发「工作区未 clean」守卫拒跑
# (12-01 月轮被挡,镜像同步一起陪葬,漏跑当天无人知);搬到独立 worktree
# 后,守卫从「在 master 且 clean」改为「HEAD == origin/master 且 clean」
# (detached HEAD 不叫 master,守卫必须认 detached——monthly_eval.sh 内
# 已改),主检出工作区从此与月轮解耦。
#
# 断史红线(monthly_eval.sh 头注):temporal 腿需 ≥2 个 model 轮历史。
# 首建 worktree 时从主检出播种 backend/data/eval/monthly/(此后历史在
# worktree 里逐轮累积;主检出副本不再增长,不是双写——消费方读 worktree)。
# 数据目录 55GB 镜像不随 worktree 复制:monthly_eval.sh 检出 worktree 时
# 缺省 DATA_DIR 自查 git-common-dir 指主检出 .eval-prod-data。
#
# 已存在登记 worktree → checkout --detach origin/master(不 clean 不删:
# untracked 的评估历史是断史红线的命根)。
# 用法: scripts/monthly_eval_dispatch.sh [monthly_eval.sh 的参数...]
#   (prod-host、--dry-run 原样透传)
# 自验: bash -n scripts/monthly_eval_dispatch.sh
set -euo pipefail

MAIN=$(cd "$(dirname "$0")/.." && git rev-parse --show-toplevel)
WT="$MAIN/.worktrees/monthly-eval"

echo "main:  $MAIN"
echo "tree:  $WT"

git -C "$MAIN" fetch origin master

registered() {  # registered <wt路径> — 是否登记在案的 worktree
  git -C "$MAIN" worktree list --porcelain \
    | grep -q "^worktree $(realpath -m "$1")\$"
}

if [ -d "$WT" ] && registered "$WT"; then
  git -C "$WT" checkout --detach origin/master
elif [ -e "$WT" ]; then
  echo "拒绝: $WT 存在但不是登记的 worktree(人看一眼,别自动删)" >&2
  exit 1
else
  mkdir -p "$MAIN/.worktrees"
  git -C "$MAIN" worktree add --detach "$WT" origin/master
  # 断史红线播种(temporal 腿 ≥2 轮 model 历史;只播一次,此后在
  # worktree 里累积):
  if [ -d "$MAIN/backend/data/eval/monthly" ] \
     && [ ! -d "$WT/backend/data/eval/monthly" ]; then
    mkdir -p "$WT/backend/data/eval"
    cp -a "$MAIN/backend/data/eval/monthly" "$WT/backend/data/eval/"
    echo "==> 评估历史播种: $MAIN/backend/data/eval/monthly -> $WT/backend/data/eval/monthly(断史红线)"
  fi
fi

exec bash "$WT/scripts/monthly_eval.sh" "$@"
