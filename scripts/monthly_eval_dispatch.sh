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
# 数据目录(约 9 GB,2026-12-24 实测 du = 9.2G,旧注「55GB」作废)镜像不随
# worktree 复制:monthly_eval.sh 检出 worktree 时
# 缺省 DATA_DIR 自查 git-common-dir 指主检出 .eval-prod-data。
#
# 已存在登记 worktree → checkout --detach origin/master(不 clean 不删:
# untracked 的评估历史是断史红线的命根)。
# 用法: scripts/monthly_eval_dispatch.sh [monthly_eval.sh 的参数...]
#   (prod-host、--dry-run / --no-publish 原样透传)
# 自验: bash -n scripts/monthly_eval_dispatch.sh
set -euo pipefail

MAIN=$(cd "$(dirname "$0")/.." && git rev-parse --show-toplevel)
WT="$MAIN/.worktrees/monthly-eval"

echo "main:  $MAIN"
echo "tree:  $WT"

git -C "$MAIN" fetch origin master

registered() {  # registered <wt路径> — 是否登记在案的 worktree
  # 评审记一笔(修批落地):原 `--porcelain | grep -q` 在 pipefail 下列表很大
  # 时理论上 SIGPIPE rc=141 → 误报「不是登记的 worktree」。改为先整读进
  # 变量再逐行精确比对(锚形 ^worktree <path>$ 语义保持,不吃 SIGPIPE)。
  local list want line
  list=$(git -C "$MAIN" worktree list --porcelain)
  want="worktree $(realpath -m "$1")"
  while IFS= read -r line; do
    [ "$line" = "$want" ] && return 0
  done <<< "$list"
  return 1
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

# 评审 P0-1(修批必改 1):exec 前必须切进 worktree——monthly_eval.sh 的
# REPO=$(git rev-parse --show-toplevel) 按当前目录找仓根,不 cd 的话月轮
# 全在主检出跑(worktree 白建,「工作区脏挡掉月轮」原样重演;服务单元的
# WorkingDirectory 也是主检出)。cd 后 REPO=worktree,守卫与报告全落
# worktree;MAIN_ROOT(git-common-dir 上溯)仍是主检出,约 9 GB 镜像不复制
# 的设计照旧成立。级联测试钉:dispatch 后 rev-parse --show-toplevel == WT。
cd "$WT"
exec bash "$WT/scripts/monthly_eval.sh" "$@"
