#!/bin/sh
# install-git-hooks.sh — 把仓内 .githooks/ 的钩子装到用户全局钩子目录。
#
# 全局 core.hooksPath 已指向 ~/.config/git/hooks(身份守卫 ident-guard.sh 在那),
# 所以钩子装到那里而不是仓内 .git/hooks。已存在的同名钩子先备份再覆盖
# (备份名 post-merge.bak-<时间>)。
set -e

HOOKS_DIR="${HOME}/.config/git/hooks"
mkdir -p "$HOOKS_DIR"

hook_name="$1"
repo_hooks="$(cd "$(dirname "$0")/.." && pwd)/.githooks"

if [ -z "$hook_name" ]; then
  set -- post-merge pre-commit  # 缺省两个都装(#1263);要装别的再加参数
fi

for h in "$@"; do
  src="$repo_hooks/$h"
  if [ ! -f "$src" ]; then
    echo "no such hook in repo: $src" >&2
    exit 1
  fi
  dst="$HOOKS_DIR/$h"
  if [ -f "$dst" ] && cmp -s "$dst" "$src"; then
    echo "unchanged $dst"  # 内容相同跳过,不堆 .bak(2026-12-17 评审③)
    continue
  fi
  if [ -f "$dst" ]; then
    cp "$dst" "$dst.bak-$(date +%Y%m%d%H%M%S)"
  fi
  cp "$src" "$dst"
  chmod +x "$dst"
  echo "installed $dst"
done

# 装完核一下全局 core.hooksPath(评审③:配置不指这里时钩子根本不生效,
# 别只打印 installed 让人以为装上了)。
configured="$(git config --global --get core.hooksPath 2>/dev/null || true)"
if [ "$configured" != "$HOME/.config/git/hooks" ]; then
  echo "WARNING: global core.hooksPath is '$configured', not $HOME/.config/git/hooks — the installed hooks will not run until you fix it (git config --global core.hooksPath ~/.config/git/hooks)" >&2
fi
