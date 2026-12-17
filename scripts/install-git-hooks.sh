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
  set -- post-merge  # 缺省只装 post-merge;要装别的再加参数
fi

for h in "$@"; do
  src="$repo_hooks/$h"
  if [ ! -f "$src" ]; then
    echo "no such hook in repo: $src" >&2
    exit 1
  fi
  dst="$HOOKS_DIR/$h"
  if [ -f "$dst" ]; then
    cp "$dst" "$dst.bak-$(date +%Y%m%d%H%M%S)"
  fi
  cp "$src" "$dst"
  chmod +x "$dst"
  echo "installed $dst"
done
