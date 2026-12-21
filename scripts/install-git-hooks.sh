#!/bin/sh
# install-git-hooks.sh — 装仓内 .githooks/ 的钩子。
#
# post-merge:装全局 ~/.config/git/hooks(那个槽没有身份钩子,覆盖前先备份
# .bak-<时间>)。
# pre-commit(#1267 P1):装到仓本地钩子目录 $(git rev-parse --git-common-dir)/hooks
# (worktree 共用主仓 .git/hooks)。全局 pre-commit 往往是 ident-guard 的包装
# (2026-12-17 曾被旧版安装器覆盖过一次,#1263),任何情况下不碰它;仓本地
# 已有别人的 pre-commit 时只追加一段托管块(装两次只替换块,不重复追加)。
# pre-push(#1780):装全局槽;但只能在 #1782 合入 master 之后装/刷新——
# 安装器拷的是「跑安装器这个检出」里的版本,旧检出拷出去的旧版没有
# fail-open(检出不带 check_prepush.py 时放行),会在别的旧检出里全部拒推
# (2026-12-21 实发:memlock 路被迫 --no-verify)。缺省集里含它,但检出太旧
# 没有这份钩子时跳过不报错(见循环里的 skip)。
set -e

HOOKS_DIR="${HOME}/.config/git/hooks"
mkdir -p "$HOOKS_DIR"

hook_name="$1"
repo_hooks="$(cd "$(dirname "$0")/.." && pwd)/.githooks"
BLOCK_BEGIN='# >>> ip-radar changelog-pre-commit'
BLOCK_END='# <<< ip-radar changelog-pre-commit'

if [ -z "$hook_name" ]; then
  set -- post-merge pre-commit pre-push  # 缺省三个都装(#1263、#1782 评审 P2-5);要装别的再加参数
fi

install_pre_commit() {
  src="$1"
  common="$(git rev-parse --git-common-dir 2>/dev/null)" || {
    echo "not inside a git repo, skip pre-commit" >&2
    return 0
  }
  case "$common" in
    /*) ;;
    *) common="$(pwd)/$common" ;;
  esac
  dst="$common/hooks/pre-commit"
  mkdir -p "$common/hooks"
  # 旧版安装器(≤2026-12-17 上午)会把这份拷进全局槽,盖掉身份守卫包装。
  # 检测到这种机器就提醒从备份恢复;我们自己不去动全局那份。
  if [ -f "$HOOKS_DIR/pre-commit" ] && cmp -s "$HOOKS_DIR/pre-commit" "$src"; then
    echo "WARNING: $HOOKS_DIR/pre-commit looks overwritten by the old installer (identical to .githooks/pre-commit). Restore your ident-guard wrapper from $HOOKS_DIR/pre-commit.bak-*" >&2
  fi
  if [ -f "$dst" ] && cmp -s "$dst" "$src"; then
    echo "unchanged $dst"  # 内容相同跳过,不堆 .bak(2026-12-17 评审③)
    return 0
  fi
  if [ ! -f "$dst" ]; then
    cp "$src" "$dst"
    chmod +x "$dst"
    echo "installed $dst"
    return 0
  fi
  if ! grep -qF "$BLOCK_BEGIN" "$dst"; then
    # 别人的 pre-commit:先备份,再追加托管块(原内容逐字保留,只挂在后面)。
    cp "$dst" "$dst.bak-$(date +%Y%m%d%H%M%S)"
  fi
  if grep -qF "$BLOCK_BEGIN" "$dst"; then
    # 已有托管块:替换块内容,不重复追加。
    awk -v beg="$BLOCK_BEGIN" -v end="$BLOCK_END" '
      index($0, beg) == 1 { inblk = 1; next }
      index($0, end) == 1 { inblk = 0; next }
      !inblk { print }
    ' "$dst" > "$dst.tmp" && mv "$dst.tmp" "$dst"
  fi
  if [ -f "$dst" ] && [ -n "$(tail -c 1 "$dst")" ]; then
    printf '\n' >> "$dst"  # 别人的钩子末行无换行时不把托管块拼进去
  fi
  cat >> "$dst" <<EOF
$BLOCK_BEGIN
_ch="\$(git rev-parse --show-toplevel 2>/dev/null)/.githooks/pre-commit"
if [ -f "\$_ch" ]; then "\$_ch" "\$@" || exit 1; fi
exit 0
$BLOCK_END
EOF
  chmod +x "$dst"
  echo "installed $dst"
}

for h in "$@"; do
  src="$repo_hooks/$h"
  if [ ! -f "$src" ]; then
    if [ "$h" = pre-push ] && [ -z "$hook_name" ]; then
      # 缺省集里的 pre-push:检出太旧(早于 #1782 合入)没有这份钩子时跳过,
      # 不让缺省安装整条退 1;也不该把旧检出的任何东西拷进全局槽。
      echo "no $src in this checkout (commit predates the #1782 merge), skip pre-push" >&2
      continue
    fi
    echo "no such hook in repo: $src" >&2
    exit 1
  fi
  if [ "$h" = pre-commit ]; then
    install_pre_commit "$src"
    continue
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
