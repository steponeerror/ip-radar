#!/bin/sh
# install_docs_pitfalls_hook.sh — 给嵌套文档仓(docs/)的本地 pre-commit 装「踩坑表结构闸」托管块。
# 票 #2005(2026-12-25 correct,错类 4):踩坑表的新行两次被追加到表格外面,渲染不进表格。
#
# 用法: sh scripts/install_docs_pitfalls_hook.sh [文档仓根]      缺省 = 本脚本上两级的 docs/
#
# 钩子体:python3 <主仓>/scripts/check_tool_pitfalls_table.py --docs <文档仓根> --staged
#   只在 agents/tool-pitfalls.md 进了暂存区时才查,结构红就挡下提交。
# 生效路径:开发机 core.hooksPath 指向全局槽 ~/.config/git/hooks,那边的包装先过身份守卫、
#   再串仓本地同名钩子——所以装在文档仓的 .git/hooks/pre-commit 里就会跑(与主仓 pre-commit 托管块同一机制,
#   见 docs/agents/git-hooks.md)。
# 幂等:托管块已存在就整块替换、不重复追加;别人的原有内容逐字保留,首次追加前备份 .bak-<时间>。
# 与 scripts/install-git-hooks.sh 分开:那边按「钩子名 = .githooks/下的文件」派发、写死主仓位置,
#   文档仓是另一个仓,单独一个带路径参数的小安装器更好测(test_install_docs_pitfalls_hook.py)。
set -e

here="$(cd "$(dirname "$0")/.." && pwd)"
docs="${1:-$here/docs}"
# 烘进钩子里的必须是绝对路径:git 跑钩子时 cwd = 文档仓根,相对路径会在仓里再找一层 docs/ 而找不到,
# 钩子静默跳过(2026-12-25 首次真装时就踩了:传了 docs,提交时打出「没有 docs/agents/…,跳过」)
[ -e "$docs/.git" ] || { echo "no nested docs repo at $docs, skip" >&2; exit 0; }
docs="$(cd "$docs" && pwd)"
checker="$here/scripts/check_tool_pitfalls_table.py"
[ -f "$checker" ] || { echo "no checker at $checker" >&2; exit 1; }
common="$(git -C "$docs" rev-parse --git-common-dir)"
case "$common" in /*) ;; *) common="$docs/$common" ;; esac
dst="$common/hooks/pre-commit"
mkdir -p "$common/hooks"

BLOCK_BEGIN='# >>> ip-radar pitfalls-table'
BLOCK_END='# <<< ip-radar pitfalls-table'
if [ -f "$dst" ] && grep -qF "$BLOCK_BEGIN" "$dst"; then
  # 已有托管块:剥掉旧块,下面重新追加(不重复)。
  awk -v beg="$BLOCK_BEGIN" -v end="$BLOCK_END" '
    index($0, beg) == 1 { inblk = 1; next }
    index($0, end) == 1 { inblk = 0; next }
    !inblk { print }
  ' "$dst" > "$dst.tmp" && mv "$dst.tmp" "$dst"
elif [ -f "$dst" ]; then
  cp "$dst" "$dst.bak-$(date +%Y%m%d%H%M%S)"
fi
if [ -f "$dst" ] && [ -n "$(tail -c 1 "$dst")" ]; then
  printf '\n' >> "$dst"   # 原内容末行没换行时,不把托管块拼进去
fi
cat >> "$dst" <<EOF
$BLOCK_BEGIN
if [ -f "$checker" ]; then
  python3 "$checker" --docs "$docs" --staged || exit 1
fi
$BLOCK_END
EOF
chmod +x "$dst"
echo "installed $dst"
