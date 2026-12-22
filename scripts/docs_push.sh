#!/usr/bin/env bash
# docs_push.sh — 文档仓(docs/ 嵌套私有仓)推送带回退(#1854,2026-12-22)。
#
# 背景:2026-12-22 配置化加源批次收尾时 https 握手连败(gnutls_handshake
# failed)、ssh 22 又被线路拦,两个 remote 来回手切。本脚本把「先试一条
# 再换另一条」写死:先 ssh(git@github.com:steponeerror/ip-radar-docs.git,
# ConnectTimeout=20)后 https,各带超时;成了即退 0 并打印用的是哪条路,
# 不改正文内容。
#
# 用法:scripts/docs_push.sh [docs 仓路径](缺省 <仓根>/docs)
# 退出码:0 = 推送成功(打印走的是 ssh 还是 https);1 = 两条路都失败
# (打印两条错误尾行)。看门:python3 scripts/check_lineno_refs.py 不涉及;
# 本脚本只 push,不 commit。
set -u

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOCS_DIR="${1:-$REPO_ROOT/docs}"
SSH_URL="git@github.com:steponeerror/ip-radar-docs.git"
HTTPS_URL="https://github.com/steponeerror/ip-radar-docs.git"

if [ ! -d "$DOCS_DIR/.git" ]; then
    echo "docs_push.sh: $DOCS_DIR 不是 git 仓(缺 .git)" >&2
    exit 1
fi

# 两路都不许弹凭据提示(卡住比失败贵)
export GIT_TERMINAL_PROMPT=0

# 现有 remote 名原样保留,推送按 URL 显式给(不改 remote 配置,不改正文)
BRANCH="$(git -C "$DOCS_DIR" rev-parse --abbrev-ref HEAD)"

echo "[docs_push] ssh 路线:$SSH_URL (ConnectTimeout=20)"
if GIT_SSH_COMMAND="ssh -o ConnectTimeout=20 -o BatchMode=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=4" \
        git -C "$DOCS_DIR" push "$SSH_URL" "$BRANCH"; then
    echo "[docs_push] OK:走 ssh 路线推上 $BRANCH"
    exit 0
fi
ssh_rc=$?
echo "[docs_push] ssh 路线失败(退 $ssh_rc)"

echo "[docs_push] https 路线:$HTTPS_URL"
if GIT_HTTP_LOW_SPEED_LIMIT=1000 GIT_HTTP_LOW_SPEED_TIME=30 \
        git -C "$DOCS_DIR" push "$HTTPS_URL" "$BRANCH"; then
    echo "[docs_push] OK:走 https 路线推上 $BRANCH"
    exit 0
fi
https_rc=$?
echo "[docs_push] https 路线失败(退 $https_rc)"
echo "[docs_push] 两条路都失败:ssh 退 $ssh_rc / https 退 $https_rc;未推上,人工排查网络后重试"
exit 1
