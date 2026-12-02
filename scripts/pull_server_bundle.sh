#!/usr/bin/env bash
# pull_server_bundle.sh — 服务器密钥/蜜罐/真值落开发机(#752 C)。
# 只读拉取(远端零写零删):rsync 拉,ssh 仅 test -e 探测——
#   ① 密钥三件套: /opt/ip-lookup-tool/.env.local
#                   /opt/ip-lookup-tool/docker-compose.override.yml
#                   /etc/caddy/Caddyfile            → secrets/
#   ② 蜜罐事件史: /opt/honyport/data               → honyport-data/
#   ③ 真值快照:   /opt/ip-truth-capture/snapshots  → truth-snapshots/
# 落 ~/.ipradar-server-bundle/(缺省;**不在仓库目录内**),目录 700、
# 文件 600(拉完统一 chmod,不信任远端权限位)。
# 输出只打印文件清单(path+字节)与 sha256,**永不打印任何文件内容**
# (密钥纪律:一个字都不进日志/终端)。心跳 bundle-heartbeat(时间+三面
# rc+文件数)落束根。由 ipradar-mirror-sync.timer 同一 service 顺序调用
# (mirror_sync.sh 末尾;--no-bundle 跳过)。
# 用法: scripts/pull_server_bundle.sh [--host H] [--dry-run]
# 自验: bash -n scripts/pull_server_bundle.sh
set -euo pipefail
umask 077   # 修批评审建议7:密钥落盘权限窗口收口——mkdir/rsync 建出的件
            # 当下就是 700/600,不等尾部 chmod(那个是兜底不信任远端位)

usage() {
  echo "用法: scripts/pull_server_bundle.sh [--host H] [--dry-run]"
}

HOST="${IPRADAR_BUNDLE_HOST:-root@203.88.116.84}"
BUNDLE="${IPRADAR_BUNDLE_DIR:-$HOME/.ipradar-server-bundle}"
DRY_RUN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
done

echo "host:   $HOST"
echo "bundle: $BUNDLE"

# 密钥三件套(逐文件 ssh test -e 探测 + rsync -az 拉到 secrets/ 平铺
# basename;缺文件 = 探测缺席记录,不让 rsync 的 rc 噪音遮住「哪一件缺」。)
SECRETS=(
  "/opt/ip-lookup-tool/.env.local"
  "/opt/ip-lookup-tool/docker-compose.override.yml"
  "/etc/caddy/Caddyfile"
)
RC_SECRETS=0
RC_HP=0
RC_TRUTH=0

if [ "$DRY_RUN" = 1 ]; then
  for f in "${SECRETS[@]}"; do
    echo "  [dry-run] ssh $HOST test -e $f && rsync -az $HOST:$f $BUNDLE/secrets/$(basename "$f")"
  done
  echo "  [dry-run] rsync -az $HOST:/opt/honyport/data/ $BUNDLE/honyport-data/"
  echo "  [dry-run] rsync -az $HOST:/opt/ip-truth-capture/snapshots/ $BUNDLE/truth-snapshots/"
  echo "  [dry-run] 清单+sha256 与 bundle-heartbeat 只在实跑落盘"
  exit 0
fi

mkdir -p "$BUNDLE/secrets" "$BUNDLE/honyport-data" "$BUNDLE/truth-snapshots"

secret_missing=()
for f in "${SECRETS[@]}"; do
  probe_rc=0
  ssh "$HOST" test -e "$f" 2>/dev/null || probe_rc=$?
  if [ "$probe_rc" = 255 ]; then
    echo "跳过: 密钥面探测 ssh 失败(rc=255, 连接/认证): $f(记红 RC_SECRETS,其余面照跑;评审记一笔:原「拒绝」措辞偏重——实际 continue 跑其他面)" >&2
    RC_SECRETS=1
    continue
  fi
  if [ "$probe_rc" != 0 ]; then
    secret_missing+=("$f")
    continue
  fi
  rsync -az "$HOST:$f" "$BUNDLE/secrets/$(basename "$f")" || RC_SECRETS=1
done
[ ${#secret_missing[@]} -gt 0 ] && {
  printf '!! 密钥件远端缺席(记入心跳,不冒充已备份): %s\n' \
    "${secret_missing[*]}" >&2
  RC_SECRETS=1
}

# 蜜罐面 rc 容忍与 CLI 入口同律(#489 判例):写事件时文件轮转出 rsync
# rc 24 = 源侧文件消失,合法态不假红(修批评审建议8);其余 rc 记红。
rsync -az "$HOST:/opt/honyport/data/" "$BUNDLE/honyport-data/" || {
  rc=$?; [ "$rc" = 24 ] || RC_HP=$rc
}
rsync -az "$HOST:/opt/ip-truth-capture/snapshots/" "$BUNDLE/truth-snapshots/" \
  || RC_TRUTH=$?

# 权限收口(#752 C:目录 700 文件 600)—— 在 chmod 前不打印任何文件内容。
chmod 700 "$BUNDLE"
find "$BUNDLE" -type d -exec chmod 700 {} +
find "$BUNDLE" -type f -exec chmod 600 {} +

# 清单+sha256(只出 path/字节/摘要,不出内容)。
n_files=0
while IFS= read -r -d '' f; do
  n_files=$((n_files + 1))
  printf '%s  %s  %s 字节\n' \
    "$(sha256sum "$f" | cut -d' ' -f1)" \
    "${f#"$BUNDLE"/}" "$(stat -c%s "$f")"
done < <(find "$BUNDLE" -type f ! -name bundle-heartbeat -print0 | sort -z)
echo "共 $n_files 个文件"

{
  printf '{\n'
  printf '  "schema": "bundle-heartbeat/1",\n'
  printf '  "utc": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '  "host": "%s",\n' "$HOST"
  printf '  "files": %s,\n' "$n_files"
  printf '  "faces": {"secrets": %s, "honyport": %s, "truth": %s}\n' \
    "$RC_SECRETS" "$RC_HP" "$RC_TRUTH"
  printf '}\n'
} > "$BUNDLE/bundle-heartbeat"
chmod 600 "$BUNDLE/bundle-heartbeat"
echo "==> 心跳件: $BUNDLE/bundle-heartbeat"

AGG=$RC_SECRETS
[ "$AGG" = 0 ] && AGG=$RC_HP
[ "$AGG" = 0 ] && AGG=$RC_TRUTH
[ "$AGG" != 0 ] && echo "!! bundle 面红态: secrets=$RC_SECRETS honyport=$RC_HP truth=$RC_TRUTH" >&2
exit "$AGG"
