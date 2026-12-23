#!/usr/bin/env bash
# verify_deploy.sh — 部署后验证(工单 #1892,2026-12-23 事故:部署子代理用
# `docker compose -f docker-compose.yml up -d` 切换,显式 -f 不加载
# docker-compose.override.yml,容器丢 IP_RADAR_API_JWT_SECRET,API key 功能
# 停 2 小时 17 分无人报)。本脚本在服务器上跑,只读,逐项打一行 PASS/FAIL,
# 任一 FAIL 退出码 1,用法错退出码 2。
#
# 用法:
#   scripts/verify_deploy.sh <域名> <期望sha> [容器名]
#     <域名>    站点域名(经 Caddy / Cloudflare 打,如 ipradar.huxiao0207.dpdns.org)
#     <期望sha> 本次部署镜像的 commit 短 sha(与 /api/version 的 current 尾段 -g<sha> 对)
#     [容器名]  缺省 ip-lookup-tool-ipradar-1(可用环境变量 IPRADAR_CONTAINER 覆盖)
#
# 检查项(#1892 票面 + AGENTS.md 部署段三样必查):
#   1. compose 标签列出两个配置文件(base + override;只有一个 = override 没加载,正是事故面)
#   2. 容器内 IP_RADAR_API_JWT_SECRET 计数 = 1(只数不读值)
#   3. /api/version 的 current 尾段 sha 等于传入期望
#   4. 匿名 /api/keys 回 404(管理门正常;503 = API key 功能被关 = 红)
#   5. docker logs 里 Traceback 计数(全量日志;>0 = 红)
#   6. 容器 health 状态 = healthy
#
# 依赖:docker、curl 从 PATH 取(测试用假桩顶替);不 rm / mv / chmod 任何文件。
set -u
if [ $# -lt 2 ]; then
  echo "用法: verify_deploy.sh <域名> <期望sha> [容器名]" >&2
  exit 2
fi
DOMAIN="$1"; EXPECTED_SHA="$2"; CONTAINER="${3:-${IPRADAR_CONTAINER:-ip-lookup-tool-ipradar-1}}"
FAILS=0

check() { # check <名> <期望人话> <实况> ; PASS/FAIL 一行,FAIL 计数
  local name="$1" want="$2" got="$3"
  if [ "$got" = "OK" ]; then
    echo "PASS $name: $want"
  else
    echo "FAIL $name: $want,但 $got"
    FAILS=$((FAILS + 1))
  fi
}

# 1. compose 标签:配置文件清单必须含两个文件(事故根因面)
files="$(docker inspect "$CONTAINER" --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' 2>/dev/null || echo "")"
nfiles=$(printf '%s' "$files" | tr ':' '\n' | grep -c . || true)
if [ "$nfiles" -ge 2 ]; then got=OK; else got="compose 配置文件只有 $nfiles 个($files)——override 可能没加载"; fi
check "compose-config-files" "compose 标签列出两个配置文件" "$got"

# 2. JWT 密钥计数 = 1(只数不读值)
count="$(docker exec "$CONTAINER" sh -c 'env | grep -c "^IP_RADAR_API_JWT_SECRET="' 2>/dev/null || echo 0)"
if [ "$count" = "1" ]; then got=OK; else got="计数=$count"; fi
check "jwt-secret-present" "容器内 IP_RADAR_API_JWT_SECRET 计数 = 1" "$got"

# 3. /api/version 的 current 尾段 -g<sha> 等于期望
current="$(curl -fsS --max-time 20 "https://$DOMAIN/api/version" 2>/dev/null | grep -o '"current":"[^"]*"' | head -1 | sed 's/"current":"//;s/"$//' || echo "")"
got_sha="${current##*-g}"
if [ -n "$current" ] && [ -n "$got_sha" ] && case "$got_sha" in "$EXPECTED_SHA"*) true ;; *) false ;; esac; then
  got=OK
else
  got="current=$current,期望 sha=$EXPECTED_SHA"
fi
check "version-sha" "/api/version sha = $EXPECTED_SHA" "$got"

# 4. 匿名 /api/keys:404 = 管理门正常;503 = 功能被关(#1892 红线面)
code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 "https://$DOMAIN/api/keys" 2>/dev/null || echo 000)"
if [ "$code" = "404" ]; then got=OK; else got="HTTP $code(503 = API key 功能被关)"; fi
check "api-keys-anon-404" "匿名 /api/keys 回 404" "$got"

# 5. 容器日志 Traceback 计数(全量日志;正常 = 0)
tb="$(docker logs "$CONTAINER" 2>&1 | grep -c Traceback || true)"
if [ "$tb" = "0" ]; then got=OK; else got="Traceback 计数=$tb"; fi
check "log-tracebacks" "docker logs 无 Traceback" "$got"

# 6. 容器 health = healthy
health="$(docker inspect "$CONTAINER" --format '{{.State.Health.Status}}' 2>/dev/null || echo "inspect失败")"
if [ "$health" = "healthy" ]; then got=OK; else got="health=$health"; fi
check "container-health" "容器 health = healthy" "$got"

if [ "$FAILS" -gt 0 ]; then
  echo "verify_deploy: $FAILS 项 FAIL" >&2
  exit 1
fi
echo "verify_deploy: 全部 PASS"
