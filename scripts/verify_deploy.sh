#!/usr/bin/env bash
# verify_deploy.sh — 部署后验证(工单 #1892,2026-12-23 事故:部署子代理用
# `docker compose -f docker-compose.yml up -d` 切换,显式 -f 不加载
# docker-compose.override.yml,容器丢 IP_RADAR_API_JWT_SECRET,API key 功能
# 停 2 小时 17 分无人报)。本脚本在服务器上跑,只读,逐项打一行 PASS/FAIL,
# 任一 FAIL 退出码 1,用法错退出码 2。
#
# 用法:
#   scripts/verify_deploy.sh [--resolve] <域名> <期望sha> [容器名]
#     --resolve  不走公网/Cloudflare,curl 加 --resolve <域名>:443:127.0.0.1 -k
#                直打本机 Caddy(AGENTS 口径;证书自签故 -k)
#     <域名>    站点域名(如 ipradar.huxiao0207.dpdns.org)
#     <期望sha> 本次部署镜像的 commit sha(与 /api/version 的 current 尾段 -g<sha>
#               做双向前缀比对:#1947 起给 8 位、9 位、40 位都行,取较短长度比前缀;
#               #1949 回修:长度须为 7–40 位十六进制,否则按用法错退 2,空串不再假绿)
#     [容器名]  缺省 ip-lookup-tool-ipradar-1(可用环境变量 IPRADAR_CONTAINER 覆盖)
#
# 启动等待:容器 up -d 后启动播种约 2–3 分钟,health 从 starting 转 healthy、
# 期间 502 属正常。脚本先等就绪(health=healthy 且 /api/version 可达)再判六项,
# 最多等 IPRADAR_VERIFY_WAIT_SEC 秒(缺省 240,步长 IPRADAR_VERIFY_WAIT_STEP 缺省 10);
# 超时不中止——照跑六项,让该红的红。
#
# 检查项(#1892 票面 + AGENTS.md 部署段三样必查):
#   1. compose 标签列出两个配置文件(base + override;只有一个 = override 没加载,正是事故面;
#      标签按逗号分隔,2026-12-23 生产实读:两值逗号拼接;冒号兼容仅作兜底)
#   2. 容器内 IP_RADAR_API_JWT_SECRET 计数 = 1(只数不读值)
#   3. /api/version 的 current 尾段 sha 与传入期望双向前缀比对(7–40 位十六进制均可,长度不符退 2)
#   4. GET /api/lookup/1.1.1.1 带 x-ipradar-client: web + Authorization: Bearer deploy-verify
#      回 401(junk key 解不开 = 鉴权门正常;#1897 回修:/api/keys 根本不是路由,旧判法恒空。
#      503 = api_key_dep admin_disabled = API key 功能被关 = 红)
#   5. docker logs 里 Traceback 计数(全量日志;>0 = 红)
#   6. 容器 health 状态 = healthy
#
# 依赖:docker、curl 从 PATH 取(测试用假桩顶替);不 rm / mv / chmod 任何文件。
set -u
if [ "${1:-}" = "--resolve" ]; then
  shift
  CURL_EXTRA=(--resolve "$1:443:127.0.0.1" -k)
else
  CURL_EXTRA=()
fi
if [ $# -lt 2 ]; then
  echo "用法: verify_deploy.sh [--resolve] <域名> <期望sha(7–40位十六进制)> [容器名]" >&2
  exit 2
fi
DOMAIN="$1"; EXPECTED_SHA="$2"; CONTAINER="${3:-${IPRADAR_CONTAINER:-ip-lookup-tool-ipradar-1}}"
# #1949 回修 P2-1:期望 sha 有长度下限——空串在旧/新比对算法里都等于无条件 PASS(假绿),
# 1–6 位同样危险;下限取 7 是因为测试夹具真值 SHA="abc1234" 是 7 位,生产实况 8 位
if ! [[ "$EXPECTED_SHA" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
  echo "用法: verify_deploy.sh [--resolve] <域名> <期望sha(7–40位十六进制)> [容器名]" >&2
  exit 2
fi
FAILS=0
WAIT_MAX="${IPRADAR_VERIFY_WAIT_SEC:-240}"
WAIT_STEP="${IPRADAR_VERIFY_WAIT_STEP:-10}"

probe_curl() { curl ${CURL_EXTRA[@]+"${CURL_EXTRA[@]}"} "$@"; }

check() { # check <名> <期望人话> <实况> ; PASS/FAIL 一行,FAIL 计数
  local name="$1" want="$2" got="$3"
  if [ "$got" = "OK" ]; then
    echo "PASS $name: $want"
  else
    echo "FAIL $name: $want,但 $got"
    FAILS=$((FAILS + 1))
  fi
}

# 启动等待(有界):health=healthy 且 /api/version 可达才开始判,超时照跑判定
waited=0
while :; do
  w_health="$(docker inspect "$CONTAINER" --format '{{.State.Health.Status}}' 2>/dev/null || echo "inspect失败")"
  w_code="$(probe_curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "https://$DOMAIN/api/version" 2>/dev/null || echo 000)"
  if [ "$w_health" = "healthy" ] && [ "$w_code" != "000" ]; then
    echo "startup-wait: 就绪(health=$w_health,/api/version 可达;等了 ${waited}s)"
    break
  fi
  if [ "$waited" -ge "$WAIT_MAX" ]; then
    echo "startup-wait: 等了 ${WAIT_MAX}s 仍未就绪(health=$w_health,/api/version HTTP $w_code),照跑六项判定" >&2
    break
  fi
  sleep "$WAIT_STEP"
  waited=$((waited + WAIT_STEP))
done

# 1. compose 标签:配置文件清单必须含两个文件(事故根因面;逗号分隔,冒号兜底)
files="$(docker inspect "$CONTAINER" --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' 2>/dev/null || echo "")"
nfiles=$(printf '%s' "$files" | tr ',:' '\n' | grep -c . || true)
if [ "$nfiles" -ge 2 ]; then got=OK; else got="compose 配置文件只有 $nfiles 个($files)——override 可能没加载"; fi
check "compose-config-files" "compose 标签列出两个配置文件" "$got"

# 2. JWT 密钥计数 = 1(只数不读值;grep -c 数 0 时退 1 且已打出「0」,|| true
#    防止再补一个 0 出「0⏎0」,空输出才当 0)
count="$(docker exec "$CONTAINER" sh -c 'env | grep -c "^IP_RADAR_API_JWT_SECRET="' 2>/dev/null || true)"
[ -n "$count" ] || count=0
if [ "$count" = "1" ]; then got=OK; else got="计数=$count"; fi
check "jwt-secret-present" "容器内 IP_RADAR_API_JWT_SECRET 计数 = 1" "$got"

# 3. /api/version 的 current 尾段 -g<sha> 与期望做双向前缀比对(#1947:期望
#    sha 给 8 位、9 位、40 位都行——取两者较短长度比前缀;旧判法只认单向
#    前缀(实况以期望开头),传 9 位期望会误报 FAIL,2026-12-24 部署实测踩过;
#    #1949 回修:期望须 7–40 位十六进制,否则已在参数检查退 2)
current="$(probe_curl -fsS --max-time 20 "https://$DOMAIN/api/version" 2>/dev/null | grep -o '"current":"[^"]*"' | head -1 | sed 's/"current":"//;s/"$//' || echo "")"
got_sha="${current##*-g}"
cmp_len=$(( ${#got_sha} < ${#EXPECTED_SHA} ? ${#got_sha} : ${#EXPECTED_SHA} ))
if [ -n "$current" ] && [ -n "$got_sha" ] && [ "${got_sha:0:cmp_len}" = "${EXPECTED_SHA:0:cmp_len}" ]; then
  got=OK
else
  got="current=$current,期望 sha=$EXPECTED_SHA"
fi
check "version-sha" "/api/version sha 与期望 sha 前缀一致(期望=$EXPECTED_SHA)" "$got"

# 4. 鉴权门探针:junk Bearer key 打 /api/lookup/1.1.1.1,密钥在 = 401;
#    503 = API key 功能被关(#1892 红线面,api_key_dep admin_disabled)
code="$(probe_curl -sS -o /dev/null -w '%{http_code}' --max-time 20 \
  -H 'x-ipradar-client: web' -H 'Authorization: Bearer deploy-verify' \
  "https://$DOMAIN/api/lookup/1.1.1.1" 2>/dev/null || echo 000)"
if [ "$code" = "401" ]; then got=OK; else got="HTTP $code(503 = API key 功能被关)"; fi
check "api-key-auth-401" "junk key 打 /api/lookup 回 401(鉴权门正常)" "$got"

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
