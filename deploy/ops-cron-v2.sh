#!/usr/bin/env bash
# v2 生产健康轮 cron(#364 切流转正;SHADOW-RUNBOOK §已切流)
# 影子期(2026-10-28 起)SAME 门槛全绿后,v2 run-health 接生产世界:DOCS_ROOT=ops 根
# 的父(生产 ops 树 /app/data/ops:台账/queue/轮目录/precedents 全生产面),替代
# 切流前 v1 API 触发形(POST /api/ops/rounds)的历史对照,原 v1 脚本已随 #559 删。轮 id 取容器 UTC 墙钟
# (旧引擎同钟判例沿用:容器本地=UTC;旧引擎本体已随 #559 退役),宿主 cron 30 4-23/8
# (04:30/12:30/20:30 本地时=03:30/11:30/19:30 UTC;C4 2026-12-06 由 0 4-23/8 改)自然接续生产既有序列。SQLite --db 缺省随 DOCS_ROOT 落
# /app/data/ops/agent-v2.sqlite(ipradar-data 卷内,随卷持久)。
#
# 与影子形 deploy/ops-shadow-cron.sh(已删,#550 评审;git 历史可考)的关键差异(其余同形,含容器内 docker exec
# 织法/凭证预检/退出码透传/rc 透传判例):
# - 生产世界:无影子根自种段——生产 ops 树本就在位,v2 直写台账/queue/轮目录;
# - 影子零外发栈整体摘除:不设 OPS_SWEEP_DRY_RUN(finding 出口按生产语义真开:
#   gh issue + apprise webhook,#184);GH_TOKEN/IP_RADAR_ALERT_URLS 继承不摘——
#   出口契约员,后端 C4 白名单 _SPAWN_ENV_EXACT 同面透传(#364 裁定
#   2026-11-20;shadow 形曾一并摘除属影子零外发纵深,生产语义下随 dry-run 摘除);
# - PI_CODING_AGENT_DIR 显式指生产 ops 根(桥 _round_env 同键:pi-web-access
#   读 web-search.json 的 jina provider 路由面)。web-search.json/auth.json
#   两件由后端物化(启动/配置保存/拉轮三口,#977),本脚本只读不写。
#
# env 面逐键白名单(#364 裁定;「逐键白名单,不笼统同环境」判例):
#   设:DOCS_ROOT/OPS_AUTH/OPS_EVAL_PY/OPS_DATA_DIR/PI_CODING_AGENT_DIR/LANG
#       /OPS_V2_DB_LOCK_WAIT_S(#579 cron 侧等锁上限 900s;手动面不设=当场拒)
#       /OPS_HEALTH_SITE_URL(#1892 API key 探针站点;cron 侧写死缺省演示域名,
#       docker exec 不转发宿主 env,宿主侧设不了此键,#1897 回修 P2-3 措辞订正)
#       (+agent-config 在场的 OPS_MODEL_HEALTH/OPS_MODEL_DISCOVER);
#   unset:IP_RADAR_ADMIN_PASSWORD/IP_RADAR_API_JWT_SECRET(管理密钥,C4 判例);
#   继承不摘:GH_TOKEN/IP_RADAR_ALERT_URLS(出口契约员)+PATH/HOME 等运行必需面。
#   读自容器 env 不进 spawn 面(#1580):IP_RADAR_ITEMIZE_FEED_DRY_RUN=1 → 尾步
#   补喂 dry-run(只报行数 rows/echo 计数,零落盘;生产面不设不摘)。
#   审计面(#479 乙):IP_RADAR_SAME_START_AUDIT=1 开同起点审计相位(缺省关)。本脚本
#   不设不摘;生产不开定时审计(12-02 #479 裁决,#1333 裁 A1 照旧执行):同起点盘点在开发机月轮腿按月跑(#755),
#   开关只留测试/临时排查用;阈值旋钮 OPS_SAME_START_MAX_RAW_BYTES /
#   OPS_ADD_AUDIT_MAX_RAW_BYTES(原始数据文件大小上限,缺省各 1 GiB,修批评审建议 7)。
#
# 切流前 ops-cron 的 409(eval_busy)/403(鉴权败)跳过语义在直跑形无 API 面对应物,
# 同精神面保留:缺件不硬跑,明确跳过留痕 exit 0,下窗自愈(内层凭证预检)。
#
# 退出码透传 v2 信封面(ENVELOPE.md):0=completed;1=failed/refused/parked;
# 2=用法错;3=运行期异常;16=库锁冲突拒跑(#579;锁面自身故障 flock 缺席/锁文件打不开也归 3);
# 18=轮号撞号弃跑(#601:锁内生成连续 3 次被占,[round-id-busy] stderr 留痕)。cron 面不重试——下窗自然重来(同 ops-cron.sh 判例)。
set -u
CONTAINER="${OPS_V2_CONTAINER:-ip-lookup-tool-ipradar-1}"
OPS_ROOT="${OPS_V2_OPS_ROOT:-/app/data/ops}"   # 测试/运维 override;缺省生产 ops 树
APP_ROOT="${OPS_V2_APP_ROOT:-/app}"            # 同上;容器内仓根(run-health.mjs 的 cwd)
# 传值经 printf %q 转义后拼入内层 sh 源码(裸拼不手写引号;override 值带空格/引号
# /元字符时 %q 产出即合法 sh 字面量——shadow 脚本同款判例)
OPS_Q=$(printf '%q' "$OPS_ROOT")
APP_Q=$(printf '%q' "$APP_ROOT")

# #1187 流内 internal 事件可见性(健康轮读日志计数;后端已随同票落
# code":"internal 结构化日志行,计数有效):
# 流式端点崩溃在流内回 HTTP 200 + code=internal 事件,信封退出码/异常面都看不见。
# 健康轮每窗读一遍容器日志计数(ipradar 是容器 → docker logs;Caddy 是宿主服务,
# journalctl 读不到容器日志)。计数函数走 stdin,便于用日志样本本地验证。
count_stream_internal_events() {   # 用法: ... | count_stream_internal_events
  # #1362(#1342 评审留项 P3-4):grep -c 三态拆开,不再 || true 一把吞——
  # 退出码 0=数出来了原样;1=零匹配=真 0;其余(被信号杀/读错/退出码 ≥2,常伴空输出)
  # =没数成,输出 unknown 并向 stderr 打原因行,不冒充 0(无证据≠清白,#744 第 32 轮候选 22)
  local rc=0 out
  out=$(grep -c 'code":"internal') || rc=$?
  if [ "$rc" -eq 0 ]; then
    printf '%s\n' "$out"
  elif [ "$rc" -eq 1 ]; then
    printf '0\n'
  else
    echo "[$(date -u -Is)] ops-cron-v2: internal 事件计数失败(grep -c 退出码 ${rc}),记 unknown" >&2
    printf 'unknown\n'
  fi
}
# #1342 docker logs 自身失败(容器名不存在/守护进程没响应/部署重建窗)时,报错
# 文本经 2>&1 混进 grep 数出 0,日志只剩「0 条」——无证据被当成清白(#744 第 32
# 轮候选 22)。stdout/stderr 分开取,退出码单独判(rc 透传判例:先跑后取 $?,
# 不用 if ! 取反形);失败记 unknown,不冒充 0。
DOCKER_LOGS_ERR=$(mktemp)
export DOCKER_LOGS_ERR   # #1362:导出给 docker 替身/测试按路径删文件触发 cat 失败路(仅测试替身消费,生产无读者——真实 docker exec 不转发宿主环境变量进容器)
DOCKER_LOGS_RC=0
DOCKER_LOGS_OUT=$(docker logs --since 24h "$CONTAINER" 2>"$DOCKER_LOGS_ERR") || DOCKER_LOGS_RC=$?
if [ "$DOCKER_LOGS_RC" -ne 0 ]; then
  DOCKER_LOGS_ERR_FIRST=$(head -n 1 "$DOCKER_LOGS_ERR")
  echo "[$(date -u -Is)] ops-cron-v2: internal 事件计数失败(docker logs 退出码 ${DOCKER_LOGS_RC}:${DOCKER_LOGS_ERR_FIRST}),记 unknown"
  INTERNAL_COUNT=unknown
else
  # rc=0 时 stderr 临时文件里整份就是容器自己的 stderr(docker CLI 自身报错只在
  # rc≠0 时才走 stderr),应用日志有一部分走 stderr:生产 ipradar 容器 24h 实测
  # stdout 1175 行 / stderr 357 行(2026-12-18 只读读数),只数 stdout 会漏掉落在
  # stderr 的 internal 事件,又是假 0。两路都数。
  # #1362 上游 cat 单独拿退出码:stderr 临时文件读不到时 grep 只会数到半截输入
  # 照样输出一个数(假小),先并流落盘、cat 失败直接记 unknown,不让 grep 的数
  # 建立在半截输入上(rc 透传判例:先跑后取 $?,不用 if ! 取反形)。
  INTERNAL_INPUT=$(mktemp)
  INPUT_RC=0
  # #1362 评审 P3-1:cat 的 stderr 落临时文件取首行照 #1342 DOCKER_LOGS_ERR_FIRST
  # 写法,原因行不写死推断(printf 写临时文件失败也会让整组退出码非零,不一定是
  # cat 读不到;cat 报什么就以它的 stderr 为准,空则写无 stderr)
  CAT_ERR=$(mktemp)
  { printf '%s\n' "$DOCKER_LOGS_OUT"; cat "$DOCKER_LOGS_ERR" 2>"$CAT_ERR"; } > "$INTERNAL_INPUT" || INPUT_RC=$?
  if [ "$INPUT_RC" -ne 0 ]; then
    CAT_ERR_FIRST=$(head -n 1 "$CAT_ERR")
    echo "[$(date -u -Is)] ops-cron-v2: internal 事件计数失败(并流 cat 退出码 ${INPUT_RC}:${CAT_ERR_FIRST:-无 stderr}),记 unknown"
    INTERNAL_COUNT=unknown
  else
    INTERNAL_COUNT=$(count_stream_internal_events < "$INTERNAL_INPUT")
  fi
  rm -f "$CAT_ERR" "$INTERNAL_INPUT"
fi
rm -f "$DOCKER_LOGS_ERR"
echo "[$(date -u -Is)] ops-cron-v2: 近 24h 流内 internal 事件 ${INTERNAL_COUNT} 条"
# #1342 unknown 不是 0 也不是 >0:明确跳过告警分支(算术比较对 unknown 会报错,
# 先判 unknown 直接落空),摘要行上面照实打了 unknown
if [ "$INTERNAL_COUNT" != "unknown" ] && [ "${INTERNAL_COUNT:-0}" -gt 0 ] 2>/dev/null; then
  echo "[$(date -u -Is)] ops-cron-v2: 异常 - 近 24h 流内 internal 事件 ${INTERNAL_COUNT} 条,查 docker logs $CONTAINER(照既有告警行先例,只在本日志外显,不新发明通道)"
fi

# #994 PSL 更新检查(只报):容器内跑 scripts/psl_update_check.py(下载上游
# publicsuffix.org 列表与仓内 backend/ipdb/_data/public_suffix_list.dat 比版本
# 行/规则数/增删规则,只打印不覆盖),输出进本轮日志供人裁;换表=有意的一次
# 提交 + 改 test_psl.py 两钉,绝不自动做。检查失败(网络/解析)打一行说明后
# 继续,不改本轮退出码。
echo "[$(date -u -Is)] ops-cron-v2: PSL 更新检查(#994 只报)"
if docker exec "$CONTAINER" sh -c '
  APP='"$APP_Q"'
  cd "$APP" && python3 scripts/psl_update_check.py
'; then
  :
else
  echo "[$(date -u -Is)] ops-cron-v2: PSL 更新检查失败(网络/解析面),只报不拦轮,换表仍由人决定"
fi

echo "[$(date -u -Is)] ops-cron-v2: 触发 v2 生产健康轮"
# #1590 P2-2:起轮前取起跑时刻,喂给告警模块做「本轮」绑定(轮镜像 updated_at 早于
# 它 = stale_round 不出声;exit 16/18/2/被信号杀时最新镜像可能是上一轮,拿旧轮号发
# 这次的退出码 = 张冠李戴)。
ALERT_START_EPOCH=$(date -u +%s)
# rc 透传形:先跑后取 $?;`if ! docker exec;then rc=$?` 的取反分支里 $? 恒 0,
# 拿不到信封退出码(shadow 脚本评审轮 1 修正判例)
# #1578:主调用过 tee 落临时件，失败时取尾 5 行喂告警正文（PIPESTATUS 取真退出码，
# rc 透传判例不变；tee 不改 cron 日志内容，只多一份落盘）。#1590 P2-6:mktemp 失败
# 时回退 /dev/null(照常轮询 tee 语义,PIPESTATUS[0] 仍是内层退出码;告警侧拿不到
# 尾行按「无」处理)——不再让 mktemp 失败断管(docker exec stdout 管道断掉时
# PIPESTATUS[0] 是 docker CLI 的码,不是轮的)。
INNER_LOG=$(mktemp) || INNER_LOG=/dev/null   # #1578:内层输出落盘,失败时喂告警正文(下方 tee)
docker exec "$CONTAINER" sh -c '
  set -e
  OPS='"$OPS_Q"'
  APP='"$APP_Q"'
  # —— 凭证预检(切流前 ops-cron 409 跳过判例的直跑形延续:缺件不硬跑,明确跳过
  #    exit 0,下窗自愈)——
  if [ ! -f "$OPS/auth.json" ]; then
    echo "[$(date -u -Is)] ops-cron-v2: 生产 auth.json 未物化,本轮跳过,下窗自愈"
    exit 0
  fi
  # 模型引用从生产 agent-config 现读(桥 _round_env 同源;缺配置/缺件=回落
  # env/缺省链,不注入)
  MODEL_HEALTH=$(python3 -c "import json;print(json.load(open(\"$OPS/agent-config.json\")).get(\"model_health\",\"\"))" 2>/dev/null || true)
  MODEL_DISCOVER=$(python3 -c "import json;print(json.load(open(\"$OPS/agent-config.json\")).get(\"model_discover\",\"\"))" 2>/dev/null || true)
  cd "$APP"
  export DOCS_ROOT="$(dirname "$OPS")"   # 桥同律:str(root.parent)——ops 根的父
  export OPS_AUTH="$OPS/auth.json"       # 生产物化凭证件,只读消费
  # 桥 _round_env 同源两键:OPS_EVAL_PY/OPS_DATA_DIR 是 shared.mjs 模块加载期
  # 常量,缺省指开发机路径(venv/本地 data),容器内不物化必死 PROBE
  export OPS_EVAL_PY="$(command -v python3)" OPS_DATA_DIR=/app/data
  export OPS_HEALTH_SITE_URL="${OPS_HEALTH_SITE_URL:-https://ipradar.huxiao0207.dpdns.org}"  # #1892:API key 探针站点(cron 侧写死缺省;docker exec 不转发宿主 env,宿主侧设不了——要换站点改本行;测试面不设即探针关)
  export PI_CODING_AGENT_DIR="$OPS"      # 桥同键:pi-web-access 读 web-search.json(jina 路由)
  export LANG=C.UTF-8                    # C4 判例:bash 面 locale 确定性(CJK %q)
  # 管理密钥摘除(C4 判例:docker exec 继承容器全量 env,管理密钥不带进模型进程)。
  # GH_TOKEN/IP_RADAR_ALERT_URLS 不摘——finding 出口契约员(#364 裁定,见头注)
  unset IP_RADAR_ADMIN_PASSWORD IP_RADAR_API_JWT_SECRET
  # #579 cron 侧等锁上限(秒):引擎开库独占锁(db-lock.mjs)拿不到时最多等 900s(每
  # 15s 一步重试),等不到 exit 16 下窗自愈(ADR 0012 定案 5 同律);手动面不设此键=当场拒。
  export OPS_V2_DB_LOCK_WAIT_S=900
  [ -n "$MODEL_HEALTH" ] && export OPS_MODEL_HEALTH="$MODEL_HEALTH"
  [ -n "$MODEL_DISCOVER" ] && export OPS_MODEL_DISCOVER="$MODEL_DISCOVER"
  # #1128(证据 #744 第 26 轮巡查候选 7):健康轮每起一个 node 进程打一行
  # node:sqlite ExperimentalWarning(ops-cron.log 当前分片 33 行/上一分片 84 行),
  # export 后经 lock-proxy → run-health 子进程链继承,逐进程降噪。
  export NODE_OPTIONS="--disable-warning=ExperimentalWarning"
  # #601 轮号锁内生成:薄壳带 --round-id-template,拿到 flock 之后、起引擎之前才生成轮号
  # (只读查占用,被占等下一分钟重试,3 次仍占 exit 18 [round-id-busy] 留痕本日志;拿锁前
  # 算好的号会重放同分钟先跑完的手触轮,#601 票面)。轮号形状/报告件名换算律不变。
  exec node --max-old-space-size=256 ops/agent-v2/lock-proxy.mjs --round-id-template health ops/agent-v2/run-health.mjs
' 2>&1 | tee "$INNER_LOG"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ]; then
  echo "[$(date -u -Is)] ops-cron-v2: v2 健康轮退出码 $rc(信封语义见 ENVELOPE.md;1=failed/refused/parked 属业务面,留给观察面复盘)"
  # #1578 cron 车道失败出口：轮包装层 round-fail-alert.mjs（node 面，npm test 覆盖；
  # 本尾部只留接线）。按轮号去重，台账补 round_failed 行 + apprise CLI 外发一次；
  # 本步任何失败都不反噬退出码（fail-open，通知面故障不得反噬轮次）。
  LOG_TAIL=$(tail -n 5 "$INNER_LOG" 2>/dev/null || true)
  [ "$INNER_LOG" = "/dev/null" ] || rm -f "$INNER_LOG"
  # #1590 P3:告警这次 exec 同主调用 unset 管理密钥(apprise 子进程会继承);
  # 外层 timeout 与主调用一致(都不设,apprise 自身 15s 超时兜底)。
  if ! docker exec "$CONTAINER" sh -c '
    OPS='"$OPS_Q"'
    APP='"$APP_Q"'
    cd "$APP" && export DOCS_ROOT="$(dirname "$OPS")" LANG=C.UTF-8
    unset IP_RADAR_ADMIN_PASSWORD IP_RADAR_API_JWT_SECRET
    exec node ops/agent-v2/round-fail-alert.mjs "$1" "$2" "$3"
  ' _ "$rc" "$LOG_TAIL" "${ALERT_START_EPOCH:-}"; then
    echo "[$(date -u -Is)] ops-cron-v2: 轮失败告警外发步骤失败（fail-open，#1578;详见容器 stderr [round-fail-alert] 行）"
  fi
  exit "$rc"
fi
rm -f "$INNER_LOG"   # #1578:成功路径也清临时件(失败路径在告警尾行取完后清)

# #1580 C3(所有者 2026-12-20 裁「先补推送接定时车道」):itemize「要裁」推送
# 补喂。after_round 挂点只挂在 backend 车道 round_ok,生产定时轮不经 backend →
# 生产条目一次都没推过(#744 探索 33 C3);本尾步在成功窗后补喂一次:找最新已
# 收口 health 轮调 after_round。幂等闸 = 轮目录 itemize-alert.json 标记(在
# after_round 内,两车道共闸,重窗/跳过窗重复进不重喂不双计 streak);恒
# exit 0 不反噬退出码(fail-open,#1578 判例);dry-run:容器 env 设
# IP_RADAR_ITEMIZE_FEED_DRY_RUN=1 只报行数(rows/echo 计数)不喂(#1712 评审 P2:
# 「只报将喂内容」说大了,如实改口径;dry-run 不落标记,每窗重复报同一轮)。生效条件同 #1578(部署耦合):
# 模块 _ops_cron_feed.py 在镜像里 + 本接线在宿主检出的本脚本里,两者都要更新。
echo "[$(date -u -Is)] ops-cron-v2: itemize 推送补喂(#1580)"
if ! docker exec "$CONTAINER" sh -c '
  APP='"$APP_Q"'
  cd "$APP" && export LANG=C.UTF-8
  unset IP_RADAR_ADMIN_PASSWORD IP_RADAR_API_JWT_SECRET
  exec python3 -m ipdb._ops_cron_feed
'; then
  echo "[$(date -u -Is)] ops-cron-v2: itemize 补喂步骤失败(fail-open,#1580;详见容器 stderr)"
fi
