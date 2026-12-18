#!/usr/bin/env bash
# 蜜罐观测 → OTX pulse 的宿主 cron 包装(#1224 第二刀)。
#
# 宿主 cron 跑系统 python3(不进容器),理由(#1224 任务书 6 节第 9 步):
# php2shell 事件文件没有挂进容器(compose 只有数据卷,聚合目录是服务器
# 未入库 override 的挂载),走容器就得改 compose 再部署;出口这件事也不该
# 依赖查询容器活着(设计稿 ④-6)。
#
# 做四件事:
#   1) 从 /opt/ip-lookup-tool/.env.local 取 OTX_API_KEY 那一行(只取这一
#      行,不 source 整个文件;取不到报错退出)。key 只在前台命令里带给
#      python 子进程的环境,不进日志;
#   2) 用 docker run --rm 只读挂数据卷,把容器内 cdn_edges.csv 拷到状态
#      目录(路径 2026-12-18 只读核实:/app/data/cdn_edges.csv,
#      数据卷 ip-lookup-tool_ipradar-data → /app/data);
#   3) /opt/ipradar-share/SEND_ENABLED 在场才加 --send(标记文件 = 真发
#      总闸,删掉下一轮自动回到 dry-run);到期 pulse 的自动删除挂台账不
#      挂标记(ADR 0029 约束,所有者 2026-12-18 裁定),dry-run 无需 key;
#   4) 调 scripts/honeypot_share/otx_share.py,先跑后取 $? 原样退出
#      (ops-cron-v2.sh 78-79 行注释的 rc 透传判例:if ! 取反分支 $? 恒 0)。
#
# cron 行(装在宿主,主人点头之后,任务书 6 节第 13 步):
#   10 4 * * * /opt/ip-lookup-tool/deploy/share-cron.sh >> /var/log/ipradar-share.log 2>&1
# (04:10 = 聚合 03:20 Europe/Berlin 之后留 50 分钟;04:30 是健康轮,不撞)

set -u
LOG_PREFIX="[$(date -u -Is)] share-cron:"
REPO=/opt/ip-lookup-tool
STATE_DIR=/opt/ipradar-share
ENV_FILE=/opt/ip-lookup-tool/.env.local
CDN_VOLUME=ip-lookup-tool_ipradar-data
CDN_IN_CONTAINER=/app/data/cdn_edges.csv

echo "$LOG_PREFIX start"

if [ ! -f "$ENV_FILE" ]; then
  echo "$LOG_PREFIX ERROR: env file missing: $ENV_FILE"
  exit 1
fi
# 取 key 只去引号与回车(P2-9,#1314 评审:单引号与行尾 CR 也要去,
# 演练命令同款 tr -d),不 source 整个文件
TR_SET=$'"\'\r'   # 双引号、单引号、行尾 CR(P2-9,#1314 评审)
OTX_API_KEY=$(grep -m1 '^OTX_API_KEY=' "$ENV_FILE" | cut -d= -f2- \
  | tr -d "$TR_SET")
if [ -z "$OTX_API_KEY" ]; then
  echo "$LOG_PREFIX ERROR: OTX_API_KEY line not found in $ENV_FILE"
  exit 1
fi

mkdir -p -m 700 "$STATE_DIR"

echo "$LOG_PREFIX copy cdn_edges.csv from volume $CDN_VOLUME"
# stderr 带前缀透传进日志(#1343):旧写法 2>/dev/null 把 docker 的真实报错
# (卷名不对、守护进程没起、权限)丢掉,排障只能上服务器手工复跑。
# rc 透传用「先跑后取 $?」(if ! 取反分支 $? 恒 0,同下方 otx_share.py 调用判例)。
docker run --rm -v "$CDN_VOLUME":/mnt:ro alpine \
    cat "$CDN_IN_CONTAINER" > "$STATE_DIR/cdn_edges.csv.new" \
    2> >(sed "s/^/$LOG_PREFIX docker: /" >&2)
rc=$?
wait $! 2>/dev/null || true   # 等 sed 把 docker stderr 冲完再报错,免得 ERROR 行先落日志
if [ $rc -ne 0 ]; then
  echo "$LOG_PREFIX ERROR: cdn_edges.csv copy failed (rc=$rc): $CDN_IN_CONTAINER -> $STATE_DIR/cdn_edges.csv.new"
  exit 1
fi
mv "$STATE_DIR/cdn_edges.csv.new" "$STATE_DIR/cdn_edges.csv"
# P1-3(#1314 评审):cat 出来的副本 mtime 永远是「刚刚」,会把真发时
# 「7 天内更新过」的闸废掉 —— 从卷里取原件修改时间,把副本改成一致
CDN_MTS=$(docker run --rm -v "$CDN_VOLUME":/mnt:ro alpine \
  stat -c %Y "$CDN_IN_CONTAINER" 2>/dev/null || true)
# 取不到修改时间就退出:副本 mtime 会停在「刚刚」,真发时的 7 天闸等于没有,
# 宁可这一轮不跑(二审小尾巴 3)
if [ -n "$CDN_MTS" ]; then
  touch -d @"$CDN_MTS" "$STATE_DIR/cdn_edges.csv"
else
  echo "$LOG_PREFIX ERROR: could not stat cdn_edges.csv mtime in volume; refusing to run this round"
  exit 1
fi

SEND_FLAG=""
if [ -f "$STATE_DIR/SEND_ENABLED" ]; then
  SEND_FLAG="--send"
  echo "$LOG_PREFIX SEND_ENABLED present, running with --send"
else
  echo "$LOG_PREFIX no SEND_ENABLED, dry-run round"
fi

# rc 透传形:先跑后取 $?(if ! 形取反分支 $? 恒 0,拿不到信封退出码)
OTX_API_KEY="$OTX_API_KEY" python3 "$REPO/scripts/honeypot_share/otx_share.py" \
  --aggregate-dir /opt/honyport/aggregate \
  --php2shell-events /opt/honyport/data/evt-php2shell-2026/data/events.jsonl.gz \
  --state-dir "$STATE_DIR" \
  --cdn-ranges "$STATE_DIR/cdn_edges.csv" \
  $SEND_FLAG
rc=$?
echo "$LOG_PREFIX done rc=$rc"
exit $rc
