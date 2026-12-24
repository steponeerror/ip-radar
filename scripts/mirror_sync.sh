#!/usr/bin/env bash
# mirror_sync.sh — 生产卷镜像三面同步独立入口(#752 ①:从月轮拆出,每周
# 独立跑,不再与月轮评估同生共死——12-01 月轮被「工作区未 clean」守卫挡
# 掉时,镜像同步(生产卷唯一异地副本)一起陪葬的教训)。
#
# 三面顺序是载荷不是偏好:main 面带 --delete-after(镜像语义),若后跑会
# 把 target 根下先落好的 truth-v2-capture/ truth-v2-honyport/ 当
# extraneous 删光再重拉(面顺序坑;SYNC_FACES 契约 + 本注释双记录)。
# 心跳件不落 target 根(同理会被 main 面 --delete-after 删),落
# backend/data/eval/mirror-sync-heartbeat(JSON:时间+三面 rc+字节数;
# 字节数 = du -sb 各面本地目标,镜像占用面不是传输量)。--dry-run 只回显
# 不执行不落盘(月轮 --dry-run 委托同一路径)。
#
# 本脚本不吃 clean 守卫(独立备份动作,与评估读数解耦,#752 ①);
# monthly_eval.sh 委托本脚本跑三面(带 --no-bundle,月轮不拉服务器束)。
# 回锁之后顺序调用 pull_server_bundle.sh(密钥/蜜罐/真值落开发机,#752 C;
# --no-bundle 跳过)。
#
# 成功回锁(#1929):rsync -a 按源恢复权限,每次成功同步都会把目标树的
# 只读保护溶解(facts-mirror-readonly §3 实测:对整树 chmod -R a-w 的
# 目标照样 rc=0)。所以非干跑且三面 rc 全 0 时,同步段末尾(心跳件写完
# 之后、服务器束之前——束任一面红会在束一步就退出,回锁放束之后会被
# 整段跳过,同步全绿却无回锁日志)chmod -R a-w 目标目录回锁;任一面红
# 则不回锁(保持可写留排查窗),只打一行日志;干跑不碰目录,只打一行
# 说明;回锁失败只告警(原因随告警行带出),不改退出码(同步本身已成功)。
#
# 用法: scripts/mirror_sync.sh [--host H] [--target DIR] [--dry-run] [--no-bundle]
#   --host      生产机(缺省 root@203.88.116.84,gate_mirror.PROD_HOST_DEFAULT 同值)
#   --target    本地镜像目录(缺省 <repo>/.eval-prod-data,已 gitignore)
# 自验: bash -n scripts/mirror_sync.sh
set -euo pipefail

usage() {
  echo "用法: scripts/mirror_sync.sh [--host H] [--target DIR] [--dry-run] [--no-bundle]"
}

HOST="root@203.88.116.84"
DRY_RUN=0
DRY_FLAG=""    # mirror-sync 单源入口的干跑旗标(#489 同款;空=实跑;不透传=干跑变真跑,勿删)
NO_BUNDLE=0
TARGET_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --target) TARGET_ARG="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; DRY_FLAG="--dry-run"; shift ;;
    --no-bundle) NO_BUNDLE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
done

REPO=$(git rev-parse --show-toplevel)
TARGET="$(realpath -m "${TARGET_ARG:-$REPO/.eval-prod-data}")"
TRUTH_V2_DIR="$(realpath -m "$TARGET/truth-v2-capture")"
HONYPORT_DIR="$(realpath -m "$TARGET/truth-v2-honyport")"
# 心跳不落 target 根(main 面 --delete-after 会删它)也不落 monthly/ 报告
# 树(独立于月轮:月轮缺员即死逻辑对备份动作无管辖);eval/ 层兼两界。
HEARTBEAT="$REPO/backend/data/eval/mirror-sync-heartbeat"

echo "repo:   $REPO"
echo "host:   $HOST"
echo "target: $TARGET"

# 每面经同一单源入口(backend/ipdb/_eval/gate_mirror.py SYNC_FACES 契约:
# 源路径/旗标/rc 容忍/回显全在入口内;与月轮改前 mirror_sync() 逐字同形,
# 级联测试的 mirror-sync 交接对拍继续成立)。
sync_face() {  # sync_face <face> <本地目标目录>
  ( cd "$REPO/backend" && \
      python3 -m ipdb._eval mirror-sync --host "$HOST" --face "$1" \
        --dst "$2" ${DRY_FLAG:+"$DRY_FLAG"} )
}

RC_MAIN=0
RC_TV2=0
RC_HP=0
HP_STATE="probe-failed"   # present | absent | probe-failed(255=ssh 自身败)

echo
sync_face main "$TARGET" || RC_MAIN=$?

echo
sync_face truth-v2 "$TRUTH_V2_DIR" || RC_TV2=$?

# honyport 面(#265):远端目录缺席 = 合法态(数据未到/舰队未上线),
# 跳过不失败;探测 ssh 自身失败(rc=255)不得伪装成哨兵态静默跳过
# (网络断 ≠ 目录缺席,静默缩水)。探测与月轮改前逐字同形。
if [ "$DRY_RUN" = 1 ]; then
  HP_STATE="absent"   # 干跑不探测:回显说明,不把未知当缺席持门
  echo
  echo "  [dry-run] 实跑时先 ssh 探测远端 /opt/honyport/out:在场→rsync honyport 面;"
  echo "  缺席→跳过(合法哨兵态不持死,#265);ssh 败(rc=255)→拒绝"
else
  hp_probe_rc=0
  ssh "$HOST" test -d /opt/honyport/out 2>/dev/null || hp_probe_rc=$?
  if [ "$hp_probe_rc" = 255 ]; then
    echo "拒绝: honyport 面探测 ssh 失败(rc=255, 连接/认证)" >&2
    HP_STATE="probe-failed"
    RC_HP=1   # 网络断不得伪装成哨兵态静默跳过:记红态,结尾退出码外显
  elif [ "$hp_probe_rc" != 0 ]; then
    HP_STATE="absent"
    echo
    echo "==> honyport 面: 远端 /opt/honyport/out 缺席, 不拉取"
    echo "    (合法哨兵态不持死: 数据未到;#265/ADR 0017 §2)"
  else
    HP_STATE="present"
    echo
    sync_face honyport "$HONYPORT_DIR" || RC_HP=$?
  fi
fi

# 字节数 = du -sb 各面本地目标(镜像占用面,非传输量;目录缺席记 0)。
bytes_of() {  # bytes_of <dir> — 干跑恒 0,不摸盘
  if [ "$DRY_RUN" = 1 ] || [ ! -d "$1" ]; then echo 0; else du -sb "$1" | cut -f1; fi
}

if [ "$DRY_RUN" != 1 ]; then
  hp_json="false"
  [ "$HP_STATE" = "present" ] && hp_json="true"
  mkdir -p "$(dirname "$HEARTBEAT")"
  {
    printf '{\n'
    printf '  "schema": "mirror-sync-heartbeat/1",\n'
    printf '  "utc": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '  "host": "%s",\n' "$HOST"
    printf '  "target": "%s",\n' "$TARGET"
    # 月轮读本行定 honyport 组件参数(#752 ①:探测逻辑单源在本脚本,
    # 月轮不再自带 ssh test -d);grep 对拍面,勿改键名与取值字面。
    printf '  "honyport_present": %s,\n' "$hp_json"
    printf '  "faces": {\n'
    printf '    "main": {"rc": %s, "bytes": %s},\n' \
      "$RC_MAIN" "$(bytes_of "$TARGET")"
    printf '    "truth-v2": {"rc": %s, "bytes": %s},\n' \
      "$RC_TV2" "$(bytes_of "$TRUTH_V2_DIR")"
    printf '    "honyport": {"rc": %s, "bytes": %s, "state": "%s"}\n' \
      "$RC_HP" "$(bytes_of "$HONYPORT_DIR")" "$HP_STATE"
    printf '  }\n'
    printf '}\n'
  } > "$HEARTBEAT"
  echo "==> 心跳件: $HEARTBEAT"
fi

# 服务器束拉取(#752 C):密钥三件套 + 蜜罐事件史 + 真值快照,同一 timer
# 顺序调用;月轮委托时带 --no-bundle(束不进月轮)。
# 成功回锁(#1929,头注释有 why):只锁成功与非干跑;失败告警不改退出码。
# 位置在心跳件之后、服务器束之前(P2-2):束红时脚本在束一步就退出,
# 回锁放末尾会整段跳过——同步段全绿就该回锁。
# 结尾退出码 = 三面首个非零(拒绝对照:probe-failed 不算面 rc,已在
# 上文 exit 1 拒;此处聚合 rsync 面结果交 systemd/月轮感知)。
AGG=$RC_MAIN
[ "$AGG" = 0 ] && AGG=$RC_TV2
[ "$AGG" = 0 ] && AGG=$RC_HP
[ "$AGG" != 0 ] && echo "!! mirror_sync 面红态: main=$RC_MAIN truth-v2=$RC_TV2 honyport=$RC_HP(state=$HP_STATE)" >&2

if [ "$DRY_RUN" = 1 ]; then
  echo "dry-run: 不回锁(实跑三面全绿后才会 chmod -R a-w 目标目录)"
elif [ "$AGG" = 0 ]; then
  relock_err=$(chmod -R a-w "$TARGET" 2>&1) \
    && echo "mirror relocked: $TARGET" \
    || echo "!! mirror relock 失败(同步已成功,退出码不受影响): $TARGET 可能未完全回锁(${relock_err:-原因未带出}),排查后手工 chmod -R a-w" >&2
else
  echo "mirror NOT relocked (rc_main=$RC_MAIN rc_truth=$RC_TV2 rc_honyport=$RC_HP): 目标保持可写,排查后手工 chmod -R a-w" >&2
fi

# 服务器束拉取(#752 C):密钥三件套 + 蜜罐事件史 + 真值快照,同一 timer
# 顺序调用;月轮委托时带 --no-bundle(束不进月轮)。
if [ "$NO_BUNDLE" != 1 ]; then
  echo
  echo "==> 服务器束拉取: scripts/pull_server_bundle.sh"
  if [ "$DRY_RUN" = 1 ]; then
    bash "$REPO/scripts/pull_server_bundle.sh" --host "$HOST" --dry-run
  else
    bash "$REPO/scripts/pull_server_bundle.sh" --host "$HOST"
  fi
fi

exit "$AGG"
