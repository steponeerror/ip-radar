#!/usr/bin/env bash
# 月轮全量评估(Eval Algorithm v2 Phase 1 收口;决策 #6:手动触发,
# 错峰可前置 nice/ionice,如 `nice -n 19 ionice -c3 bash scripts/monthly_eval.sh`)。
# 断史红线(2026-10-29 判例):temporal 腿需 ≥2 个 model 轮历史——必须在带
# backend/data/eval/monthly/ 累积历史的副本上跑(仓主 worktree 即有;干净
# worktree 会断供致 rc=2 insufficient rounds 且不落工件,报告族被拒)。
# 流程:① 守卫(HEAD == origin/master 且工作区 clean;detached worktree
# 也认——#752 ③ 月轮在 .worktrees/monthly-eval 独立跑,派发壳
# scripts/monthly_eval_dispatch.sh;master 直跑仍合法但须已与远端齐平)
# ② 生产 volume 镜像三面同步——逻辑拆出 scripts/mirror_sync.sh 单源(#752
# ①: 周 timer ipradar-mirror-sync.timer 与月轮共用;月轮带 --no-bundle
# 不拉服务器束),本脚本不再自带 rsync/ssh 探测同步逻辑
# ③ 镜像 manifest 守卫(S7: 塕缩即止, 先于读数)④ 逐腿 eval 命令
# (条数随 LEG_ORDER 实际腿数,不写死数字;#544 评审 S7)
# (--model 先落盘本轮;--audit/--anchors 只读 model 历史但各落己件
# audit-*/anchors-*.json(Phase 2 T8,清偿 Phase 1 T14 缓议);--agg-share
# 印证对聚合器占比披露(#183/spec #180 Q4,只测量不持门 exit 恒 0,落
# model/agg-share-*.json);--sinkhole-probe 污染探针+#233 锚读数族
# 双读数(ADR 0013,只测量不持门,落 model/sinkhole-probe-*.json +
# anchor-fp-*.json + scanner-recall-*.json);--truth-v2 真值语料 v2
# 构建腿(ADR 0017/#262 T3 接线,周快照→滚动窗→组件闸→版本化双 pin,
# published/哨兵两态均落 model/truth-v2-build-*.json);--truth-v2-readout
# v2 读数腿一腿三工件(#261 T2 附录读数 + #262 T3 并排对照 + 换卷触发
# 判定,均只观测不持门,落 model/truth-v2-{readout,parallel,swap}-*.json);
# --temporal 读
# 历史落 temporal-*.json;--readout
# 组合四层读数管线出月报 monthly-*.md + action-block.json + northstar-*.json
# (#185 能力轨北星记录,只观测不持门))
# ④′ scan-equiv(#500,#444 §5 验收工具件 scan_equiv_check.py 的节拍化):
# 全库扫描↔查询对拍两步(collect+compare,同一 asof、同一 PYTHONHASHSEED=0;
# 样本落系统临时目录带轮次时间戳,比完即删;两步各留一行 JSON 到 scan-equiv/;
# rc 持门同 anchors:1=判定不一致或进程异常退出(collect 的正常出口只有
# 0,collect 的 1 必是崩溃),2=样本作废或用法错;rc=2 日志有人话「重跑
# 这一轮」);
# 位置在 readout(出月报)前。不在 LEG_ORDER:那个数组的每一项都对应一条
# `python3 -m ipdb._eval <旗标>` 腿,本腿跑的是独立工具件;rc 经
# LEG_RC[scan-equiv] 单列接线(红态行+结尾 AGG_RC,见对应注释)。抽样密度
# 缺省与实测依据见 run_scan_equiv 内注释。
# ④″ keysets-full(#569 第一步):每源全量键集快照腿(keyset_snapshot.py
# 单步跑;UnitScanner 全库扫一遍,指控明细按源归账落
# keysets-full/<run_id>/ 逐源排序压缩件+meta.json;快照留本机不推;
# 快照全留不清,审计(#569 第二张)只读最新 12 个带 meta.json 的 run
# 目录;目录超过 1 GB 再议)。
# 不在 LEG_ORDER 同 scan-equiv 理由;rc 经 LEG_RC[keysets-full] 四处接线
# (红态行/腿级状态件/结尾 AGG_RC/执行序在 audit 腿前),持门同 scan-equiv
# (0=成功;2=库里没有任何纪元或单元,拒绝落空快照;其他非 0=崩溃或用法错)。
# ④‴ rehearsal(#1213):备份恢复演练腿(scripts/backup_rehearsal.py),镜像
# 同步+mirror-check 后跑一次,尾行 REHEARSAL ok=恢复路通;rc 同 #569 四处
# 接线、不进 check_family(无报告工件),红经结尾 AGG_RC → systemd
# OnFailure=ipradar-lark-alert@ 出声。
# ④⁴ keyed-evidence(#1416 E3):域名 / 网址 / 文件哈希的证据腿三步(记分卡/去源对比/人工核对
# 读数)各落一份多行缩进 JSON 到 model/。不在 LEG_ORDER 同 scan-equiv
# 理由;rc 经 LEG_RC[keyed-evidence] 四处接线;三件有月报读者,入
# check_family(缺一即死);产物进月报「域名 / 网址 / 文件哈希的证据」节(monthly.py
# load_keyed_evidence / render_keyed_evidence),rc=0 却没落本轮新件时
# 整轮在报告族校验处退出 1。
# ⑤ 每命令打印尾行摘要(腿日志全文落 monthly/logs/,#468;run_step 与
# keyed-evidence 腿的尾行带逐腿峰值 RSS peak-rss=<MB>,其余腿尾行不带,#2369
# T5,/usr/bin/time -v) ⑥ 报告族齐全校验 → 评估报告推送(#453:rsync
# 本轮逐源 verdict 件+model/model-*.json 到生产卷 eval/monthly/,推失败
# 记红态心跳照写结尾非零)→ 生产 volume 心跳推送(S5)。
# 自验:`bash -n scripts/monthly_eval.sh`(语法);`bash scripts/monthly_eval.sh
# --dry-run`(只打印将执行的命令不执行;dry-run 下守卫仅提示不拦截,便于预演)。
# #489 起干跑也要 python3 能导入 ipdb._eval(mirror-sync 单源入口,三面
# 回显都出自它);PATH 须带后端依赖的解释器(同实跑各腿)。
# 数据目录默认 <repo>/.eval-prod-data(已 gitignore,防误提交 ~55GB),
# 环境变量 EVAL_DATA_DIR 可覆盖。
# 设计:docs/superpowers/specs/2026-09-28-eval-algorithm-optimization-brief.md
set -euo pipefail

usage() {
  echo "用法: scripts/monthly_eval.sh [prod-host] [--dry-run] [--no-publish]"
  echo "  prod-host     默认 $PROD_HOST"
  echo "  --dry-run     只打印将执行的命令,不执行"
  echo "  --no-publish  不发布:腿照跑、工件照写本地,不推生产卷、不写心跳(#1933;演练 / 试跑必带;环境变量 IP_RADAR_MONTHLY_NO_PUBLISH=1 等价)"
}

# #1674 PR-C(design §3 步 4,所有者 2026-12-21 裁 §6 问题 3):双面对照
# 显式开关。缺省 0 = 月轮 cron 步骤逐字不变;FACE_COMPARE=1 才追加:
# ① face-compare 腿(两面各跑一次、逐源差异计数 JSON,落 eval_dir()/
#   compare/,执行序在主 readout 之前,评审-1761 P1-1);② 旧面补跑
#   all+readout 两腿(IP_RADAR_EVAL_
#   PARSER_FACE=0 = design 的开关名,EVAL_DIR 指对照目录、--keysets-dir
#   指对照期独立键集目录,长记忆新旧面不混目录)。手工触发,不进 LEG_ORDER。
FACE_COMPARE="${FACE_COMPARE:-0}"

# #1933:不发布开关(演练 / 试跑用)。两种写法都认(测试双钉):
# 环境变量 IP_RADAR_MONTHLY_NO_PUBLISH=1 或参数 --no-publish。打开时:
# 全部本地腿照跑、工件照写本地,但不向生产卷 rsync 报告、不写生产
# eval-heartbeat;开头与结尾各打一行醒目的「未发布(NO_PUBLISH)」。
# 缺省 0 = 与无开关完全同路径(推送+心跳照旧,测试钉住)。值必须
# 0 或 1(防手滑写 ture 之类静默按 0 发布——发布面宁拦勿漏);坏值
# 在参数解析前就拒绝(review-1936 P2-1:先校验环境变量原值,免得
# --no-publish 旗标把坏值盖成 1 混过去),整轮不起跑、零工件。
NO_PUBLISH="${IP_RADAR_MONTHLY_NO_PUBLISH:-0}"
case "$NO_PUBLISH" in
  0|1) : ;;
  *) echo "拒绝: IP_RADAR_MONTHLY_NO_PUBLISH 须为 0 或 1(实得 '$NO_PUBLISH')" >&2; exit 1 ;;
esac
PROD_HOST="root@203.88.116.84"
DRY_RUN=0
DRY_FLAG=""    # mirror-sync 单源入口的干跑旗标(#489;空=实跑)
for a in "$@"; do
  case "$a" in
    --dry-run) DRY_RUN=1; DRY_FLAG="--dry-run" ;;
    --no-publish) NO_PUBLISH=1 ;;  # #1933:演练 / 试跑不发布
    -h|--help) usage; exit 0 ;;
    *) PROD_HOST="$a" ;;
  esac
done
if [ "$NO_PUBLISH" = 1 ]; then
  echo
  echo "==> 未发布(NO_PUBLISH):本轮只落本地,不推生产卷、不写 eval-heartbeat"
fi

REPO=$(git rev-parse --show-toplevel)
BRANCH=$(git rev-parse --abbrev-ref HEAD)
HEAD_SHA=$(git rev-parse HEAD)
ORIGIN_MASTER=$(git rev-parse --verify refs/remotes/origin/master 2>/dev/null || :)
if [ -n "$(git status --porcelain)" ]; then DIRTY=yes; else DIRTY=no; fi
# #752 ③: detached worktree 里跑时,55GB 镜像数据目录落主检出(worktree
# 不复制不重拉;git-common-dir 上溯 = 主仓根;主检出直跑时两值相同)。
GIT_COMMON_DIR=$(git rev-parse --git-common-dir)
MAIN_ROOT=$(cd "$GIT_COMMON_DIR/.." && pwd)
DATA_DIR="$(realpath -m "${EVAL_DATA_DIR:-$MAIN_ROOT/.eval-prod-data}")"  # 绝对化:防 run_step cd backend 后相对路径漂移
# #752 ①:三面同步逻辑拆出 scripts/mirror_sync.sh 单源(周 timer
# ipradar-mirror-sync.timer 与月轮共用同一实现;面顺序 main→truth-v2→
# honyport 的 --delete-after 坑、心跳件、honyport 探测都在那边)。月轮
# 带 --no-bundle:服务器密钥/蜜罐/真值束只走每周 timer,不进月轮。
# honyport 组件在场与否读心跳件 honyport_present(mirror_sync.sh 探测
# 后落盘;grep 对拍面,键名与取值字面勿漂)。
MIRROR_HB="$REPO/backend/data/eval/mirror-sync-heartbeat"
mirror_sync() {  # 无参:三面一次跑(main→truth-v2→honyport,顺序契约在 mirror_sync.sh 内)
  bash "$REPO/scripts/mirror_sync.sh" --host "$PROD_HOST" \
    --target "$DATA_DIR" ${DRY_FLAG:+"$DRY_FLAG"} --no-bundle
}

echo "repo:   $REPO"
echo "branch: $BRANCH (dirty: $DIRTY)"
echo "host:   $PROD_HOST"
echo "data:   $DATA_DIR"
# #2017:本轮主腿用的采样面,跑之前先落一行。journal 是壳 stdout 唯一的落点
# (腿日志只收那条命令自己的输出, 不收 ==> 行), 回旧面又只靠环境变量, 开头不写出来, 事后
# 就分不清这轮读数是哪个面出的。取值只问 parser_face_enabled(开关的唯一定义处,
# backend/ipdb/_eval/corpus.py);这里不复述取值规则、不设不钉——回旧面走
# deploy/ops-cron.md 的 drop-in。对照腿(run_step_face)固定旧面,各自的 ==> 行
# 已带 IP_RADAR_EVAL_PARSER_FACE=0,不在本行范围。解释器与各腿同一条 PATH;
# 导入失败 / 解释器缺席(PATH 上没有 python3、cd 失败)时都如实写「取不到」,不留空面名。
echo "face:   $( ( cd "$REPO/backend" && python3 -c 'from ipdb._eval.corpus import parser_face_enabled; print("解析器面" if parser_face_enabled() else "旧面")' ) 2>/dev/null || echo '取不到(python3 导不进 ipdb._eval 或解释器缺席)')(主腿; IP_RADAR_EVAL_PARSER_FACE=${IP_RADAR_EVAL_PARSER_FACE:-<未设>})"
START_S=$(date +%s)  # S5:报告族"本轮"锚 —— 工件 mtime 须晚于此才算本轮产物
ROUND_TS=$(date -u +%Y%m%dT%H%M%SZ)  # #468:一轮一个 UTC 时间戳(脚本开头取一次),全部腿日志文件名共用;一轮一个时间戳,不覆盖上一轮

# 守卫:月轮在 origin/master 基线上跑,树必须 clean(防把未提交代码的
# 评估当月轮结论)。#752 ③:基线判据从「分支名=master」改为「HEAD 指向
# origin/master」——独立 worktree 的 detached HEAD 不叫 master,分支名
# 判据会把合法月轮错杀;sha 判据同时保住「不许跑在落后远端的本地
# master」的旧语义(旧「不在 master」的分支照样落进 HEAD != origin/master)。
if [ "$DRY_RUN" != 1 ]; then
  if [ -z "$ORIGIN_MASTER" ]; then
    echo "拒绝:无 origin/master 引用(先 git fetch origin master)" >&2; exit 1
  fi
  if [ "$HEAD_SHA" != "$ORIGIN_MASTER" ]; then
    echo "拒绝:HEAD 不是 origin/master(当前 $BRANCH @ ${HEAD_SHA:0:12};先 fetch 对齐)" >&2; exit 1
  fi
  if [ "$DIRTY" = "yes" ]; then
    echo "拒绝:工作区未 clean" >&2; exit 1
  fi
fi

# #2369 T5 review-r1 P2-2:time 套壳后 /usr/bin/time 成硬依赖,缺件 →
# 全腿 rc=127 且无读数;开跑前 fail-fast(干跑不执行腿,豁免)
if [ "$DRY_RUN" != 1 ]; then
  [ -x /usr/bin/time ] || { echo "拒绝: 缺 GNU time(/usr/bin/time)" >&2; exit 1; }
fi

_peak_rss_mb() {  # <time -v -o 报告件> → 峰值 RSS 整数 MB(#2369 T5);无读数 → 空串
  # int() 向下取整:<1 MiB 会出 peak-rss=0MB(r1 P2-3)。两处 time 调用点均钉
  # LC_ALL=C(r2 P2-A):time -v 报告文案与数字格式不随环境漂,否则非英文
  # locale 下这行 awk 静默丢读数。ru_maxrss 口径(r2 P3-D):进程树内单进程
  # 高水位,exec 换 mm 时内核把旧 mm 高水位并进 maxrss——读数 = max(bash 垫层
  # 峰值, python 峰值),取 max 不相加:垫层不把真腿读数抬高;带垫 3652 kB /
  # 直挂 1872 kB 量的是 bash 桩件自己,3 MB 只是小进程读数的下限。
  awk '/Maximum resident set size/{printf "%d", int($NF/1024); exit}' "$1" 2>/dev/null || :
}

run_step() {  # run_step <label> <ipdb._eval args...> — 执行并打印尾行摘要;rc=命令退出码
  # 管线 rc 显式捕获后 return(不靠 set -e 在函数内炸出——调用方在 || 语境下调
  # 用时 set -e 全程失效,靠尾命令 echo 会吞 rc;终审修单 F4 判例)
  local label=$1; shift
  # #468:腿日志改落报告目录树($LOG_DIR,定义在 REPORT_ROOT 旁),不再写
  # /tmp/monthly_eval-<腿名>.log —— 旧文件名写死、不分轮次,后一次运行就覆盖
  # 前一次(2026-11-25 回看:固定路径上只剩空文件;每跑一遍级联测试也会把
  # LEG_ORDER 各腿的日志文件清空,桩不产生输出);/tmp 另有重启即丢。文件名带 ROUND_TS,
  # 一轮一个时间戳,不覆盖上一轮。
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local rc=0
  echo
  echo "==> $label: IP_RADAR_EVAL_ENV=monthly python3 -m ipdb._eval $*"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi  # 干跑不建目录不写文件(#468)
  mkdir -p "$LOG_DIR"
  # cwd 须在 backend/(模块路径 ipdb);报告目录用绝对路径防 cwd 歧义
  # #2369 T5(逐腿峰值读数):/usr/bin/time -v 套壳量每腿峰值 RSS。报告经
  # -o 走 mktemp 临时件,不直接进腿日志——否则 tail 尾行摘要会被 time 的
  # 报告行顶掉(eval 本身的末行才是腿的结论);读数抽成 MB 并进尾行
  # peak-rss=<MB>,原始报告随后附到腿日志末尾存档(腿日志自带读数)。
  # 不落 logs/ 旁文件:级联测试按腿名精确数 logs/ 份数
  # (backend/tests/eval/test_monthly_eval_cascade.py 的 leg-logs 用例)。
  # time→python3 中间垫一层 bash -c exec:PATH 桩(级联测试)的 python3
  # 首行带缩进、shebang 不在第 0 字节(实证:夹具字节 head -c 24 =
  # 4 空格 + "#!/usr/bin/env bash";成因是 PY_STUB 字面量里 printf 格式串
  # 的 \n 转义成真换行、续行顶格,textwrap.dedent 公共前缀为 0、不去缩进),
  # 内核 ENOEXEC,直挂 time 时 glibc execvp 按 POSIX 回落执行 /bin/sh
  # (dash),dash 撞桩里的 bash 语法必红(实测红:级联用例报
  # "stubs/python3: 12: [[: not found",去掉垫层单用例即红、垫回即绿);
  # bash 直跑子命令时用 bash 自己的 ENOEXEC 回落按 bash 解释,与无 time
  # 的基线行为一致。
  local rss_tmp; rss_tmp=$(mktemp)
  # 调用点都在 || 语境、函数内 set -e 失效:mktemp 失败(变量空)时
  # "/usr/bin/time -o \"\"" 会由 time 自己报错退出,腿红但指不到 TMPDIR(r1 P2-1)
  [ -n "$rss_tmp" ] || { echo "拒绝: mktemp 失败(TMPDIR 不可写或已满?)" >&2; return 1; }
  ( cd "$REPO/backend" && \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      IP_RADAR_EVAL_DIR="$REPO/backend/data/eval" \
      IP_RADAR_EVAL_ENV=monthly \
      LC_ALL=C /usr/bin/time -v -o "$rss_tmp" \
      bash -c 'exec python3 -m ipdb._eval "$@"' _ \
      "$@" ) 2>&1 | tee "$log" || rc=$?
  local rss; rss=$(_peak_rss_mb "$rss_tmp")
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')${rss:+ peak-rss=${rss}MB}"
  if [ -s "$rss_tmp" ]; then cat "$rss_tmp" >> "$log"; fi
  rm -f "$rss_tmp"
  return "$rc"
}

run_scan_equiv() {  # #500 全库扫描↔查询对拍腿:scan_equiv_check.py 两步跑
  # 不进 LEG_ORDER:那个数组的每一项都对应一条 `python3 -m ipdb._eval <旗标>`
  # 腿(还供 leg-status/红态行/AGG_RC 迭代共用,语义=eval 旗标腿清单);
  # 本腿跑独立工具件,rc 进 LEG_RC[scan-equiv],接线三处照 anchors 持门腿:
  # 红态行、腿级状态件(write_leg_status)、结尾 AGG_RC(腿序位=执行序:
  # temporal 后、readout 前)。
  # 数据目录与其他腿同源:同一 IP_RADAR_DATA_DIR="$DATA_DIR"(本地镜像)。
  # 两步必须同一 asof、同一 PYTHONHASHSEED=0(脚本 docstring 的对拍前提;
  # 扫描器开着时同进程不能 load_db,故分 collect/compare 两个进程)。
  local label=scan-equiv
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local json_dir="$REPORT_ROOT/scan-equiv"
  local sample="${TMPDIR:-/tmp}/scan-equiv-$ROUND_TS.jsonl.gz"
  local rc=0
  local asof; asof=$(date +%s)   # 一次取定,两步共用(compare 复核同锚刻)
  echo
  echo "==> $label: PYTHONHASHSEED=0 python3 backend/scripts/scan_equiv_check.py collect --asof $asof --single-every $SINGLE_EVERY --out $sample"
  echo "==> $label: PYTHONHASHSEED=0 python3 backend/scripts/scan_equiv_check.py compare --asof $asof --sample $sample"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi  # 干跑只打印两条命令,不执行不建目录(#500)
  mkdir -p "$LOG_DIR" "$json_dir"
  ( cd "$REPO/backend" && \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      PYTHONHASHSEED=0 \
      python3 "$REPO/backend/scripts/scan_equiv_check.py" collect \
      --asof "$asof" --single-every "$SINGLE_EVERY" --out "$sample" ) \
      2>&1 | tee "$log" || rc=$?
  # 两步各自打印的那行 JSON 是留下的证据件(#500):样本体很大(全收档原始
  # JSON 数 GB、gz 后实测 158 MB),留临时目录比完即删;JSON 行从腿日志摘取
  # 落 scan-equiv/(空文件=该步没吐 JSON,本身即异常信号,不以 grep 失败
  # 持门——步骤 rc 已持门)。
  grep -m1 '^{"mode": "collect"' "$log" > "$json_dir/collect-$ROUND_TS.json" || :
  if [ "$rc" = 0 ]; then
    local compare_rc=0
    ( cd "$REPO/backend" && \
        IP_RADAR_DATA_DIR="$DATA_DIR" \
        PYTHONHASHSEED=0 \
        python3 "$REPO/backend/scripts/scan_equiv_check.py" compare \
        --asof "$asof" --sample "$sample" ) \
        2>&1 | tee -a "$log" || compare_rc=$?
    grep -m1 '^{"mode": "compare"' "$log" > "$json_dir/compare-$ROUND_TS.json" || :
    rc=$compare_rc
    # compare 的 1 且 JSON 没落盘 = mismatches 行没吐,多半是崩溃不是判定
    # 不一致——日志多指一句路(评审返工 5)。
    if [ "$rc" = 1 ] && [ ! -s "$json_dir/compare-$ROUND_TS.json" ]; then
      echo "-- [$label] rc=1 且 compare 没吐 JSON:多半是崩溃,看腿日志" | tee -a "$log"
    fi
  fi
  rm -f "$sample" "$sample.head.json"  # 样本体+纪元旁证:判定已落 JSON 与腿日志,比完即删(#500)
  if [ "$rc" = 2 ]; then
    # rc=2=样本作废或用法错(纪元换了/asof 对不上/样本名不对):人话指引进日志与运行输出(#500)
    echo "-- [$label] rc=2:样本作废或用法错(纪元换了/asof 对不上/样本名不对),两步都要重跑——重跑这一轮" | tee -a "$log"
  fi
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')"
  return "$rc"
}

run_keysets_full() {  # #569 每源全量键集快照腿:keyset_snapshot.py 单步跑
  # 不进 LEG_ORDER(同 scan-equiv #500:那个数组的每一项=一条 `python3 -m
  # ipdb._eval <旗标>` 腿,本腿跑独立工具件);rc 进 LEG_RC[keysets-full],
  # 接线四处照 run_scan_equiv:红态行、腿级状态件(write_leg_status)、
  # 结尾 AGG_RC、执行序(在 audit 腿之前——audit 自 #569 第二张起读
  # 最新快照,缺省路径 <报告根>/keysets-full 与本腿产物对得上)。
  # 产物落 <报告根>/keysets-full/<run_id>/(run_id 由 asof 推,脚本内定;
  # 快照留本机不推,推送清单不动 #569);尾行 JSON 摘要从腿日志摘一行落
  # keysets-full/collect-<ts>.json(scan-equiv 同款留证)。
  # PYTHONHASHSEED=0 与 scan-equiv 同底线(快照行排序后写,种子不进字节,
  # 但对拍工具件口径统一);数据目录与其他腿同源:同一 IP_RADAR_DATA_DIR。
  local label=keysets-full
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local json_dir="$REPORT_ROOT/keysets-full"
  local rc=0
  local asof; asof=$(date +%s)   # run_id 由 asof 推,一次取定
  echo
  echo "==> $label: PYTHONHASHSEED=0 python3 backend/scripts/keyset_snapshot.py collect --asof $asof --out-dir $json_dir"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi  # 干跑只打印不执行不建目录(#468)
  mkdir -p "$LOG_DIR" "$json_dir"
  ( cd "$REPO/backend" && \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      PYTHONHASHSEED=0 \
      python3 "$REPO/backend/scripts/keyset_snapshot.py" collect \
      --asof "$asof" --out-dir "$json_dir" ) \
      2>&1 | tee "$log" || rc=$?
  # 摘取留证(scan-equiv 同款;空文件=脚本没吐 JSON 摘要,本身即异常信号,
  # 不以 grep 失败持门——步骤 rc 已持门)
  grep -m1 '^{"mode": "collect"' "$log" > "$json_dir/collect-$ROUND_TS.json" || :
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')"
  return "$rc"
}

# ── #1674 PR-C 双面对照腿(FACE_COMPARE=1 才跑;design §3 步 4/5)──

run_face_compare() {  # 两面各跑一次、逐源差异计数 JSON(同数据重跑比对)
  # 解析器面 vs 正则面逐源「other 分布 / 键集快照」对照(同一轮镜像、
  # 同一注册表实例、固定种子可复算),工件落 eval_dir()/compare/
  # face-compare/face-compare-<ROUND_TS>.json。只测量不持门(观测腿律):
  # rc 恒 0 语义照旧,红 = 崩溃(经 LEG_RC[face-compare] 外显);
  # 不入 check_family、不进推送清单(观测件无月报读者前不持族门)。
  # PYTHONHASHSEED=0 与 keysets-full 同底线;数据目录与其他腿同源。
  # 执行序在主 readout 之前(评审-1761 P1-1:主月报渲染才读得到当轮件)。
  local label=face-compare
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local json_dir="$COMPARE_ROOT/face-compare"
  local rc=0
  echo
  echo "==> $label: PYTHONHASHSEED=0 python3 -m ipdb._eval.face_compare --data $DATA_DIR --out $json_dir/face-compare-$ROUND_TS.json"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi  # 干跑只打印不执行不建目录(#468)
  mkdir -p "$LOG_DIR" "$json_dir"
  ( cd "$REPO/backend" && \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      PYTHONHASHSEED=0 \
      python3 -m ipdb._eval.face_compare --data "$DATA_DIR" \
      --out "$json_dir/face-compare-$ROUND_TS.json" ) \
      2>&1 | tee "$log" || rc=$?
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')"
  return "$rc"
}

run_step_face() {  # run_step <label> <ipdb._eval args...> 的旧面补跑变体
  # 同 run_step 形(label/日志/尾行/rc),环境四处不同:旧面强制
  # IP_RADAR_EVAL_PARSER_FACE=0(design 的开关名,显式关值;缺省翻面
  # 后回滚也走它)+ EVAL_DIR 指对照目录(报告与月报同格式落
  # COMPARE_ROOT/monthly/,不进 epoch 目录)+ 键集经 --keysets-dir 指
  # 对照期独立目录(FACE_KEYSETS_ROOT,跨轮稳定,评审-1761 P1-4)
  # + IP_RADAR_FACE_COMPARE_FILE=本轮对照件路径(月报采样面口径节
  # 按路径精确取当轮件,评审-1761 P1-1)。
  local label=$1; shift
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local rc=0
  echo
  echo "==> $label: IP_RADAR_EVAL_PARSER_FACE=0 IP_RADAR_EVAL_DIR=$COMPARE_ROOT IP_RADAR_FACE_COMPARE_FILE=$COMPARE_ROOT/face-compare/face-compare-$ROUND_TS.json python3 -m ipdb._eval $*"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi
  mkdir -p "$LOG_DIR" "$COMPARE_ROOT"
  ( cd "$REPO/backend" && \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      IP_RADAR_EVAL_DIR="$COMPARE_ROOT" \
      IP_RADAR_EVAL_ENV=monthly \
      IP_RADAR_EVAL_PARSER_FACE=0 \
      IP_RADAR_FACE_COMPARE_FILE="$COMPARE_ROOT/face-compare/face-compare-$ROUND_TS.json" \
      python3 -m ipdb._eval "$@" ) 2>&1 | tee "$log" || rc=$?
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')"
  return "$rc"
}

_timed_keyed_step() {  # <time 报告件> <stdout 产物件> <腿日志> <ipdb._eval args…>(#2369 T5 r1 P2-5 单源)
  # keyed 三步同壳(env 四件、/usr/bin/time -v、bash -c exec 垫层)抽一处;
  # stdout 进产物件、stderr 追加进腿日志,rc 透传由调用方在 || 语境自行捕获。
  # 垫层理由同 run_step 顶部注释。
  local rss_tmp=$1 out=$2 log=$3; shift 3
  ( cd "$REPO/backend" && \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      IP_RADAR_EVAL_DIR="$REPO/backend/data/eval" \
      IP_RADAR_EVAL_ENV=monthly \
      PYTHONHASHSEED=0 \
      LC_ALL=C /usr/bin/time -v -o "$rss_tmp" \
      bash -c 'exec python3 -m ipdb._eval "$@"' _ \
      "$@" ) > "$out" 2>> "$log"
}

run_keyed_evidence() {  # #1416 E3 域名 / 网址 / 文件哈希的证据腿:三步各落一份 JSON 到 model/
  # 不进 LEG_ORDER(同 scan-equiv #500:那个数组的每一项 = 一条 `python3 -m
  # ipdb._eval <旗标>` 腿,本腿是多步);rc 进 LEG_RC[keyed-evidence],
  # 接线四处照 same-start-audit:红态行、腿级状态件(write_leg_status)、
  # 结尾 AGG_RC、执行序(在 readout 前——月报读本轮件与腿级 rc)。
  # 三步互不依赖,一步崩其余照跑,腿 rc = 第一个非零;不设任何门线
  # (读数再低 rc 也是 0,只有崩溃才非零;月报侧哨兵吸收缺件态)。
  # 三份 JSON 是多行缩进格式:标准输出直接重定向进产物文件,不能像
  # run_keysets_full 那样从腿日志摘一行;标准错误与「==> 第几步」提示
  # 进同一份腿日志(一份,级联测试按腿名精确数日志份数)。
  # PYTHONHASHSEED=0 与 scan-equiv/keysets-full 同底线(同 asof 重跑
  # 逐字节相同的对拍前提);数据目录与其他腿同源:同一 IP_RADAR_DATA_DIR。
  # run_id 由 asof 推成 UTC 时间戳(与 ROUND_TS 同一种写法),腿内各步共用。
  local label=keyed-evidence
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local model_dir="$REPORT_ROOT/model"
  local rc=0
  local asof; asof=$(date +%s)   # 一次取定,三步与 run_id 共用
  local run_id; run_id=$(date -u -d "@$asof" +%Y%m%dT%H%M%SZ)
  echo
  echo "==> $label: PYTHONHASHSEED=0 python3 -m ipdb._eval --keyed-scorecard --asof $asof --json > $model_dir/keyed-scorecard-$run_id.json"
  echo "==> $label: PYTHONHASHSEED=0 python3 -m ipdb._eval --keyed-ablation --asof $asof --json > $model_dir/keyed-ablation-$run_id.json"
  echo "==> $label: PYTHONHASHSEED=0 python3 -m ipdb._eval --keyed-verdict-readout --json > $model_dir/keyed-verdict-$run_id.json"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi  # 干跑只打印命令,不建目录不写文件(#468)
  mkdir -p "$LOG_DIR" "$model_dir"
  : > "$log"
  # #2369 T5:三进程各套 /usr/bin/time -v 量峰值 RSS(mktemp -o 临时件,
  # stdout JSON 产物与 stderr 腿日志都保持纯净);尾行并报各步 MB;原始
  # 报告在尾行算完后附到腿日志末尾存档(报告自带 Command being timed 行,
  # 归属自明)。不落 logs/ 旁文件、bash -c exec 垫层的理由同 run_step。
  local t1; t1=$(mktemp)
  local t2; t2=$(mktemp)
  local t3; t3=$(mktemp)
  local _t
  # 同 run_step:|| 语境下 set -e 失效,三件统一判一次(r1 P2-1);守卫在
  # 函数尾清理循环之前 return,t1/t2 成功而 t3 失败时会漏两份空临时件,
  # return 前先清(GNU rm -f "" 会报错,带 -n 判;r2 P3-C = OCR-2375-1)
  [ -n "$t1" ] && [ -n "$t2" ] && [ -n "$t3" ] || {
    echo "拒绝: mktemp 失败(TMPDIR 不可写或已满?)" >&2
    for _t in "$t1" "$t2" "$t3"; do [ -n "$_t" ] && rm -f "$_t"; done
    return 1
  }
  local step_rc=0
  echo "==> 第 1 步(keyed-scorecard)" >> "$log"
  _timed_keyed_step "$t1" "$model_dir/keyed-scorecard-$run_id.json" "$log" \
      --keyed-scorecard --asof "$asof" --json || step_rc=$?
  if [ "$step_rc" != 0 ] && [ "$rc" = 0 ]; then rc=$step_rc; fi
  echo "==> 第 2 步(keyed-ablation)" >> "$log"
  step_rc=0
  _timed_keyed_step "$t2" "$model_dir/keyed-ablation-$run_id.json" "$log" \
      --keyed-ablation --asof "$asof" --json || step_rc=$?
  if [ "$step_rc" != 0 ] && [ "$rc" = 0 ]; then rc=$step_rc; fi
  echo "==> 第 3 步(keyed-verdict-readout)" >> "$log"
  step_rc=0
  _timed_keyed_step "$t3" "$model_dir/keyed-verdict-$run_id.json" "$log" \
      --keyed-verdict-readout --json || step_rc=$?
  if [ "$step_rc" != 0 ] && [ "$rc" = 0 ]; then rc=$step_rc; fi
  local r1; r1=$(_peak_rss_mb "$t1")
  local r2; r2=$(_peak_rss_mb "$t2")
  local r3; r3=$(_peak_rss_mb "$t3")
  # 尾行同 run_step 的 peak-rss=<MB> 一字一键(r1 P2-4:2 月轮日志落地前改形零成本,落地后改形即破坏解析)
  local rss_note=""
  [ -n "$r1" ] && rss_note="$rss_note peak-rss-scorecard=${r1}MB"
  [ -n "$r2" ] && rss_note="$rss_note peak-rss-ablation=${r2}MB"
  [ -n "$r3" ] && rss_note="$rss_note peak-rss-verdict-readout=${r3}MB"
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')${rss_note:+$rss_note}"
  for _t in "$t1" "$t2" "$t3"; do
    if [ -s "$_t" ]; then cat "$_t" >> "$log"; fi
    rm -f "$_t"
  done
  return "$rc"
}

run_same_start_audit() {  # #755:月轮「同起点审计」腿(scripts/audit_same_start.py 节拍化)
  # 不进 LEG_ORDER:那个数组的每一项都对应一条 `python3 -m ipdb._eval
  # <旗标>` 腿(级联测试 _LEG_ORDER_RE 按此解析、leg-status/红态行迭代
  # 共用),本腿跑独立工具件,rc 经 LEG_RC[same-start-audit] 单列(接线
  # 四处同 scan-equiv/#569 keysets-full:红态行、write_leg_status、结尾
  # AGG_RC、执行序;报告族另入 check_family,本件有月报读者)。
  # 位置:镜像同步 + mirror-check 之后、LEG_ORDER 各腿之前(任务书「在
  # 镜像同步之后」:读新鲜镜像,先于一切读数)。
  # 旗标与 #479 乙定时腿同律(--skip-large:超阈降级 SKIP 只落日志,
  # rc 不红——镜像里大源常在,不带它会月月红;「跳过 M」计数进工件,
  # 宁少算)。工件 = same-start-audit/same-start-audit-<ts>.json(计数
  # 行月报渲染吃,#1333 起月轮壳不再开票)。
  # #1333(2026-12-19 裁 A1):月轮腿不再每月开 [same-start-audit] 票
  # (原 file_same_start_ticket 连同同题去重一并收掉;碰撞计数照旧进
  # 工件,由月报渲染消费,是否处置人裁终局);腿没跑成沿既有通道出声:
  # LEG_RC → AGG_RC → 单元非零退出 → systemd OnFailure=ipradar-lark-alert@,
  # 不新增通道。
  local label=same-start-audit
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local json_dir="$REPORT_ROOT/same-start-audit"
  local json="$json_dir/same-start-audit-$ROUND_TS.json"
  local rc=0
  echo
  echo "==> $label: python3 scripts/audit_same_start.py --data <镜像> --max-raw-bytes 1073741824 --skip-large --json same-start-audit/same-start-audit-$ROUND_TS.json"
  if [ "$DRY_RUN" = 1 ]; then return 0; fi  # 干跑不建目录不写文件(#468)
  mkdir -p "$LOG_DIR" "$json_dir"
  ( cd "$REPO" && python3 scripts/audit_same_start.py \
      --data "$DATA_DIR" --max-raw-bytes 1073741824 --skip-large \
      --json "$json" ) 2>&1 | tee "$log" || rc=$?
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')"
  return "$rc"
}

run_rehearsal() {  # #1213 备份恢复演练腿(scripts/backup_rehearsal.py 节拍化):
  # 挂在月轮镜像同步 + mirror-check 之后(任务书「紧跟镜像同步之后」:镜像
  # 刚落盘并过了 manifest 守卫,正是演练的输入),证明「镜像目录当数据目录
  # 起一个只读查询进程」的恢复路每月都通(此前只写在 deploy/ops-cron.md 的人工
  # 命令,无自动腿调用)。不进 LEG_ORDER 同 scan-equiv 理由(那是 eval 旗标腿
  # 清单);rc 经 LEG_RC[rehearsal] 四处接线(红态行/write_leg_status/结尾
  # AGG_RC/执行序),不进 check_family——本腿无报告工件消费方,红=退出码
  # 非零(结尾外显 → systemd OnFailure=ipradar-lark-alert@ 出声,健康轮
  # 信封退出码透传同一条「非零退出」通道)。解释器 PATH 须带 lmdb(backend
  # venv,service 单元 PATH 判例);数据目录与其他腿同源:同一 $DATA_DIR。
  # 只读纪律(IP_RADAR_POOL_CHILD=1 硬设等)在脚本内部自带,壳不再重复设。
  local label=rehearsal
  local log="$LOG_DIR/$label-$ROUND_TS.log"
  local rc=0
  echo
  echo "==> $label: python3 scripts/backup_rehearsal.py \"$DATA_DIR\""
  if [ "$DRY_RUN" = 1 ]; then return 0; fi  # 干跑不建目录不写文件(#468)
  mkdir -p "$LOG_DIR"
  ( cd "$REPO" && python3 "$REPO/scripts/backup_rehearsal.py" "$DATA_DIR" ) \
      2>&1 | tee "$log" || rc=$?
  echo "-- [$label 尾行] $(tail -n 2 "$log" | tr '\n' ' ')"
  return "$rc"
}

echo
# #752 ①:三面同步一次委托(main→truth-v2→honyport;顺序与面顺序坑都
# 在 mirror_sync.sh 内)。两个组件面本地目录定义保留在此(truth-v2 腿
# 参数消费;与 mirror_sync.sh 内 realpath 同值)。
TRUTH_V2_CAPTURE_DIR="$(realpath -m "${TRUTH_V2_CAPTURE_DIR:-$DATA_DIR/truth-v2-capture}")"
HONYPORT_CSV_DIR="$(realpath -m "${TRUTH_V2_HONYPORT_DIR:-$DATA_DIR/truth-v2-honyport}")"
mirror_sync

# honyport 组件参数(#265):读心跳件 honyport_present(mirror_sync.sh
# 已探测过,月轮不再自带 ssh test -d)。dry-run 不落心跳,沿用旧文案
# 说明、不传组件。空数组 = truth-v2 腿只跑 smallbox(展开处用
# ${A[@]+"${A[@]}"} 形: bash<4.4 set -u 下空数组裸展开报 unbound
# variable, 评审环条目 5a)。
HP_COMPONENT_ARG=()
if [ "$DRY_RUN" = 1 ]; then
  echo
  echo "  [dry-run] 实跑时 mirror_sync.sh 先 ssh 探测远端 /opt/honyport/out:在场→传"
  echo "  honyport 组件参数;缺席→只跑 smallbox(哨兵态不持死,#265)"
elif grep -q '"honyport_present": true' "$MIRROR_HB"; then
  HP_COMPONENT_ARG=(--truth-v2-component "honyport=$HONYPORT_CSV_DIR")
else
  echo
  echo "==> honyport 面: 远端缺席(心跳 honyport_present=false), 不接 honyport 组件"
  echo "    (合法哨兵态不持死: 数据未到, 组件闸哨兵吸收;#265/ADR 0017 §2)"
fi

# 守卫序(S7): rsync 后、读数前校验 manifest(文件数+字节+epoch 指纹+抽样
# sha256);源塔缩(binarydefense 6347→382 式)或半截 rsync → 退出非零,
# set -e 在任何 eval 读数前中止。manifest 只在通过时落盘,失败保留旧档
# 可复现;epoch 指纹留档供新鲜度哨兵(S6)。
MIRROR_MANIFEST="$REPO/backend/data/eval/monthly/mirror-manifest.json"
echo
echo "==> mirror-check: python3 -m ipdb._eval.mirror_check \"$DATA_DIR\" \"$MIRROR_MANIFEST\""
if [ "$DRY_RUN" != 1 ]; then
  ( cd "$REPO/backend" && \
      IP_RADAR_DATA_DIR="$DATA_DIR" \
      IP_RADAR_EVAL_ENV=monthly \
      python3 -m ipdb._eval.mirror_check "$DATA_DIR" "$MIRROR_MANIFEST" )
fi

REPORT_ROOT="$REPO/backend/data/eval/monthly"
# #1674 PR-C:双面对照件根 = eval_dir()/compare(run_id = 本轮 ROUND_TS
# 进件名;不进 epoch 目录、不是 ptr;月报采样面口径节经
# monthly.load_face_compare 按 not_before/精确路径取本轮件,评审-1761
# P1-1)。目录与 ROUND_TS 脱钩(评审-1761 P1-4):跨轮稳定,长记忆
# (keysets 目录推导,要 90 天历史)不因每轮新建而结构性恒空。
COMPARE_ROOT="$REPO/backend/data/eval/compare"
# 对照期旧面键集目录(design §3 步 5「两面各有一份键集目录,回滚后
# 接着用旧面那份」):跨轮稳定,首轮部署前要从共享根拷入翻面前的
# 旧面快照作 90 天历史(写进 CHANGELOG 运行说明;评审-1761 P1-4)。
FACE_KEYSETS_ROOT="$COMPARE_ROOT/keysets-regex-face"
LOG_DIR="$REPORT_ROOT/logs"  # #468:每条腿日志目录(报告目录树下 monthly/logs/,与月轮工件同树);run_step 在此之后才首次调用,call-time 取值安全
# ── 腿级 rc 分离(#193 C5,承 F4 anchors 判例推广到全腿):任一腿红
# 不中止后续腿(红态记录≠管线中止),工件照写留证;缺员即死不变
# (工件缺席=半途中止=死,不推心跳)。腿级状态落 leg-status-*.json
# (报告根,机器可读:render 前件 readout=null 供月报嵌「在飞」,结尾
# 定稿;_alerts 只认心跳 mtime,腿级红必须长在工件里,评审D P1-3)。
# 结尾退出码=腿序首个非零(红态外显不吞)。
# ── #233 T4(ADR 0013):锚读数族两腿入序。位置内聚度:sinkhole-probe
# 紧随 agg-share(同源 raw 采样面,复用 agg_share.probe_ips,只测量
# 不持门同律);anchor-readouts 承其后(锚/自报段 lookup 面,与
# --anchors 判定门腿同锚族但只测量,不插判定门与 advisory 腿之间);两
# 新腿均不读 model 历史 → 置于历史读者(audit/temporal)之前,readout
# 组装面殿后不变。两腿均不进判定门(只测量,exit 恒 0;红=崩溃即
# 工件缺席,报告族缺员即死把关)。
# ── #262 T3(ADR 0017):truth-v2 构建/读数两腿入序。位置:构建腿在
# 读数腿前(其产物 = 读数腿输入);读数腿在 anchors 判定门后(换卷
# 触发判定读逐轮 anchors-*.json 工件, 须见本轮件)、历史读者
# (audit/temporal)前(#233 T4 同律: 不读 model 历史的新观测腿前置)。
# 零持门不变:两腿 rc 恒 0 语义照旧(缺件/哨兵态工件照写);红=崩溃
# 即工件缺席,报告族缺员即死把关(与 sinkhole-probe/anchor-readouts
# 同语义)。入族的真实成本 = LEG_ORDER 与写者计数/文档同步(#261 评审
# P2-2 措辞照准确机制: 观测腿在合法缺数据态也落件,不存在「缺件持
# 死」;只有崩溃(如采集面断供)才缺件即死——那正是要人见的事)。
# honyport 日 CSV 面已接线(#265): 远端 /opt/honyport/out 在场才传
# --truth-v2-component honyport=<dir>(上文 rsync 面填充 HP_COMPONENT_ARG);
# 缺席 = 只跑 smallbox, 组件闸哨兵吸收不持死(ADR 0017 §2;§7: 永不入池)。
# ── #550 quality-contract 腿入序(变异自检+事故回放的唯一载体接节拍):位置
# 在 temporal 后、readout 前(不读 model 历史不产出月报输入,放测量腿尾段)。
# 本腿挡轮(#550 评审返工必须改2,推翻首版「不挡轮」——那个前提写错了):
# CLI rc 语义 = 0 报告产出 / 2 契约表不合法(_eval/contract.py:214-217 契约表
# 三态校验、:341-343 仅 ContractError 上抛);oracle=none 的行状态是 no-reading
# 不是失败,腿不会「一上来就红」。rc 只反映「报告有没有产出」——契约表不合法
# 或进程崩溃(rc 非零)经结尾 AGG_RC 让整轮失败(挡轮点=结尾循环,无硬编码
# 排除);行级失败(单腿判定不过)收在报告 failures 面、不改 rc(contract.py
# :254-257),由本壳读本轮 quality-report 把腿级状态记红(QUALITY_CONTRACT_FAIL_N
# >0 → 腿状态 1),红态行打印失败条数 —— 行级红可见但不挡轮。本腿不入报告族
# check_family:rc 非零已覆盖「崩溃=缺件」的把关,无需缺员即死双重把关。
# ── #544 consensus-share 腿入序(源可靠度试算,只测量不持门):位置在
# temporal 之后(同类历史读者:只读已落盘 model-*.json,不读 keysets-full)、
# quality-contract 之前。裁决 3(主会话 2026-11-29):读数件不进 check_family
# —— 没人消费这份件,腿崩了靠 rc 非零、红态行、腿级状态件外显;没达标
# (F1 撑不住/F2 没增量)是读数不是红,退出码恒 0,工件照写(观测腿律:
# 合法缺数据态也落件);红=崩溃(rc≠0)或坏输入(rc=2,如本轮 model 腿没
# 落盘)。F 码不改 rc。
LEG_ORDER=(model all anchors dsem agg-share sinkhole-probe anchor-readouts truth-v2 truth-v2-readout audit temporal consensus-share quality-contract readout)
declare -A LEG_RC=()
for _leg in "${LEG_ORDER[@]}"; do LEG_RC[$_leg]=0; done
LEG_RC[scan-equiv]=0  # #500:非 LEG_ORDER 腿的 rc 槽(接线见红态行、write_leg_status 与 AGG_RC 处)
LEG_RC[keysets-full]=0  # #569:非 LEG_ORDER 腿的 rc 槽(接线同 scan-equiv 四处)
LEG_RC[same-start-audit]=0  # #755:非 LEG_ORDER 腿的 rc 槽(接线同 scan-equiv 四处 + check_family)
LEG_RC[rehearsal]=0  # #1213:备份恢复演练腿 rc 槽(接线同 scan-equiv 四处,不进 check_family——无报告工件消费方)
LEG_RC[keyed-evidence]=0  # #1416 E3:域名 / 网址 / 文件哈希的证据腿 rc 槽(接线同 same-start-audit 四处 + check_family 三件)
LEG_RC[face-compare]=0  # #1674 PR-C 双面对照腿 rc 槽(FACE_COMPARE=1 才跑;接线同 scan-equiv 四处,不入 check_family,观测件)
LEG_RC[face-rerun]=0  # #1674 PR-C 旧面补跑 all+readout rc 槽(同上;红=崩溃或 eval 腿红,经 AGG_RC 外显)
# #500 scan-equiv 抽样密度(--single-every 缺省)。2026-11-27 生产镜像实测
# (dev 机 .eval-prod-data 只读,PYTHONHASHSEED=0,/usr/bin/time -v;读数全文
# 在 docs/reports/2026-11-26-arch-r4-landing/14-月轮加扫描查询对拍腿/
# impl-report-2.md):全收(=1,553 万单元)collect 19.6 分/峰值 689 MB/
# 样本 gz 158 MB,compare 峰值随样本条数线性(records=list(sample) 全驻
# 内存;纯 v4 单地址切片:10 万条 77 秒/796 MB,26.5 万条 3:09/1.92 GB,
# 50 万条 5:45/3.57 GB → ≈7.3 KB/条+≈83 MB 底)→ 全收外推 ≈40 GB,
# ≫6 GB 红线,不取。缺省 20 两步原样实测:collect 13:56/峰值 689 MB/
# 样本 gz 13.4 MB;compare 5:48/峰值 4.13 GB;mismatches=0(样本 444,689
# 条 = 单地址按 20 取一 267,451 + 网段全收 177,238),整腿 ≈19.7 分
# (≪45 分预算)、峰值 ≪6 GB 红线。IP_RADAR_SCAN_EQUIV_SINGLE_EVERY 可覆盖
# (要全收自担内存/时长)。
SINGLE_EVERY="${IP_RADAR_SCAN_EQUIV_SINGLE_EVERY:-20}"
[[ "$SINGLE_EVERY" =~ ^[1-9][0-9]*$ ]] || {
  echo "拒绝: IP_RADAR_SCAN_EQUIV_SINGLE_EVERY 须为正整数(实得 '$SINGLE_EVERY')" >&2
  exit 1
}
LEG_STATUS_TS=""  # 渲染前件 ts 锚(write_leg_status 单调钉用,#377)
run_rehearsal || LEG_RC[rehearsal]=$?  # #1213 备份恢复演练(镜像同步+mirror-check 后、读数腿前;红=恢复路断,持门出声)
run_same_start_audit || LEG_RC[same-start-audit]=$?  # #755 同起点审计(镜像同步后、读数腿前;信息性盘点不持门)
run_step model    --model    || LEG_RC[model]=$?      # 舰队模型+验收套件(model-*.json)
run_step all      --all      || LEG_RC[all]=$?        # 逐源 verdict 表
run_step anchors  --anchors  || LEG_RC[anchors]=$?    # 锚点回归(判定门:失败 rc=1 照写工件)
run_step dsem     --dsem     || LEG_RC[dsem]=$?       # DS-EM 公平对决(advisory)
run_step agg-share --agg-share || LEG_RC[agg-share]=$?  # 印证对聚合器占比披露(#183;只测量不持门,exit 恒 0)
run_step sinkhole-probe --sinkhole-probe || LEG_RC[sinkhole-probe]=$?  # 污染探针(#233 T2/ADR 0013;只测量不持门,exit 恒 0,落 model/sinkhole-probe-*.json)
# #233 T3 评审 P2#4 月轮首跑核对项:monthly 全源物化下 scanner-recall
# 工件的 n_self_echo 应>0(dev 库 0=数据条件非机制失效;机制由 T3 单测钉,
# 读数留痕 model/scanner-recall-*.json,首跑后人工核对该件)。
run_step anchor-readouts --anchor-readouts || LEG_RC[anchor-readouts]=$?  # 锚读数族双读数(#233 T3/ADR 0013;只测量不持门,一腿双工件 anchor-fp+scanner-recall;scanner_ranges CSV 缺失→missing 形状照写照绿=缺层≠0)
# 快照面默认 = 本地镜像内 truth-v2-capture/(上文 rsync 拉取);
# rir/scanner 缺省 <data_dir>/ 镜像内既有件(与三闸 ops 面同源);
# honyport 组件(#265): 远端目录在场才传(HP_COMPONENT_ARG, 上文填充)。
run_step truth-v2 --truth-v2 \
  --truth-v2-component "smallbox=$TRUTH_V2_CAPTURE_DIR/snapshots" \
  ${HP_COMPONENT_ARG[@]+"${HP_COMPONENT_ARG[@]}"} \
  --ops-allowlist "$TRUTH_V2_CAPTURE_DIR/ops_allowlist.txt" \
  || LEG_RC[truth-v2]=$?  # 真值语料 v2 构建腿(ADR 0017/#260 T1;published/哨兵两态均落 model/truth-v2-build-*.json + report_dir/truth-v2/<version>/)
run_step truth-v2-readout --truth-v2-readout || LEG_RC[truth-v2-readout]=$?  # v2 读数腿一腿三工件(#261 T2 附录 + #262 T3 并排对照/换卷触发;只观测不持门)
run_keysets_full || LEG_RC[keysets-full]=$?  # #569 每源全量键集快照(执行序在 audit 前;持门同 scan-equiv)
run_step audit    --audit    || LEG_RC[audit]=$?      # 谱系前向流审计(读 model 历史)
run_step temporal --temporal || LEG_RC[temporal]=$?   # λ_s 确认率(读 model 历史,须 ≥2 轮)
run_step consensus-share --consensus-share || LEG_RC[consensus-share]=$?  # #544 源可靠度试算(读 model 历史;只测量不持门,F 码不改 rc;红=崩溃 rc≠0)
run_scan_equiv || LEG_RC[scan-equiv]=$?  # #500 全库扫描↔查询对拍(持门同 anchors;两步见 run_scan_equiv)
run_keyed_evidence || LEG_RC[keyed-evidence]=$?  # #1416 E3 域名 / 网址 / 文件哈希的证据三件(执行序在 readout 前;月报读本轮件与腿级 rc)

write_leg_status() {  # write_leg_status <readout_rc|null> — 腿级状态件(#193 C5)
  # 落报告根 leg-status-<ts>.json(ts 形制同族);all 腿校验须排除本件
  # (同形状不得顶替逐源 verdict 件,观测件永不触活族门)。
  # ts 单调钉(#377):定稿件 ts 下限 = 首次(渲染前件)ts —— 宿主机时钟
  # 步进回跳时复用前件 ts 即同路径覆写,「文件名序取最新」的消费方
  # (monthly.py _load_latest_json / 级联测试 _latest_leg_status)任意时钟
  # 状态下读到的恒为定稿件;时钟健康时双件共存行为不变(同秒本就同路径覆写)。
  [ "$DRY_RUN" = 1 ] && return 0
  local ts; ts=$(date -u +%Y%m%d-%H%M%S)
  if [ -z "$LEG_STATUS_TS" ]; then LEG_STATUS_TS="$ts"; fi
  if [[ "$ts" < "$LEG_STATUS_TS" ]]; then ts="$LEG_STATUS_TS"; fi
  local path="$REPORT_ROOT/leg-status-$ts.json"
  local argv=("$path")
  local leg rc="readout=$1"  # readout 位由调用方显式给(null=在飞)
  for leg in "${LEG_ORDER[@]}"; do
    if [ "$leg" = readout ]; then argv+=("$leg" "$1")
    elif [ "$leg" = quality-contract ] && [ "${LEG_RC[$leg]}" = 0 ] \
         && [ "${QUALITY_CONTRACT_FAIL_N:-0}" -gt 0 ]; then
      # #550 评审必须改2:行级失败记红 —— CLI rc=0(报告照产出)但报告
      # failures 面非空,腿状态记 1(红);退出码不折算,挡轮只认 rc2/崩溃
      argv+=("$leg" 1)
    else argv+=("$leg" "${LEG_RC[$leg]}"); fi
  done
  argv+=("scan-equiv" "${LEG_RC[scan-equiv]}")  # #500:非旗标腿也进腿级状态(评审返工 8;渲染按 legs 字典通用)
  argv+=("keysets-full" "${LEG_RC[keysets-full]}")  # #569:同上
  argv+=("same-start-audit" "${LEG_RC[same-start-audit]}")  # #755:同上
  argv+=("rehearsal" "${LEG_RC[rehearsal]}")  # #1213:备份演练腿同入腿级状态
  argv+=("keyed-evidence" "${LEG_RC[keyed-evidence]}")  # #1416 E3:域名 / 网址 / 文件哈希的证据腿同入腿级状态
  if [ "$FACE_COMPARE" = 1 ]; then  # #1674 PR-C:对照腿同入腿级状态(开关关 = cron 轮 schema 与旧版逐字同)
    argv+=("face-compare" "${LEG_RC[face-compare]}")
    argv+=("face-rerun" "${LEG_RC[face-rerun]}")
  fi
  python3 - "${argv[@]}" <<'PYEOF'
import json, sys
from datetime import datetime, timezone
from pathlib import Path
path = Path(sys.argv[1])
legs = {}
for i in range(2, len(sys.argv), 2):
    name, rc = sys.argv[i], sys.argv[i + 1]
    legs[name] = None if rc == "null" else int(rc)
doc = {
    "schema": "leg-status/1",
    "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "legs": legs,
    "red_legs": sorted(k for k, v in legs.items() if v not in (0, None)),
}
path.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n",
                encoding="utf-8")
PYEOF
  echo "==> 腿级状态件: $path"
}

# #550 quality-contract 腿:变异自检+事故回放(#349 runner,承 #351 事故回放、
# #352 变异自检)。rc 接住记 LEG_RC(0=报告产出;2=契约表不合法,经结尾 AGG_RC
# 挡轮);随后读本轮 quality-report 的 failures 条数(QUALITY_CONTRACT_FAIL_N;
# 只认 mtime 晚于 START_S 的件,崩溃轮不喂旧件),>0 时 write_leg_status 把
# 本腿腿状态记红(见该函数 argv 特例)——本腿在渲染前件之前跑完,前件/定稿
# 两份腿级状态件都含本腿终态。
run_step quality-contract --quality-contract || LEG_RC[quality-contract]=$?
QUALITY_CONTRACT_FAIL_N=0
if [ "$DRY_RUN" != 1 ]; then
  QUALITY_CONTRACT_FAIL_N="$(python3 - "$REPORT_ROOT/model" "$START_S" quality-fail-n <<'PYEOF'
import json
import sys
from pathlib import Path

model, start_s = Path(sys.argv[1]), float(sys.argv[2])
latest = None
for p in sorted(model.glob("quality-report-*.json")):
    try:
        if p.stat().st_mtime > start_s:
            latest = p
    except OSError:
        continue
if latest is None:
    print(0)
    raise SystemExit
try:
    d = json.loads(latest.read_text(encoding="utf-8"))
except (json.JSONDecodeError, OSError, ValueError):
    print(0)
    raise SystemExit
fails = d.get("failures") if isinstance(d, dict) else None
print(len(fails) if isinstance(fails, list) else 0)
PYEOF
)" || QUALITY_CONTRACT_FAIL_N=0
fi

# #1674 PR-C 双面对照(FACE_COMPARE=1 显式触发,缺省零步骤变化 = 月轮
# cron 逐字不变):同一轮镜像数据两面各跑一次 —— ① face-compare 逐源
# 差异计数 JSON(eval_dir()/compare/,月报「采样面口径」节读当轮件);
# ② 旧面补跑 all+readout 两腿(报告同格式落对照目录;键集 --keysets-dir
# 指 FACE_KEYSETS_ROOT 跨轮稳定目录,长记忆新旧面不混目录)。
# 执行序在主 readout 与腿级状态件两份写者之前(评审-1761 P1-1 后果一
# 三:主月报渲染读当轮件;定稿件记的 face 腿 rc 是终态,不再是预填 0)。
if [ "$FACE_COMPARE" = 1 ]; then
  run_face_compare || LEG_RC[face-compare]=$?
  # 腿 rc = 第一个非零(评审-1761 P2-4,与 run_keyed_evidence 同律)
  run_step_face face-rerun-all --all || {
    _rc=$?
    if [ "${LEG_RC[face-rerun]}" = 0 ]; then LEG_RC[face-rerun]=$_rc; fi
  }
  run_step_face face-rerun-readout --readout --not-before "$START_S" \
    --keysets-dir "$FACE_KEYSETS_ROOT" || {
    _rc=$?
    if [ "${LEG_RC[face-rerun]}" = 0 ]; then LEG_RC[face-rerun]=$_rc; fi
  }
fi

# render 前件:readout 腿在飞(null)——月报 render_leg_status 读最新件嵌行
write_leg_status null
# #1416 E3:--readout 多传本轮起点(参数传,不给 run_step 加环境变量;
# 先例 = quality-contract 失败计数那段 python3 - "$REPORT_ROOT/model" "$START_S")
run_step readout  --readout --not-before "$START_S"   || LEG_RC[readout]=$?  # 月轮四层读数(§4.2/S26)月报+北星
write_leg_status "${LEG_RC[readout]}"  # 定稿件(机器可读面完整)

# 红态行(红腿逐个点名,输出面可见;证据在工件,此处外显不吞)
for _leg in "${LEG_ORDER[@]}"; do
  if [ "$DRY_RUN" != 1 ] && [ "${LEG_RC[$_leg]}" != 0 ]; then
    echo "!! $_leg 腿 rc=${LEG_RC[$_leg]}:红态记录(工件照写留证)——红态记录≠管线中止,腿级状态入 leg-status 工件,结尾外显此 rc"
  fi
done
# #500 scan-equiv 腿红态行(不在 LEG_ORDER,单列外显;工件=scan-equiv/ 两行 JSON+腿日志)
if [ "$DRY_RUN" != 1 ] && [ "${LEG_RC[scan-equiv]}" != 0 ]; then
  echo "!! scan-equiv 腿 rc=${LEG_RC[scan-equiv]}:红态记录(工件照写留证)——红态记录≠管线中止,腿级状态入 leg-status 工件,结尾外显此 rc"
fi
# #569 keysets-full 腿红态行(不在 LEG_ORDER,单列外显;工件=keysets-full/ 摘取 JSON+腿日志)
if [ "$DRY_RUN" != 1 ] && [ "${LEG_RC[keysets-full]}" != 0 ]; then
  echo "!! keysets-full 腿 rc=${LEG_RC[keysets-full]}:红态记录(工件照写留证)——红态记录≠管线中止,腿级状态入 leg-status 工件,结尾外显此 rc"
fi
# #755 same-start-audit 腿红态行(不在 LEG_ORDER,单列外显;工件=same-start-audit/ 计数 JSON+腿日志)
if [ "$DRY_RUN" != 1 ] && [ "${LEG_RC[same-start-audit]}" != 0 ]; then
  echo "!! same-start-audit 腿 rc=${LEG_RC[same-start-audit]}:红态记录(工件照写留证)——红态记录≠管线中止,腿级状态入 leg-status 工件,结尾外显此 rc"
fi
# #1416 E3 keyed-evidence 腿红态行(不在 LEG_ORDER,单列外显;工件 = model/ 三份 JSON + 腿日志)
if [ "$DRY_RUN" != 1 ] && [ "${LEG_RC[keyed-evidence]}" != 0 ]; then
  echo "!! keyed-evidence 腿 rc=${LEG_RC[keyed-evidence]}:红态记录(工件照写留证)——红态记录≠管线中止,腿级状态入 leg-status 工件,结尾外显此 rc"
fi
# #1674 PR-C 双面对照两腿红态行(FACE_COMPARE=1 才可能非零;单列外显)
if [ "$FACE_COMPARE" = 1 ]; then
  if [ "${LEG_RC[face-compare]}" != 0 ]; then
    echo "!! face-compare 腿 rc=${LEG_RC[face-compare]}:红态记录(工件照写留证)——明细看腿日志尾行"
  fi
  if [ "${LEG_RC[face-rerun]}" != 0 ]; then
    echo "!! face-rerun 腿 rc=${LEG_RC[face-rerun]}:红态记录(工件照写留证)——明细看腿日志尾行"
  fi
fi
# #1213 rehearsal 腿红态行(不在 LEG_ORDER,单列外显;无报告工件,红=退出码非零出声)
if [ "$DRY_RUN" != 1 ] && [ "${LEG_RC[rehearsal]}" != 0 ]; then
  # P2-2(#1213 评审):backup_rehearsal.py 开头 import lmdb 缺库时也 rc=1,
  # 红态行不能固定说「不达标」,要说全两种可能,明细引到腿日志尾行。
  echo "!! rehearsal 腿 rc=${LEG_RC[rehearsal]}:不达标或起不来(明细看腿日志尾行;结尾退出码外显,systemd OnFailure 出声)"
fi
# #550 评审必须改2:行级失败红态行(rc=0 报告照产出,红在 failures 面;不进
# AGG_RC,整轮不受影响 —— 与 rc2/崩溃的挡轮分开显形;腿级状态件里记 1)
if [ "$DRY_RUN" != 1 ] && [ "${QUALITY_CONTRACT_FAIL_N:-0}" -gt 0 ]; then
  echo "!! quality-contract 行级失败 ${QUALITY_CONTRACT_FAIL_N} 条(报告 failures 面;rc=0 报告照产出,腿级状态记红)"
fi

# ── S5(裁决 A / spec §4.1):报告族齐全校验 → 心跳推送 ──
# 命令族齐全=活:逐腿写者均查本轮工件(mtime 晚于脚本启动)。audit/anchors
# json 落盘已清偿(Phase 2 T8,原 T14 缓议)→ 从退出码门升格报告族写者
# (anchors 失败仍 sys.exit(1) 双保险;audit advisory 缺省 rc 0——#569:
# 没证据不是检查不过,#731 起「快照轮全被跳过且至少一轮是 schema 类
# 原因(缺/不认识 schema.version)= 指错目录/写侧升版未同步」时 rc=2,
# 经 run_step 显式捕 rc 进 LEG_RC,后续腿照跑不中止,但结尾 AGG_RC
# 取首个非零 → 整月轮退出码 2(有意:操作失误要响);工件照落盘,
# 靠工件缺席即死把关的老口径只对 rc 0 面仍成立)。agg-share 入族(#183 终审修单 F6):exit 恒 0
# 只测量不持门,但工件缺席即族缺员(写者身份≠门身份,同 northstar 反向
# 面的对称律:观测件不得触活族门,族员工件缺席仍是死)。
# sinkhole-probe/anchor-readouts 同律入族(#233 T4,ADR 0013 只测量不
# 持门;anchor-readouts 一腿双工件,anchor-fp 与 scanner-recall 两件
# 均须本轮在场)。truth-v2 构建腿与 v2 读数腿同律入族(#262 T3,ADR
# 0017 只测量不持门: 构建腿 published/哨兵两态均落 truth-v2-build 件;
# 读数腿一腿三工件 readout/parallel/swap 均恒落——观测腿在合法缺
# 数据态也落件,不存在「缺件持死」,缺员即死只辖崩溃事故)。
# 缺员即死(半途中止=死,不推心跳)。心跳落生产 volume,生产侧
# _alerts 只认文件 mtime(IP_RADAR_EVAL_HEARTBEAT,>35d 告警;时基
# 独立 S6,不信管线自报)。
HEARTBEAT_DST="/var/lib/docker/volumes/ip-lookup-tool_ipradar-data/_data/eval-heartbeat"
check_family() {  # check_family <label> <subdir> <name-pattern> [排除pattern...]
  local label=$1 sub=$2 pat=$3; shift 3
  if [ "$DRY_RUN" = 1 ]; then
    echo "  [dry-run] 报告族: $label -> ${sub:+$sub/}$pat${*:+ 排除 $*}"
    return 0
  fi
  # #193: -maxdepth 1 —— find 默认递归会让 model/ 子目录同形状件(如
  # agg-share-<ts>.json)顶替根 all 腿校验;各腿工件只落自身层,
  # 限深=逐腿只在自身层验在场(腿级状态件同形状防顶替,观测件永不
  # 触活族门)。
  local args=("-maxdepth" "1" -name "$pat")
  local excl
  for excl in "$@"; do args+=(! -name "$excl"); done
  local f
  f=$(find "$REPORT_ROOT/${sub}" "${args[@]}" -newermt "@$START_S" \
        -print -quit 2>/dev/null)
  if [ -z "$f" ]; then
    echo "拒绝: 报告族不齐($label: $pat)" >&2
    exit 1
  fi
}
echo
# 报告族 12 写者(能力轨北星件 #185 与 monthly-*.md 同腿先写、只观测
# 不持门, 不另设族员):model/dsem/agg-share/sinkhole-probe/
# anchor-readouts/truth-v2/truth-v2-readout/audit/anchors 落 model/
# 子目录,all/temporal/readout 落报告根(monthly-*.md 缺月轮读数即缺员)。
echo "==> 报告族齐全校验(model/all/anchors/dsem/agg-share/sinkhole-probe/anchor-readouts/truth-v2/truth-v2-readout/audit/temporal/positive-recall/same-start-audit/keyed-evidence/conflict-events/readout)"
check_family model    model 'model-*.json'
# all 腿排除: temporal-*/northstar-* 同带 ts 后缀形状但不属逐源 verdict
# 件 —— northstar(#185 能力轨观测件)若不排除, 会顶替 all 腿满足校验
# → 回归族判定被观测件稀释(观测件永不持门, 亦不得反向触活报告族门)。
check_family all      ''     '*-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].json' 'temporal-*' 'northstar-*' 'leg-status-*'
check_family anchors  model 'anchors-*.json'
check_family dsem     model 'dsem-*.json'
check_family agg-share model 'agg-share-*.json'
check_family sinkhole-probe model 'sinkhole-probe-*.json'
# #350 阳性锚召回工件(quality-contract 腿 oracle --positive-recall 产出,
# 被月报「召回(阳性锚)」节消费 —— #544 裁决 3 的「读数件不进 check_family」
# 只覆盖没人消费的 consensus-share,本件有读者,与 truth-v2-readout 同情形):
# 陈旧件可见性(评审建议 3):腿崩了上轮件仍在,rc 非零已覆盖崩溃,族校验
# 免缺员即死双把关(#544 同款理由)
check_family positive-recall model 'positive-recall-*.json'
# anchor-readouts 一腿双工件:两件分别验在场(缺任一=族缺员)
check_family anchor-readouts model 'anchor-fp-*.json'
check_family anchor-readouts model 'scanner-recall-*.json'
# truth-v2 构建腿: 摘要件恒在(published/哨兵两态均落;崩溃=缺员即死)
check_family truth-v2 model 'truth-v2-build-*.json'
# v2 读数腿一腿三工件: 三件分别验在场(缺任一=族缺员)
check_family truth-v2-readout model 'truth-v2-readout-*.json'
check_family truth-v2-readout model 'truth-v2-parallel-*.json'
check_family truth-v2-readout model 'truth-v2-swap-*.json'
check_family audit    model 'audit-*.json'
check_family temporal ''     'temporal-*.json'
# #755 同起点审计腿:月报「同起点审计」节有读者(与 positive-recall/
# truth-v2-readout 同情形),入报告族;限深 1 = 只验自身层,「旧件不可
# 见」靠 -newermt START_S(本轮新件才计数)把关。
check_family same-start-audit same-start-audit 'same-start-audit-*.json'
# #1416 E3 域名 / 网址 / 文件哈希的证据三件:月报「域名 / 网址 / 文件哈希的证据」节有读者(与 positive-recall/
# same-start-audit 同情形),入报告族;腿 rc=0 却没落本轮新件时,整轮
# 在这里退出 1、不推心跳。
check_family keyed-evidence model 'keyed-scorecard-*.json'
check_family keyed-evidence model 'keyed-ablation-*.json'
check_family keyed-evidence model 'keyed-verdict-*.json'
# #1593 冲突事件读数件(评审 P2-1):月报「冲突事件」节有读者;空件也落,
# 所以缺件只可能是消融腿没跑或写盘失败——缺员即退出 1,不推心跳。
check_family conflict-events model 'conflict-events-*.ndjson'
check_family readout  ''     'monthly-*.md'

# ── #453:评估报告推送(报告族齐全校验之后、心跳之前)──
# 把本轮报告根下形状匹配的逐源 verdict 件 + model/model-*.json 推到生产
# 卷 eval/monthly/(rsync over ssh;只推 mtime 晚于脚本启动的本轮新件,
# START_S 同报告族校验;不带 --delete)。排除集与读侧 _eval_reader 今天
# 等价(读侧是内容闸「source 键是字符串」,这里是名单闸):
# northstar-*/temporal-*/leg-status-*/action-block/
# mirror-manifest 观测件不推(逐源形状排除名单与 check_family all 腿
# 同款;northstar-*/temporal-* 撞形状但无 source 键,不当报告)。
# 推失败 = 一条红态:红行外显 + 记入 PUSH_RC;心跳照写(报告族在本机
# 是齐的,生产读不到报告不该连心跳健康一起谎报),结尾退出码经 AGG_RC
# 同一出口取非零。rsync/ssh rc 显式捕获(set -e 与调用方 || 语境的坑,
# run_step F4 判例)。目标目录缺席先建(ssh mkdir -p);--dry-run 只打印。
EVAL_PUSH_DST="/var/lib/docker/volumes/ip-lookup-tool_ipradar-data/_data/eval/monthly"
PUSH_RC=0
echo
echo "==> 评估报告推送: $REPORT_ROOT -> $PROD_HOST:$EVAL_PUSH_DST"
if [ "$NO_PUBLISH" = 1 ]; then
  # #1933:不发布=零推送面副作用(不 ssh mkdir、不 rsync),工件只留本地。
  echo "==> 跳过(未发布 NO_PUBLISH,工件只落 $REPORT_ROOT)"
elif [ "$DRY_RUN" = 1 ]; then
  echo "  [dry-run] ssh $PROD_HOST \"mkdir -p $EVAL_PUSH_DST\""
  echo "  [dry-run] rsync -az -R --files-from=<本轮工件清单> \"$REPORT_ROOT\" \"$PROD_HOST:$EVAL_PUSH_DST\""
else
  PUSH_LIST="$(mktemp "${TMPDIR:-/tmp}/monthly_eval_push.XXXXXX")"
  {
    # 逐源 verdict 件:all 腿族形状 + 观测件排除名单(见上),限报告根一层;
    # find 失败(如 model/ 缺席)不炸管道(pipefail),空清单 = 无可推
    find "$REPORT_ROOT" -maxdepth 1 \
      -name '*-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].json' \
      ! -name 'temporal-*' ! -name 'northstar-*' ! -name 'leg-status-*' \
      -newermt "@$START_S" -printf '%P\n' 2>/dev/null || :
    find "$REPORT_ROOT/model" -maxdepth 1 \
      \( -name 'model-*.json' -o -name 'quality-report-*.json' \) \
      -newermt "@$START_S" -printf 'model/%f\n' 2>/dev/null || :
    # ↑ #550 评审必须改5:质量报告进推送清单 —— 服务器健康轮
    # (ops/agent-v2/tasks/health-round.mjs)读生产卷 model/quality-report-*.json
    # 判 mutation_check_due,不推则提醒永远「未见上次运行——首跑即到期」
  } | sort > "$PUSH_LIST"
  if [ ! -s "$PUSH_LIST" ]; then
    echo "  (本轮没有可推的报告文件,跳过推送)"
  fi
  if [ -s "$PUSH_LIST" ]; then
    ssh "$PROD_HOST" "mkdir -p $EVAL_PUSH_DST" || PUSH_RC=$?
    if [ "$PUSH_RC" = 0 ]; then
      # rc 显式捕获:调用方 || 语境下 set -e 失效,靠尾命令会吞 rc(F4 判例)
      rsync -az -R --files-from="$PUSH_LIST" "$REPORT_ROOT" \
        "$PROD_HOST:$EVAL_PUSH_DST" || PUSH_RC=$?
    fi
  fi
  rm -f "$PUSH_LIST"
  if [ "$PUSH_RC" != 0 ]; then
    echo "!! eval-报告推送 rc=$PUSH_RC:红态(心跳照写,报告族在本机齐;结尾退出码外显)" >&2
  fi
fi

echo
if [ "$NO_PUBLISH" = 1 ]; then
  # #1933:不发布也不写生产 eval-heartbeat(生产侧 _alerts 只认 mtime,
  # 演练轮不得刷新生产健康时基)。
  echo "==> 心跳推送: 跳过(未发布 NO_PUBLISH)"
else
  echo "==> 心跳推送: $PROD_HOST:$HEARTBEAT_DST"
  if [ "$DRY_RUN" = 1 ]; then
    echo "  [dry-run] 跳过 ssh(生产 volume 心跳写入)"
  else
    ssh "$PROD_HOST" "printf '%s\n' $(date -u +%Y-%m-%dT%H:%M:%SZ) > $HEARTBEAT_DST"
  fi
fi

echo

if [ "$NO_PUBLISH" = 1 ]; then
  echo "完成(未发布 NO_PUBLISH,未推生产卷、未写心跳)。报告目录: $REPORT_ROOT(model/ 逐轮累积,含 keyed-evidence 三件 JSON,#1416 E3;腿日志 logs/<腿名>-<时间戳>.log;scan-equiv/ 全库对拍两行 JSON,#500;keysets-full/ 每源全量键集快照,#569)"
else
  echo "完成。报告目录: $REPORT_ROOT(model/ 逐轮累积,含 keyed-evidence 三件 JSON,#1416 E3;腿日志 logs/<腿名>-<时间戳>.log;scan-equiv/ 全库对拍两行 JSON,#500;keysets-full/ 每源全量键集快照,#569)"
fi
# 结尾退出码(#193 C5):腿序首个非零外显(完成≠全绿;cron/操作员以
# 非零退出码感知腿级红;红腿明细在 leg-status 工件与月报腿级行)。
AGG_RC=0
for _leg in "${LEG_ORDER[@]}"; do
  # #550 评审必须改2:quality-contract 挡轮(契约表不合法/崩溃的 rc 非零
  # 照进聚合退出码;行级失败不折算退出码,见上面行级红态行)
  if [ "${LEG_RC[$_leg]}" != 0 ]; then AGG_RC=${LEG_RC[$_leg]}; break; fi
done
# #500 scan-equiv 腿入终态(持门同 anchors;不在 LEG_ORDER 故单列一查):
# LEG_ORDER 各腿全绿才轮到它——任一 eval 旗标腿红(含执行序在它后面的
# readout)都优先于 scan-equiv 红,按 LEG_ORDER 序、不按执行序
if [ "$AGG_RC" = 0 ] && [ "${LEG_RC[scan-equiv]}" != 0 ]; then AGG_RC=${LEG_RC[scan-equiv]}; fi
if [ "$AGG_RC" = 0 ] && [ "${LEG_RC[keysets-full]}" != 0 ]; then AGG_RC=${LEG_RC[keysets-full]}; fi  # #569
if [ "$AGG_RC" = 0 ] && [ "${LEG_RC[same-start-audit]}" != 0 ]; then AGG_RC=${LEG_RC[same-start-audit]}; fi  # #755(序同 #569 判例:按 LEG_ORDER/单列序,不按执行序)
if [ "$AGG_RC" = 0 ] && [ "${LEG_RC[rehearsal]}" != 0 ]; then AGG_RC=${LEG_RC[rehearsal]}; fi  # #1213(序同 #755:按单列序)
if [ "$AGG_RC" = 0 ] && [ "${LEG_RC[keyed-evidence]}" != 0 ]; then AGG_RC=${LEG_RC[keyed-evidence]}; fi  # #1416 E3(序同 #755:按单列序)
if [ "$AGG_RC" = 0 ] && [ "$FACE_COMPARE" = 1 ] && [ "${LEG_RC[face-compare]}" != 0 ]; then AGG_RC=${LEG_RC[face-compare]}; fi  # #1674 PR-C(序同 #755:按单列序)
if [ "$AGG_RC" = 0 ] && [ "$FACE_COMPARE" = 1 ] && [ "${LEG_RC[face-rerun]}" != 0 ]; then AGG_RC=${LEG_RC[face-rerun]}; fi  # #1674 PR-C(序同 #755:按单列序)
# #453:推送红态经同一出口外显(腿级红优先;腿全绿时结尾取推送 rc)
if [ "$AGG_RC" = 0 ] && [ "$PUSH_RC" != 0 ]; then AGG_RC="$PUSH_RC"; fi
exit "$AGG_RC"
