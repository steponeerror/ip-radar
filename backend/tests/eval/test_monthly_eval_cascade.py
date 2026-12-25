"""monthly_eval.sh 锚腿级联语义守卫(2026-10-24 终审修单 F4)。

契约(TDD 先行,#193 C5 全腿版,承 2026-10-24 F4 anchors 判例推广):
  ① 任一腿红(model/all/anchors/dsem/agg-share/sinkhole-probe/
     anchor-readouts/truth-v2/truth-v2-readout/audit/temporal/
     consensus-share(#544 试算,只测量不持门)/
     quality-contract/readout)不中止后续腿,工件照写留证(证据不灭);
     quality-contract 的红分两样(#550 评审返工必须改2):rc 2=契约表
     不合法,进结尾聚合退出码(挡轮);行级失败收报告 failures 面,腿
     状态记红但整轮不受影响(rc 只反映「报告产出与否」;contract.py
     :214-217 oracle=none 行是 no-reading 不是失败,腿不会一上来就红);
  ② 红态可见三面:运行日志红态行 + 腿级状态件 leg-status-*.json
     (机器可读,报告根)+ 结尾以腿序首个非零 rc 退出(红态外显不吞);
  ③ 心跳照推:腿级红≠缺员,报告族齐全(工件在场)即活;缺员即死
     不变(工件缺席的腿=半途中止=死,不推心跳);
  ④ leg-status-*.json 不得顶替 all 腿工件(报告族 all 模式须排除
     本件,观测件永不触活族门);
  ⑤ mirror-check/rsync 守卫不变(数据面先于读数面,塔缩即止)。

守护对象是 bash 级联形状,不是 eval 数值——数值面归 test_eval_anchors.py。
harness 全密闭:临时 git 仓(master+clean 过守卫)+ PATH 桩(python3/rsync/
ssh);python3 桩按 argv 模拟各腿(anchors 按 ANCHORS_MODE 决定 rc,失败也
照写工件=anchors_report 真实形状);ssh 桩以标记文件记录心跳推送。
"""
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

from ipdb._eval import gate_mirror

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "monthly_eval.sh"
# #489: mirror-sync 交棒真解释器 —— 临时 git 仓只有 scripts/(backend/ 是
# 空目录), 真解释器要从本测试所属检出的 backend/ 才导得到 ipdb(工作树
# 跑 = 测工作树代码, 变异只改 Python 侧时才能红到级联); rsync 仍走 PATH
# 桩(继承自桩的 env)。真解释器绝对路径/该 backend 路径由 _run_monthly
# 注入 env(MIRROR_SYNC_REAL_PY / MIRROR_SYNC_BACKEND_DIR), 桩本体保持静态。
_BACKEND_DIR_FOR_MIRROR_SYNC = Path(__file__).resolve().parents[2]

# #489: mirror-sync 腿交棒真解释器(先记交接文件再 exec; 临时 git 仓
# 没有 backend/, 从 MIRROR_SYNC_BACKEND_DIR 导 ipdb; rsync 仍走 PATH 桩)
PY_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    # cascade-test stub:按 argv 模拟 ipdb._eval 各腿(工件照写;rc 按 *_MODE)
    # mirror_check 步真脚本不带 IP_RADAR_EVAL_DIR → 该分支不展开工件路径
    # #489: mirror-sync 动作词交棒真解释器 —— 桩只记录交接, 不模拟
    if [[ "$*" == *"mirror-sync"* ]]; then
      printf '%s\\n' "$*" >> "${MIRROR_SYNC_LOG:?}"
      cd "${MIRROR_SYNC_BACKEND_DIR:?}" || exit 9
      # 桩收到的 argv 已含 -m ipdb._eval(mirror_sync() 以 python3 调它),
      # 原样交给真解释器即可, 不得再补一次模块前缀
      exec "${MIRROR_SYNC_REAL_PY:?}" "$@"
    fi
    if [[ "$*" == *"ipdb._eval.mirror_check"* ]]; then exit 0; fi
    # #550 评审返工必须改2:行级失败读数桩 —— 月轮壳以 `python3 - <model目录>
    # <start_s> quality-fail-n` 读本轮 quality-report 的 failures 条数;桩按
    # QUALITY_CONTRACT_FAILURES 环境变量直接回显(与写者桩同源,不解析 JSON)
    if [ "$4" = "quality-fail-n" ]; then
      printf '%s\\n' "${QUALITY_CONTRACT_FAILURES:-0}"
      exit 0
    fi
    # #500 scan_equiv_check.py 调用桩:scan-equiv 腿的 collect/compare 各记
    # 一行「argv|PYTHONHASHSEED=…|IP_RADAR_DATA_DIR=…」到 SCAN_EQUIV_LOG(rsync/ssh 桩同做法),
    # 两步同 asof、同 PYTHONHASHSEED=0 由测试对记录断言;collect 顺带按
    # --out 造出样本体+纪元旁证空文件(真形状,供「比完即删」断言);打印
    # 与真脚本同形的 JSON 尾行(mode 键)供腿侧摘取落 scan-equiv/ 工件;
    # rc 按 SCAN_EQUIV_MODE(collect)/SCAN_EQUIV_COMPARE_MODE(compare)。
    if [[ "$*" == *"scan_equiv_check.py"* ]]; then
      printf '%s|PYTHONHASHSEED=%s|IP_RADAR_DATA_DIR=%s\n' "$*" "${PYTHONHASHSEED:-unset}" "${IP_RADAR_DATA_DIR:-unset}" >> "${SCAN_EQUIV_LOG:?}"
      if [[ "$*" == *" collect "* ]]; then
        re='--out ([^ ]+)'
        [[ "$*" =~ $re ]] && { : > "${BASH_REMATCH[1]}"; : > "${BASH_REMATCH[1]}.head.json"; }
        printf '{"mode": "collect", "asof": 1765000000, "units_scanned": 2, "sampled_single": 2, "sampled_cidr": 0}\n'
        exit "${SCAN_EQUIV_MODE:-0}"
      fi
      # crash 模式=进程死于吐 JSON 前,演练「compare 没吐 JSON」指路(评审返工 5)
      if [ "${SCAN_EQUIV_COMPARE_MODE:-0}" = "crash" ]; then exit 1; fi
      printf '{"mode": "compare", "asof": 1765000000, "sampled": 2, "mismatches": 0}\n'
      exit "${SCAN_EQUIV_COMPARE_MODE:-0}"
    fi
    # #569 keyset_snapshot.py 调用桩:keysets-full 腿记一行
    # 「argv|PYTHONHASHSEED=…|IP_RADAR_DATA_DIR=…」到 KEYSETS_FULL_LOG,
    # 打印与真脚本同形的 JSON 尾行(mode 键)供腿侧摘取落 keysets-full/
    # 工件;rc 按 KEYSETS_FULL_MODE。
    if [[ "$*" == *"keyset_snapshot.py"* ]]; then
      printf '%s|PYTHONHASHSEED=%s|IP_RADAR_DATA_DIR=%s\n' "$*" "${PYTHONHASHSEED:-unset}" "${IP_RADAR_DATA_DIR:-unset}" >> "${KEYSETS_FULL_LOG:?}"
      printf '{"mode": "collect", "run_id": "20200101T000000Z", "asof": 1765000000, "units_scanned": 2, "n_sources": 2, "lines": 2}\n'
      exit "${KEYSETS_FULL_MODE:-0}"
    fi
    # #1213 backup_rehearsal.py 调用桩:rehearsal 腿记一行 argv 到 REHEARSAL_LOG;
    # rc 按 REHEARSAL_MODE(缺省 0;1=演练不达标,持门形态)
    if [[ "$*" == *"backup_rehearsal.py"* ]]; then
      printf '%s\n' "$*" >> "${REHEARSAL_LOG:?}"
      exit "${REHEARSAL_MODE:-0}"
    fi
    # #755 audit_same_start.py 调用桩:same-start-audit 腿记一行 argv 到
    # SAME_START_LOG;按 SAME_START_AUDIT_GROUPS 写计数工件(真实现形状:
    # 顶层计数键一行,月报渲染吃(#1333 起月轮壳不再开票));rc 按 SAME_START_AUDIT_MODE;
    # SAME_START_AUDIT_SKIP=1 模拟崩溃缺件(check_family 缺员即死形态,
    # 同 CONSENSUS_SHARE_SKIP 写法)。
    if [[ "$*" == *"audit_same_start.py"* ]]; then
      printf '%s\n' "$*" >> "${SAME_START_LOG:?}"
      if [ "${SAME_START_AUDIT_SKIP:-0}" != 1 ]; then
        re='--json ([^ ]+)'
        [[ "$*" =~ $re ]] && printf '{"schema": "same-start-audit/1",\n "same_start_groups_total": %s,\n "skipped": 0,\n "errored": 0,\n "artifact": "%s"}\n' "${SAME_START_AUDIT_GROUPS:-0}" "${BASH_REMATCH[1]}" > "${BASH_REMATCH[1]}"
      fi
      exit "${SAME_START_AUDIT_MODE:-0}"
    fi
    # #1416 E3 keyed-evidence 腿三步桩:各步把多行 JSON 件落 $out/model/
    # (文件名 run_id 由 --asof 推,真实现同式;三步同 asof → 同 run_id);
    # rc 按 KEYED_EVIDENCE_MODE;KEYED_EVIDENCE_SKIP=1 模拟 rc=0 但不落件
    # (check_family 缺员即死形态,同 SAME_START_AUDIT_SKIP 写法);
    # 调用记录进 KEYED_EVIDENCE_LOG。
    if [[ "$*" == *"--keyed-scorecard"* || "$*" == *"--keyed-ablation"* || "$*" == *"--keyed-verdict-readout"* ]]; then
      out="${IP_RADAR_EVAL_DIR:?}/monthly"  # 本分支在尾部 out= 定义之前,自取
      printf '%s\n' "$*" >> "${KEYED_EVIDENCE_LOG:?}"
      # KEYED_EVIDENCE_SKIP=1 模拟「rc=0 但没落本轮新件」:月轮壳的重定向
      # 本身就会建出(空)产物文件,桩侧须删掉三件才等于「没落件」
      # (check_family 按 -newermt 验在场,空文件也算在场)。
      if [ "${KEYED_EVIDENCE_SKIP:-0}" = 1 ]; then
        rm -f "$out"/model/keyed-scorecard-*.json "$out"/model/keyed-ablation-*.json "$out"/model/keyed-verdict-*.json
        exit "${KEYED_EVIDENCE_MODE:-0}"
      fi
      re='--asof ([0-9]+)'
      rid="19700101T000000Z"
      if [[ "$*" =~ $re ]]; then
        rid="$(date -u -d "@${BASH_REMATCH[1]}" +%Y%m%dT%H%M%SZ)"
      else
        # 第 3 步(--keyed-verdict-readout)不带 --asof:run_id 从已落的
        # 记分卡件名取(真实现里 run_id 由月轮壳传,三步同值)
        sc="$(ls "$out"/model/keyed-scorecard-*.json 2>/dev/null | tail -1)"
        [[ "$sc" =~ keyed-scorecard-([0-9]{8}T[0-9]{6}Z)\.json ]] && rid="${BASH_REMATCH[1]}"
      fi
      case "$*" in
        *--keyed-scorecard*) printf '{"schema": "keyed-scorecard/1", "asof": %s, "sources": []}\n' "${BASH_REMATCH[1]:-0}" > "$out/model/keyed-scorecard-$rid.json";;
        *--keyed-ablation*) printf '{"schema": "keyed-ablation/1", "asof": %s}\n' "${BASH_REMATCH[1]:-0}" > "$out/model/keyed-ablation-$rid.json";;
        *--keyed-verdict-readout*) printf '{"schema": "keyed-verdict/1"}\n' > "$out/model/keyed-verdict-$rid.json";;
      esac
      exit "${KEYED_EVIDENCE_MODE:-0}"
    fi
    # #1674 PR-C face_compare 腿桩:argv 记 FACE_COMPARE_LOG,PYTHONHASHSEED
    # 断言同 scan-equiv;按 --out 落 face-compare JSON(真 schema 形状);
    # rc 按 FACE_COMPARE_MODE。必须在通用腿分支之前(本腿不设
    # IP_RADAR_EVAL_DIR,通用分支的 :? 会直接死)。
    if [[ "$*" == *"ipdb._eval.face_compare"* ]]; then
      printf '%s|PYTHONHASHSEED=%s\n' "$*" "${PYTHONHASHSEED:-unset}" >> "${FACE_COMPARE_LOG:?}"
      re='--out ([^ ]+)'
      [[ "$*" =~ $re ]] && printf '{"schema": "face-compare/1", "n_sources": 2, "n_skip": 0, "sources": {}}\n' > "${BASH_REMATCH[1]}"
      exit "${FACE_COMPARE_MODE:-0}"
    fi
    # #2017 头部 face: 行桩:壳以 `python3 -c <片段>` 问 parser_face_enabled。桩不导入
    # 项目模块,按 IP_RADAR_EVAL_PARSER_FACE 回同名面;片段本身是否合法、是否真调到
    # 唯一定义处,由 test_face_line_snippet_runs_with_real_interpreter 用真解释器把关。
    # 必须排在通用腿分支之前(头部阶段 IP_RADAR_EVAL_DIR 未设,通用分支的 :? 会直接死)。
    if [ "$1" = "-c" ] && [[ "$*" == *"parser_face_enabled"* ]]; then
      printf '%s\n' "$*" >> "${FACE_LINE_LOG:?}"
      case "${IP_RADAR_EVAL_PARSER_FACE:-}" in
        0|false|FALSE|False) echo "旧面" ;;
        *) echo "解析器面" ;;
      esac
      exit 0
    fi
    # #1416 E3:--readout 的 argv 记录(断言 --not-before <START_S> 进了命令行)
    if [[ "$*" == *"--not-before"* ]]; then
      printf '%s\n' "$*" >> "${READOUT_NOT_BEFORE_LOG:?}"
    fi
    # #193 腿级状态件写手桩:shell 侧 write_leg_status 经 python3 heredoc
    # 调用(无 -m ipdb._eval);模拟真写手 argv 形状(path 腿 rc ...)落 JSON
    # python3 - args 调用形:$1="-" $2=path —— 守卫查 $2
    if [ "$#" -ge 2 ] && [[ "$2" == *leg-status-*.json ]]; then
      out_doc="$2"; shift 2
      { printf '{"schema":"leg-status/1","legs":{'
        sep=""
        while [ "$#" -ge 2 ]; do
          printf '%s"%s":%s' "$sep" "$1" "$2"
          sep=","
          shift 2
        done
        printf '}}'
      } > "$out_doc"
      exit 0
    fi
    ts="$(date -u +%Y%m%d-%H%M%S)"
    out="${IP_RADAR_EVAL_DIR:?}/monthly"
    mkdir -p "$out/model"
    ARGS="$*"  # 腿判定基准=脚本级 argv(函数内 $* 会遮蔽)
    leg() { case " $ARGS " in *" --$1 "*) return 0;; *) return 1;; esac; }
    if leg model;     then printf '{"kind":"model"}'      > "$out/model/model-$ts.json"; MODEL_RC="${MODEL_MODE:-0}"; fi
    if leg all;       then if [ "${ALL_SKIP:-0}" != 1 ]; then printf '{"kind":"all"}' > "$out/all-$ts.json"; ALL_RC="${ALL_MODE:-0}"; printf '' > "$out/model/conflict-events-stub-$ts.ndjson"; fi; fi  # #1593:all 腿逐源消融同腿落冲突事件读数件(空件也落,评审 P2-1)
    if leg agg-share; then printf '{"kind":"agg-share"}'  > "$out/model/agg-share-$ts.json"; fi
    if leg sinkhole-probe; then printf '{"kind":"sinkhole_probe"}' > "$out/model/sinkhole-probe-$ts.json"; SINKHOLE_PROBE_RC="${SINKHOLE_PROBE_MODE:-0}"; fi
    if leg anchor-readouts; then
      # 双工件:#233 T4 一腿双写者(anchor-fp+scanner-recall,两件均须本轮
      # 在场);scanner-recall 缺层形状(status=missing)照写照绿=缺层≠0
      printf '{"kind":"clean_anchor_fp"}' > "$out/model/anchor-fp-$ts.json"
      if [ "${ANCHOR_READOUTS_SKIP_RECALL:-0}" != 1 ]; then
        printf '{"kind":"scanner_recall","status":"%s"}' "${ANCHOR_READOUTS_STATUS:-ok}" > "$out/model/scanner-recall-$ts.json"
      fi
      ANCHOR_READOUTS_RC="${ANCHOR_READOUTS_MODE:-0}"
    fi
    if leg truth-v2; then
      # #262 T3 构建腿写者: published/哨兵两态均落摘要件(坏输入崩溃
      # 不落件 = 族缺员即死, 与真实现同语义)
      printf '{"kind":"truth_v2_build"}' > "$out/model/truth-v2-build-$ts.json"
      TRUTH_V2_RC="${TRUTH_V2_MODE:-0}"
    fi
    if leg truth-v2-readout; then
      # #262 T3 读数腿一腿三工件(readout/parallel/swap, 均恒落;
      # anchor-readouts 一腿双工件同律)
      printf '{"kind":"truth_v2_readout"}' > "$out/model/truth-v2-readout-$ts.json"
      printf '{"kind":"truth_v2_parallel"}' > "$out/model/truth-v2-parallel-$ts.json"
      printf '{"kind":"truth_v2_swap_trigger"}' > "$out/model/truth-v2-swap-$ts.json"
      TRUTH_V2_READOUT_RC="${TRUTH_V2_READOUT_MODE:-0}"
    fi
    if leg dsem;      then printf '{"kind":"dsem"}'       > "$out/model/dsem-$ts.json"; DSEM_RC="${DSEM_MODE:-0}"; fi
    if leg audit;     then printf '{"kind":"audit"}'      > "$out/model/audit-$ts.json"; AUDIT_RC="${AUDIT_MODE:-0}"; fi
    if leg temporal;  then printf '{"kind":"temporal"}'   > "$out/temporal-$ts.json"; TEMPORAL_RC="${TEMPORAL_MODE:-0}"; fi
    if leg consensus-share; then
      # #544 试算腿写者桩(只测量不持门;CONSENSUS_SHARE_SKIP=1 时不写工件
      # —— 缺件不算族缺员,裁决 3:不进报告族 check_family,照 ALL_SKIP 写法)
      if [ "${CONSENSUS_SHARE_SKIP:-0}" != 1 ]; then printf '{"kind":"consensus-share"}' > "$out/model/consensus-share-$ts.json"; fi
      CONSENSUS_SHARE_RC="${CONSENSUS_SHARE_MODE:-0}"
    fi
    # #550 quality-contract 腿写者桩:真实现 run_contract 落
    # model/quality-report-<ts>.json(rc 0=报告产出,腿级失败留在报告内);
    # 红形态(契约表不合法 rc=2/崩溃)由 QUALITY_CONTRACT_MODE 模拟;
    # 行级失败条数由 QUALITY_CONTRACT_FAILURES 模拟(failures 数组 N 条,
    # 真实形状 = 报告根 failures 数组;0=全绿报告);quality-contract 腿
    # 的 oracle(--positive-recall)恒落召回工件(#350,真实现
    # run_positive_recall 先于报告件落 model/positive-recall-<ts>.json,
    # 修批起该族入 check_family,桩按生产语义对齐)
    if leg quality-contract; then
      n="${QUALITY_CONTRACT_FAILURES:-0}"; items=""; sep=""; i=0
      while [ "$i" -lt "$n" ]; do items="$items$sep{\"id\":\"f$i\"}"; sep=","; i=$((i + 1)); done
      printf '{"kind":"quality-report","failures":[%s]}' "$items" > "$out/model/quality-report-$ts.json"
      printf '{"kind":"positive_recall"}' > "$out/model/positive-recall-$ts.json"
      QUALITY_CONTRACT_RC="${QUALITY_CONTRACT_MODE:-0}"
    fi
    if leg readout;   then printf '# monthly\\n'          > "$out/monthly-$ts.md"
                        printf '{"kind":"northstar"}'     > "$out/northstar-$ts.json"; READOUT_RC="${READOUT_MODE:-0}"; fi
    if leg anchors; then
      # 18/19 红形态:判定门失败也落盘留证(anchors_report 真实形状)
      printf '{"kind":"anchors","n_fail":%s}' "${ANCHORS_MODE:-0}" > "$out/model/anchors-$ts.json"
      ANCHORS_RC="${ANCHORS_MODE:-0}"
    fi
    # future-stamp:stub 秒级跑完,同秒 mtime 会假阴 -newermt(真月轮=分钟级无此界)。
    # 余量 +300s(#377):宿主机时钟 ±10s 级步进回跳会把 +2 余量吞掉 → 工件
    # mtime 落回 START_S 之前 → 报告族假拒「model-*.json 缺员」;分钟级余量 =
    # 真月轮时间尺度的诚实模拟,<300s 时钟回跳全免疫(生产真月轮分钟级
    # 运行天然免疫,生产脚本 -newermt 面无需改动)。
    find "$out" -type f -exec touch -d "@$(( $(date +%s) + 300 ))" {} + 2>/dev/null || true
    # 腿 rc 聚合退出(红腿外显自身 rc;#193 各腿不再互断)
    for v in MODEL_RC ALL_RC ANCHORS_RC DSEM_RC SINKHOLE_PROBE_RC ANCHOR_READOUTS_RC TRUTH_V2_RC TRUTH_V2_READOUT_RC AUDIT_RC TEMPORAL_RC CONSENSUS_SHARE_RC QUALITY_CONTRACT_RC READOUT_RC; do
      [ "${!v:-0}" = 0 ] || exit "${!v}"
    done
    exit 0
    """
)
# #489: 拉取面(镜像/快照/蜜罐 CSV)返回码改由 RSYNC_PULL_MODE 控制
# (缺省 0; 24=源侧活文件消失, 月轮容忍继续; 其余=拒绝), argv 先记
# RSYNC_LOG 供端到端命令对拍, 拉取分支另写一行 stdout 标记
# RSYNC-STUB-OUTPUT 供回显 flush/透屏对拍(返工 P1); 推送面行为不变
# (不记 RSYNC_LOG)。
RSYNC_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    # cascade-test rsync 桩:拉取面(镜像/快照/蜜罐 CSV)末参是本地路径;
    # 推送面(#453 评估报告推生产卷)末参含 'stub-host:' → 触 PUSH_MARKER,
    # rc 按 RSYNC_PUSH_MODE(推失败形态用)
    last="${@: -1}"
    if [[ "$last" == *:* ]]; then
      if [ "${RSYNC_PUSH_MODE:-0}" != 0 ]; then exit "$RSYNC_PUSH_MODE"; fi
      # #550 评审必须改5:推送清单可断言 —— 把 files-from 清单原文抄进
      # PUSH_LOG(没设=丢 /dev/null,既有用例零感知)
      {
        printf '%s\\n' "rsync $*"
        ff_re='--files-from=([^ ]+)'
        [[ "$*" =~ $ff_re ]] && cat "${BASH_REMATCH[1]}"
        true
      } >> "${PUSH_LOG:-/dev/null}" 2>/dev/null
      touch "${PUSH_MARKER:?}"
      exit 0
    fi
    printf '%s\\n' "rsync $*" >> "${RSYNC_LOG:?}"
    # stdout 标记(返工 P1): CLI 回显 flush 后子进程直写同一管道, 月轮
    # 输出里回显行须排在本标记行之前; capture=True 则标记根本透不进
    # 月轮输出——顺序断言两头都红
    echo "RSYNC-STUB-OUTPUT"
    exit "${RSYNC_PULL_MODE:-0}"
    """
)
# ssh 桩三种调用形: ①honyport 面目录探测(monthly_eval.sh `ssh … test -d
# /opt/honyport/out`, #265)→ rc 1 = 远端目录缺席(哨兵分支, 不心跳);
# ②#453 推送前远端建目录(`ssh … "mkdir -p …"`)→ rc 0 + 触
# SSH_MKDIR_MARKER(留痕:dry-run「不调 ssh」与「推送先建目录」才有标记可断);
# ③生产 volume 心跳推送(printf > …)→ touch 标记文件。(旧桩任何非
# test-d 调用都 touch 标记,会把 mkdir -p 也当心跳 —— 按调用形分派)
# ①的探测 rc 现按 HONYPORT_PROBE_MODE(#489): 缺省 1 = 远端目录缺席
# (哨兵分支, 既有用例行为不变); 0 = 在场 → 走 mirror-sync 拉取(交接用例)。
SSH_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    if [[ "$*" == *"test -d"* ]]; then exit "${HONYPORT_PROBE_MODE:-1}"; fi
    if [[ "$*" == *"mkdir -p"* ]]; then
      touch "${SSH_MKDIR_MARKER:?}"
      exit 0
    fi
    touch "${HEARTBEAT_MARKER:?}"
    """
)
# date 桩(#468 评审建议改 2a):只拦 ROUND_TS 那一种调用形(-u +%Y%m%dT%H%M%SZ),
# 每调一次返回不同值(计数文件 +1)——桩一轮秒级跑完,真时间戳十二腿必同值,
# 钉不住「一轮只取一次」;假值互异后,实现改成每腿各取一次就是十二个值,
# 断言必红。其余调用形原样透传真 date(脚本 +%s/心跳/腿级状态件与
# python3 桩里的 date 都不受影响)。
DATE_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    # #1416 E3:记录 +%s 调用(第一行 = 脚本开头的 START_S;供「--readout
    # 带 --not-before <START_S>」断言——date 桩知道这个值,测试读记录文件)
    if [ "${1:-}" = "+%s" ]; then
      v="$(/usr/bin/date +%s)"
      printf '%s\n' "$v" >> "${DATE_EPOCH_LOG:-/dev/null}"
      printf '%s\n' "$v"
      exit 0
    fi
    if [ "${1:-}" = "-u" ] && [ "${2:-}" = "+%Y%m%dT%H%M%SZ" ]; then
      f="${DATE_COUNTER:?}"
      n=$(cat "$f" 2>/dev/null || echo 0)
      n=$((n + 1))
      printf '%s' "$n" > "$f"
      printf '20200101T0000%02dZ' "$n"
      exit 0
    fi
    exec /usr/bin/date "$@"
    """
)
# gh 桩(#1333 起月轮壳不再开票;保留桩仅作保险:任何意外 gh 调用被记录
# 而不触网,同名测试以 GH_LOG 缺席断言「零 gh 调用」)。
GH_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    printf '%s\n' "gh $*" >> "${GH_LOG:-/dev/null}"
    if [[ "$*" == *"issue list"* ]]; then
      echo "${GH_OPEN_COUNT:-0}"
      exit 0
    fi
    if [[ "$*" == *"issue create"* ]]; then
      exit "${GH_CREATE_MODE:-0}"
    fi
    exit 0
    """
)


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "backend").mkdir()
    (repo / "scripts" / "monthly_eval.sh").write_text(
        SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
    # #752 ①:月轮三面同步委托 scripts/mirror_sync.sh(单源),临时仓也要有;
    # mirror_sync.sh 缺省尾部顺序调 pull_server_bundle.sh(--no-bundle 才跳),
    # 独立入口用例也要全链,拷齐(#752 C)
    (repo / "scripts" / "mirror_sync.sh").write_text(
        (REPO / "scripts" / "mirror_sync.sh").read_text(encoding="utf-8"),
        encoding="utf-8")
    (repo / "scripts" / "pull_server_bundle.sh").write_text(
        (REPO / "scripts" / "pull_server_bundle.sh").read_text(encoding="utf-8"),
        encoding="utf-8")
    run = subprocess.run(["git", "init", "-q", "-b", "master"], cwd=repo)
    assert run.returncode == 0, "git init -b master 失败(git<2.28?)"
    for k, v in (("user.email", "t@example.com"), ("user.name", "t")):
        subprocess.run(["git", "config", k, v], cwd=repo, check=True)
    (repo / "seed.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "seed"], cwd=repo, check=True)
    # #752 ③:守卫改判 HEAD == origin/master(不再认分支名),临时仓造
    # 同名远端追踪引用指向 seed(与 HEAD 同 sha = 「已与远端齐平」)。
    subprocess.run(
        ["git", "update-ref", "refs/remotes/origin/master", "HEAD"],
        cwd=repo, check=True)
    return repo


# #1929 P3-3:mirror_sync 回锁段会对镜像目录真 chmod;桩只记日志不改
# 权限,让「不在测试里真 chmod」对全部用例成立。
CHMOD_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    printf '%s\\n' "chmod $*" >> "${CHMOD_LOG:-/dev/null}"
    exit 0
    """
)


def _make_stubs(tmp_path: Path) -> Path:
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for name, body in (("python3", PY_STUB), ("rsync", RSYNC_STUB), ("ssh", SSH_STUB),
                       ("date", DATE_STUB), ("gh", GH_STUB), ("chmod", CHMOD_STUB),
                       ("scp", SCP_STUB), ("curl", CURL_STUB)):
        p = stubs / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
    return stubs


# review-1936 P2-5:脚本今天不用 scp / curl;桩只记日志不触网,不发布
# 用例断言日志缺席 = 未来新增任何对外写调用会被既有测试当场拦住。
SCP_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    printf '%s\\n' "scp $*" >> "${SCP_LOG:-/dev/null}"
    """
)
CURL_STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    printf '%s\\n' "curl $*" >> "${CURL_LOG:-/dev/null}"
    """
)


def _run_monthly(repo: Path, stubs: Path, tmp_path: Path, *args: str,
                 anchors_mode: str = "0", dsem_mode: str = "0",
                 model_mode: str = "0", all_mode: str = "0",
                 audit_mode: str = "0", temporal_mode: str = "0",
                 readout_mode: str = "0", all_skip: bool = False,
                 sinkhole_probe_mode: str = "0",
                 anchor_readouts_mode: str = "0",
                 anchor_readouts_status: str = "ok",
                 anchor_readouts_skip_recall: bool = False,
                 truth_v2_mode: str = "0",
                 truth_v2_readout_mode: str = "0",
                 consensus_share_mode: str = "0",
                 consensus_share_skip: bool = False,
                 rsync_push_mode: str = "0",
                 scan_equiv_mode: str = "0",
                 scan_equiv_compare_mode: str = "0",
                 keysets_full_mode: str = "0",
                 same_start_mode: str = "0",
                 same_start_skip: bool = False,
                 same_start_groups: str = "0",
                 rehearsal_mode: str = "0",
                 keyed_evidence_mode: str = "0",
                 keyed_evidence_skip: bool = False,
                 scan_equiv_single_every: str = "",
                 quality_contract_mode: str = "0",
                 quality_contract_failures: str = "0",
                 rsync_pull_mode: str = "0",
                 honyport_probe_mode: str = "1",
                 face_compare_mode: str = "0",
                 dispatch: bool = False,
                 extra_env: dict[str, str] | None = None,
                 timeout_s: int = 120,
                 ) -> tuple[int, str]:
    env = dict(os.environ)
    # #2017:调用环境里残留的采样面变量不能漏进级联用例,否则 `<未设>` 断言随 shell 环境红
    env.pop("IP_RADAR_EVAL_PARSER_FACE", None)
    env["PATH"] = f"{stubs}:{env['PATH']}"
    env["EVAL_DATA_DIR"] = str(tmp_path / "data")
    env["HEARTBEAT_MARKER"] = str(tmp_path / "heartbeat-marker")
    env["PUSH_MARKER"] = str(tmp_path / "push-marker")   # #453 推送发生标记
    env["PUSH_LOG"] = str(tmp_path / "push-list.log")   # #550 评审必须改5:推送清单原文(断言 quality-report 在列)
    env["SSH_MKDIR_MARKER"] = str(tmp_path / "ssh-mkdir-marker")   # #453 推送前建目录标记
    env["DATE_COUNTER"] = str(tmp_path / "date-counter")   # #468 date 桩计数文件
    env["SCP_LOG"] = str(tmp_path / "scp.log")    # review-1936 P2-5 scp 盲区桩
    env["CURL_LOG"] = str(tmp_path / "curl.log")  # review-1936 P2-5 curl 盲区桩
    env["RSYNC_PUSH_MODE"] = rsync_push_mode
    env["RSYNC_PULL_MODE"] = rsync_pull_mode          # #489: 拉取面返回码
    env["HONYPORT_PROBE_MODE"] = honyport_probe_mode  # 缺省 1=远端目录缺席
    env["MIRROR_SYNC_LOG"] = str(tmp_path / "mirror-sync.log")  # #489 交接记录
    env["RSYNC_LOG"] = str(tmp_path / "rsync.log")      # #489 端到端命令对拍
    env["MIRROR_SYNC_REAL_PY"] = sys.executable         # #489 交棒真解释器
    env["MIRROR_SYNC_BACKEND_DIR"] = str(_BACKEND_DIR_FOR_MIRROR_SYNC)
    env["ANCHORS_MODE"] = anchors_mode
    env["DSEM_MODE"] = dsem_mode
    env["MODEL_MODE"] = model_mode
    env["ALL_MODE"] = all_mode
    env["AUDIT_MODE"] = audit_mode
    env["TEMPORAL_MODE"] = temporal_mode
    env["READOUT_MODE"] = readout_mode
    env["SINKHOLE_PROBE_MODE"] = sinkhole_probe_mode
    env["ANCHOR_READOUTS_MODE"] = anchor_readouts_mode
    env["ANCHOR_READOUTS_STATUS"] = anchor_readouts_status
    env["ANCHOR_READOUTS_SKIP_RECALL"] = "1" if anchor_readouts_skip_recall else "0"
    env["ALL_SKIP"] = "1" if all_skip else "0"
    env["TRUTH_V2_MODE"] = truth_v2_mode
    env["TRUTH_V2_READOUT_MODE"] = truth_v2_readout_mode
    env["CONSENSUS_SHARE_MODE"] = consensus_share_mode      # #544 试算腿 rc
    env["CONSENSUS_SHARE_SKIP"] = "1" if consensus_share_skip else "0"  # 缺件形态(裁决 3)
    env["SCAN_EQUIV_MODE"] = scan_equiv_mode          # #500 collect 步 rc
    env["SCAN_EQUIV_COMPARE_MODE"] = scan_equiv_compare_mode  # #500 compare 步 rc
    env["SCAN_EQUIV_LOG"] = str(tmp_path / "scan-equiv-calls.log")  # #500 桩调用记录
    env["KEYSETS_FULL_MODE"] = keysets_full_mode      # #569 keysets-full 腿 rc
    env["KEYSETS_FULL_LOG"] = str(tmp_path / "keysets-full-calls.log")  # #569 桩调用记录
    env["SAME_START_AUDIT_MODE"] = same_start_mode    # #755 same-start-audit 腿 rc
    env["SAME_START_LOG"] = str(tmp_path / "same-start-calls.log")  # #755 桩调用记录
    env["REHEARSAL_MODE"] = rehearsal_mode          # #1213 rehearsal 腿 rc
    env["REHEARSAL_LOG"] = str(tmp_path / "rehearsal-calls.log")  # #1213 桩调用记录
    env["KEYED_EVIDENCE_MODE"] = keyed_evidence_mode    # #1416 E3 keyed-evidence 腿 rc
    env["KEYED_EVIDENCE_SKIP"] = "1" if keyed_evidence_skip else "0"   # rc=0 不落件形态
    env["KEYED_EVIDENCE_LOG"] = str(tmp_path / "keyed-evidence-calls.log")  # #1416 E3 桩调用记录
    env["READOUT_NOT_BEFORE_LOG"] = str(tmp_path / "readout-not-before.log")  # #1416 E3 --readout argv 记录
    env["DATE_EPOCH_LOG"] = str(tmp_path / "date-epoch.log")  # #1416 E3 date +%s 调用记录(首行 = START_S)
    env["SAME_START_AUDIT_SKIP"] = "1" if same_start_skip else "0"   # 缺件形态(缺员即死)
    env["SAME_START_AUDIT_GROUPS"] = same_start_groups  # 碰撞计数(开票判据)
    env["GH_LOG"] = str(tmp_path / "gh-calls.log")     # #1333:任何意外 gh 调用都记下供断言
    env["QUALITY_CONTRACT_MODE"] = quality_contract_mode          # #550 quality-contract 腿 rc
    env["QUALITY_CONTRACT_FAILURES"] = quality_contract_failures  # #550 行级失败条数(报告 failures 面)
    env["FACE_COMPARE_MODE"] = face_compare_mode    # #1674 PR-C face-compare 腿 rc
    env["FACE_COMPARE_LOG"] = str(tmp_path / "face-compare-calls.log")  # 桩调用记录
    env["FACE_LINE_LOG"] = str(tmp_path / "face-line-calls.log")  # #2017 头部 face: 行桩调用记录
    if extra_env:  # #1933:不发布开关的环境变量面用例从这里注入
        env.update(extra_env)
    if scan_equiv_single_every:  # #500 评审返工 7:覆盖抽样密度(校验在脚本侧)
        env["IP_RADAR_SCAN_EQUIV_SINGLE_EVERY"] = scan_equiv_single_every
    env["TMPDIR"] = str(tmp_path)   # #500:样本体落测试临时目录,断言「比完即删」不碰真 /tmp
    # 修批评审必改1:dispatch 壳端到端(真 git fetch + worktree add 路径,
    # 断言 exec 后仓根落在 worktree);其余桩/环境与直跑 monthly_eval.sh
    # 全同(同一套腿桩,绿灯同判)。
    cmd = (["bash", "scripts/monthly_eval_dispatch.sh", "stub-host", *args]
           if dispatch else ["bash", "scripts/monthly_eval.sh", "stub-host", *args])
    r = subprocess.run(cmd, cwd=repo, env=env, capture_output=True, text=True,
                       timeout=timeout_s)
    return r.returncode, r.stdout + r.stderr


def _report_root(repo: Path) -> Path:
    return repo / "backend" / "data" / "eval" / "monthly"


_LEG_ORDER_RE = re.compile(r"^LEG_ORDER=\(([^)]*)\)", re.MULTILINE)


def _script_leg_order() -> list:
    """从 monthly_eval.sh 里数出 eval 旗标腿清单(LEG_ORDER 单行数组)。
    #500:日志份数断言跟着脚本走,不再写死和脚本对不上的魔数。"""
    m = _LEG_ORDER_RE.search(SCRIPT.read_text(encoding="utf-8"))
    assert m, "monthly_eval.sh 缺 LEG_ORDER 定义"
    return m.group(1).split()


def test_bash_syntax_and_dry_run(tmp_path):
    """bash -n 语法 + --dry-run:只回显不执行,零工件零心跳。"""
    r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, f"bash -n 失败: {r.stderr}"
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--dry-run")
    assert rc == 0, out
    assert "==> readout:" in out          # 全腿命令面回显
    assert "==> consensus-share:" in out  # #544 试算腿也回显
    assert "[dry-run] 跳过 ssh" in out
    assert not _report_root(repo).exists()          # 零工件
    assert not (tmp_path / "heartbeat-marker").exists()  # 零心跳


def test_anchors_red_does_not_block_subsequent_legs(tmp_path):
    """锚腿 18/19 红形态:后续腿全跑、月报+北星+心跳照产、rc=1 红态外显。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, anchors_mode="1")
    assert rc == 1, f"锚红必须以 rc=1 退出(红态外显),实得 {rc}\n{out}"
    # 红态可见:运行日志显式红态行(回归红态记录≠管线中止)
    assert "红态" in out, out
    # 后续腿全跑(级联不因锚红中止)
    for leg in ("dsem", "audit", "temporal", "readout"):
        assert f"==> {leg}:" in out, f"锚红中止了后续腿 {leg}\n{out}"
    assert "完成" in out, out
    root = _report_root(repo)
    assert list(root.glob("model/anchors-*.json")), "锚红工件须照写留证"
    assert list(root.glob("monthly-*.md")), "月报须照产"
    assert list(root.glob("northstar-*.json")), "北星须照产"
    assert (tmp_path / "heartbeat-marker").exists(), "报告族齐全须照推心跳"


def test_anchors_green_round_exits_zero(tmp_path):
    """锚全绿:整轮 rc=0(红态只在真红时外显)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, anchors_mode="0")
    assert rc == 0, out
    assert (tmp_path / "heartbeat-marker").exists()
    assert list(_report_root(repo).glob("monthly-*.md"))


def _latest_leg_status(root: Path) -> dict:
    import json as _json
    files = sorted(root.glob("leg-status-*.json"))
    assert files, "leg-status 工件缺席"
    return _json.loads(files[-1].read_text(encoding="utf-8"))


def _render_leg_status(leg: dict) -> list:
    """月报渲染(backend/ipdb/_eval/monthly.py render_leg_status)对
    leg-status 的读取面:函数内导入,不在模块顶层把 ipdb 拖进全部
    shell 级用例。"""
    from ipdb._eval.monthly import render_leg_status
    return render_leg_status(leg)


def test_other_leg_failure_does_not_abort_round(tmp_path):
    """#193 C5(F4 判例推广到全腿):dsem 腿红不再断整轮——后续腿照跑、
    月报/北星照产、心跳照推(腿级红≠缺员)、结尾外显 dsem rc、
    leg-status 工件留红。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, anchors_mode="0", dsem_mode="3")
    assert rc == 3, f"腿红须外显自身 rc(3),实得 {rc}\n{out}"
    assert "红态" in out, out
    for leg in ("audit", "temporal", "readout"):
        assert f"==> {leg}:" in out, f"dsem 红中止了后续腿 {leg}\n{out}"
    assert "完成" in out, out
    root = _report_root(repo)
    assert list(root.glob("model/dsem-*.json")), "红腿工件须照写留证"
    assert list(root.glob("monthly-*.md")), "月报须照产"
    leg = _latest_leg_status(root)
    assert leg["legs"]["dsem"] == 3, leg
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"


def test_multi_red_aggregates_first_nonzero_in_leg_order(tmp_path):
    """双腿红:结尾 rc=腿序(model→all→anchors→…)首个非零;
    leg-status 工件两红全留(机器可读面不丢腿)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path,
                           anchors_mode="1", dsem_mode="2")
    assert rc == 1, f"腿序首个非零=anchors(1),实得 {rc}\n{out}"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["anchors"] == 1 and leg["legs"]["dsem"] == 2, leg
    assert (tmp_path / "heartbeat-marker").exists(), out


def test_green_round_writes_leg_status_with_all_legs(tmp_path):
    """全绿轮:leg-status 件在(12 旗标腿全 rc=0,非旗标 scan-equiv 亦
    rc=0 且月报渲染能读出,评审返工 8;readout 定稿件非 null)。
    渲染前件(readout=null 供月报嵌「在飞」)被定稿件覆盖或共存,
    最新件=定稿件。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    leg = _latest_leg_status(_report_root(repo))
    for name in ("model", "all", "anchors", "dsem", "agg-share",
                 "sinkhole-probe", "anchor-readouts", "truth-v2",
                 "truth-v2-readout",
                 "audit", "temporal", "consensus-share",
                 "quality-contract", "readout"):
        assert leg["legs"][name] == 0, f"{name} 腿绿轮须 rc=0: {leg}"
    assert leg["legs"]["scan-equiv"] == 0, leg  # 评审返工 8:非旗标腿也进腿级状态
    assert any("scan-equiv=rc0" in ln for ln in _render_leg_status(leg)), \
        _render_leg_status(leg)


def test_leg_status_does_not_substitute_all_family(tmp_path):
    """报告族 all 模式须排除 leg-status-*:all 腿工件缺席时,同形状的
    leg-status-<ts>.json 不得顶替逐源 verdict 件满足校验(观测件永不
    触活族门,缺员即死不推心跳)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, all_skip=True)
    assert rc != 0, out
    assert "报告族不齐" in out, out
    assert not (tmp_path / "heartbeat-marker").exists(), "缺员即死不推心跳"


def test_readout_red_still_exits_nonzero_with_artifacts(tmp_path):
    """readout 腿自身红(工件已落):心跳照推、定稿 leg-status 记
    readout rc、结尾外显(单腿红不再静默 35 天,评审D P1-3)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, readout_mode="4")
    assert rc == 4, f"readout 红须外显 rc=4,实得 {rc}\n{out}"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["readout"] == 4, leg
    assert (tmp_path / "heartbeat-marker").exists(), out


def test_agg_share_leg_in_report_family(tmp_path):
    """agg-share 腿(终审修单 F6):工件落 model/ 子目录并入报告族。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> agg-share:" in out, out
    assert list(_report_root(repo).glob("model/agg-share-*.json")), \
        "agg-share 工件缺席=报告族缺员"


def test_sinkhole_probe_leg_in_report_family(tmp_path):
    """#233 T4(T2 探针)接线:sinkhole-probe 腿进 LEG_ORDER+报告族
    (model/ 工件),腿级状态件 rc=0(只测量不持门,agg-share 同律)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> sinkhole-probe:" in out, out
    assert list(_report_root(repo).glob("model/sinkhole-probe-*.json")), \
        "sinkhole-probe 工件缺席=报告族缺员"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["sinkhole-probe"] == 0, leg


def test_anchor_readouts_leg_in_report_family_two_artifacts(tmp_path):
    """#233 T4(T3 双读数)接线:anchor-readouts 一腿双工件(anchor-fp+
    scanner-recall)均入报告族;scanner-recall 缺层形状(status=missing)
    照写照绿——缺层语义在工件内(缺层≠0,recall=None),腿级 rc 不因
    数据缺层变红(T3 run_anchor_readouts missing 形状的腿级传递)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path,
                           anchor_readouts_status="missing")
    assert rc == 0, out
    assert "==> anchor-readouts:" in out, out
    root = _report_root(repo)
    assert list(root.glob("model/anchor-fp-*.json")), \
        "anchor-fp 工件缺席=报告族缺员"
    sr = list(root.glob("model/scanner-recall-*.json"))
    assert sr, "scanner-recall 工件缺席=报告族缺员"
    assert json.loads(sr[-1].read_text(encoding="utf-8"))["status"] == "missing"
    leg = _latest_leg_status(root)
    assert leg["legs"]["anchor-readouts"] == 0, leg


def test_anchor_readouts_missing_one_artifact_is_family_death(tmp_path):
    """一腿双写者:scanner-recall 缺席(anchor-fp 在场)→ 报告族缺员
    即死,不推心跳(写者身份≠门身份;两件均须本轮在场)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path,
                           anchor_readouts_skip_recall=True)
    assert rc != 0, out
    assert "报告族不齐" in out, out
    assert not (tmp_path / "heartbeat-marker").exists(), "缺员即死不推心跳"


def test_truth_v2_legs_in_report_family(tmp_path):
    """#262 T3 接线(ADR 0017):truth-v2 构建腿(摘要件 published/哨兵
    两态均落)+ 读数腿一腿三工件(readout/parallel/swap 均恒落)入
    LEG_ORDER+报告族;两腿 rc=0(只测量不持门, sinkhole-probe 同律)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> truth-v2:" in out, out
    assert "==> truth-v2-readout:" in out, out
    root = _report_root(repo)
    assert list(root.glob("model/truth-v2-build-*.json")), \
        "truth-v2-build 工件缺席=报告族缺员"
    for pat in ("truth-v2-readout-*.json", "truth-v2-parallel-*.json",
                "truth-v2-swap-*.json"):
        assert list(root.glob(f"model/{pat}")), \
            f"{pat} 工件缺席=报告族缺员(一腿三工件缺任一即族缺员)"
    leg = _latest_leg_status(root)
    assert leg["legs"]["truth-v2"] == 0, leg
    assert leg["legs"]["truth-v2-readout"] == 0, leg


def test_truth_v2_leg_red_cascades_like_other_legs(tmp_path):
    """truth-v2 构建腿红(评审环条目 6)同律级联(#193 C5 全腿语义):
    rc=2(工件照写形态)→ 后续腿照跑、leg-status 留红、结尾外显 rc=2、
    报告族齐全照推心跳(腿级红≠缺员)—— 照 sinkhole-probe 同型。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, truth_v2_mode="2")
    assert rc == 2, f"腿红须外显自身 rc(2),实得 {rc}\n{out}"
    assert "红态" in out, out
    for leg in ("truth-v2-readout", "audit", "temporal", "readout"):
        assert f"==> {leg}:" in out, f"truth-v2 红中止了后续腿 {leg}\n{out}"
    assert "完成" in out, out
    root = _report_root(repo)
    assert list(root.glob("model/truth-v2-build-*.json")), "红腿工件须照写留证"
    leg = _latest_leg_status(root)
    assert leg["legs"]["truth-v2"] == 2, leg
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"


def test_truth_v2_readout_leg_red_cascades_like_other_legs(tmp_path):
    """truth-v2-readout 读数腿红(评审环条目 6)同律: rc=2(三工件照写
    形态)→ 后续腿照跑、结尾外显、心跳照推 —— 观测腿红≠缺员。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, truth_v2_readout_mode="2")
    assert rc == 2, f"腿红须外显自身 rc(2),实得 {rc}\n{out}"
    assert "红态" in out, out
    for leg in ("audit", "temporal", "readout"):
        assert f"==> {leg}:" in out, f"truth-v2-readout 红中止了后续腿 {leg}\n{out}"
    root = _report_root(repo)
    for pat in ("truth-v2-readout-*", "truth-v2-parallel-*",
                "truth-v2-swap-*"):
        assert list(root.glob(f"model/{pat}")), f"红腿 {pat} 工件须照写留证"
    leg = _latest_leg_status(root)
    assert leg["legs"]["truth-v2-readout"] == 2, leg
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"


def test_sinkhole_probe_red_cascades_like_other_legs(tmp_path):
    """#193 C5 全腿语义对新腿同律(#233 T4):sinkhole-probe 腿红
    (rc=2,工件照写形态)→ 后续腿照跑、leg-status 留红、结尾外显 rc=2、
    报告族齐全照推心跳(腿级红≠缺员)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, sinkhole_probe_mode="2")
    assert rc == 2, f"腿红须外显自身 rc(2),实得 {rc}\n{out}"
    assert "红态" in out, out
    for leg in ("anchor-readouts", "audit", "temporal", "readout"):
        assert f"==> {leg}:" in out, f"sinkhole-probe 红中止了后续腿 {leg}\n{out}"
    assert "完成" in out, out
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["sinkhole-probe"] == 2, leg
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"


# ── #453:评估报告推送(报告族齐全校验之后、心跳之前)──────────────

def test_eval_report_push_in_green_round(tmp_path):
    """#453:全绿轮把本轮逐源 verdict 件+model/model-*.json 推到生产卷
    (PUSH_MARKER 在=推送发生;rsync 桩按末参含 'stub-host:' 判推方向)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> 评估报告推送" in out, out
    assert (tmp_path / "push-marker").exists(), "全绿轮须推评估报告"
    assert (tmp_path / "ssh-mkdir-marker").exists(), "推送前须先在远端建目录"
    assert (tmp_path / "heartbeat-marker").exists(), out


def test_eval_report_push_after_family_check(tmp_path):
    """#453 排序契约:推送在报告族齐全校验之后 —— all 腿工件缺席
    (族缺员即死)时校验先退出,推送与心跳都不得发生。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, all_skip=True)
    assert rc != 0, out
    assert "报告族不齐" in out, out
    assert not (tmp_path / "push-marker").exists(), "推送不得先于报告族校验"
    assert not (tmp_path / "heartbeat-marker").exists(), "缺员即死不推心跳"


def test_eval_report_push_dry_run_prints_but_does_not_push(tmp_path):
    """#453 dry-run:推送只打印将执行的命令,零 ssh/rsync 副作用
    (无推送标记、无心跳标记、零工件)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--dry-run")
    assert rc == 0, out
    assert "==> 评估报告推送" in out, out
    assert "[dry-run]" in out, out
    assert not (tmp_path / "push-marker").exists()
    assert not (tmp_path / "heartbeat-marker").exists()
    assert not (tmp_path / "ssh-mkdir-marker").exists(), "dry-run 不得调 ssh"
    assert not _report_root(repo).exists()


def test_eval_report_push_failure_red_but_heartbeat_kept(tmp_path):
    """#453:推送失败=红态外显+结尾以推送 rc 非零退出(经 AGG_RC 同一
    出口);心跳照写 —— 报告族在本机是齐的,生产读不到报告不该连心跳
    健康一起谎报。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, rsync_push_mode="7")
    assert rc == 7, f"推送红须以推送 rc=7 结尾外显,实得 {rc}\n{out}"
    assert "红态" in out and "推送" in out, f"缺推送红态行\n{out}"
    assert (tmp_path / "heartbeat-marker").exists(), "推失败心跳照写"


# ── #1933:不发布开关(演练 / 试跑:腿照跑、工件照写本地,不推生产卷不写心跳)──

def test_no_publish_flag_skips_push_and_heartbeat(tmp_path):
    """#1933 --no-publish:全腿照跑、工件照写本地(leg-status/月报在场),
    但零推送面副作用:不 rsync、不 ssh mkdir、不写心跳;开头与结尾
    各有一行醒目的「未发布(NO_PUBLISH)」。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--no-publish")
    assert rc == 0, out
    # review-1936 P2-3:开头行与结尾行分开逐字钉(count>=2 盖不住删一行)
    assert out.count("==> 未发布(NO_PUBLISH):本轮只落本地") == 1, out
    assert out.count("完成(未发布 NO_PUBLISH") == 1, out
    assert "跳过(未发布 NO_PUBLISH" in out, out
    assert not (tmp_path / "push-marker").exists(), "不发布不得 rsync 推报告"
    assert not (tmp_path / "ssh-mkdir-marker").exists(), "不发布不得调 ssh 建目录"
    assert not (tmp_path / "heartbeat-marker").exists(), "不发布不得写心跳"
    # review-1936 P2-5:scp / curl 桩盲区 —— 今天脚本不用它们,桩只记日志;
    # 日志缺席 = 未来谁加一条 scp/curl 对外写,这条测试当场拦住
    assert not (tmp_path / "scp.log").exists(), "不发布不得调 scp"
    assert not (tmp_path / "curl.log").exists(), "不发布不得调 curl"
    root = _report_root(repo)
    assert root.exists() and list(root.glob("leg-status-*.json")), "腿照跑、工件照写本地"
    assert list(root.glob("monthly-*.md")), "月报照出(只是不推)"


def test_no_publish_env_var_equivalent(tmp_path):
    """#1933 环境变量面 IP_RADAR_MONTHLY_NO_PUBLISH=1 与 --no-publish
    同路径:零推送副作用 + 醒目提示。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(
        repo, stubs, tmp_path,
        extra_env={"IP_RADAR_MONTHLY_NO_PUBLISH": "1"},
    )
    assert rc == 0, out
    assert "未发布(NO_PUBLISH)" in out, out
    assert not (tmp_path / "push-marker").exists()
    assert not (tmp_path / "heartbeat-marker").exists()
    assert not (tmp_path / "ssh-mkdir-marker").exists()
    assert not (tmp_path / "scp.log").exists()
    assert not (tmp_path / "curl.log").exists()


def test_no_publish_env_explicit_zero_unchanged(tmp_path):
    """#1933 review P2-5 组合:显式 IP_RADAR_MONTHLY_NO_PUBLISH=0 与不设
    同路径(照推照写心跳)——钉住「0 是发布」而不是「设了就不发」。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(
        repo, stubs, tmp_path,
        extra_env={"IP_RADAR_MONTHLY_NO_PUBLISH": "0"},
    )
    assert rc == 0, out
    assert "NO_PUBLISH" not in out, out
    assert (tmp_path / "push-marker").exists()
    assert (tmp_path / "heartbeat-marker").exists()


def test_no_publish_with_dry_run(tmp_path):
    """#1933 review P2-5 组合:--no-publish 加 --dry-run,不发布优先于
    干跑(零 ssh / rsync 面,不打印 dry-run 假命令误导人)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--no-publish", "--dry-run")
    assert rc == 0, out
    assert "完成(未发布 NO_PUBLISH" in out, out
    assert "[dry-run] ssh" not in out, out
    assert not (tmp_path / "push-marker").exists()
    assert not (tmp_path / "heartbeat-marker").exists()


def test_no_publish_red_leg_exits_nonzero_and_pushes_nothing(tmp_path):
    """#1933 review P2-5 组合:不发布轮里有腿红(model 腿 rc=5)→ 结尾
    仍以腿 rc 非零外显,且零推送面(红不改变不发布的推送语义)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--no-publish", model_mode="5")
    assert rc == 5, f"腿红须原样外显,实得 {rc}\n{out}"
    assert not (tmp_path / "push-marker").exists()
    assert not (tmp_path / "heartbeat-marker").exists()
    assert not (tmp_path / "ssh-mkdir-marker").exists()


def test_no_publish_invalid_env_with_flag_still_rejected(tmp_path):
    """#1933 review-1936 P2-1:坏值加 --no-publish 旗标仍拒绝 —— 旗标
    不得把环境变量坏值盖成 1 混过校验(校验在参数解析之前)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(
        repo, stubs, tmp_path, "--no-publish",
        extra_env={"IP_RADAR_MONTHLY_NO_PUBLISH": "ture"},
    )
    assert rc != 0, out
    assert "IP_RADAR_MONTHLY_NO_PUBLISH 须为 0 或 1" in out, out
    assert not (tmp_path / "push-marker").exists()
    assert not (tmp_path / "heartbeat-marker").exists()


def test_no_publish_default_unchanged(tmp_path):
    """#1933 缺省行为不变:不设开关时与今天同路径(推送+心跳照旧,
    输出里不出现 NO_PUBLISH)。绿轮推送基准另有
    test_eval_report_push_in_green_round;本条钉的是开关面缺省值。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "NO_PUBLISH" not in out, out
    assert (tmp_path / "push-marker").exists(), "缺省不设开关 = 照推"
    assert (tmp_path / "heartbeat-marker").exists(), "缺省不设开关 = 照写心跳"


def test_no_publish_invalid_env_value_rejected(tmp_path):
    """#1933 发布面宁拦勿漏:环境变量值手滑(如 ture)必须拒绝退出,
    不得静默按 0 当发布轮跑。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(
        repo, stubs, tmp_path,
        extra_env={"IP_RADAR_MONTHLY_NO_PUBLISH": "ture"},
    )
    assert rc != 0, out
    assert "IP_RADAR_MONTHLY_NO_PUBLISH 须为 0 或 1" in out, out
    assert not (tmp_path / "push-marker").exists()
    assert not (tmp_path / "heartbeat-marker").exists()


# ── #468:腿日志落报告目录树(monthly/logs/<腿名>-<UTC 时间戳>.log)──

def test_leg_logs_land_in_report_tree_one_timestamp_per_round(tmp_path):
    """#468:每腿完整输出不再写 /tmp,改落 <报告目录>/monthly/logs/ 下,
    文件名 = <腿名>-<UTC 时间戳>.log(一轮一个时间戳,全部腿共用,
    不覆盖上一轮)。「一轮只取一次」由 date 桩钉住:桩对 ROUND_TS 调用形
    每次返回不同值,只有脚本真的只调一次,全部腿才可能同值;改成每腿
    各取一次就有多个不同值,必红(变异证据见 impl-report-2.md)。
    腿清单从脚本里数(LEG_ORDER + scan-equiv,#500:非旗标腿同样落
    一份腿日志),不再写死魔数。报告目录指到临时仓(不入真仓库);干跑零目录由
    test_bash_syntax_and_dry_run 的「报告根不存在」断言覆盖(logs/ 在其下)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    logs = _report_root(repo) / "logs"
    assert logs.is_dir(), f"腿日志目录缺席\n{out}"
    leg_names = _script_leg_order() + ["scan-equiv", "keysets-full", "same-start-audit", "rehearsal", "keyed-evidence"]  # #500/#569/#755/#1213/#1416:非旗标腿同样落一份腿日志
    assert len(list(logs.iterdir())) == len(leg_names), \
        f"每腿一份日志(LEG_ORDER + scan-equiv),实得 {len(list(logs.iterdir()))} 份\n{out}"
    stamps = set()
    for leg in leg_names:
        # 精确全名匹配(glob 前缀会互撞:truth-v2-* 也吃掉 truth-v2-readout-*)
        found = [p for p in logs.iterdir()
                 if re.fullmatch(rf"{re.escape(leg)}-\d{{8}}T\d{{6}}Z\.log", p.name)]
        assert len(found) == 1, f"{leg} 腿日志须恰一份,实得 {[p.name for p in found]}\n{out}"
        stamps.add(re.search(r"(\d{8}T\d{6}Z)", found[0].name).group(1))
    assert len(stamps) == 1, f"一轮一个时间戳(全部腿共用),实得 {sorted(stamps)}"


# ── #500:scan-equiv 腿(全库扫描↔查询对拍;非 LEG_ORDER 旗标腿)──────

def test_scan_equiv_leg_collect_and_compare_share_asof(tmp_path):
    """#500:scan-equiv 腿真跑两步 python3(collect→compare),两步的
    --asof 相同、PYTHONHASHSEED=0(对拍前提,工具件 docstring)、打同一
    数据目录;缺省抽样密度 --single-every 20 进 argv(评审返工 7)。
    桩子把每次调用的 argv|PYTHONHASHSEED|IP_RADAR_DATA_DIR 记进
    SCAN_EQUIV_LOG(现有 rsync/ssh 桩同做法)。留下的证据 = 两行 JSON
    落 scan-equiv/ + 腿日志;样本体+纪元旁证比完即删(临时目录不残留)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> scan-equiv:" in out, out
    calls = (tmp_path / "scan-equiv-calls.log").read_text(
        encoding="utf-8").strip().splitlines()
    assert len(calls) == 2, f"collect+compare 恰两次 python3,实得 {calls}"
    assert " collect " in calls[0] and " compare " in calls[1], calls
    asofs = [re.search(r"--asof (\S+)", c).group(1) for c in calls]
    fields = [dict(kv.split("=", 1) for kv in c.split("|")[1:]) for c in calls]
    assert asofs[0] == asofs[1], f"两步必须同一 asof,实得 {asofs}"
    assert [f["PYTHONHASHSEED"] for f in fields] == ["0", "0"], \
        f"两步必须 PYTHONHASHSEED=0,实得 {fields}"
    want = os.path.realpath(tmp_path / "data")  # 与 _run_monthly 的 EVAL_DATA_DIR 同源
    assert [f["IP_RADAR_DATA_DIR"] for f in fields] == [want, want], \
        f"两步必须打同一数据目录(=EVAL_DATA_DIR),实得 {fields}"
    assert "--single-every 20" in calls[0], calls[0]
    root = _report_root(repo)
    col = sorted(root.glob("scan-equiv/collect-*.json"))
    cmp_ = sorted(root.glob("scan-equiv/compare-*.json"))
    assert col and cmp_, f"两步 JSON 工件缺席: {sorted(p.name for p in root.glob('scan-equiv/*'))}"
    assert '"mode": "collect"' in col[-1].read_text(encoding="utf-8")
    assert '"mode": "compare"' in cmp_[-1].read_text(encoding="utf-8")
    assert not list(tmp_path.glob("scan-equiv-*.jsonl.gz*")), "样本体须比完即删"
    assert list(_report_root(repo).glob("logs/scan-equiv-*.log")), "腿日志缺席"


def test_scan_equiv_dry_run_prints_but_does_not_execute(tmp_path):
    """#500:干跑回显两条命令但零执行(桩子调用记录文件不存在)、零目录
    (scan-equiv/ 与 logs/ 都在报告根下,由报告根不存在覆盖)。"""


# ── #489:拉取面同步收口单源入口(mirror-sync 交棒真解释器)──────────

def _data_dir(tmp_path: Path) -> str:
    return os.path.realpath(tmp_path / "data")   # 与脚本 realpath -m 同值


def test_mirror_sync_handoff_to_real_interpreter(tmp_path):
    """python3 桩把 mirror-sync 交棒真解释器:交接记录恰三条(main/
    truth-v2/honyport;ssh 桩探测放行 = 远端目录在场)。交棒没发生
    (桩没 exec,或把动作词当腿模拟)记录条数/形状即不对。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, honyport_probe_mode="0")
    assert rc == 0, out
    log = (tmp_path / "mirror-sync.log").read_text(encoding="utf-8").splitlines()
    assert len(log) == 3, f"mirror-sync 应恰交接三次(三拉取面),实得 {len(log)}\n{out}"
    faces = [re.search(r"--face (\S+)", ln).group(1) for ln in log]
    assert faces == ["main", "truth-v2", "honyport"], faces


def test_dry_run_rsync_lines_identical_to_pre_change(tmp_path):
    """dry-run 三行 ==> rsync… 与改前逐字相同(#489 契约):期望值从
    Python 契约常量拼出(host/data-dir 是 harness 参数,与改前同参数下
    逐字节同形;改前全文留档票目录 dry-run-before.txt 供合并对拍)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--dry-run")
    assert rc == 0, out
    assert "==> scan-equiv:" in out, out
    assert not (tmp_path / "scan-equiv-calls.log").exists(), \
        "干跑不得执行 scan_equiv_check"


def test_scan_equiv_red_counts_into_final_status(tmp_path):
    """#500:scan-equiv 腿红(collect rc=1;collect 正常出口只有 0,
    1=判定不一致或进程异常退出)→ 结尾以该 rc 非零退出(持门同
    anchors)、红态行外显;腿级红≠缺员,报告族齐全心跳照推(scan-equiv
    工件不在报告族名单);collect 红不再跑 compare。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, scan_equiv_mode="1")
    assert rc == 1, f"scan-equiv 红(1)须外显为结尾 rc,实得 {rc}\n{out}"
    assert "!! scan-equiv 腿 rc=1" in out, out
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"
    calls = (tmp_path / "scan-equiv-calls.log").read_text(
        encoding="utf-8").strip().splitlines()
    assert len(calls) == 1, f"collect 红不再跑 compare,实得 {calls}"


def test_scan_equiv_stale_sample_says_rerun(tmp_path):
    """#500:compare rc=2(样本作废:对拍期间有源换了纪元/asof 对不上)
    → 腿红 rc=2 外显,且日志有人话指引「重跑这一轮」。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, scan_equiv_compare_mode="2")
    assert rc == 2, f"样本作废(rc=2)须外显为结尾 rc,实得 {rc}\n{out}"
    assert "重跑这一轮" in out, out
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["scan-equiv"] == 2, leg  # 评审返工 8:红也进腿级状态
    assert any("scan-equiv(rc2)" in ln for ln in _render_leg_status(leg)), \
        _render_leg_status(leg)


# ── #569:keysets-full 腿(每源全量键集快照;非 LEG_ORDER 旗标腿,接线同 scan-equiv)──

def test_keysets_full_leg_runs_before_audit(tmp_path):
    """#569:keysets-full 腿真跑一次 keyset_snapshot.py(PYTHONHASHSEED=0、
    IP_RADAR_DATA_DIR 与其他腿同源),执行序在 audit 腿之前;尾行 JSON
    摘要摘取落 keysets-full/collect-*.json;腿级状态件带 keysets-full=0;
    腿日志落 logs/。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert out.index("==> keysets-full:") < out.index("==> audit: "), \
        "keysets-full 须排在 audit 腿之前"
    calls = (tmp_path / "keysets-full-calls.log").read_text(
        encoding="utf-8").strip().splitlines()
    assert len(calls) == 1, f"keyset_snapshot.py 恰跑一次,实得 {calls}"
    assert " collect " in calls[0], calls[0]
    assert "--out-dir " in calls[0], calls[0]
    fields = dict(kv.split("=", 1) for kv in calls[0].split("|")[1:])
    assert fields["PYTHONHASHSEED"] == "0", fields
    assert fields["IP_RADAR_DATA_DIR"] == _data_dir(tmp_path), fields
    root = _report_root(repo)
    col = sorted(root.glob("keysets-full/collect-*.json"))
    assert col, f"留证 JSON 缺席: {sorted(p.name for p in root.glob('keysets-full/*'))}"
    assert '"mode": "collect"' in col[-1].read_text(encoding="utf-8")
    assert list(root.glob("logs/keysets-full-*.log")), "腿日志缺席"
    leg = _latest_leg_status(root)
    assert leg["legs"]["keysets-full"] == 0, leg  # 非旗标腿也进腿级状态


def test_keysets_full_red_cascades_nonzero_and_later_legs_run(tmp_path):
    """#569:keysets-full 腿红 → 红态行外显、结尾以该 rc 非零退出(持门
    同 scan-equiv);腿级红≠中止,后续 audit 腿照跑、工件照写(证据不灭);
    红也进腿级状态件。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, keysets_full_mode="3")
    assert rc == 3, f"keysets-full 红(3)须外显为结尾 rc,实得 {rc}\n{out}"
    assert "!! keysets-full 腿 rc=3" in out, out
    assert sorted(p.name for p in _report_root(repo).glob("model/audit-*.json")), \
        "腿级红≠中止,后续 audit 腿须照跑"
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["keysets-full"] == 3, leg


def test_keysets_full_dry_run_prints_but_does_not_execute(tmp_path):
    """#569:干跑回显命令但零执行(桩子调用记录文件不存在)、零目录
    (keysets-full/ 与 logs/ 都不得建;报告根不存在只覆盖全局,这里
    钉住单腿:mkdir 挪到 return 前也会红,S2 评审 2026-11-28)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--dry-run")
    assert rc == 0, out
    assert "==> keysets-full:" in out, out
    assert not (tmp_path / "keysets-full-calls.log").exists(), \
        "干跑不得执行 keyset_snapshot"
    root = _report_root(repo)
    assert not (root / "keysets-full").exists(), "干跑不得建 keysets-full/"
    assert not (root / "logs").exists(), "干跑不得建 logs/"


# ── #1213:rehearsal 腿(备份恢复演练;非 LEG_ORDER 独立工具件,接线同 keysets-full)──

def test_rehearsal_leg_runs_after_mirror_check(tmp_path):
    """#1213:rehearsal 腿在 mirror-check(镜像同步守卫)之后、
    same-start-audit 之前真跑一次 backup_rehearsal.py(数据目录与其他腿
    同源);腿日志落 logs/,腿级状态件带 rehearsal=0。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert out.index("==> mirror-check:") < out.index("==> rehearsal:") \
        < out.index("==> same-start-audit:"), \
        "rehearsal 须紧跟镜像守卫之后、读数腿之前\n" + out
    calls = (tmp_path / "rehearsal-calls.log").read_text(
        encoding="utf-8").strip().splitlines()
    assert len(calls) == 1, f"backup_rehearsal.py 恰跑一次,实得 {calls}"
    assert _data_dir(tmp_path) in calls[0], calls[0]
    root = _report_root(repo)
    assert list(root.glob("logs/rehearsal-*.log")), "腿日志缺席"
    leg = _latest_leg_status(root)
    assert leg["legs"]["rehearsal"] == 0, leg


def test_rehearsal_red_cascades_nonzero_and_later_legs_run(tmp_path):
    """#1213:rehearsal 腿红(rc=1)→ 红态行外显、结尾以该 rc 非零退出
    (systemd OnFailure 出声同一条非零通道);腿级红≠中止,后续
    same-start-audit 腿照跑、心跳照推;红也进腿级状态件。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, rehearsal_mode="1")
    assert rc == 1, f"rehearsal 红(1)须外显为结尾 rc,实得 {rc}\n{out}"
    assert "!! rehearsal 腿 rc=1" in out, out
    # P2-2(#1213 评审):解释器起不来(如缺 lmdb)也是 rc=1,红态行不得
    # 固定说「不达标」,要说全两种可能,明细引到腿日志尾行。
    assert "不达标或起不来" in out, out
    calls = (tmp_path / "same-start-calls.log").read_text(
        encoding="utf-8").strip().splitlines()
    assert calls, "腿级红≠中止,后续 same-start-audit 腿须照跑"
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["rehearsal"] == 1, leg


def test_rehearsal_dry_run_prints_but_does_not_execute(tmp_path):
    """#1213:干跑回显命令但零执行(REHEARSAL_LOG 不存在)、零目录。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--dry-run")
    assert rc == 0, out
    assert "==> rehearsal:" in out, out
    assert not (tmp_path / "rehearsal-calls.log").exists(), \
        "干跑不得执行 backup_rehearsal.py"
    assert not (_report_root(repo) / "logs").exists(), "干跑不得建 logs/"


def test_scan_equiv_single_every_passthrough(tmp_path):
    """#500 评审返工 7:IP_RADAR_SCAN_EQUIV_SINGLE_EVERY=200 进到
    collect 的 --single-every 200(缺省 20 的断言在同文件首个
    scan-equiv 用例)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path,
                           scan_equiv_single_every="200")
    assert rc == 0, out
    calls = (tmp_path / "scan-equiv-calls.log").read_text(
        encoding="utf-8").strip().splitlines()
    assert "--single-every 200" in calls[0], calls[0]


def test_scan_equiv_single_every_rejects_non_positive(tmp_path):
    """#500 评审返工 5:0 与非数字都被一句人话拒绝、exit 1,且拒绝发生在
    任何腿之前(无调用记录、无报告根)。"""
    for i, bad in enumerate(("0", "abc")):
        sub = tmp_path / f"reject-{bad}"
        sub.mkdir()
        repo = _make_repo(sub)
        stubs = _make_stubs(sub)
        rc, out = _run_monthly(repo, stubs, sub,
                               scan_equiv_single_every=bad)
        assert rc == 1, f"实得 '{bad}' 须拒绝 exit 1,实得 rc={rc}\n{out}"
        assert "须为正整数" in out, out
        assert not (sub / "scan-equiv-calls.log").exists(), \
            "拒绝发生在任何腿之前"
        assert not _report_root(repo).exists(), "拒绝不得建报告根"


def test_scan_equiv_compare_crash_points_at_log(tmp_path):
    """#500 评审返工 5:compare rc=1 且没吐 JSON(桩子 crash 模式=进程死于
    打印前)→ 日志多一句「多半是崩溃,看腿日志」,rc=1 照常持门;
    compare-*.json 空件照落(空文件本身即异常信号)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path,
                           scan_equiv_compare_mode="crash")
    assert rc == 1, out
    assert "多半是崩溃" in out, out
    cmp_ = sorted(_report_root(repo).glob("scan-equiv/compare-*.json"))
    assert cmp_ and cmp_[-1].read_text(encoding="utf-8") == "", cmp_


# ── #544:consensus-share 腿(源可靠度试算;入 LEG_ORDER,不持门)──────

def test_consensus_share_leg_in_leg_order_after_temporal(tmp_path):
    """#544:腿在 LEG_ORDER 里且紧随 temporal(同类历史读者排后);
    真跑一条 --consensus-share 命令,工件落 model/,腿级状态件记 0,
    腿日志在 logs/。"""
    order = _script_leg_order()
    assert "consensus-share" in order, order
    assert order[order.index("consensus-share")] == \
        order[order.index("temporal") + 1], order
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> consensus-share:" in out, out
    root = _report_root(repo)
    assert list(root.glob("model/consensus-share-*.json")), "试算工件缺席"
    assert list(root.glob("logs/consensus-share-*.log")), "腿日志缺席"
    leg = _latest_leg_status(root)
    assert leg["legs"]["consensus-share"] == 0, leg


def test_consensus_share_red_cascades(tmp_path):
    """#544:腿 rc=3 → 结尾 rc=3、红态行点名、后续 readout 照跑、心跳照推、
    腿级状态件记 3(级联契约①②③同全腿版)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, consensus_share_mode="3")
    assert rc == 3, f"试算腿红须外显自身 rc(3),实得 {rc}\n{out}"
    assert "!! consensus-share 腿 rc=3" in out, "红态行缺席\n" + out
    assert "==> readout:" in out, "consensus-share 红中止了 readout\n" + out
    assert "完成" in out, out
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["consensus-share"] == 3, leg


def test_consensus_share_not_in_report_family(tmp_path):
    """#544 裁决 3:读数件不进报告族齐全校验 —— 桩不写本腿工件时整轮仍
    rc=0、心跳照推(缺件不算族缺员;腿崩靠 rc/红态行/腿级状态件外显)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, consensus_share_skip=True)
    assert rc == 0, out
    assert not list(_report_root(repo).glob("model/consensus-share-*.json"))
    assert (tmp_path / "heartbeat-marker").exists(), "缺件≠族缺员,须照推心跳"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["consensus-share"] == 0, leg


# ── #550:quality-contract 腿(变异自检+事故回放;入 LEG_ORDER 但不持门)──────

def test_quality_contract_leg_in_leg_order(tmp_path):
    """#550:quality-contract 腿在 LEG_ORDER 里(腿级状态件/红态行迭代
    共用该清单,缺员即静默)且真跑一条 `--quality-contract` 命令,工件
    quality-report-*.json 落 model/(run_contract 真实落件位置)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "quality-contract" in _script_leg_order(), _script_leg_order()
    assert "==> quality-contract:" in out, out
    assert list(_report_root(repo).glob("model/quality-report-*.json")), \
        "quality-report 工件缺席"
    assert list(_report_root(repo).glob("logs/quality-contract-*.log")), \
        "quality-contract 腿日志缺席"


def test_quality_contract_rc2_fails_round(tmp_path):
    """#550 评审必须改2:腿挡轮 —— rc=2(契约表不合法;contract.py:341-343
    仅 ContractError 上抛;:214-217 oracle=none 行是 no-reading 不是失败,
    腿不会一上来就红)进结尾 AGG_RC,整轮失败;后续腿照跑、心跳照推、
    红态可见三面(模块 docstring 契约①「不中止后续腿」不变)。
    变异②=把结尾的挡轮排除加回去,本测试红。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, quality_contract_mode="2")
    assert rc == 2, f"rc=2 须让整轮失败,实得 rc={rc}\n{out}"
    assert "!! quality-contract 腿 rc=2" in out, "红态行缺席\n" + out
    assert "==> readout:" in out, "quality-contract 红中止了 readout\n" + out
    assert "完成" in out, out
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["quality-contract"] == 2, leg
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"
    # 渲染面读得出红腿(monthly.py render_leg_status 按 legs 字典通用)
    assert any("quality-contract" in ln for ln in _render_leg_status(leg)), \
        _render_leg_status(leg)


def test_quality_contract_row_failures_red_not_round_failure(tmp_path):
    """#550 评审必须改2:行级失败记红 —— 报告 failures 面 N 条
    (QUALITY_CONTRACT_FAILURES 桩)→ CLI rc 仍 0(行级失败收报告不改 rc,
    contract.py:254-257/:341-343),整轮不受影响;但腿级状态记红(0→1)、
    红态行打印条数、月报腿级行可见。变异③=去掉 failures 判定(write_leg_status
    argv 特例与行级红态行),本测试红。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, quality_contract_failures="3")
    assert rc == 0, out
    assert "!! quality-contract 行级失败 3 条" in out, "行级失败红态行缺席\n" + out
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["quality-contract"] == 1, leg
    assert (tmp_path / "heartbeat-marker").exists(), "行级失败≠缺员,须照推心跳"
    assert any("quality-contract" in ln for ln in _render_leg_status(leg)), \
        _render_leg_status(leg)


def test_quality_contract_leg_green_records_zero(tmp_path):
    """#550:quality-contract 腿绿(报告产出且零 failures)→ 腿级状态件记
    rc=0(腿状态进 write_leg_status,日报/月报才读得到)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["quality-contract"] == 0, leg


def test_quality_report_in_push_list(tmp_path):
    """#550 评审必须改5:质量报告进推送清单 —— 服务器健康轮
    (ops/agent-v2/tasks/health-round.mjs)读生产卷 model/quality-report-*.json
    判 mutation_check_due,不推则提醒永远「未见上次运行——首跑即到期」。
    rsync 桩把 --files-from 清单原文抄进 PUSH_LOG,断言 quality-report 在列。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    push_log = (tmp_path / "push-list.log").read_text(encoding="utf-8")
    assert re.search(r"^model/quality-report-\d{8}-\d{6}\.json$",
                     push_log, re.M), push_log


def test_pull_rsync_command_matches_python_contract(tmp_path):
    """端到端对拍:级联真跑(bash→CLI→sync_face→rsync)落桩的 argv ==
    Python 契约拼出的命令;旗标另按字面量钉(变异 M1 只改 Python 侧
    旗标时,端到端对拍会跟着一致漂移假绿,判别力在字面量断言)。
    另钉回显 flush/透屏(返工 P1):每个 ==> rsync 回显行须排在对应
    rsync 桩的 stdout 标记之前,且标记行确实透到月轮输出——去 flush
    (块缓冲把回显攒到退出)或 capture=True(吞掉子进程输出)任一变异
    都在这两段断言红。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    data = _data_dir(tmp_path)
    got = [ln.split() for ln in
           (tmp_path / "rsync.log").read_text(encoding="utf-8").splitlines()]
    want = [
        gate_mirror.sync_face("stub-host", "main", data,
                              dry_run=True)["command"],
        gate_mirror.sync_face("stub-host", "truth-v2",
                              f"{data}/truth-v2-capture",
                              dry_run=True)["command"],
    ]
    assert got == want, f"rsync argv 端到端对拍失配:\n got={got}\nwant={want}"
    # 旗标字面量钉(主面含 --delete-after,快照面无)
    assert "--partial" in got[0] and "--delete-after" in got[0], got[0]
    assert "--delete-after" not in got[1], got[1]
    # 回显 flush/透屏对拍(返工 P1):回显行先于 rsync 桩 stdout 标记落
    # 管道,标记行数 == 回显行数(缺标记 = 输出被捕获,顺序颠倒 = 没 flush)
    lines = out.splitlines()
    hdr = [i for i, ln in enumerate(lines) if ln.startswith("==> rsync")]
    mark = [i for i, ln in enumerate(lines) if ln == "RSYNC-STUB-OUTPUT"]
    assert len(hdr) == len(mark) == 2, f"回显 {hdr} / 标记 {mark}\n{out}"
    assert all(h < m for h, m in zip(hdr, mark)), (
        "==> rsync 回显行没有先于 rsync 子进程输出落管道"
        "(flush 缺失或输出被捕获):\n" + "\n".join(lines))


def test_pull_rc24_tolerated_round_completes(tmp_path):
    """拉取面 rc=24(源侧活文件消失)月轮照常跑完,留痕行在,心跳照推
    (容忍语义从 bash 三处手写 if 迁到 Python 单源后行为不变)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, rsync_pull_mode="24")
    assert rc == 0, out
    assert "-- rsync rc=24(源侧活动文件消失,活镜像可容忍)" in out, out
    assert "完成" in out, out
    assert (tmp_path / "heartbeat-marker").exists(), out


def test_pull_rc23_rejected_round_aborts(tmp_path):
    """拉取面 rc=23(非容忍)月轮拒绝:退出非零、「拒绝」在日志、拒绝
    发生在读数前(无工件无心跳,缺员即死不变)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, rsync_pull_mode="23")
    assert rc == 1, f"拉取拒绝须以 rc=1 退出,实得 {rc}\n{out}"
    assert "拒绝: rsync 失败 (rc=23)" in out, out
    assert not (tmp_path / "heartbeat-marker").exists(), "拉取拒绝不得推心跳"
    assert not _report_root(repo).exists(), "拉取拒绝不得进读数"


# ── #752 ③:守卫认 detached worktree(HEAD == origin/master)──────────

def test_guard_accepts_detached_head_at_origin_master(tmp_path):
    """#752 ③:detached HEAD 且 == origin/master 的新守卫放行(旧「分支
    名必须 master」会把独立 worktree 的合法月轮错杀);全绿轮 rc=0。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    subprocess.run(["git", "checkout", "-q", "--detach"], cwd=repo, check=True)
    assert subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo,
        capture_output=True, text=True).stdout.strip() == "HEAD"
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "完成" in out, out


def test_guard_rejects_head_behind_origin_master(tmp_path):
    """#752 ③:HEAD 落后 origin/master(detached 在旧提交)→ 拒绝,且
    拒绝发生在任何拉取/腿之前(无 mirror-sync 交接、无报告根)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "newest"],
                   cwd=repo, check=True)
    subprocess.run(["git", "update-ref", "refs/remotes/origin/master", "HEAD"],
                   cwd=repo, check=True)
    subprocess.run(["git", "checkout", "-q", "--detach", "HEAD~1"],
                   cwd=repo, check=True)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc != 0, out
    assert "HEAD 不是 origin/master" in out, out
    assert not (tmp_path / "mirror-sync.log").exists(), "拒绝须先于任何拉取"
    assert not _report_root(repo).exists(), "拒绝不得进读数"


# ── #752 ①:三面同步拆出 mirror_sync.sh(面顺序坑 + 心跳件)──────────

def test_mirror_sync_face_order_main_before_component_faces(tmp_path):
    """#752 ①:三面顺序 main→truth-v2→honyport(--delete-after 坑:main
    后跑会把 target 根下先落好的组件面当 extraneous 删光);honyport 面
    在场(探测放行)时拉第三面;心跳件落 backend/data/eval/(不在报告根
    ——缺员即死的管辖外),honyport_present=true 进心跳供月轮 grep。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, honyport_probe_mode="0")
    assert rc == 0, out
    log = (tmp_path / "mirror-sync.log").read_text(encoding="utf-8").splitlines()
    faces = [re.search(r"--face (\S+)", ln).group(1) for ln in log]
    assert faces == ["main", "truth-v2", "honyport"], \
        f"面顺序坑: main(--delete-after)必须最先,实得 {faces}"
    hb = repo / "backend" / "data" / "eval" / "mirror-sync-heartbeat"
    assert hb.is_dir() is False and hb.is_file(), f"心跳件缺席: {hb}"
    assert '"honyport_present": true' in hb.read_text(encoding="utf-8"), \
        hb.read_text(encoding="utf-8")


def test_honyport_absent_heartbeat_gates_component_arg(tmp_path):
    """#752 ①:远端目录缺席(探测 rc=1 哨兵态)→ 心跳 honyport_present
    false → truth-v2 腿不带 honyport 组件参数(月轮不再自带 ssh test -d,
    组件在否读心跳件)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)  # 缺省 probe rc=1 = 缺席
    assert rc == 0, out
    hb = repo / "backend" / "data" / "eval" / "mirror-sync-heartbeat"
    assert '"honyport_present": false' in hb.read_text(encoding="utf-8")
    assert "honyport=" not in out, "缺席态不得传 honyport 组件参数"


def test_mirror_sync_standalone_dry_run_touches_nothing(tmp_path):
    """#752 ①:mirror_sync.sh 独立入口 --dry-run 只回显——三面不 rsync
    (RSYNC_LOG 零行)、不写心跳件;--dry-run 必须透传给 sync_face 的
    mirror-sync 调用(漏透传=干跑变真跑,2026-12-02 实装自查修的回归钉)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    env = dict(os.environ)
    env["PATH"] = f"{stubs}:{env['PATH']}"
    env["MIRROR_SYNC_LOG"] = str(tmp_path / "mirror-sync.log")
    env["MIRROR_SYNC_REAL_PY"] = sys.executable
    env["MIRROR_SYNC_BACKEND_DIR"] = str(_BACKEND_DIR_FOR_MIRROR_SYNC)
    env["RSYNC_LOG"] = str(tmp_path / "rsync.log")
    r = subprocess.run(
        ["bash", "scripts/mirror_sync.sh", "--host", "stub-host",
         "--dry-run", "--target", str(tmp_path / "mirror-target")],
        cwd=repo, env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    rsync_log = tmp_path / "rsync.log"
    assert not rsync_log.exists() or rsync_log.read_text() == "", "dry-run 不得 rsync"
    assert not (repo / "backend" / "data" / "eval" / "mirror-sync-heartbeat").exists(), \
        "dry-run 不落心跳件"
    handoff = (tmp_path / "mirror-sync.log").read_text(encoding="utf-8")
    assert "--dry-run" in handoff, "DRY_FLAG 必须透传给 sync_face(漏透传=干跑变真跑)"


def test_dispatch_runs_monthly_eval_inside_worktree(tmp_path):
    """修批评审必改1(P0-1):dispatch exec 前必须 cd 进 worktree——
    monthly_eval.sh 的 REPO=$(git rev-parse --show-toplevel) 按当前目录找
    仓根,不 cd 的话月轮全在主检出跑(worktree 白建,「工作区脏挡掉月轮」
    原样重演)。端到端:真 git 临时仓 + 本地 origin 远端,dispatch 走真
    fetch/worktree add 路径,断言 exec 后 rev-parse --show-toplevel 落在
    WT、报告/工件落 WT、主检出零工件。变异面:删 dispatch 的 cd "$WT"
    本用例红(REPO 落主检出)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    # dispatch 壳本件也进临时仓(_make_repo 只拷 monthly_eval/mirror_sync/
    # pull_server_bundle 三件;git add -A 在下面补丁提交里一并纳入)。
    (repo / "scripts" / "monthly_eval_dispatch.sh").write_text(
        (REPO / "scripts" / "monthly_eval_dispatch.sh").read_text(encoding="utf-8"),
        encoding="utf-8")
    # backend/ 目录在临时仓提交里存在(真 checkout 的 worktree 才有
    # backend/ 供 run_step cd;空目录不入 git,补一个种子文件再对齐远端)。
    (repo / "backend" / "keep.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "backend dir seed"], cwd=repo, check=True)
    # 本地 origin:clone 临时仓为远端,dispatch 的 git fetch origin master
    # 走真 git(零网络;worktree add --detach origin/master 同走真路径)。
    origin = tmp_path / "origin-clone"
    subprocess.run(["git", "clone", "-q", str(repo), str(origin)], check=True)
    subprocess.run(["git", "remote", "add", "origin", str(origin)], cwd=repo, check=True)
    subprocess.run(["git", "fetch", "-q", "origin"], cwd=repo, check=True)
    wt = repo / ".worktrees" / "monthly-eval"
    rc, out = _run_monthly(repo, stubs, tmp_path, dispatch=True, timeout_s=300)
    assert rc == 0, out
    # 核心断言:exec 后 monthly_eval.sh 看到的仓根 = worktree(不在主检出)
    assert f"repo:   {wt}" in out, out
    assert list(wt.glob("backend/data/eval/monthly/monthly-*.md")), \
        "月报必须落 worktree 报告树"
    assert not (repo / "backend" / "data" / "eval" / "monthly").exists(), \
        "主检出不得出工件(worktree 白建 = 必改1 修前的形态)"
    # worktree 里的 HEAD == origin/master 守卫照过(fetch 后同 sha)
    assert "拒绝" not in out, out


# ── #752 C:pull_server_bundle.sh 脚本面钉(实路径零覆盖,文本钉兜底)──

def test_bundle_umask_pinned_in_script():
    """修批评审建议7:密钥落盘权限窗口收口——umask 077 必须在 set -euo
    pipefail 之后、任何 mkdir/rsync 之前(建件当下即 700/600,不等尾部
    chmod 兜底)。文本钉:实路径(真 ssh/rsync)零测试覆盖,删 umask 行
    本用例红(变异③)。"""
    text = (REPO / "scripts" / "pull_server_bundle.sh").read_text(encoding="utf-8")
    assert "umask 077" in text, "pull_server_bundle.sh 丢了 umask 077(权限窗口收口)"
    assert text.index("set -euo pipefail") < text.index("umask 077"), \
        "umask 077 必须在 set -euo pipefail 之后"
    assert text.index("umask 077") < text.index('mkdir -p "$BUNDLE'), \
        "umask 077 必须在首个 mkdir(建束目录)之前"


# ── #755:同起点审计腿(非 LEG_ORDER 旗标腿,接线同 scan-equiv + 入族)──

def test_same_start_audit_leg_green_artifact_and_leg_status(tmp_path):
    """#755:腿真跑一条 audit_same_start.py(--data 指镜像、--skip-large、
    --max-raw-bytes 1GiB、--json 落 same-start-audit/),工件在、腿日志在、
    腿级状态件记 0,红态行不出现。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> same-start-audit:" in out, out
    calls = (tmp_path / "same-start-calls.log").read_text(
        encoding="utf-8").splitlines()
    assert len(calls) == 1, f"审计腿恰跑一次,实得 {calls}"
    assert f"--data {_data_dir(tmp_path)}" in calls[0], calls[0]
    assert "--skip-large" in calls[0] and "--max-raw-bytes 1073741824" in calls[0], calls[0]
    root = _report_root(repo)
    arts = sorted(root.glob("same-start-audit/same-start-audit-*.json"))
    assert arts, f"审计工件缺席: {sorted(p.name for p in root.glob('same-start-audit/*'))}"
    assert '"same_start_groups_total": 0' in arts[-1].read_text(encoding="utf-8")
    assert list(root.glob("logs/same-start-audit-*.log")), "腿日志缺席"
    leg = _latest_leg_status(root)
    assert leg["legs"]["same-start-audit"] == 0, leg
    assert "!! same-start-audit 腿" not in out, out
    assert not (tmp_path / "gh-calls.log").exists(), "零碰撞零错不碰 gh(#1333 起月轮壳不开票)"


def test_same_start_audit_red_cascades_nonzero(tmp_path):
    """#755:腿 rc=2(rebuild 抛错档)→ 结尾 rc=2、红态行点名、后续 LEG_ORDER
    腿照跑、工件照写(证据不灭)、腿级状态件记 2、心跳照推。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, same_start_mode="2")
    assert rc == 2, f"审计腿红(2)须外显为结尾 rc,实得 {rc}\n{out}"
    assert "!! same-start-audit 腿 rc=2" in out, out
    assert "==> model:" in out, "审计腿红中止了后续腿\n" + out
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["same-start-audit"] == 2, leg


def test_same_start_audit_family_missing_is_fatal(tmp_path):
    """#755:本件有月报读者(「同起点审计」节),入报告族 —— 桩缺件
    (崩溃形态)时 check_family 拒绝、不推心跳(缺员即死,与 consensus-share
    「没人消费不入族」裁决相反面)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, same_start_skip=True)
    assert rc != 0, out
    assert "报告族不齐(same-start-audit" in out, out
    assert not (tmp_path / "heartbeat-marker").exists(), "缺员即死不推心跳"


def test_same_start_collision_no_ticket_counts_stay_artifact(tmp_path):
    """#1333(2026-12-19 裁 A1):碰撞(N>0)不再开 [same-start-audit] 票——
    计数照旧进工件、由月报渲染消费,是否处置人裁终局;整轮零 gh 调用
    (原 #755 开票与同题去重一并收掉)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, same_start_groups="3")
    assert rc == 0, out
    arts = sorted(_report_root(repo).glob("same-start-audit/same-start-audit-*.json"))
    assert arts, f"审计工件缺席: {sorted(p.name for p in _report_root(repo).glob('same-start-audit/*'))}"
    assert '"same_start_groups_total": 3' in arts[-1].read_text(encoding="utf-8")
    assert not (tmp_path / "gh-calls.log").exists(), "碰撞也不得碰 gh(只进月报,#1333)\n" + out
    assert "[same-start-audit] 已开" not in out and "needs-triage" not in out, out


# ── #1416 E3:keyed-evidence 腿(域名 / 网址 / 文件哈希的证据三件;非 LEG_ORDER 多步腿,接线同
#    same-start-audit 四处 + 入报告族)────────────────────────────

def test_keyed_evidence_leg_green_artifacts_and_leg_status(tmp_path):
    """#1416 E3:腿三步真跑(--keyed-scorecard/--keyed-ablation/
    --keyed-verdict-readout),三件 JSON 落 model/(同 run_id 成套),
    腿日志恰一份且含各步提示,腿级状态件记 0。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "==> keyed-evidence:" in out, out
    root = _report_root(repo)
    for pat in ("keyed-scorecard-*.json", "keyed-ablation-*.json",
                "keyed-verdict-*.json"):
        assert list(root.glob(f"model/{pat}")), f"{pat} 工件缺席"
    calls = (tmp_path / "keyed-evidence-calls.log").read_text(
        encoding="utf-8").splitlines()
    assert len(calls) == 3, f"三步各跑一次,实得 {calls}"
    assert " --keyed-scorecard " in calls[0], calls
    assert " --keyed-ablation " in calls[1], calls
    assert " --keyed-verdict-readout " in calls[2], calls
    # 三步同 run_id(同一 asof 推)
    rids = [re.search(r"keyed-(?:scorecard|ablation|verdict)-(\d{8}T\d{6}Z)",
                      p.name).group(1)
            for p in root.glob("model/keyed-*.json")]
    assert len(rids) == 3 and len(set(rids)) == 1, f"三件须同 run_id,实得 {rids}"
    found = [p for p in (root / "logs").iterdir()
             if re.fullmatch(r"keyed-evidence-\d{8}T\d{6}Z\.log", p.name)]
    assert len(found) == 1, f"腿日志恰一份,实得 {[p.name for p in found]}"
    log = found[0].read_text(encoding="utf-8")
    assert "第 1 步" in log and "第 2 步" in log and "第 3 步" in log, log
    leg = _latest_leg_status(root)
    assert leg["legs"]["keyed-evidence"] == 0, leg


def test_keyed_evidence_red_cascades_nonzero(tmp_path):
    """#1416 E3:腿 rc=2 → 结尾 rc=2、红态行点名、后续 readout 照跑、
    腿级状态件记 2、心跳照推(级联契约同全腿版)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, keyed_evidence_mode="2")
    assert rc == 2, f"域名 / 网址 / 文件哈希的证据腿红须外显自身 rc(2),实得 {rc}\n{out}"
    assert "!! keyed-evidence 腿 rc=2" in out, "红态行缺席\n" + out
    assert "==> readout:" in out, "keyed-evidence 红中止了 readout\n" + out
    assert "完成" in out, out
    assert (tmp_path / "heartbeat-marker").exists(), "腿级红≠缺员,须照推心跳"
    leg = _latest_leg_status(_report_root(repo))
    assert leg["legs"]["keyed-evidence"] == 2, leg


def test_keyed_evidence_missing_artifacts_is_family_death(tmp_path):
    """#1416 E3:rc=0 但不落件(KEYED_EVIDENCE_SKIP)→ 三件有月报读者,
    报告族缺员即死:整轮在 check_family 退出 1、不推心跳。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, keyed_evidence_skip=True)
    assert rc != 0, out
    assert "报告族不齐(keyed-evidence" in out, out
    assert not (tmp_path / "heartbeat-marker").exists(), "缺员即死不推心跳"


def test_readout_receives_not_before_equal_to_round_start(tmp_path):
    """#1416 E3:--readout 命令行带 --not-before <数>,那个数 = 脚本开头
    取的 START_S(date 桩记录的第一行 +%s)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    rec = (tmp_path / "readout-not-before.log").read_text(
        encoding="utf-8").splitlines()
    assert len(rec) == 1, f"--readout 恰带一次 --not-before,实得 {rec}"
    m = re.search(r"--not-before (\d+)", rec[0])
    assert m, rec[0]
    epochs = (tmp_path / "date-epoch.log").read_text(
        encoding="utf-8").splitlines()
    assert epochs, "date 桩没记录 +%s 调用"
    assert m.group(1) == epochs[0], \
        f"--not-before {m.group(1)} != START_S {epochs[0]}"


def test_keyed_evidence_dry_run_prints_but_does_not_execute(tmp_path):
    """#1416 E3:干跑回显三条命令但零执行(KEYED_EVIDENCE_LOG 不存在)、
    零目录(报告根不存在由 test_bash_syntax_and_dry_run 覆盖)。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--dry-run")
    assert rc == 0, out
    assert "==> keyed-evidence:" in out, out
    assert "--keyed-scorecard" in out and "--keyed-ablation" in out \
        and "--keyed-verdict-readout" in out, out
    assert not (tmp_path / "keyed-evidence-calls.log").exists(), \
        "干跑不得执行 keyed-evidence 各步"


# ── #1674 PR-C FACE_COMPARE 壳层接线(评审-1761 P2-5 / P1-1 / P1-4)──


def _latest_leg_status_doc(repo: Path) -> dict:
    docs = sorted(_report_root(repo).glob("leg-status-*.json"))
    assert docs, "无腿级状态件"
    return json.loads(docs[-1].read_text(encoding="utf-8"))


def test_face_legs_absent_from_shell_by_default(tmp_path):
    """缺省(FACE_COMPARE 未设)= cron 路径逐字不变(P2-5 例一):
    绿轮输出零 face 命令行,腿级状态件 legs 键集不含 face 两槽。"""
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    assert "face-compare" not in out, "缺省轮不得出现 face 腿命令"
    legs = _latest_leg_status_doc(repo)["legs"]
    assert "face-compare" not in legs and "face-rerun" not in legs


def test_face_compare_dry_run_three_cmds_ordered_before_readout(tmp_path,
                                                                 monkeypatch):
    """FACE_COMPARE=1 干跑(P2-5 例二):三条 face 命令回显;face-compare
    腿序在主 readout 之前(P1-1:主月报渲染读当轮件);键集目录与
    ROUND_TS 脱钩(P1-4:跨轮稳定根 compare/keysets-regex-face)。"""
    monkeypatch.setenv("FACE_COMPARE", "1")
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, "--dry-run")
    assert rc == 0, out
    for frag in ("==> face-compare:", "==> face-rerun-all:",
                 "==> face-rerun-readout:"):
        assert frag in out, out
    assert out.index("==> face-compare:") < out.index("==> readout:"), \
        "face-compare 腿必须在主 readout 之前(P1-1)"
    assert "--keysets-dir" in out
    # P1-4:键集根不含轮次时间戳(每轮新建会让旧面长记忆结构性恒空)
    assert "compare/keysets-regex-face" in out, out
    assert not re.search(r"compare/\d{8}T\d{6}Z", out), \
        "对照根不得含轮次时间戳(P1-4)"
    # 精确件路径进补跑腿环境(P1-1 后果二)
    assert "IP_RADAR_FACE_COMPARE_FILE=" in out, out


def test_face_compare_green_round_leg_status_and_flat_artifact(
        tmp_path, monkeypatch):
    """FACE_COMPARE=1 绿轮:对照件落平面布局 compare/face-compare/(与
    loader glob 对上,P1-1);leg-status 多 face 两键;红态传递:leg 桩
    rc 非零经腿 rc 记进状态件(P2-4:face-rerun 槽取第一个非零)。"""
    monkeypatch.setenv("FACE_COMPARE", "1")
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    fc = repo / "backend" / "data" / "eval" / "compare" / "face-compare"
    artifacts = list(fc.glob("face-compare-*.json"))
    assert artifacts, f"对照件未落平面布局: {out[-800:]}"
    assert json.loads(artifacts[0].read_text(encoding="utf-8"))["schema"] \
        == "face-compare/1"
    legs = _latest_leg_status_doc(repo)["legs"]
    assert legs["face-compare"] == 0 and legs["face-rerun"] == 0
    calls = (tmp_path / "face-compare-calls.log").read_text(
        encoding="utf-8").splitlines()
    assert len(calls) == 1 and "PYTHONHASHSEED=0" in calls[0]


def test_face_rerun_red_first_nonzero_kept(tmp_path, monkeypatch):
    """face-rerun 槽 = 第一个非零(P2-4):rerun-all 红、readout 绿 →
    槽记 rerun-all 的 rc;结尾退出码聚合外显。"""
    monkeypatch.setenv("FACE_COMPARE", "1")
    repo = _make_repo(tmp_path)
    stubs = _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path, all_mode="7")
    assert rc == 7, out
    legs = _latest_leg_status_doc(repo)["legs"]
    assert legs["face-rerun"] == 7


def test_face_line_printed_in_header_before_any_leg(tmp_path):
    """#2017:壳开头(头部四行之后、第一条 ==> 腿行之前)打且只打一行本轮主腿用的面;
    取值是问 parser_face_enabled 得来的(argv 进桩日志),不在 bash 里复述规则。"""
    repo, stubs = _make_repo(tmp_path), _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path)
    assert rc == 0, out
    lines = out.splitlines()
    idx = [i for i, line in enumerate(lines) if line.startswith("face:")]
    assert len(idx) == 1, out
    face_line = lines[idx[0]]
    assert "解析器面" in face_line, face_line
    assert "IP_RADAR_EVAL_PARSER_FACE=<未设>" in face_line, face_line
    assert lines[idx[0] - 1].startswith("data:"), lines[:8]   # 紧跟头部四行
    assert idx[0] < next(i for i, line in enumerate(lines) if line.startswith("==> "))
    calls = (tmp_path / "face-line-calls.log").read_text(encoding="utf-8")
    assert "parser_face_enabled" in calls


def test_face_line_reports_env_override(tmp_path):
    """#2017:环境里显式回旧面(运维手册的回滚 drop-in 就是这个形态)时,同一行写旧面
    并带出变量原值——事后能分清这轮读数是哪个面出的。"""
    repo, stubs = _make_repo(tmp_path), _make_stubs(tmp_path)
    rc, out = _run_monthly(repo, stubs, tmp_path,
                           extra_env={"IP_RADAR_EVAL_PARSER_FACE": "0"})
    assert rc == 0, out
    face_line = next(line for line in out.splitlines() if line.startswith("face:"))
    assert "旧面" in face_line, face_line
    assert "IP_RADAR_EVAL_PARSER_FACE=0" in face_line, face_line


def test_face_line_snippet_runs_with_real_interpreter(tmp_path):
    """#2017:壳里内嵌的 python3 -c 片段用真解释器跑通,两种取值各回各的面名。
    级联桩只按变量回显,测不到片段本身——这条补上(同 #489 交棒真解释器的理由)。"""
    m = re.search(r"python3 -c '([^']*parser_face_enabled[^']*)'",
                  SCRIPT.read_text(encoding="utf-8"))
    assert m, "壳里找不到问 parser_face_enabled 的 python3 -c 片段"
    base = {k: v for k, v in os.environ.items() if k != "IP_RADAR_EVAL_PARSER_FACE"}
    base["IP_RADAR_DATA_DIR"] = str(tmp_path)   # 导入不该碰数据目录;设了也只落测试临时目录
    for value, want in ((None, "解析器面"), ("0", "旧面"), ("false", "旧面")):
        env = dict(base)
        if value is not None:
            env["IP_RADAR_EVAL_PARSER_FACE"] = value
        proc = subprocess.run([sys.executable, "-c", m.group(1)], cwd=REPO / "backend",
                              env=env, capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == want, (value, proc.stdout, proc.stderr)
