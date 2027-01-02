#!/usr/bin/env bash
# Formal check of IP Radar's UpdateManager concurrency protocol (TLA+ / TLC).
#
# All 9 invariants PASS at the sync commit (see spec/SYNC_COMMIT) — the five
# #1106 findings are fixed in code and mirrored in the model, so there is no
# known-fail baseline anymore.
#
# Usage (run from anywhere):
#   .pi/skills/verify-update-manager/scripts/check.sh            # sync gate + all 9 invariants (default)
#   .pi/skills/verify-update-manager/scripts/check.sh --quick    # sync gate + the 5 finding invariants
#                                                                # (see QUICK_GROUP below for the pick)
#   .pi/skills/verify-update-manager/scripts/check.sh --passing  # the 3 structural invariants only
#   .pi/skills/verify-update-manager/scripts/check.sh --invariant NAME
#   .pi/skills/verify-update-manager/scripts/check.sh --trace NAME   # full TLC output incl. counterexample
#   .pi/skills/verify-update-manager/scripts/check.sh --sync     # covered-code sync gate only (no TLC)
#
# Exit codes: 0 = every requested invariant passes; with --sync, --quick or
# --all the sync gate must also be IN SYNC (--passing, --invariant and --trace
# do not consult it). 1 = an invariant failed, a tool error, the model deviates
# from the all-pass baseline, or — for --sync / --quick / --all — the sync gate
# is STALE (hard gate since #2034: stale covered code refuses to run TLC
# instead of only warning).
#
# Tool versions (pinned; see SKILL.md "Tooling"):
#   - TLA+ Tools v1.7.4 (TLC 2.19), sha256 936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
#   - Java 21 (JAVA_BIN, then java on PATH, then ~/.local/opt/tla/jre21/bin/java)
#
# TLC invocation quirk (2026-12-12 实测, tla2tools 1.7.4): TLC must be started from the
# directory that holds the module and be given the bare module name. Passing an absolute
# path to the .tla file together with -config makes TLC report
# "ConfigFileException ... trying to read the configuration file ...: File not found"
# even though the file exists. run_tlc() below does the cd on purpose — do not "simplify" it.

set -euo pipefail

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC_DIR="$SKILL_DIR/spec"
MODULE="UpdateManager"
BASE_CFG="$SPEC_DIR/UpdateManager.cfg"
SYNC_FILE="$SPEC_DIR/SYNC_COMMIT"
REPO_ROOT="${VERIFY_UM_REPO_ROOT:-$(git -C "$SKILL_DIR" rev-parse --show-toplevel)}"

# Files whose behavior the model describes (keep in step with the coverage table in SKILL.md).
COVERED=(
  backend/ipdb/_tasks/__init__.py
  backend/ipdb/_task_state.py
  backend/ipdb/_memory_valve.py
)

# Result recorded at the sync commit (keep in step with SKILL.md "Findings").
BASELINE=(
  "SerialLaneExclusion:PASS"
  "NoWedgedWorkers:PASS"
  "PauseHonorsGo:PASS"
  "NoIllegalStateTransitions:PASS"
  "BatchAccountingSound:PASS"
  "TypeOK:PASS"
  "ValveCountMatchesWorkers:PASS"
  "SingleSourceMutex:PASS"
  "FailedVisibleWhileStaged:PASS"
)
# Every invariant the model promises — checked together in ONE TLC job for
# --all: a passing run must exhaust the full state space either way, so one
# exploration shared by 9 invariants is ~9x cheaper than 9 solo runs. If the
# group job reports a violation, each invariant is re-run solo below to name
# the culprit (a group job stops at its first violation).
PASSING_GROUP=(
  SerialLaneExclusion
  NoWedgedWorkers
  PauseHonorsGo
  NoIllegalStateTransitions
  BatchAccountingSound
  TypeOK
  ValveCountMatchesWorkers
  SingleSourceMutex
  FailedVisibleWhileStaged
)
# --quick: sync gate + these 5 only. 挑法:每条各守 #1106 五类缺陷中的一类
# (cancel 与已派发任务的竞态 / 暂停收批卡死派发 / resume-pause 交错 / 终态
# 非法改写 / 批次 done-total 记账)。耗时预期要写实话:全部不变式如今都
# PASS,任何一条都得把全状态空间走完才给绿——耗时由状态生成决定,不变式
# 个数只是每状态的常数开销,所以 quick 比 --all 只少 3 条结构不变式的每状
# 态判定,量级相同;真要省时间只能砍规模常数,那会削弱验证,不是 quick
# 的职责。结构不变式由 --all 或 --passing 覆盖。
QUICK_GROUP=(
  SerialLaneExclusion
  NoWedgedWorkers
  PauseHonorsGo
  NoIllegalStateTransitions
  BatchAccountingSound
)
# --passing: the 3 structural (defect-independent) invariants.
STRUCTURAL_GROUP=(TypeOK ValveCountMatchesWorkers SingleSourceMutex)

# Bounds. Default = the bounds every number in SKILL.md was measured at.
CFG_SOURCES='{s1, s2}'
CFG_WORKERS='{w1, w2}'
CFG_MAXTASKS=2
CFG_MAXBATCHES=1
CFG_VALVE=2

TLA_JAR_EXPECTED_SHA="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLA_JAR="${TLA_TOOLS_JAR:-$HOME/.local/opt/tla/tla2tools-1.7.4.jar}"

die() { echo "ERROR: $*" >&2; exit 1; }

# ---- tooling -----------------------------------------------------------------
if [[ -n "${JAVA_BIN:-}" && -x "$JAVA_BIN" ]]; then
  JAVA="$JAVA_BIN"
elif command -v java >/dev/null 2>&1; then
  JAVA="$(command -v java)"
elif [[ -x "$HOME/.local/opt/tla/jre21/bin/java" ]]; then
  JAVA="$HOME/.local/opt/tla/jre21/bin/java"
else
  die "Java runtime not found. Install Java 21 or set JAVA_BIN (expected: $HOME/.local/opt/tla/jre21/bin/java)."
fi
[[ -f "$TLA_JAR" ]] || die "$TLA_JAR not found. Download TLA+ Tools v1.7.4:
  mkdir -p \"\$HOME/.local/opt/tla\"
  curl -fsSL -o \"$TLA_JAR\" https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
ACTUAL_SHA="$(sha256sum "$TLA_JAR" | awk '{print $1}')"
[[ "$ACTUAL_SHA" == "$TLA_JAR_EXPECTED_SHA" ]] || die "$TLA_JAR is not tla2tools v1.7.4 (sha256 $ACTUAL_SHA, expected $TLA_JAR_EXPECTED_SHA). Set TLA_TOOLS_JAR to the pinned jar."

WORK_DIR="$(mktemp -d /tmp/verify-update-manager-XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

# ---- sync gate ----------------------------------------------------------------
sync_gate() {
  local commit line path want have stale=0
  [[ -f "$SYNC_FILE" ]] || die "missing $SYNC_FILE"
  commit="$(awk '!/^#/ && NF {print $1; exit}' "$SYNC_FILE")"
  [[ -n "$commit" ]] || die "no commit line in $SYNC_FILE"
  echo "Sync commit: $commit"
  while read -r path want; do
    [[ -z "$path" || "$path" == \#* || "$path" == "$commit" ]] && continue
    [[ -f "$REPO_ROOT/$path" ]] || { echo "  STALE  $path (file missing under $REPO_ROOT)"; stale=1; continue; }
    have="$(git -C "$REPO_ROOT" hash-object "$REPO_ROOT/$path")"
    if [[ "$have" == "$want" ]]; then
      echo "  in sync  $path"
    else
      echo "  STALE    $path (model describes $want, working tree has $have)"
      stale=1
    fi
  done < <(tail -n +2 "$SYNC_FILE")
  if [[ "$stale" -ne 0 ]]; then
    echo "  RESULT: STALE — covered code changed since the sync commit."
    echo "          TLC will NOT run on the old code's model (hard gate, #2034). Port the change"
    echo "          into spec/UpdateManager.tla, then advance spec/SYNC_COMMIT (SKILL.md)."
  else
    echo "  RESULT: IN SYNC — model and covered code match at the sync commit."
  fi
  return "$stale"
}

# ---- TLC ----------------------------------------------------------------------
write_cfg() {
  local out_cfg="$1"; shift
  cat > "$out_cfg" <<EOF
SPECIFICATION Spec
SYMMETRY Sym
CONSTANTS
    Sources = $CFG_SOURCES
    Workers = $CFG_WORKERS
    MaxTasks = $CFG_MAXTASKS
    MaxBatches = $CFG_MAXBATCHES
    ValveCeiling = $CFG_VALVE
INVARIANTS
EOF
  local inv
  for inv in "$@"; do echo "    $inv" >> "$out_cfg"; done
}

run_tlc() {
  local cfg="$1" out_file="$2"
  (cd "$SPEC_DIR" && "$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC \
      -workers auto -deadlock -cleanup -metadir "$WORK_DIR/meta" \
      -config "$cfg" "$MODULE") > "$out_file" 2>&1
}

# Runs one TLC job; sets RC (0 pass, 12 invariant violated, other = tool error) and STATS.
run_job() {
  local cfg="$WORK_DIR/job.cfg" out_file="$WORK_DIR/job.out"
  write_cfg "$cfg" "$@"
  rm -rf "$WORK_DIR/meta"
  RC=0
  run_tlc "$cfg" "$out_file" || RC=$?
  STATS="$(grep -E '^[0-9]+ states generated' "$out_file" | tail -n 1 || true)"
  ELAPSED="$(grep -E '^Finished in ' "$out_file" | tail -n 1 | sed 's/ at .*//' || true)"
  JOB_OUT="$out_file"
}

tool_error() {
  echo "  TLC/tool error (rc=$RC):"
  grep -A 6 -E '^Error:' "$JOB_OUT" | head -n 12 | sed 's/^/    /'
}

report() {
  local inv="$1" verdict="$2"
  if [[ "$verdict" == PASS ]]; then
    echo "  PASS       $inv  ($ELAPSED)"
  elif [[ "$verdict" == FAIL ]]; then
    echo "  FAIL       $inv  ($STATS; $ELAPSED)"
  else
    echo "  ERROR      $inv"
    tool_error
  fi
}

MODE="${1:---all}"

case "$MODE" in
  --sync)
    # Hard gate (#2034): a stale sync gate is a nonzero exit, not a warning.
    sync_gate
    ;;

  --trace)
    INV="${2:?Usage: check.sh --trace NAME}"
    CFG="$WORK_DIR/${INV}.cfg"
    write_cfg "$CFG" "$INV"
    run_tlc "$CFG" "$WORK_DIR/${INV}.out" || true
    cat "$WORK_DIR/${INV}.out"
    ;;

  --invariant)
    INV="${2:?Usage: check.sh --invariant NAME}"
    run_job "$INV"
    if [[ "$RC" -eq 0 ]]; then report "$INV" PASS; elif [[ "$RC" -eq 12 ]]; then report "$INV" FAIL; else report "$INV" ERROR; fi
    [[ "$RC" -ne 12 ]] || grep -A 400 -E '^Error: Invariant' "$JOB_OUT" | head -n 160
    [[ "$RC" -eq 0 ]] && exit 0 || exit 1
    ;;

  --passing)
    echo "TLC 2.19 (tla2tools v1.7.4) — exhaustive check of ${STRUCTURAL_GROUP[*]}"
    echo "Bounds: Sources=$CFG_SOURCES Workers=$CFG_WORKERS MaxTasks=$CFG_MAXTASKS MaxBatches=$CFG_MAXBATCHES ValveCeiling=$CFG_VALVE"
    run_job "${STRUCTURAL_GROUP[@]}"
    for INV in "${STRUCTURAL_GROUP[@]}"; do
      if [[ "$RC" -eq 0 ]]; then report "$INV" PASS; elif [[ "$RC" -eq 12 ]]; then report "$INV" FAIL; else report "$INV" ERROR; fi
    done
    [[ "$RC" -ne 12 ]] || grep -A 400 -E '^Error: Invariant' "$JOB_OUT" | head -n 160
    exit "$RC"
    ;;

  --quick|--all)
    if [[ "$MODE" == "--all" ]]; then GROUP=("${PASSING_GROUP[@]}"); else GROUP=("${QUICK_GROUP[@]}"); fi
    echo "TLC 2.19 (tla2tools v1.7.4) — UpdateManager formal check ($MODE)"
    echo "Spec:   $SPEC_DIR/$MODULE.tla"
    echo "Bounds: Sources=$CFG_SOURCES Workers=$CFG_WORKERS MaxTasks=$CFG_MAXTASKS MaxBatches=$CFG_MAXBATCHES ValveCeiling=$CFG_VALVE (SYMMETRY Sym)"
    echo "Java:   $JAVA ($("$JAVA" -version 2>&1 | head -n 1))"
    echo ""
    if ! sync_gate; then
      # Hard gate (#2034): refuse to run TLC against covered code the model no
      # longer describes — a PASS here would be a verdict about the OLD code.
      echo ""
      echo "RESULT: STALE — refusing to run TLC (hard gate)."
      exit 1
    fi
    echo ""
    echo "Invariants (one TLC job over ${GROUP[*]}):"
    DEV=0
    run_job "${GROUP[@]}"
    if [[ "$RC" -eq 0 ]]; then
      for INV in "${GROUP[@]}"; do report "$INV" PASS; done
    else
      # The group run stops at its first violation (or hit a tool error):
      # re-run each invariant solo to name the culprit(s).
      for INV in "${GROUP[@]}"; do
        run_job "$INV"
        if [[ "$RC" -eq 12 ]]; then report "$INV" FAIL; DEV=1
        elif [[ "$RC" -eq 0 ]]; then report "$INV" PASS
        else report "$INV" ERROR; DEV=1; fi
        [[ "$RC" -ne 12 ]] || grep -A 400 -E '^Error: Invariant' "$JOB_OUT" | head -n 40
      done
    fi
    echo ""
    if [[ "$DEV" -ne 0 ]]; then
      echo "RESULT: DEVIATES FROM THE ALL-PASS BASELINE — see FAIL / ERROR lines above."
      exit 1
    fi
    echo "RESULT: ALL ${#GROUP[@]} INVARIANTS PASS."
    exit 0
    ;;

  *)
    die "Usage: $0 [--all | --quick | --passing | --invariant NAME | --trace NAME | --sync]"
    ;;
esac
