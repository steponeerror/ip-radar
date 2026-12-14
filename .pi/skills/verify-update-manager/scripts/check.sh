#!/usr/bin/env bash
# Formal check of IP Radar's UpdateManager concurrency protocol (TLA+ / TLC).
#
# Usage (run from anywhere):
#   .pi/skills/verify-update-manager/scripts/check.sh            # sync gate + all 8 invariants
#   .pi/skills/verify-update-manager/scripts/check.sh --quick    # sync gate + the 5 invariants that
#                                                                # stop at their first violation
#   .pi/skills/verify-update-manager/scripts/check.sh --passing  # exhaustive run of the 3 passing invariants only
#   .pi/skills/verify-update-manager/scripts/check.sh --invariant NAME
#   .pi/skills/verify-update-manager/scripts/check.sh --trace NAME   # full TLC output incl. counterexample
#   .pi/skills/verify-update-manager/scripts/check.sh --sync     # covered-code sync gate only (no TLC)
#
# Exit codes: 0 = every invariant passes; 2 = result equals the recorded baseline
# (known findings still open, none new); 1 = deviation from the baseline or tool error.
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
  backend/ipdb/_tasks.py
  backend/ipdb/_task_state.py
  backend/ipdb/_memory_valve.py
)

# Result recorded at the sync commit (keep in step with SKILL.md "Findings").
BASELINE=(
  "SerialLaneExclusion:FAIL"
  "NoWedgedWorkers:FAIL"
  "PauseHonorsGo:FAIL"
  "NoIllegalStateTransitions:FAIL"
  "BatchAccountingSound:FAIL"
  "TypeOK:PASS"
  "ValveCountMatchesWorkers:PASS"
  "SingleSourceMutex:PASS"
)
KNOWN_FAIL=(SerialLaneExclusion NoWedgedWorkers PauseHonorsGo NoIllegalStateTransitions BatchAccountingSound)
PASSING_GROUP=(TypeOK ValveCountMatchesWorkers SingleSourceMutex)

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
    echo "          TLC below checks the model of the OLD code. Port the change into"
    echo "          spec/UpdateManager.tla before trusting any verdict (SKILL.md \"After a change\")."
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
  local inv="$1" verdict="$2" note=""
  if [[ "$verdict" == PASS ]]; then
    if printf '%s\n' "${KNOWN_FAIL[@]}" | grep -qx "$inv"; then
      echo "  NEW-PASS   $inv  (was FAIL at the sync commit — did the code change? check the sync gate)"
    else
      echo "  PASS       $inv  ($ELAPSED)"
    fi
  elif [[ "$verdict" == FAIL ]]; then
    if printf '%s\n' "${KNOWN_FAIL[@]}" | grep -qx "$inv"; then
      echo "  KNOWN-FAIL $inv  ($STATS; $ELAPSED) — open finding, see SKILL.md"
    else
      echo "  NEW-FAIL   $inv  ($STATS; $ELAPSED) — regression vs. the sync commit"
    fi
  else
    echo "  ERROR      $inv"
    tool_error
  fi
}

MODE="${1:---all}"

case "$MODE" in
  --sync)
    sync_gate || true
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
    echo "TLC 2.19 (tla2tools v1.7.4) — exhaustive check of ${PASSING_GROUP[*]}"
    echo "Bounds: Sources=$CFG_SOURCES Workers=$CFG_WORKERS MaxTasks=$CFG_MAXTASKS MaxBatches=$CFG_MAXBATCHES ValveCeiling=$CFG_VALVE"
    run_job "${PASSING_GROUP[@]}"
    for INV in "${PASSING_GROUP[@]}"; do
      if [[ "$RC" -eq 0 ]]; then report "$INV" PASS; elif [[ "$RC" -eq 12 ]]; then report "$INV" FAIL; else report "$INV" ERROR; fi
    done
    [[ "$RC" -ne 12 ]] || grep -A 400 -E '^Error: Invariant' "$JOB_OUT" | head -n 160
    exit "$RC"
    ;;

  --quick|--all)
    echo "TLC 2.19 (tla2tools v1.7.4) — UpdateManager formal check ($MODE)"
    echo "Spec:   $SPEC_DIR/$MODULE.tla"
    echo "Bounds: Sources=$CFG_SOURCES Workers=$CFG_WORKERS MaxTasks=$CFG_MAXTASKS MaxBatches=$CFG_MAXBATCHES ValveCeiling=$CFG_VALVE (SYMMETRY Sym)"
    echo "Java:   $JAVA ($("$JAVA" -version 2>&1 | head -n 1))"
    echo ""
    sync_gate || true
    echo ""
    echo "Invariants:"
    DEV=0
    for INV in "${KNOWN_FAIL[@]}"; do
      run_job "$INV"
      if [[ "$RC" -eq 12 ]]; then report "$INV" FAIL
      elif [[ "$RC" -eq 0 ]]; then report "$INV" PASS; DEV=1
      else report "$INV" ERROR; DEV=1; fi
    done
    if [[ "$MODE" != "--quick" ]]; then
      run_job "${PASSING_GROUP[@]}"
      for INV in "${PASSING_GROUP[@]}"; do
        if [[ "$RC" -eq 0 ]]; then report "$INV" PASS
        elif [[ "$RC" -eq 12 ]]; then
          # The group run stops at the first violation: find which one, then re-run the rest.
          run_job "$INV"
          if [[ "$RC" -eq 12 ]]; then report "$INV" FAIL; DEV=1; elif [[ "$RC" -eq 0 ]]; then report "$INV" PASS; else report "$INV" ERROR; DEV=1; fi
        else report "$INV" ERROR; DEV=1
        fi
      done
    fi
    echo ""
    if [[ "$DEV" -ne 0 ]]; then
      echo "RESULT: DEVIATES FROM BASELINE — see NEW-FAIL / NEW-PASS / ERROR lines above."
      exit 1
    fi
    echo "RESULT: baseline reproduced — 3 invariants pass, 5 known findings still open (exit 2)."
    exit 2
    ;;

  *)
    die "Usage: $0 [--all | --quick | --passing | --invariant NAME | --trace NAME | --sync]"
    ;;
esac
