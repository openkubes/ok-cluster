#!/usr/bin/env bash
# Run 6 acceptance runner (OpenKubes v1.1.0, criteria A0-A16 of the consolidation concept, A5 as amended by R5).
#
# One step per call: run6.sh <step>. The runner starts the regular OK CLI at the terminal; every engine plan is
# shown there and only the operator's own typed "ok" authorizes it. The runner never writes to stdin, never
# passes --yes and never retries. After each command it judges the new lifecycle runs (gapless events,
# result.json = terminal event, outcome, number of ok) and seals the step evidence with SHA256SUMS.
# A FAIL stops; by the abort rule Run 6 then restarts at a0 with a corrected candidate.
#
# Required environment (no defaults, nothing personal in this file):
#   RUN6_OK          absolute path of the qualified ok binary
#   RUN6_RELEASE     sha256:<index digest> of the one signed candidate
#   RUN6_PULL_REF    reference for ok installer pull (…@sha256:<digest>)
#   RUN6_MGMT, RUN6_WL_A, RUN6_WL_B   absolute workspace directories
#   RUN6_EVIDENCE    absolute evidence directory (one per Run 6 attempt)
#   RUN6_READBACK    read-only clean-state readback command (hosts, network, infrastructure reference);
#                    its stdout must be deterministic and contain no secrets
#   XDG_STATE_HOME   state root of this run (lifecycle runs are judged under $XDG_STATE_HOME/ok/runs)
#
# Interrupts (A5): press Ctrl-C yourself while the CLI reports the provisioning step as running. The runner
# survives the interrupt and judges the interrupted run.
set -uo pipefail

STEP=${1:?usage: run6.sh a0|a1|init|a2|a3|a4|a5|a6|a7|a8|a9|a10|a11|a12|a13|a14|a15|a16|status}
for v in RUN6_OK RUN6_RELEASE RUN6_PULL_REF RUN6_MGMT RUN6_WL_A RUN6_WL_B RUN6_EVIDENCE RUN6_READBACK XDG_STATE_HOME; do
  [ -n "${!v:-}" ] || { echo "STOP: $v is not set" >&2; exit 2; }
done
[ "$(id -u)" != 0 ] || { echo "STOP: run unprivileged" >&2; exit 2; }
for p in "$RUN6_OK" "$RUN6_MGMT" "$RUN6_WL_A" "$RUN6_WL_B" "$RUN6_EVIDENCE" "$XDG_STATE_HOME"; do
  case "$p" in /*) ;; *) echo "STOP: $p is not absolute" >&2; exit 2 ;; esac
done
[ -t 0 ] || { echo "STOP: run6.sh needs the operator's terminal (authorizations are typed personally)" >&2; exit 2; }
CHECK="python3 -I $(cd "$(dirname "$0")" && pwd)/run6_check.py"
OK="$RUN6_OK"
EV="$RUN6_EVIDENCE/$STEP"
LEDGER="$RUN6_EVIDENCE/ledger.tsv"
mkdir -p "$RUN6_EVIDENCE" && chmod 700 "$RUN6_EVIDENCE"
if [ "$STEP" = status ]; then cat "$LEDGER" 2>/dev/null; exit 0; fi
[ ! -e "$EV" ] || { echo "STOP: $EV exists; a step is judged once (restart Run 6 at a0 in a new evidence directory)" >&2; exit 2; }
order="a0 a1 init a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16"
prev=$(for s in $order; do [ "$s" = "$STEP" ] && break; echo "$s"; done | tail -1)
if [ -n "$prev" ]; then
  grep -q "^$prev	PASS" "$LEDGER" 2>/dev/null || { echo "STOP: step $prev has no PASS in $LEDGER" >&2; exit 2; }
fi
mkdir -m 700 "$EV"
exec > >(trap '' INT; exec tee "$EV/console.log") 2>&1   # the log survives the operator's Ctrl-C
trap ':' INT   # Ctrl-C reaches the CLI (default disposition in the child); the runner continues and judges
echo "== Run 6 $STEP $(date -u +%FT%TZ) release $RUN6_RELEASE"
"$OK" version | head -1
n=0
fail=0

# run <expect> <ok arguments…>: start the CLI at the terminal, then judge the runs it created.
run() {
  local expect=$1; shift
  n=$((n + 1))
  $CHECK runs "$XDG_STATE_HOME" "$EV/$n.before-runs"
  echo "-- [$n] ok $* (expected $expect)"
  "$OK" "$@"
  local status=$?
  $CHECK judge "$XDG_STATE_HOME" "$EV/$n.before-runs" "$expect" "$status" "$EV/$n.judge.json" || fail=1
}
# noop <workspace>: the workspace files must stay byte-identical across the previous command.
snap() { $CHECK snapshot "$1" "$EV/$2"; }
same() {
  if diff "$EV/$1" "$EV/$2" > "$EV/$2.diff"; then echo "   workspace unchanged"
  else echo "   FAIL: workspace changed (see $2.diff)"; fail=1; fi
}
uid() { $CHECK cluster-uid "$1"; }
readback() { bash -c "$RUN6_READBACK" > "$EV/$1" || { echo "   FAIL: readback failed"; fail=1; }; }

case "$STEP" in
  a0) readback reference.txt; cp "$EV/reference.txt" "$RUN6_EVIDENCE/a0-reference.txt"
      echo "   clean-state reference recorded ($(wc -l < "$EV/reference.txt" | tr -d ' ') lines)" ;;
  a1) "$OK" installer pull "$RUN6_PULL_REF" || fail=1
      "$OK" installer verify "$RUN6_RELEASE" --json > "$EV/verify.json" || fail=1 ;;
  init) for ws in "$RUN6_MGMT" "$RUN6_WL_A" "$RUN6_WL_B"; do
          extra=(); [ "$ws" = "$RUN6_MGMT" ] || extra=(--management "$RUN6_MGMT")
          run success:0 init --topology byoh --release "$RUN6_RELEASE" --workspace "$ws" "${extra[@]}"
        done
        echo "   next: complete day0.yaml of each workspace from the prepared inputs (docs), then a2" ;;
  a2) run success:1 up --workspace "$RUN6_MGMT" ;;
  a3) snap "$RUN6_MGMT" before; run success:0 up --workspace "$RUN6_MGMT"; snap "$RUN6_MGMT" after; same before after ;;
  a4) run success:plan hosts plan --workspace "$RUN6_MGMT"
      run success:plan hosts prepare --workspace "$RUN6_MGMT"
      run success:plan commission --workspace "$RUN6_MGMT"
      run success:plan authorize --workspace "$RUN6_MGMT" --workload "$RUN6_WL_A"
      run success:plan authorize --workspace "$RUN6_MGMT" --workload "$RUN6_WL_B" ;;
  a5) echo "   press Ctrl-C while the provisioning step is running"
      run interrupted:1 up --workspace "$RUN6_WL_A"
      snap "$RUN6_WL_A" before-down
      run stopped:0 down --workspace "$RUN6_WL_A"
      snap "$RUN6_WL_A" after-down; same before-down after-down
      grep -q '"next": ".*ok up' "$EV/$n.judge.json" || { echo "   FAIL: the STOP does not name ok up"; fail=1; }
      uid "$RUN6_WL_A" > "$RUN6_EVIDENCE/a5-cluster-uid.txt" ;;
  a6) run success:1 up --workspace "$RUN6_WL_A"
      u=$(uid "$RUN6_WL_A"); echo "$u" > "$RUN6_EVIDENCE/a6-cluster-uid.txt"
      before=$(cat "$RUN6_EVIDENCE/a5-cluster-uid.txt")
      if [ "$before" = - ] || [ "$u" = "$before" ]; then echo "   cluster UID $u (interrupted generation: $before)"
      else echo "   FAIL: cluster UID changed ($before -> $u)"; fail=1; fi ;;
  a7) snap "$RUN6_WL_A" before; run success:0 up --workspace "$RUN6_WL_A"; snap "$RUN6_WL_A" after; same before after ;;
  a8) run success:1 up --workspace "$RUN6_WL_B" ;;
  a9) snap "$RUN6_WL_B" before; run success:0 up --workspace "$RUN6_WL_B"; snap "$RUN6_WL_B" after; same before after ;;
  a10) for ws in "$RUN6_WL_A" "$RUN6_WL_B"; do
         run success:plan status --workspace "$ws"
         run success:plan kubeconfig --workspace "$ws"
         run success:plan verify --workspace "$ws"
       done
       run success:plan status --workspace "$RUN6_MGMT" ;;
  a11) snap "$RUN6_WL_B" before; run success:1 down --workspace "$RUN6_WL_A"
       run success:plan status --workspace "$RUN6_WL_B"; snap "$RUN6_WL_B" after; same before after ;;
  a12) run success:1 up --workspace "$RUN6_WL_A"
       u=$(uid "$RUN6_WL_A"); old=$(cat "$RUN6_EVIDENCE/a6-cluster-uid.txt")
       if [ "$u" != - ] && [ "$u" != "$old" ]; then echo "   new generation: cluster UID $u (previous $old)"
       else echo "   FAIL: no new cluster UID ($old -> $u)"; fail=1; fi ;;
  a13) snap "$RUN6_WL_A" before; run success:0 up --workspace "$RUN6_WL_A"; snap "$RUN6_WL_A" after; same before after ;;
  a14) snap "$RUN6_WL_B" before; run success:1 down --workspace "$RUN6_WL_A"
       run success:plan status --workspace "$RUN6_WL_B"; snap "$RUN6_WL_B" after; same before after ;;
  a15) run success:1 down --workspace "$RUN6_WL_B"; run success:1 down --workspace "$RUN6_MGMT" ;;
  a16) readback readback.txt
       if diff "$RUN6_EVIDENCE/a0-reference.txt" "$EV/readback.txt" > "$EV/readback.diff"; then echo "   clean state = A0 reference"
       else echo "   FAIL: clean state differs from the A0 reference (readback.diff)"; fail=1; fi ;;
  *) echo "STOP: unknown step $STEP" >&2; exit 2 ;;
esac

verdict=PASS; [ "$fail" = 0 ] || verdict=FAIL
(cd "$EV" && find . -type f ! -name SHA256SUMS ! -name console.log -print | LC_ALL=C sort | xargs shasum -a 256 > ../.sums.$$ && mv ../.sums.$$ SHA256SUMS)
printf '%s\t%s\t%s\t%s\n' "$STEP" "$verdict" "$(date -u +%FT%TZ)" "$(shasum -a 256 "$EV/SHA256SUMS" | cut -d' ' -f1)" >> "$LEDGER"
echo "== $STEP $verdict"
[ "$verdict" = PASS ]
