#!/bin/bash
#
# Build, make real cases on the QEMU guest, turn them into regression tests on
# this host (tools/case_to_test.py, no QNX SDK), and run the tests on the guest
# against the vulnerable and the fixed builds. Run inside WSL as arsandbox:
#   bash build/run_case_test_trials.sh [rounds]   (default 1)
# Uses the same REPRIEVE_WORK, REPRIEVE_GUEST_DIR and REPRIEVE_GUEST_PORT
# overrides as build/build.sh. Exits non-zero when a check fails.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
ROUNDS=${1:-1}
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
T=$WORK/casetest
hfails=0

hcheck() { # $1 label, $2 expected, $3 got
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; hfails=$((hfails+1)); fi
    printf '%-62s | expected %4s | got %4s | %s\n' "$1" "$2" "$3" "$r"
}

# The tool's exit status on a case file changed by a sed expression.
refused_when() { # $1 sed expression, rest: extra tool arguments
    expr=$1; shift
    sed "$expr" "$T/radio.case" > "$T/changed.case"
    set +e
    python3 "$SRC/tools/case_to_test.py" "$T/changed.case" "$T/changed.sh" --path /dev/radio "$@" 2>/dev/null >/dev/null
    rc=$?
    set -e
    echo $rc
}

bash "$SRC/build/build_pool.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/case_test_trials.sh" "$GUEST":"$GDIR"/ >/dev/null
for r in $(seq 1 "$ROUNDS"); do
    echo "=== round $r of $ROUNDS"
    ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh case_test_trials.sh $GDIR make"
    rm -rf "$T"
    mkdir -p "$T"
    scp $SSHOPT -P "$PORT" "$GUEST:$GDIR/casetest-radio.case" "$T/radio.case" >/dev/null
    scp $SSHOPT -P "$PORT" "$GUEST:$GDIR/casetest-pool.case" "$T/pool.case" >/dev/null
    echo "== host: generate the tests"
    python3 "$SRC/tools/case_to_test.py" "$T/radio.case" "$T/casetest-radio.sh" --path /dev/radio
    python3 "$SRC/tools/case_to_test.py" "$T/pool.case" "$T/casetest-pool.sh" --path /dev/pool
    # the first request byte's low nibble becomes 1 (or 0 when it was 1): still hex, a new digest
    hcheck "a changed request byte: no test" 2 "$(refused_when '/^request:$/{n;s/^ \(.\)0/ \11/;t;s/^ \(.\)./ \10/}')"
    hcheck "a request that may be cut short: no test" 2 "$(refused_when 's/^truncated: no$/truncated: yes/')"
    hcheck "io: devctl without its command number: no test" 2 "$(refused_when 's/^io: write$/io: devctl/')"
    hcheck "io: devctl with --devctl: a test" 0 "$(refused_when 's/^io: write$/io: devctl/' --devctl 0x1)"
    hcheck "io: raw, not an I/O message: no test" 2 "$(refused_when 's/^io: write$/io: raw/')"
    hcheck "a case number that is not a number: no test" 2 "$(refused_when 's/^case: .*$/case: 0;reboot/')"
    scp $SSHOPT -P "$PORT" "$T/casetest-radio.sh" "$T/casetest-pool.sh" "$GUEST":"$GDIR"/ >/dev/null
    ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh case_test_trials.sh $GDIR run"
done
echo "== host checks: $hfails failed"
[ "$hfails" -eq 0 ]
