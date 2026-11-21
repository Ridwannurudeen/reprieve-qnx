#!/bin/bash
#
# Build, make real cases on the QEMU guest, turn them into regression tests on
# this host (tools/case_to_test.py, no QNX SDK), and run the tests on the guest
# against the vulnerable and the fixed builds. Run inside WSL as arsandbox:
#   REPRIEVE_GUEST_PORT=<port> bash build/run_case_test_trials.sh [rounds]   (default 1)
# REPRIEVE_GUEST_PORT is required; REPRIEVE_WORK and REPRIEVE_GUEST_DIR are the
# same overrides as build/build.sh. Exits non-zero when a check fails.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:?set REPRIEVE_GUEST_PORT to the ssh port of your own guest}
export REPRIEVE_GUEST_PORT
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

# A copy of the pool case whose request holds its worker until a file that never
# exists appears: a request the service never answers.
held_case() {
    python3 - "$T/pool.case" "$T/hold.case" <<'EOF'
import hashlib, sys
lines = open(sys.argv[1], "rb").read().decode("ascii").split("\n")
request = b"go=/nonexistent/never\n"
at = lines.index("request:")
out = []
for line in lines[:at]:
    if line.startswith("request-bytes: "):
        line = f"request-bytes: {len(request)}"
    elif line.startswith("request-sha256: "):
        line = "request-sha256: " + hashlib.sha256(request).hexdigest()
    out.append(line)
out.append("request:")
out += [" " + " ".join(f"{b:02x}" for b in request[i : i + 16]) for i in range(0, len(request), 16)]
out += ["end", ""]
open(sys.argv[2], "wb").write("\n".join(out).encode("ascii"))
EOF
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
    held_case
    python3 "$SRC/tools/case_to_test.py" "$T/hold.case" "$T/casetest-hold.sh" --path /dev/pool
    # the first request byte's low nibble becomes 1 (or 0 when it was 1): still hex, a new digest
    hcheck "a changed request byte: no test" 2 "$(refused_when '/^request:$/{n;s/^ \(.\)0/ \11/;t;s/^ \(.\)./ \10/}')"
    hcheck "a request that may be cut short: no test" 2 "$(refused_when 's/^truncated: no$/truncated: yes/')"
    hcheck "io: devctl without its command number: no test" 2 "$(refused_when 's/^io: write$/io: devctl/')"
    hcheck "io: devctl with --devctl: a test" 0 "$(refused_when 's/^io: write$/io: devctl/' --devctl 0x1)"
    hcheck "io: unknown (a ledger case), no --write or --devctl: no test" 2 "$(refused_when 's/^io: write$/io: unknown/')"
    hcheck "io: unknown with --write: a test" 0 "$(refused_when 's/^io: write$/io: unknown/' --write)"
    hcheck "io: write with --devctl: no test" 2 "$(refused_when 's/^x$/x/' --devctl 0x1)"
    hcheck "io: raw, not an I/O message: no test" 2 "$(refused_when 's/^io: write$/io: raw/')"
    hcheck "a case number that is not a number: no test" 2 "$(refused_when 's/^case: .*$/case: 0;reboot/')"
    set +e
    python3 "$SRC/tools/case_to_test.py" "$T/radio.case" "$T/bad;name.sh" --path /dev/radio 2>/dev/null >/dev/null
    rc=$?
    set -e
    hcheck "an output name outside the path characters: no test" "2 no" "$rc $([ -e "$T/bad;name.sh" ] && echo yes || echo no)"
    scp $SSHOPT -P "$PORT" "$T/casetest-radio.sh" "$T/casetest-pool.sh" "$T/casetest-hold.sh" "$GUEST":"$GDIR"/ >/dev/null
    ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh case_test_trials.sh $GDIR run"
done
echo "== host checks: $hfails failed"
[ "$hfails" -eq 0 ]
