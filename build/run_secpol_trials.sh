#!/bin/bash
# Run the product suites with real reboots, retaining private logs on the host.
# Usage: bash build/run_secpol_trials.sh [secure|test-secure|baseline] [rounds]
# A failed suite does not stop the run: every later suite that does not depend
# on it still runs and is logged, a suite whose dependency did not pass is
# reported BLOCKED and not run, and the run ends with one line per suite, the
# first failure, and a non-zero exit when any suite failed or was blocked.
set -euo pipefail

MODE=${1:-secure}
ROUNDS=${2:-3}
case "$MODE" in
    secure) PORT=2223; DEFAULT_WORK=$HOME/work/reprieve-secpol-build ;;
    test-secure) PORT=2223; DEFAULT_WORK=$HOME/work/reprieve-secpol-test ;;
    baseline) PORT=2227; DEFAULT_WORK=$HOME/work/reprieve-secpol-baseline ;;
    *) echo "usage: $0 [secure|test-secure|baseline] [rounds]" >&2; exit 2 ;;
esac
PORT=${REPRIEVE_SECPOL_PORT:-$PORT}
[[ "$ROUNDS" =~ ^[1-9][0-9]*$ ]] || { echo 'rounds must be a positive integer' >&2; exit 2; }
ROUNDS=$((10#$ROUNDS))
SRC=$(cd "$(dirname "$0")/.." && pwd)
export REPRIEVE_WORK=${REPRIEVE_WORK:-$DEFAULT_WORK}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/secpol}
export REPRIEVE_GUEST_PORT=$PORT
GDIR=$REPRIEVE_GUEST_DIR
# The existing host suite launchers interpolate this path into guest commands.
[[ "$GDIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo 'guest directory must be an absolute shell-safe path' >&2; exit 2; }
LOGDIR=$REPRIEVE_WORK.runs
mkdir -p "$LOGDIR"
SSHOPT=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

run_log() {
    local name=$1
    shift
    "$@" 2>&1 | tee "$LOGDIR/$name.log"
}

declare -A RESULT
NAMES=()
FIRST_FAIL=

# suite <name> "<names it depends on>" <command...>: runs the command, logged,
# only when every dependency passed, and records PASS, FAIL or BLOCKED by <dep>.
suite() {
    local name=$1 deps=$2 d
    shift 2
    NAMES+=("$name")
    for d in $deps; do
        if [ "${RESULT[$d]:-}" != PASS ]; then
            RESULT[$name]="BLOCKED by $d"
            echo "=== $name: BLOCKED by $d (${RESULT[$d]:-not run})" | tee "$LOGDIR/$name.log"
            return 0
        fi
    done
    if run_log "$name" "$@"; then
        RESULT[$name]=PASS
    else
        RESULT[$name]=FAIL
        if [ -z "$FIRST_FAIL" ]; then FIRST_FAIL=$name; fi
        echo "=== $name: FAIL"
    fi
}

verify_image() {
    local out
    if [ "$MODE" != baseline ]; then
        if [ "$MODE" = test-secure ]; then
            ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 'cat /proc/boot/reprieve-test-policy' || return 1
        else
            ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 \
                'test ! -e /proc/boot/reprieve-test-policy && ! secpol -t reprieve_probe_t' || return 1
        fi
        out=$(ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 'test -e /proc/boot/reprieve-policy && secpol -Q') || return 1
        echo "$out"
        grep -Eq '^policy id:[0-9a-fA-F]+ \(immutable\)$' <<< "$out" ||
            { echo 'secure trials require an immutable active policy' >&2; return 1; }
    else
        # reprieved and reprieve-repro link libsecpol on every image.
        out=$(ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 \
            "test ! -e /proc/boot/reprieve-policy && test ! -e $GDIR/.reprieve-typed &&
             { test -e /proc/boot/libsecpol.so.1 || test -e /lib/libsecpol.so.1 || test -e /usr/lib/libsecpol.so.1; } &&
             secpol -Q") || return 1
        echo "$out"
        grep -qx 'policy id:0' <<< "$out" ||
            { echo 'baseline trials require no active policy' >&2; return 1; }
    fi
}

check_audit() {
    local out
    # The monitor flushes asynchronously; every observed component denial fails.
    sleep 2
    out=$(ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 'cat /dev/secpolgenerate/errors') || return 1
    echo "$out"
    if grep -Eq 'type:(reprieved_t|reprieve_cases_t|reprieve_repro_t|reprieve_repro_copy_t|reprieve_herd_t|reprieve_antidote_t|radio_rm_t|radio_tuner_t|tower_t|headunit_t)\)' <<< "$out"; then
        echo 'product suite caused an unexpected component policy denial' >&2
        return 1
    fi
}

guest() { ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 "$@"; }

# Every suite needs the guest as the last image check left it: the first round
# runs on the image checked here, each later round on the previous reboot.
suite initial-policy "" verify_image
suite build-tests "initial-policy" bash "$SRC/build/build_secpol_tests.sh"
UP=initial-policy
for ((round=1; round<=ROUNDS; round++)); do
    echo "=== $MODE round $round of $ROUNDS"
    r=round-$round
    if [ "$MODE" != baseline ]; then
        suite "$r-audit-clear" "$UP" guest 'secpolgenerate -C clear errors'
    fi
    if [ "$MODE" = secure ]; then
        # These use the real sender UID. Full door needs the alternate test UID;
        # rewind/hardening need /dev/rprobe, so those run on test-secure.
        suite "$r-regression" "$UP" bash "$SRC/build/run_trials.sh"
        suite "$r-stack" "$UP" bash "$SRC/build/stack_demo.sh"
        suite "$r-build-tools" "$UP" bash "$SRC/build/build_secpol_tests.sh"
        suite "$r-herd" "$UP $r-build-tools" guest "sh $GDIR/secpol_herd.sh $GDIR"
        # Herd leaves a genuine local export for this same build. Preserve it
        # across the reboot for the unchanged import suite.
        suite "$r-herd-export" "$r-herd" \
            scp "${SSHOPT[@]}" -P "$PORT" root@127.0.0.1:/data/var/reprieve-herd/export.case "$REPRIEVE_WORK.export-0.case"
        suite "$r-product-before-reboot-audit" "$UP $r-audit-clear" check_audit
        suite "$r-sync" "$UP" guest sync
        suite "$r-stop" "" bash "$SRC/build/build_secpol_image.sh" stop "$MODE"
        suite "$r-boot" "$r-stop" bash "$SRC/build/build_secpol_image.sh" boot "$MODE"
        suite "$r-policy" "$r-boot" verify_image
        UP=$r-policy
        suite "$r-import" "$UP $r-herd-export" bash "$SRC/build/run_door_trials.sh" import
        suite "$r-stale-copy" "$r-import" bash "$SRC/build/run_stale_copy_trials.sh"
        suite "$r-queue-liveness" "$r-import" bash "$SRC/build/run_queue_liveness_trials.sh"
        suite "$r-build-denials" "$UP" bash "$SRC/build/build_secpol_tests.sh"
        suite "$r-product-after-reboot-audit" "$UP" check_audit
        suite "$r-denials" "$UP $r-build-denials" guest "sh $GDIR/secpol_denials.sh $GDIR"
        continue
    fi
    suite "$r-regression" "$UP" bash "$SRC/build/run_trials.sh"
    suite "$r-door" "$UP" bash "$SRC/build/run_door_trials.sh" door
    if [ "$MODE" != baseline ]; then suite "$r-product-before-reboot-audit" "$UP $r-audit-clear" check_audit; fi
    suite "$r-sync" "$UP" guest sync
    suite "$r-stop" "" bash "$SRC/build/build_secpol_image.sh" stop "$MODE"
    suite "$r-boot" "$r-stop" bash "$SRC/build/build_secpol_image.sh" boot "$MODE"
    suite "$r-policy" "$r-boot" verify_image
    UP=$r-policy
    suite "$r-import" "$UP $r-door" bash "$SRC/build/run_door_trials.sh" import
    if [ "$MODE" != baseline ]; then
        suite "$r-stale-copy" "$r-import" bash "$SRC/build/run_stale_copy_trials.sh"
        suite "$r-queue-liveness" "$r-import" bash "$SRC/build/run_queue_liveness_trials.sh"
    fi
    suite "$r-rewind" "$UP" bash "$SRC/build/run_rewind_trials.sh" 1
    suite "$r-hardening" "$UP" bash "$SRC/build/run_hardening_trials.sh"
    suite "$r-stack" "$UP" bash "$SRC/build/stack_demo.sh"
    suite "$r-build-tools" "$UP" bash "$SRC/build/build_secpol_tests.sh"
    suite "$r-herd" "$UP $r-build-tools" guest "sh $GDIR/secpol_herd.sh $GDIR"
    if [ "$MODE" != baseline ]; then
        suite "$r-product-after-reboot-audit" "$UP" check_audit
        suite "$r-denials" "$UP $r-build-tools" guest "sh $GDIR/secpol_denials.sh $GDIR"
    fi
done

echo "=== $MODE: results of $ROUNDS round(s)"
bad=0
for name in "${NAMES[@]}"; do
    printf '%-40s %s\n' "$name" "${RESULT[$name]}"
    if [ "${RESULT[$name]}" != PASS ]; then bad=$((bad+1)); fi
done
if [ "$bad" -ne 0 ]; then
    if [ -n "$FIRST_FAIL" ]; then echo "first failure: $FIRST_FAIL"; fi
    echo "$bad of ${#NAMES[@]} suites failed or were blocked; logs: $LOGDIR"
    exit 1
fi
echo "All $ROUNDS $MODE rounds passed; logs: $LOGDIR"
