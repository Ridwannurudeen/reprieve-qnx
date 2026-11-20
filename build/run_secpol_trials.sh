#!/bin/bash
# Run the product suites with real reboots, retaining private logs on the host.
# Usage: bash build/run_secpol_trials.sh [secure|test-secure|baseline] [rounds]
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

verify_image() {
    local name=$1
    if [ "$MODE" != baseline ]; then
        if [ "$MODE" = test-secure ]; then
            ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 'cat /proc/boot/reprieve-test-policy'
        else
            ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 \
                'test ! -e /proc/boot/reprieve-test-policy && ! secpol -t reprieve_probe_t'
        fi
        ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 \
            'test -e /proc/boot/reprieve-policy && secpol -Q' | tee "$LOGDIR/$name.log"
        grep -Eq '^policy id:[0-9a-fA-F]+ \(immutable\)$' "$LOGDIR/$name.log" ||
            { echo 'secure trials require an immutable active policy' >&2; exit 1; }
    else
        ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 \
            "test ! -e /proc/boot/reprieve-policy && test ! -e $GDIR/.reprieve-typed && secpol -Q" | tee "$LOGDIR/$name.log"
        grep -qx 'policy id:0' "$LOGDIR/$name.log" ||
            { echo 'baseline trials require no active policy' >&2; exit 1; }
    fi
}

check_audit() {
    local name=$1
    # The monitor flushes asynchronously; every observed component denial fails.
    sleep 2
    ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 'cat /dev/secpolgenerate/errors' | tee "$LOGDIR/$name.log"
    if grep -Eq 'type:(reprieved_t|reprieve_cases_t|reprieve_herd_t|reprieve_antidote_t|radio_rm_t|radio_tuner_t|tower_t|headunit_t)\)' "$LOGDIR/$name.log"; then
        echo 'product suite caused an unexpected component policy denial' >&2
        exit 1
    fi
}

verify_image initial-policy
run_log build-tests bash "$SRC/build/build_secpol_tests.sh"
for ((round=1; round<=ROUNDS; round++)); do
    echo "=== $MODE round $round of $ROUNDS"
    if [ "$MODE" != baseline ]; then
        run_log "round-$round-audit-clear" ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 'secpolgenerate -C clear errors'
    fi
    if [ "$MODE" = secure ]; then
        # These use the real sender UID. Full door needs the alternate test UID;
        # rewind/hardening need /dev/rprobe, so those run on test-secure.
        run_log "round-$round-regression" bash "$SRC/build/run_trials.sh"
        run_log "round-$round-stack" bash "$SRC/build/stack_demo.sh"
        run_log "round-$round-build-tools" bash "$SRC/build/build_secpol_tests.sh"
        run_log "round-$round-herd" ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 "sh $GDIR/secpol_herd.sh $GDIR"
        # Herd leaves a genuine local export for this same build. Preserve it
        # across the reboot for the unchanged import suite.
        scp "${SSHOPT[@]}" -P "$PORT" root@127.0.0.1:/data/var/reprieve-herd/export.case "$REPRIEVE_WORK.export-0.case"
        check_audit "round-$round-product-before-reboot-audit"
        run_log "round-$round-sync" ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 sync
        run_log "round-$round-stop" bash "$SRC/build/build_secpol_image.sh" stop "$MODE"
        run_log "round-$round-boot" bash "$SRC/build/build_secpol_image.sh" boot "$MODE"
        verify_image "round-$round-policy"
        run_log "round-$round-import" bash "$SRC/build/run_door_trials.sh" import
        run_log "round-$round-build-denials" bash "$SRC/build/build_secpol_tests.sh"
        check_audit "round-$round-product-after-reboot-audit"
        run_log "round-$round-denials" ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 "sh $GDIR/secpol_denials.sh $GDIR"
        continue
    fi
    run_log "round-$round-regression" bash "$SRC/build/run_trials.sh"
    run_log "round-$round-door" bash "$SRC/build/run_door_trials.sh" door
    if [ "$MODE" != baseline ]; then check_audit "round-$round-product-before-reboot-audit"; fi
    run_log "round-$round-sync" ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 sync
    run_log "round-$round-stop" bash "$SRC/build/build_secpol_image.sh" stop "$MODE"
    run_log "round-$round-boot" bash "$SRC/build/build_secpol_image.sh" boot "$MODE"
    verify_image "round-$round-policy"
    run_log "round-$round-import" bash "$SRC/build/run_door_trials.sh" import
    run_log "round-$round-rewind" bash "$SRC/build/run_rewind_trials.sh" 1
    run_log "round-$round-hardening" bash "$SRC/build/run_hardening_trials.sh"
    run_log "round-$round-stack" bash "$SRC/build/stack_demo.sh"
    run_log "round-$round-build-tools" bash "$SRC/build/build_secpol_tests.sh"
    run_log "round-$round-herd" ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 "sh $GDIR/secpol_herd.sh $GDIR"
    if [ "$MODE" != baseline ]; then
        check_audit "round-$round-product-after-reboot-audit"
        run_log "round-$round-denials" ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 "sh $GDIR/secpol_denials.sh $GDIR"
    fi
done
echo "All $ROUNDS $MODE rounds passed; logs: $LOGDIR"
