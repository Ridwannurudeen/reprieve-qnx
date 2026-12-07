#!/bin/bash
# The antidote trials on one guest, round after round, then a real reboot and
# the unit's state after it. Exits non-zero on any failed check, on any policy
# denial of a component, and when two rounds do not give the same checks.
# Usage: bash build/run_antidote_trials.sh plain|secure|test-secure [rounds]
# The guest is build/build_secpol_image.sh's image for that mode (plain is its
# baseline image), moved with REPRIEVE_SECPOL_VM, REPRIEVE_SECPOL_PORT and
# REPRIEVE_SECPOL_MEM; private logs stay on the host in $REPRIEVE_WORK.runs.
# Each image states what it supports for an imported case, and each mode
# requires its own: every image re-proves and arms (a poison PROVEN and armed,
# a harmless case declined; a clean start that cannot run is left UNPROVEN
# honestly). A guest that states anything else fails before any trial runs.
# REPRIEVE_ANTIDOTE_KILL=1 adds the step that kills the import's supervisor
# mid-write; it is off by default.
set -euo pipefail

MODE=${1:-}
ROUNDS=${2:-3}
case "$MODE" in
    plain) IMAGE=baseline; PORT=2227; REPROOF=armed ;;
    secure|test-secure) IMAGE=$MODE; PORT=2223; REPROOF=armed ;;
    *) echo "usage: $0 plain|secure|test-secure [rounds]" >&2; exit 2 ;;
esac
[[ "$ROUNDS" =~ ^[1-9][0-9]*$ ]] || { echo 'rounds must be a positive integer' >&2; exit 2; }
KILL=${REPRIEVE_ANTIDOTE_KILL:-0}
[[ "$KILL" =~ ^[01]$ ]] || { echo 'REPRIEVE_ANTIDOTE_KILL must be 0 or 1' >&2; exit 2; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
export REPRIEVE_GUEST_PORT=${REPRIEVE_SECPOL_PORT:-$PORT}
export REPRIEVE_WORK=${REPRIEVE_WORK:-$HOME/work/reprieve-antidote-$MODE}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/antidote}
GDIR=$REPRIEVE_GUEST_DIR
[[ "$GDIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo 'guest directory must be an absolute shell-safe path' >&2; exit 2; }
LOGDIR=$REPRIEVE_WORK.runs
rm -rf "$LOGDIR"
mkdir -p "$LOGDIR"
SSHOPT=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
guest() { ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 "$@"; }

run_log() {
    local name=$1
    shift
    "$@" 2>&1 | tee "$LOGDIR/$name.log"
}

verify_image() {
    if [ "$MODE" = plain ]; then
        guest 'test ! -e /proc/boot/reprieve-policy && secpol -Q' | tee "$LOGDIR/$1.log"
        grep -qx 'policy id:0' "$LOGDIR/$1.log" || { echo 'plain trials require no active policy' >&2; exit 1; }
    else
        guest 'test -e /proc/boot/reprieve-policy && secpol -Q' | tee "$LOGDIR/$1.log"
        grep -Eq '^policy id:[0-9a-fA-F]+ \(immutable\)$' "$LOGDIR/$1.log" ||
            { echo 'enforcing trials require an immutable active policy' >&2; exit 1; }
    fi
}

clear_audit() {
    if [ "$MODE" != plain ]; then guest 'secpolgenerate -C clear errors'; fi
}

check_audit() {
    if [ "$MODE" = plain ]; then return; fi
    # The monitor flushes asynchronously; every observed component denial fails.
    sleep 2
    guest 'cat /dev/secpolgenerate/errors' | tee "$LOGDIR/$1.log"
    if grep -Eq 'type:(reprieved_t|reprieve_cases_t|reprieve_repro_t|reprieve_repro_copy_t|reprieve_herd_t|reprieve_antidote_t|radio_rm_t|radio_tuner_t|tower_t|headunit_t)\)' "$LOGDIR/$1.log"; then
        echo 'antidote trials caused an unexpected component policy denial' >&2
        exit 1
    fi
}

# The guest's own statement of what this image supports for an imported case.
check_reproof() {
    guest "sh $GDIR/antidote_trials.sh $GDIR status" | tee "$LOGDIR/$1.log"
    grep -qx "re-proof arming: $REPROOF" "$LOGDIR/$1.log" ||
        { echo "$MODE trials require an image that states re-proof arming: $REPROOF" >&2; exit 1; }
}

checks() { grep -E ' \| (PASS|FAIL)$' "$LOGDIR/$1.log" || true; }

verify_image initial-policy
run_log build bash "$SRC/build/build_antidote.sh"
check_reproof status
for ((round=1; round<=ROUNDS; round++)); do
    echo "=== antidote $MODE round $round of $ROUNDS"
    clear_audit
    run_log "round-$round" guest "REPRIEVE_ANTIDOTE_KILL=$KILL sh $GDIR/antidote_trials.sh $GDIR all"
    check_audit "round-$round-audit"
    if [ "$MODE" != plain ]; then
        run_log "round-$round-denials" guest "sh $GDIR/antidote_trials.sh $GDIR denials"
    fi
    if [ "$round" -gt 1 ] && ! diff <(checks round-1) <(checks "round-$round") > "$LOGDIR/round-$round-diff.log"; then
        cat "$LOGDIR/round-$round-diff.log"
        echo "round $round's checks differ from round 1's" >&2
        exit 1
    fi
done
run_log sync guest sync
run_log stop bash "$SRC/build/build_secpol_image.sh" stop "$IMAGE"
run_log boot bash "$SRC/build/build_secpol_image.sh" boot "$IMAGE"
verify_image reboot-policy
check_reproof reboot-status
clear_audit
run_log after-reboot guest "sh $GDIR/antidote_trials.sh $GDIR after-reboot"
check_audit after-reboot-audit
echo "All $ROUNDS $MODE rounds passed with identical checks ($(checks round-1 | wc -l) each), and the state held across a reboot; re-proof arming: $REPROOF; logs: $LOGDIR"
