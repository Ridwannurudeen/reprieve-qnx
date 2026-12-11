#!/bin/bash
#
# Build Reprieve and run the pre-admission check trials (reprieved -A) on the
# QEMU guest. Run inside WSL:
#   bash build/run_precheck_trials.sh
# The suite sends only as the real sender uid, so it runs on the plain image
# and on the enforcing image. On an enforcing image the policy audit log is
# cleared first and must show no denial of a Reprieve component afterwards.
# Uses the same REPRIEVE_WORK, REPRIEVE_GUEST_DIR and REPRIEVE_GUEST_PORT
# overrides as build/build.sh, but the guest port defaults to 2236, and the
# build copies to the same port. Exits non-zero when a check fails.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2236}
export REPRIEVE_GUEST_PORT=$PORT
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/precheck_trials.sh" "$GUEST":"$GDIR"/ >/dev/null
typed=$(ssh $SSHOPT -p "$PORT" "$GUEST" 'test -e /proc/boot/reprieve-policy && echo yes || echo no')
if [ "$typed" = yes ]; then
    ssh $SSHOPT -p "$PORT" "$GUEST" 'secpolgenerate -C clear errors'
fi
rc=0
ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh precheck_trials.sh $GDIR" || rc=$?
if [ "$typed" = yes ]; then
    # The monitor flushes asynchronously.
    sleep 2
    out=$(ssh $SSHOPT -p "$PORT" "$GUEST" 'cat /dev/secpolgenerate/errors')
    echo "$out"
    if grep -Eq 'type:(reprieved_t|reprieve_cases_t|reprieve_repro_t|reprieve_repro_copy_t|radio_rm_t)\)' <<< "$out"; then
        echo "enforcing image: no Reprieve component denied | FAIL"
        rc=1
    else
        echo "enforcing image: no Reprieve component denied | PASS"
    fi
fi
exit $rc
