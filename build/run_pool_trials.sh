#!/bin/bash
#
# Build the thread-pool fixture and run the in-flight trials on the QEMU guest.
# Run inside WSL as arsandbox:
#   bash build/run_pool_trials.sh [rounds]   (default 1)
# Uses the same REPRIEVE_WORK, REPRIEVE_GUEST_DIR and REPRIEVE_GUEST_PORT
# overrides as build/build.sh. Exits non-zero when a check fails.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
ROUNDS=${1:-1}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build_pool.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/pool_trials.sh" root@127.0.0.1:"$GDIR"/ >/dev/null
for r in $(seq 1 "$ROUNDS"); do
    echo "=== round $r of $ROUNDS"
    ssh $SSHOPT -p "$PORT" root@127.0.0.1 "cd $GDIR; sh pool_trials.sh $GDIR"
done
