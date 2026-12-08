#!/bin/bash
#
# Build Reprieve and run the stored-poison boot-loop trials on the QEMU guest.
# Run inside WSL:
#   REPRIEVE_GUEST_PORT=<port> bash build/run_bootloop_trials.sh [rounds]
# REPRIEVE_GUEST_PORT, your own guest's ssh port, is required; REPRIEVE_WORK and
# REPRIEVE_GUEST_DIR are the same overrides as build/build.sh. Exits non-zero
# when a check fails.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:?set REPRIEVE_GUEST_PORT to the ssh port of your own guest}
export REPRIEVE_GUEST_PORT
ROUNDS=${1:-1}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/bootloop_trials.sh" root@127.0.0.1:"$GDIR"/ >/dev/null
for r in $(seq 1 "$ROUNDS"); do
    echo "=== round $r of $ROUNDS"
    ssh $SSHOPT -p "$PORT" root@127.0.0.1 "cd $GDIR; sh bootloop_trials.sh $GDIR"
done
