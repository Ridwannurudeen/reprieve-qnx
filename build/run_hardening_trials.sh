#!/bin/bash
#
# Build Reprieve and run the supervisor and door hardening trials on the QEMU
# guest. Run inside WSL as arsandbox:
#   bash build/run_hardening_trials.sh
# Uses the same REPRIEVE_WORK, REPRIEVE_GUEST_DIR and REPRIEVE_GUEST_PORT
# overrides as build/build.sh. The suite exits non-zero when a check fails.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build_stack.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/hardening_trials.sh" root@127.0.0.1:"$GDIR"/ >/dev/null
ssh $SSHOPT -p "$PORT" root@127.0.0.1 "cd $GDIR; sh hardening_trials.sh $GDIR"
