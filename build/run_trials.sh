#!/bin/bash
#
# Build Reprieve and run the end-to-end recovery trials on the QEMU guest, in the
# guest directory the build copied to. Run inside WSL as arsandbox:
#   bash build/run_trials.sh
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/trials.sh" root@127.0.0.1:"$GDIR"/ >/dev/null
ssh $SSHOPT -p "$PORT" root@127.0.0.1 "cd $GDIR; sh trials.sh $GDIR"
