#!/bin/bash
#
# Build Reprieve and run the item 3 re-proof trials on the QEMU guest.
# Run inside WSL as arsandbox:
#   bash build/run_repro_trials.sh
# The trials run reprieve-repro against the demonstration victim: a poison
# request re-proved FATAL ALONE and minimised, a good tag NOT REPRODUCED, the
# patched build NOT REPRODUCED, and the 6 KB poison minimised far below 6036
# bytes. It needs a running guest (REPRIEVE_GUEST_PORT, default 2222).
set -e
SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
bash "$SRC/build/build.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/repro_trials.sh" "$GUEST":"$GDIR"/ >/dev/null
ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh repro_trials.sh $GDIR"
