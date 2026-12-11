#!/bin/bash
#
# Build Reprieve and the head unit and run the rewind trials on the QEMU guest,
# once with each way out of the fault handler (siglongjmp, then a rewritten
# ucontext). Run inside WSL:
#   bash build/run_rewind_trials.sh [passes]   (default 1)
# Uses the same REPRIEVE_WORK, REPRIEVE_GUEST_DIR and REPRIEVE_GUEST_PORT
# overrides as build/build.sh.
set -e
[ "${REPRIEVE_ARCH:-x86_64}" = x86_64 ] || { echo "rewind is x86_64 only: no rewind trials for $REPRIEVE_ARCH" >&2; exit 2; }

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
PASSES=${1:-1}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build_stack.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/rewind_trials.sh" root@127.0.0.1:"$GDIR"/ >/dev/null
for r in $(seq 1 "$PASSES"); do
    echo "=== pass $r of $PASSES"
    ssh $SSHOPT -p "$PORT" root@127.0.0.1 "cd $GDIR; sh rewind_trials.sh $GDIR"
    ssh $SSHOPT -p "$PORT" root@127.0.0.1 "cd $GDIR; sh rewind_trials.sh $GDIR ucontext"
done
