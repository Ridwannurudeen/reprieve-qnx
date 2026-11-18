#!/bin/bash
#
# Build the demonstration stack and run it end to end on the QEMU guest. Run
# inside WSL as arsandbox:
#   bash build/stack_demo.sh
# Uses the same REPRIEVE_WORK, REPRIEVE_GUEST_DIR and REPRIEVE_GUEST_PORT
# overrides as build/build.sh. The demo itself is build/stack_guest.sh.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build_stack.sh"
ssh $SSHOPT -p "$PORT" root@127.0.0.1 "sh $GDIR/stack_guest.sh"
