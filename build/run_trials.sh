#!/bin/bash
#
# Build Reprieve and run the end-to-end recovery trials on the QEMU guest.
# Run inside WSL as arsandbox:
#   bash build/run_trials.sh
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build.sh"
scp $SSHOPT -P "${REPRIEVE_GUEST_PORT:-2222}" "$SRC/build/trials.sh" root@127.0.0.1:/tmp/ >/dev/null
ssh $SSHOPT -p "${REPRIEVE_GUEST_PORT:-2222}" root@127.0.0.1 'cd /tmp; sh trials.sh'
