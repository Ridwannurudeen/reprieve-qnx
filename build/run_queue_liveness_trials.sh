#!/bin/bash
# Host side of the queue-liveness row: a second distinct poison case from the
# exported one, then two back-to-back imports on the guest. Runs after a door
# or Herd export left $REPRIEVE_WORK.export-0.case.
set -e
SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
EXPORT=$WORK.export-0.case
FORGE=$WORK/queue-forge
rm -rf "$FORGE"; mkdir -p "$FORGE"
# A second poison (a different request against the same binary), so the two
# imports are distinct cases and the second queues behind the first.
python3 "$SRC/tools/make_case_files.py" "$EXPORT" "$WORK/poison-05.id3" "$FORGE" >/dev/null
scp $SSHOPT -P "$PORT" "$SRC/build/secpol_queue_liveness.sh" "$EXPORT" \
    "$FORGE/accept-unarmed-forged-good-tag.case" "$GUEST":"$GDIR"/ >/dev/null
ssh $SSHOPT -p "$PORT" "$GUEST" \
    "cd $GDIR && sh secpol_queue_liveness.sh $GDIR export-0.case accept-unarmed-forged-good-tag.case"
