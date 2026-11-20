#!/bin/bash
#
# Build Reprieve and run the door and case-file trials (items 4 and 5) on the QEMU
# guest. Run inside WSL as arsandbox:
#   bash build/run_door_trials.sh door     # door end to end, export, forged and
#                                          # malformed imports (one boot)
#   bash build/run_door_trials.sh import   # after rebooting the guest: import the
#                                          # case exported by the door phase
# The exported case file is kept on this host between the two phases, next to the
# build work directory.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
EXPORT=$WORK.export-0.case
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
PHASE=$1

if [ "$PHASE" != door ] && [ "$PHASE" != import ]; then
    echo "usage: run_door_trials.sh door|import" >&2
    exit 2
fi
bash "$SRC/build/build.sh"
scp $SSHOPT -P "$PORT" "$SRC/build/door_trials.sh" "$GUEST":"$GDIR"/ >/dev/null

if [ "$PHASE" = door ]; then
    ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh door_trials.sh $GDIR door"
    scp $SSHOPT -P "$PORT" "$GUEST":"$GDIR"/export-0.case "$EXPORT" >/dev/null
    # The exported request must hash on this host to what the guest's in-tree
    # SHA-256 wrote, and must be the poison fixture that was sent.
    want=$(sha256sum "$WORK/poison.id3" | cut -d' ' -f1)
    got=$(grep '^request-sha256: ' "$EXPORT" | cut -d' ' -f2)
    if [ "$want" = "$got" ]; then
        echo "host check: exported request-sha256 = sha256sum of poison.id3 | PASS"
    else
        echo "host check: exported request-sha256 = sha256sum of poison.id3 | FAIL"
        exit 1
    fi
    rm -rf "$WORK/forged"
    mkdir -p "$WORK/forged"
    python3 "$SRC/tools/make_case_files.py" "$EXPORT" "$WORK/good.id3" "$WORK/forged"
    ssh $SSHOPT -p "$PORT" "$GUEST" "rm -rf $GDIR/forged; mkdir -p $GDIR/forged"
    scp $SSHOPT -P "$PORT" "$WORK"/forged/*.case "$GUEST":"$GDIR"/forged/ >/dev/null
    ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh door_trials.sh $GDIR reject"
else
    scp $SSHOPT -P "$PORT" "$EXPORT" "$GUEST":"$GDIR"/export-0.case >/dev/null
    ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; sh door_trials.sh $GDIR import"
fi
