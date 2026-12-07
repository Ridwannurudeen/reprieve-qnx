#!/bin/bash
# Host side of the stale-copy row: turn an exported case into a harmless one
# (same binary, good.id3 request) and run the guest refusal check. Runs after a
# door or Herd export left $REPRIEVE_WORK.export-0.case and the binaries are
# already deployed to the guest.
set -e
SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:-2222}
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
EXPORT=$WORK.export-0.case
FORGE=$WORK/stale-forged
rm -rf "$FORGE"; mkdir -p "$FORGE"
# The exported case is a poison against radio_rm; the forged harmless one keeps
# the same binary hash but the good.id3 request, so an undriven or wrongly
# armed re-proof is visible as such.
python3 "$SRC/tools/make_case_files.py" "$EXPORT" "$WORK/good.id3" "$FORGE" >/dev/null
scp $SSHOPT -P "$PORT" "$SRC/build/secpol_stale_copy.sh" \
    "$FORGE/accept-unarmed-forged-good-tag.case" "$GUEST":"$GDIR"/ >/dev/null
ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR && sh secpol_stale_copy.sh $GDIR accept-unarmed-forged-good-tag.case"
