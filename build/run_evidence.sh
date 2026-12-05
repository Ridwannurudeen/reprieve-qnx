#!/bin/bash
#
# Build, run one demonstration on the QEMU guest as an evidence pack, bring the
# pack back to evidence/runs/<name>/ (gitignored: it holds results of a QNX run)
# and verify it on this host with no QNX SDK. Run inside WSL as arsandbox:
#   REPRIEVE_GUEST_PORT=<port> bash build/run_evidence.sh [name]   (default demo)
# REPRIEVE_GUEST_PORT, your own guest's ssh port, is required; REPRIEVE_WORK and
# REPRIEVE_GUEST_DIR are the same overrides as build/build.sh. Exits non-zero when a check fails.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
PORT=${REPRIEVE_GUEST_PORT:?set REPRIEVE_GUEST_PORT to the ssh port of your own guest}
export REPRIEVE_GUEST_PORT
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
NAME=${1:-demo}
[[ "$NAME" =~ ^[a-z0-9-]+$ ]] || { echo 'name: lowercase letters, digits and -' >&2; exit 2; }
RUN=$SRC/evidence/runs/$NAME
[ ! -e "$RUN" ] || { echo "$RUN already exists" >&2; exit 1; }

bash "$SRC/build/build_evidence.sh"
ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR; rm -rf $GDIR/evidence-out; sh evidence_guest.sh $GDIR $GDIR/evidence-out"
mkdir -p "$RUN/pack"
for f in demo.txt case.meta request.bin export.case reprieved.log herd.up herd.down received.meta minimised.bin MANIFEST MANIFEST.sig; do
    scp $SSHOPT -P "$PORT" "$GUEST:$GDIR/evidence-out/pack/$f" "$RUN/pack/" >/dev/null
done
scp $SSHOPT -P "$PORT" "$GUEST:$GDIR/evidence-out/roster" "$RUN/roster" >/dev/null
# The private keys never leave the guest; they go with its copy of the run.
ssh $SSHOPT -p "$PORT" "$GUEST" "rm -rf $GDIR/evidence-out"

# No QNX SDK: an emptied environment, the system's Python and its cryptography.
clean() { env -i PATH=/usr/bin:/bin python3 -B "$@"; }
clean "$SRC/evidence/verify.py" "$RUN/pack" --roster "$RUN/roster"
clean -m unittest discover -s "$SRC/evidence" -p 'test_*.py'
# The real pack with one request byte changed must be refused.
T=$(mktemp -d)
cp -r "$RUN/pack" "$T/pack"
clean -c 'import sys; p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[0] ^= 1; open(p, "wb").write(b)' \
    "$T/pack/request.bin"
if clean "$SRC/evidence/verify.py" "$T/pack" --roster "$RUN/roster"; then
    echo "a pack with a changed request byte verified | FAIL"
    rm -rf "$T"
    exit 1
fi
rm -rf "$T"
echo "a pack with a changed request byte is refused | PASS"
echo "pack: $RUN/pack  roster: $RUN/roster"
