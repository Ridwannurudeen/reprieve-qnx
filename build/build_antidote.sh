#!/bin/bash
#
# Cross-build the antidote receiver and its trial tools on top of the stack, and
# copy them to the guest. Run inside WSL:
#   bash build/build_antidote.sh
# It honours REPRIEVE_WORK (default ~/work/reprieve-antidote-build),
# REPRIEVE_GUEST_DIR (default /tmp/antidote) and REPRIEVE_GUEST_PORT (default 2229,
# a guest of its own, never the one on 2222).
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
export REPRIEVE_WORK=${REPRIEVE_WORK:-$HOME/work/reprieve-antidote-build}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/antidote}
export REPRIEVE_GUEST_PORT=${REPRIEVE_GUEST_PORT:-2229}
GDIR=$REPRIEVE_GUEST_DIR
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build_stack.sh"

source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
CC="qcc -Vgcc_nto${REPRIEVE_ARCH:-x86_64} -Wall -O0 -g"
cd "$REPRIEVE_WORK"

# A well-formed case that claims the harmless good.id3 is fatal for radio_rm,
# for the "operator-signed harmless case is declined" check in antidote_trials.
# Its binary-sha256 is a placeholder the trial rewrites to the running radio_rm
# (whose digest the trial only learns from the canary's export) before the
# operator signs it. good.id3 was written here by build.sh's make_tags.py.
python3 - "$REPRIEVE_WORK/good.id3" "$REPRIEVE_WORK/good.case" <<'PY'
import hashlib, sys
good = open(sys.argv[1], "rb").read()
hexed = [" " + " ".join(f"{b:02x}" for b in good[i : i + 16]) for i in range(0, len(good), 16)]
body = (["REPRIEVE-CASE 1",
         "case: 0",
         "origin: local",
         "status: LOCAL, UNPROVEN",
         "request-bytes: %d" % len(good),
         "truncated: no",
         "binary-sha256: " + "0" * 64,
         "request-sha256: " + hashlib.sha256(good).hexdigest(),
         "request:"] + hexed + ["end"])
open(sys.argv[2], "w").write("\n".join(body) + "\n")
PY

# reprieve-antidote links the target's OpenSSL for Ed25519 and the Herd's hex
# and key-file helpers; antidote_forge makes what a unit must drop; secpol_probe
# shows what the receiver's type may not do on an enforcing image.
cp "$SRC"/tools/antidote_forge.c .
$CC -I. -c herd.c -o herd.o
$CC -I. -o reprieve-antidote reprieve_antidote.c herd.o -lsocket -lcrypto
$CC -I. -o antidote_forge antidote_forge.c -lsocket
$CC -o secpol_probe "$SRC/build/secpol_probe.c" -lintrospection

# Upload, then rename over the old entries: a just-stopped executable may still
# refuse truncation.
ssh $SSHOPT -p "$REPRIEVE_GUEST_PORT" "$GUEST" "slay -f reprieve-antidote antidote_forge 2>/dev/null; mkdir -p $GDIR/.antidote-deploy"
scp $SSHOPT -P "$REPRIEVE_GUEST_PORT" reprieve-antidote antidote_forge secpol_probe \
    "$GUEST":"$GDIR"/.antidote-deploy/ >/dev/null
ssh $SSHOPT -p "$REPRIEVE_GUEST_PORT" "$GUEST" "cd $GDIR && sh -s" <<'EOF'
for binary in reprieve-antidote antidote_forge secpol_probe; do
    mv -f ".antidote-deploy/$binary" "$binary" || exit 1
done
rmdir .antidote-deploy || exit 1
EOF
scp $SSHOPT -P "$REPRIEVE_GUEST_PORT" "$SRC/build/antidote_trials.sh" good.case "$GUEST":"$GDIR"/ >/dev/null
echo "BUILT and copied to guest $GDIR: reprieve-antidote antidote_forge secpol_probe antidote_trials.sh good.case"
