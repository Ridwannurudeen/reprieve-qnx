#!/bin/bash
#
# Cross-build what the evidence run needs and copy it to one QEMU guest. Run
# inside WSL as arsandbox:
#   REPRIEVE_GUEST_PORT=<port> bash build/build_evidence.sh
#
# build/build.sh builds reprieved, radio_rm and the fixtures; this adds the
# Herd (reprieve-herd), the relay that keeps both byte streams (herd_proxy) and
# evidence_sign, all linking the target's OpenSSL, and the guest script. Unlike
# build/build_fleet.sh it deploys to the one guest the overrides name:
# REPRIEVE_GUEST_PORT (required), REPRIEVE_WORK and REPRIEVE_GUEST_DIR, as build/build.sh.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
GUEST=root@127.0.0.1
PORT=${REPRIEVE_GUEST_PORT:?set REPRIEVE_GUEST_PORT to the ssh port of your own guest}
export REPRIEVE_GUEST_PORT
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build.sh"

source /home/arsandbox/qnx800/qnxsdp-env.sh >/dev/null
CC="qcc -Vgcc_ntox86_64 -Wall -O0 -g"
cd "$WORK"
cp "$SRC"/tools/herd_proxy.c "$SRC"/tools/evidence_sign.c .
$CC -I. -c herd.c -o herd.o
$CC -I. -o reprieve-herd reprieve_herd.c herd.o -lsocket -lcrypto
$CC -I. -o herd_proxy herd_proxy.c herd.o -lsocket -lcrypto
$CC -I. -o evidence_sign evidence_sign.c herd.o -lsocket -lcrypto

BINS="reprieve-herd herd_proxy evidence_sign"
ssh $SSHOPT -p "$PORT" "$GUEST" "slay -f reprieve-herd herd_proxy evidence_sign 2>/dev/null; mkdir -p $GDIR/.evidence-deploy"
scp $SSHOPT -P "$PORT" $BINS "$GUEST":"$GDIR"/.evidence-deploy/ >/dev/null
ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR && sh -s" <<'EOF'
for binary in reprieve-herd herd_proxy evidence_sign; do
    mv -f ".evidence-deploy/$binary" "$binary" || exit 1
done
rmdir .evidence-deploy || exit 1
EOF
scp $SSHOPT -P "$PORT" "$SRC/build/evidence_guest.sh" "$GUEST":"$GDIR"/ >/dev/null
echo "BUILT and copied to guest $GDIR: $BINS evidence_guest.sh"
