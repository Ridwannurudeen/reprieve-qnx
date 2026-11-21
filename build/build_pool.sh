#!/bin/bash
#
# Cross-build the thread-pool resource manager (examples/pool_rm.c) four ways,
# and the one-request client, and copy them to the QEMU guest. Run inside WSL
# as arsandbox:
#   REPRIEVE_GUEST_PORT=<port> bash build/build_pool.sh
#
# build/build.sh builds libreprieve.a and reprieved first. The variants:
#   pool_rm         no Reprieve at all: the supervisor can only capture its cases
#   pool_rm_door    relinked with libreprieve and one door check before the parse
#   pool_rm_ledger  and a ledger slot per worker thread
#   pool_rm_fixed   its parser bug fixed, nothing else changed
# REPRIEVE_GUEST_PORT, your own guest's ssh port, is required; REPRIEVE_WORK and
# REPRIEVE_GUEST_DIR are the same overrides as build/build.sh.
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
cp "$SRC"/examples/pool_rm.c "$SRC"/tools/rm_send.c .

# The link line a service uses: libreprieve.a and the introspection library
# (the library's rewind half queries the process it runs in).
$CC -o pool_rm pool_rm.c
$CC -I. -DPOOL_DOOR -o pool_rm_door pool_rm.c libreprieve.a -lintrospection
$CC -I. -DPOOL_DOOR -DPOOL_LEDGER -o pool_rm_ledger pool_rm.c libreprieve.a -lintrospection
$CC -DPOOL_FIXED -o pool_rm_fixed pool_rm.c
$CC -I. -o rm_send rm_send.c

BINS="pool_rm pool_rm_door pool_rm_ledger pool_rm_fixed rm_send"
# A running binary cannot be overwritten: stop what an earlier run left, then
# upload and rename over the old entries, as build.sh does.
ssh $SSHOPT -p "$PORT" "$GUEST" "slay -f pool_rm pool_rm_door pool_rm_ledger pool_rm_fixed rm_send 2>/dev/null; mkdir -p $GDIR/.pool-deploy"
scp $SSHOPT -P "$PORT" $BINS "$GUEST":"$GDIR"/.pool-deploy/ >/dev/null
ssh $SSHOPT -p "$PORT" "$GUEST" "cd $GDIR && sh -s" <<'EOF'
for binary in pool_rm pool_rm_door pool_rm_ledger pool_rm_fixed rm_send; do
    mv -f ".pool-deploy/$binary" "$binary" || exit 1
done
rmdir .pool-deploy || exit 1
EOF
echo "BUILT and copied to guest $GDIR: $BINS"
