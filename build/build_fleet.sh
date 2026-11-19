#!/bin/bash
#
# Cross-build the stack once and copy the same bytes to both fleet guests. Run
# inside WSL as arsandbox:
#   bash build/build_fleet.sh
#
# One build matters: a vehicle imports a case only for an executable it has seen
# run, by SHA-256, so both vehicles must run byte-identical binaries. The demo
# checks that the hashes match on both. Guests: vehicle-a on 127.0.0.1:2224 and
# vehicle-b on :2225 (build/fleet_vm.sh); guest directory REPRIEVE_GUEST_DIR,
# default /tmp/fleet; host work directory REPRIEVE_WORK, default
# ~/work/reprieve-fleet-build.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
export REPRIEVE_WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-fleet-build}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/fleet}
export REPRIEVE_GUEST_PORT=2224
GDIR=$REPRIEVE_GUEST_DIR
GUEST=root@127.0.0.1
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

# Builds everything build_stack.sh builds and copies it to vehicle-a.
bash "$SRC/build/build_stack.sh"

source /home/arsandbox/qnx800/qnxsdp-env.sh >/dev/null
CC="qcc -Vgcc_ntox86_64 -Wall -O0 -g"
cd "$REPRIEVE_WORK"

# reprieve-herd: case sharing over the fleet segment; herd_forge and herd_proxy:
# the wire attacks and the on-path attacker for the trials. All three link the
# target's OpenSSL for X25519, Ed25519 and ChaCha20-Poly1305.
cp "$SRC"/tools/herd_forge.c "$SRC"/tools/herd_proxy.c .
$CC -I. -c herd.c -o herd.o
$CC -I. -o reprieve-herd reprieve_herd.c herd.o -lsocket -lcrypto
$CC -I. -o herd_forge herd_forge.c herd.o -lsocket -lcrypto
$CC -I. -o herd_proxy herd_proxy.c herd.o -lsocket -lcrypto

FILES="reprieved reprieve-cases reprieve-herd herd_forge herd_proxy radio_rm radio_rm_write tower tuner headunit poison.id3 good.id3"
scp $SSHOPT -P 2224 reprieve-herd herd_forge herd_proxy "$SRC/build/fleet_guest.sh" "$GUEST":"$GDIR"/ >/dev/null
ssh $SSHOPT -p 2225 "$GUEST" "mkdir -p $GDIR"
scp $SSHOPT -P 2225 $FILES "$SRC/build/fleet_guest.sh" "$GUEST":"$GDIR"/ >/dev/null
echo "BUILT once; copied to vehicle-a (2224) and vehicle-b (2225) $GDIR: $FILES fleet_guest.sh"
