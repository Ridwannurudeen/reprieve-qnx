#!/bin/bash
# Build the real stack and the enforcement-only test tools for the policy images.
set -e
SRC=$(cd "$(dirname "$0")/.." && pwd)
export REPRIEVE_WORK=${REPRIEVE_WORK:-$HOME/work/reprieve-secpol-build}
export REPRIEVE_GUEST_PORT=${REPRIEVE_GUEST_PORT:-2223}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/secpol}
case "$REPRIEVE_GUEST_PORT" in 2223|2227|"${REPRIEVE_SECPOL_PORT:-2223}") ;; *) echo 'secpol tests require port 2223, 2227 or REPRIEVE_SECPOL_PORT' >&2; exit 2 ;; esac
SSHOPT='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR'
bash "$SRC/build/build_stack.sh"
source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
CC="qcc -Vgcc_nto${REPRIEVE_ARCH:-x86_64} -Wall -O0 -g"
cd "$REPRIEVE_WORK"
$CC -I. -c herd.c -o herd.o
$CC -I. -o reprieve-herd reprieve_herd.c herd.o -lsocket -lcrypto
$CC -o secpol_probe "$SRC/build/secpol_probe.c" -lintrospection
scp $SSHOPT -P "$REPRIEVE_GUEST_PORT" reprieve-herd secpol_probe \
    "$SRC/build/secpol_denials.sh" "$SRC/build/secpol_herd.sh" \
    "$SRC/build/secpol_credentials.sh" \
    "$SRC/build/trials.sh" "$SRC/build/door_trials.sh" \
    "$SRC/build/rewind_trials.sh" "$SRC/build/hardening_trials.sh" \
    root@127.0.0.1:"$REPRIEVE_GUEST_DIR"/ >/dev/null
echo "BUILT and copied enforcement tools and suites to $REPRIEVE_GUEST_PORT:$REPRIEVE_GUEST_DIR"
