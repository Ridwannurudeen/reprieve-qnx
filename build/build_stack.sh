#!/bin/bash
#
# Cross-build the demonstration stack and copy it to the QEMU guest. Run inside
# WSL as arsandbox:
#   bash build/build_stack.sh
#
# build/build.sh builds reprieved, radio_rm and the tag fixtures and copies them;
# this adds the tower, the tuner, the head unit and the guest-side demo script
# (build/stack_guest.sh). It honours the same REPRIEVE_WORK, REPRIEVE_GUEST_DIR
# and REPRIEVE_GUEST_PORT overrides.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
GUEST=root@127.0.0.1
PORT=${REPRIEVE_GUEST_PORT:-2222}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

bash "$SRC/build/build.sh"

source /home/arsandbox/qnx800/qnxsdp-env.sh >/dev/null
CC="qcc -Vgcc_ntox86_64 -Wall -O0 -g"

# build.sh has already copied victim/*.c and radio.h into $WORK.
cd "$WORK"
$CC -I. -o tower tower.c -lsocket
$CC -I. -o tuner tuner.c -lsocket
$CC -I. -o headunit headunit.c

# The rewind self-check: a one-request service that faults after writing to its
# own data, bss and heap, so the trial can read back what the restore undid.
$CC -I. -o rewind_probe "$SRC"/build/rewind_probe.c libreprieve.a -lintrospection

# The service-table key: one process, one child, the start times the kernel gave
# them, and the slots freed as they die (build/slot_probe.c).
$CC -I. -o slot_probe "$SRC"/build/slot_probe.c svcslot.o -lintrospection
$CC -I. -o door_handle_probe "$SRC"/build/door_handle_probe.c libreprieve.a -lintrospection

scp $SSHOPT -P "$PORT" tower tuner headunit rewind_probe slot_probe door_handle_probe "$SRC/build/stack_guest.sh" "$GUEST":"$GDIR"/ >/dev/null
echo "BUILT and copied to guest $GDIR: tower tuner headunit rewind_probe slot_probe door_handle_probe stack_guest.sh"
