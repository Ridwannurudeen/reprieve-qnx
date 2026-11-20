#!/bin/bash
#
# Cross-build Reprieve from the product tree for a QNX 8.0 x86_64 target and copy
# the binaries to the QEMU guest. Run inside WSL as arsandbox:
#   bash build/build.sh
#
# Sources come from this repository (src/, include/, victim/, tools/). libid3tag
# 0.15.1b is expected pre-cross-built in $ID3DIR (see docs/BUILD.md); it is the
# demonstration victim's parser and is never part of libreprieve or reprieved.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
ID3DIR=/home/arsandbox/work/id3/vuln
ID3FIXED=/home/arsandbox/work/id3/patched
GUEST=root@127.0.0.1
PORT=${REPRIEVE_GUEST_PORT:-2222}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

for lib in "$ID3DIR" "$ID3FIXED"; do
    if [ ! -f "$lib/.libs/libid3tag.a" ]; then
        echo "error: libid3tag not cross-built at $lib/.libs/libid3tag.a" >&2
        echo "See docs/BUILD.md for the one-time libid3tag cross-build." >&2
        exit 1
    fi
done

source /home/arsandbox/qnx800/qnxsdp-env.sh >/dev/null
CC="qcc -Vgcc_ntox86_64 -Wall -O0 -g"

rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK"
cp "$SRC"/src/*.c "$SRC"/src/*.h "$SRC"/include/*.h "$SRC"/victim/*.c "$SRC"/victim/*.h "$SRC"/tools/make_tags.py .

# SHA-256, shared by the library, the supervisor and the case manager.
$CC -I. -c sha256.c -o sha256.o

# libreprieve: the in-service ledger, the door and the opt-in rewind, a static
# library a service links (with -lintrospection, which the rewind's self-query uses).
$CC -I. -c reprieve.c -o reprieve.o
$CC -I. -c rewind.c -o rewind.o
ar rcs libreprieve.a reprieve.o rewind.o sha256.o

# reprieved: the supervisor daemon. Depends on reprieve.h for the shared layout
# only; it links the introspection library, not libreprieve.
$CC -I. -c reprieved.c -o reprieved.o
$CC -I. -c svcslot.c -o svcslot.o
$CC -o reprieved reprieved.o svcslot.o sha256.o -lintrospection

# reprieve-cases: the /dev/reprieve case-file resource manager reprieved starts.
$CC -I. -o reprieve-cases reprieve_cases.c sha256.o

# Demonstration victim stack: the resource manager links libreprieve and the
# vulnerable libid3tag; the client is plain POSIX.
$CC -I. -I"$ID3DIR" -o radio_rm radio_rm.c libreprieve.a "$ID3DIR"/.libs/libid3tag.a -lz -lintrospection
$CC -I. -o radio_rm_write radio_rm_write.c

# Two rebuilds of the same victim source, each with its own executable hash:
# radio_rm_fixed links the patched libid3tag (the CVE-2017-11550 fix);
# radio_rm_rebuilt is still vulnerable, only compiled differently (-O2).
$CC -I. -I"$ID3FIXED" -o radio_rm_fixed radio_rm.c libreprieve.a "$ID3FIXED"/.libs/libid3tag.a -lz -lintrospection
$CC -O2 -I. -I"$ID3DIR" -o radio_rm_rebuilt radio_rm.c libreprieve.a "$ID3DIR"/.libs/libid3tag.a -lz -lintrospection

# Test fixtures.
python3 make_tags.py . >/dev/null

ssh $SSHOPT -p "$PORT" "$GUEST" "mkdir -p $GDIR"
# A binary that is still running cannot be overwritten on QNX. A suite that just
# ended may still be releasing its processes, so stop what an earlier run left
# before copying over it; every suite starts by starting its own anyway.
ssh $SSHOPT -p "$PORT" "$GUEST" "slay -f reprieved reprieve-cases radio_rm radio_rm_write 2>/dev/null" || true
scp $SSHOPT -P "$PORT" reprieved reprieve-cases radio_rm radio_rm_fixed radio_rm_rebuilt radio_rm_write *.id3 \
    "$GUEST":"$GDIR"/ >/dev/null
scp $SSHOPT -P "$PORT" "$SRC/build/runtime_types.sh" "$GUEST":"$GDIR"/ >/dev/null
echo "BUILT and copied to guest $GDIR: reprieved reprieve-cases radio_rm radio_rm_fixed radio_rm_rebuilt radio_rm_write and the .id3 fixtures"
