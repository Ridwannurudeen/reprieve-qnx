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
GUEST=root@127.0.0.1
PORT=${REPRIEVE_GUEST_PORT:-2222}
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

if [ ! -f "$ID3DIR/.libs/libid3tag.a" ]; then
    echo "error: libid3tag not cross-built at $ID3DIR/.libs/libid3tag.a" >&2
    echo "See docs/BUILD.md for the one-time libid3tag cross-build." >&2
    exit 1
fi

source /home/arsandbox/qnx800/qnxsdp-env.sh >/dev/null
CC="qcc -Vgcc_ntox86_64 -Wall -O0 -g"

rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK"
cp "$SRC"/src/*.c "$SRC"/include/*.h "$SRC"/victim/*.c "$SRC"/victim/*.h "$SRC"/tools/make_tags.py .

# libreprieve: the in-service ledger, a static library a service links.
$CC -I. -c reprieve.c -o reprieve.o
ar rcs libreprieve.a reprieve.o

# reprieved: the supervisor daemon. Depends on reprieve.h for the shared layout
# only; it links the introspection library, not libreprieve.
$CC -I. -c reprieved.c -o reprieved.o
$CC -o reprieved reprieved.o -lintrospection

# Demonstration victim stack: the resource manager links libreprieve and the
# vulnerable libid3tag; the client is plain POSIX.
$CC -I. -I"$ID3DIR" -o radio_rm radio_rm.c libreprieve.a "$ID3DIR"/.libs/libid3tag.a -lz
$CC -I. -o radio_rm_write radio_rm_write.c

# Test fixtures.
python3 make_tags.py . >/dev/null

ssh $SSHOPT -p "$PORT" "$GUEST" "mkdir -p $GDIR"
scp $SSHOPT -P "$PORT" reprieved radio_rm radio_rm_write good.id3 poison.id3 big_poison.id3 "$GUEST":"$GDIR"/ >/dev/null
echo "BUILT and copied to guest $GDIR: reprieved radio_rm radio_rm_write good.id3 poison.id3 big_poison.id3"
