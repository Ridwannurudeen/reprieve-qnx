#!/bin/bash
#
# Cross-build libid3tag 0.15.1b twice for QNX 8.0 x86_64 from the pinned source
# that build/fetch_libid3tag.sh unpacked:
#
#   vuln/     the stock build, which has CVE-2017-11550
#   patched/  the same source with Debian's 11_unknown_encoding patch applied,
#             which adds the missing NULL check
#
#   bash build/fetch_libid3tag.sh
#   bash build/build_libid3tag.sh
#
# Each directory ends up holding .libs/libid3tag.a with id3tag.h beside it, which
# is what build/build.sh reads. The directory is `${REPRIEVE_ID3_DIR:-$HOME/work/id3}`.
# libid3tag is the demonstration victim's parser and is never part of libreprieve
# or reprieved.
set -euo pipefail

ROOT=${REPRIEVE_ID3_DIR:-$HOME/work/id3}
SRCTREE="$ROOT/libid3tag-0.15.1b"
PATCH="$ROOT/debian/patches/11_unknown_encoding.dpatch"

for need in "$SRCTREE/configure" "$PATCH"; do
    [ -f "$need" ] || { echo "missing $need: run bash build/fetch_libid3tag.sh first" >&2; exit 2; }
done
command -v patch >/dev/null || { echo 'patch is required' >&2; exit 2; }
command -v make >/dev/null || { echo 'make is required' >&2; exit 2; }

set +u
source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
set -u
case ${REPRIEVE_ARCH:-x86_64} in
    x86_64) ID3CC=ntox86_64-gcc ID3HOST=x86_64-pc-nto-qnx8.0.0 ;;
    aarch64le)
        # Its own directory, so the x86_64 build in the default one is never removed.
        [ -n "${REPRIEVE_ID3_DIR:-}" ] || { echo "an aarch64le build needs its own REPRIEVE_ID3_DIR" >&2; exit 2; }
        ID3CC=ntoaarch64-gcc ID3HOST=aarch64-unknown-nto-qnx8.0.0 ;;
    *) echo "REPRIEVE_ARCH must be x86_64 or aarch64le" >&2; exit 2 ;;
esac
command -v $ID3CC >/dev/null || { echo "$ID3CC not on PATH: is the QNX SDP environment sourced?" >&2; exit 2; }

build_copy() {
    local name=$1 dir="$ROOT/$1"
    rm -rf "$dir"
    cp -Rp "$SRCTREE" "$dir"
    if [ "$name" = patched ]; then
        (
            cd "$dir"
            # The patch changes compat.gperf and parse.c. compat.c is the file
            # gperf generated from compat.gperf and ships in the tarball, so the
            # same compat hunk goes into it; no gperf is needed to build.
            patch -p1 -s < "$PATCH"
            awk '/^diff /{n++} n==1' "$PATCH" | sed 's/compat\.gperf/compat.c/g' | patch -p1 -F3 -s
        )
    fi
    (
        cd "$dir"
        # The generated sources ship in the tarball. Make them newer than their
        # gperf inputs so make never tries to regenerate them (no gperf needed).
        touch frametype.c compat.c genre.dat
        {
            ./configure --host=$ID3HOST CC=$ID3CC --enable-static --disable-shared &&
            make
        } >build.log 2>&1 || { tail -n 20 build.log >&2; echo "libid3tag build failed in $dir" >&2; exit 1; }
    )
    [ -s "$dir/frametype.c" ] && [ -s "$dir/compat.c" ] || { echo "generated source is empty in $dir" >&2; exit 1; }
    [ -f "$dir/.libs/libid3tag.a" ] && [ -f "$dir/id3tag.h" ] || { echo "libid3tag build failed in $dir" >&2; exit 1; }
    echo "built $dir/.libs/libid3tag.a (headers in $dir)"
}

build_copy vuln
build_copy patched
echo "next: bash build/build.sh"
