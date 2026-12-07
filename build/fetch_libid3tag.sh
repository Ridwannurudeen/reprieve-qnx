#!/bin/bash
#
# Fetch libid3tag 0.15.1b (the demonstration victim's ID3 parser) by a pinned
# URL and a pinned SHA-256, refuse on a mismatch, and unpack it under the id3
# directory the build reads.
#
#   bash build/fetch_libid3tag.sh
#
# libid3tag is the demonstration victim's parser and is never part of libreprieve
# or reprieved. The source is not vendored in this repository, so this script pins
# exactly the tarballs the build was made against: the upstream source, and
# Debian's packaging tarball, which carries the CVE-2017-11550 fix
# (debian/patches/11_unknown_encoding). Both are checked the same way. Then
# `bash build/build_libid3tag.sh` cross-builds the vulnerable and patched copies
# in `${REPRIEVE_ID3_DIR:-$HOME/work/id3}` (see docs/BUILD.md).
set -euo pipefail

ROOT=${REPRIEVE_ID3_DIR:-$HOME/work/id3}
SHA256="63da4f6e7997278f8a3fef4c6a372d342f705051d1eeb6a46a86b03610e26151"
TARBALL="libid3tag_0.15.1b.orig.tar.gz"
DEBIAN_TARBALL="libid3tag_0.15.1b-14.debian.tar.xz"
DEBIAN_SHA256="f174cafe02bef25a9ad8cb7f9ce80119147297a7036f50878e85ac0d7ae09c62"

command -v sha256sum >/dev/null || { echo 'sha256sum is required' >&2; exit 2; }
command -v curl >/dev/null || { echo 'curl is required' >&2; exit 2; }

BASE="https://deb.debian.org/debian/pool/main/libi/libid3tag"

mkdir -p "$ROOT"
cd "$ROOT"

# fetch_pinned FILE SHA256: download FILE from the pool unless a copy with the
# pinned hash is already here; refuse and remove anything that does not match.
fetch_pinned() {
    local file=$1 sha=$2 got
    if [ -f "$file" ] && [ "$(sha256sum "$file" | cut -d' ' -f1)" = "$sha" ]; then
        echo "using the pinned $file already present (SHA-256 verified)"
        return 0
    fi
    echo "downloading $file" >&2
    curl -fL --retry 3 -o "$file.part" "$BASE/$file"
    got=$(sha256sum "$file.part" | cut -d' ' -f1)
    if [ "$got" != "$sha" ]; then
        rm -f "$file.part"
        echo "refusing $file: SHA-256 mismatch" >&2
        echo "  expected $sha" >&2
        echo "  got      $got" >&2
        exit 1
    fi
    mv "$file.part" "$file"
    echo "SHA-256 verified: $sha"
}

fetch_pinned "$TARBALL" "$SHA256"
fetch_pinned "$DEBIAN_TARBALL" "$DEBIAN_SHA256"

# Unpack both into fresh trees (idempotent for a re-run), only after the
# hashes above have been verified.
rm -rf libid3tag-0.15.1b debian
tar xzf "$TARBALL"
mkdir debian
tar xJf "$DEBIAN_TARBALL" -C debian --strip-components=1
[ -f debian/patches/11_unknown_encoding.dpatch ] || {
    echo "the Debian tarball has no 11_unknown_encoding patch" >&2
    exit 1
}
echo "libid3tag source unpacked at $ROOT/libid3tag-0.15.1b"
echo "Debian patches unpacked at $ROOT/debian/patches"
echo "next: bash build/build_libid3tag.sh"
