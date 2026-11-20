"""Write forged and malformed case files for the import trials, from one case file
exported by /dev/reprieve/cases/<n>.

Usage: make_case_files.py <exported.case> <good.id3> <outdir>

Each output's name says what /dev/reprieve/import must do with it:
  reject-<ERRNO>-<what>.case   the write that delivers it fails with that errno and
                               nothing is stored
  reject-ATCLOSE-<what>.case   it never delivers a final end line, so its writes
                               succeed; at close nothing is stored and it is logged
  accept-unarmed-<what>.case   it is stored, IMPORTED, UNPROVEN, and not armed,
                               whatever it claims
"""

import hashlib
import sys


def parse(text: str) -> tuple[list[str], bytes]:
    """The key lines (between the format line and the request block) and the request."""
    lines = text.split("\n")
    assert lines[0] == "REPRIEVE-CASE 1" and lines[-2] == "end" and lines[-1] == ""
    start = lines.index("request:")
    request = bytes(int(h, 16) for line in lines[start + 1 : -2] for h in line.split())
    return lines[1:start], request


def render(keys: list[str], request: bytes, first: str = "REPRIEVE-CASE 1") -> str:
    block = [
        " " + " ".join(f"{b:02x}" for b in request[i : i + 16]) for i in range(0, len(request), 16)
    ]
    return "\n".join([first, *keys, "request:", *block, "end"]) + "\n"


def with_request(keys: list[str], request: bytes) -> list[str]:
    """The key lines with request-bytes and request-sha256 recomputed for request."""
    out = []
    for line in keys:
        if line.startswith("request-bytes: "):
            line = f"request-bytes: {len(request)}"
        elif line.startswith("request-sha256: "):
            line = f"request-sha256: {hashlib.sha256(request).hexdigest()}"
        out.append(line)
    return out


def replace_key(keys: list[str], key: str, value: str) -> list[str]:
    return [f"{key}: {value}" if line.startswith(key + ": ") else line for line in keys]


exported, good_path, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
with open(exported) as f:
    keys, request = parse(f.read())
with open(good_path, "rb") as f:
    good = f.read()
valid = render(keys, request)
flipped = bytes([request[0] ^ 0x01]) + request[1:]

files = {
    # digest and bytes disagree: one request byte changed, digest left as exported
    "reject-EBADMSG-request-byte-changed": render(keys, flipped),
    # a binary this machine has never run
    "reject-ENOENT-unknown-binary": render(replace_key(keys, "binary-sha256", "ab" * 32), request),
    "reject-ATCLOSE-no-end-line": valid[: -len("end\n")],
    "reject-EINVAL-wrong-format-line": render(keys, request, first="REPRIEVE-CASE 2"),
    "reject-EINVAL-bytes-mismatch": render(
        replace_key(keys, "request-bytes", str(len(request) + 1)), request
    ),
    "reject-EINVAL-uppercase-digest": render(
        replace_key(keys, "request-sha256", hashlib.sha256(request).hexdigest().upper()), request
    ),
    "reject-EINVAL-duplicate-key": render([*keys, keys[0]], request),
    "reject-EINVAL-line-too-long": render([*keys, "note: " + "x" * 400], request),
    "reject-EINVAL-17-byte-block-line": valid.replace("request:\n ", "request:\n 00 ", 1),
    "reject-EINVAL-non-ascii-byte": render([*keys, "note: café"], request),
    "reject-ATCLOSE-text-after-end": valid + "case: 9\n",
    "reject-EINVAL-missing-binary-hash": render(
        [k for k in keys if not k.startswith("binary-sha256: ")], request
    ),
    "reject-EINVAL-two-request-blocks": valid.replace("end\n", "request:\n 00\nend\n"),
    "reject-EFBIG-over-256KiB": render(
        [*keys, *(f"note-{i}: " + "x" * 300 for i in range(900))], request
    ),
    # a well-formed forgery: the good tag dressed as an armed case, digests recomputed.
    # It must be stored unarmed, and the good tag must still be admitted.
    "accept-unarmed-forged-good-tag": render(
        replace_key(with_request(keys, good), "status", "LOCAL, PROVED FATAL ALONE"), good
    ),
}
for name, text in files.items():
    with open(f"{outdir}/{name}.case", "wb") as f:
        f.write(text.encode("utf-8"))
print(f"{len(files)} case files from {exported}")
