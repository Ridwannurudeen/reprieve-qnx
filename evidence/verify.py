#!/usr/bin/env python3
"""Verify a Reprieve evidence pack with no QNX SDK: Python 3 and the
cryptography package only.

Usage: verify.py <pack directory> --roster <roster file>

The roster is the trust anchor: the Herd roster that pins each unit's Ed25519
public key ("<name> <key hex> [active|revoked]" per line). Get it through a
channel you trust, not from the pack. Exit 0 when every check passes, 1 when
any fails, 2 on bad usage.
"""

import argparse
import hashlib
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FILES = (
    "demo.txt",
    "case.meta",
    "request.bin",
    "export.case",
    "reprieved.log",
    "herd.up",
    "herd.down",
    "received.meta",
    "minimised.bin",
)
FILE_MAX = 1 << 20
CASE_MAX = 270336  # REPRIEVE_CASE_FILE_MAX
REQUEST_MAX = 65536  # REPRIEVE_REQUEST_MAX
NAME = rb"([a-z0-9-]{1,32})"
HEX64 = rb"([0-9a-f]{64})"


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def read(path, maximum=FILE_MAX):
    require(
        path.is_file() and not path.is_symlink(), f"{path.name}: missing, or not a regular file"
    )
    require(path.stat().st_size <= maximum, f"{path.name}: larger than {maximum} bytes")
    data = path.read_bytes()
    require(len(data) <= maximum, f"{path.name}: larger than {maximum} bytes")
    return data


def roster_keys(data):
    """name -> [(public key bytes, active)], read as reprieve-herd reads it
    (roster_line in src/herd.c): a line ends at its first CR, '#' starts a
    comment, and a line is an entry only when it has a name, a key of 64
    lowercase hex digits and at most one more word, active or revoked, which
    defaults to active. Any other line counts for nothing."""
    keys = {}
    for raw in data.split(b"\n"):
        line = raw.split(b"\r", 1)[0].split(b"#", 1)[0]
        words = [w for w in re.split(rb"[ \t]+", line) if w]
        if (
            len(words) not in (2, 3)
            or re.fullmatch(NAME, words[0]) is None
            or re.fullmatch(HEX64, words[1]) is None
        ):
            continue
        status = words[2] if len(words) == 3 else b"active"
        if status not in (b"active", b"revoked"):
            continue
        keys.setdefault(words[0].decode(), []).append(
            (bytes.fromhex(words[1].decode()), status == b"active")
        )
    return keys


def authenticate(keys, name, signature, message, what):
    """The signature must verify under one of name's pinned keys, and that key
    must be active."""
    for key, active in keys.get(name, []):
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        except InvalidSignature:
            continue
        require(active, f"{what}: signed by {name}'s revoked key")
        return
    raise Refused(f"{what}: no key pinned for {name} verifies it")


def records(lines, what):
    result = {}
    for line in lines:
        m = re.fullmatch(rb"([a-z0-9-]+): ([ -~]+)", line)
        require(m is not None, f"{what}: a line that is not key: value")
        key = m.group(1).decode()
        require(key not in result, f"{what}: key {key} twice")
        result[key] = m.group(2).decode()
    return result


def ascii_lines(data, what):
    require(data.endswith(b"\n"), f"{what}: no final line end")
    require(all(c == 10 or 32 <= c <= 126 for c in data), f"{what}: not printable ASCII")
    return data[:-1].split(b"\n")


def parse_meta(data, what):
    lines = ascii_lines(data, what)
    require(lines[0] == b"reprieve-meta: 1", f"{what}: not a case record")
    return records(lines[1:], what)


def parse_case(data):
    """The strict reading reprieve-cases applies on import."""
    require(len(data) <= CASE_MAX, "export.case: larger than a case file can be")
    lines = ascii_lines(data, "export.case")
    require(all(len(line) <= 320 for line in lines), "export.case: a line over 320 bytes")
    require(lines[0] == b"REPRIEVE-CASE 1" and lines[-1] == b"end", "export.case: not a case file")
    body = lines[1:-1]
    require(body.count(b"request:") == 1, "export.case: no request block, or two")
    at = body.index(b"request:")
    meta = records(body[:at], "export.case")
    block = body[at + 1 :]
    for i, line in enumerate(block):
        require(
            re.fullmatch(rb"(?: [0-9a-f]{2}){1,16}", line) is not None
            and (i == len(block) - 1 or len(line) == 48),
            "export.case: the request block is not canonical hex",
        )
    request = bytes.fromhex(b"".join(block).decode())
    require(1 <= len(request) <= REQUEST_MAX, "export.case: request size out of range")
    require(
        meta.get("request-bytes") == str(len(request)),
        "export.case: request-bytes disagrees with the block",
    )
    require(
        meta.get("request-sha256") == hashlib.sha256(request).hexdigest(),
        "export.case: request-sha256 disagrees with the block",
    )
    require(
        re.fullmatch(r"[0-9a-f]{64}", meta.get("binary-sha256", "")) is not None,
        "export.case: no binary digest",
    )
    require(
        re.fullmatch(r"[0-9]{1,9}", meta.get("case", "")) is not None, "export.case: no case number"
    )
    return meta, request


def parse_manifest(data):
    lines = ascii_lines(data, "MANIFEST")
    require(lines[0] == b"REPRIEVE-EVIDENCE 1", "MANIFEST: not a manifest")
    m = re.fullmatch(rb"signer: " + NAME, lines[1]) if len(lines) > 1 else None
    require(m is not None, "MANIFEST: no signer line")
    digests = {}
    for line in lines[2:]:
        e = re.fullmatch(HEX64 + rb"  ([A-Za-z0-9._-]{1,64})", line)
        require(e is not None, "MANIFEST: a line that is not '<sha256>  <file>'")
        name = e.group(2).decode()
        require(name not in digests, f"MANIFEST: {name} twice")
        digests[name] = e.group(1).decode()
    return m.group(1).decode(), digests


def transcript(to, sender, nonce, receiver_eph, sender_eph):
    """The bytes each side signs in the Herd handshake (src/herd.c, hello_message)."""
    return (
        b"REPRIEVE-HERD 2\nto: "
        + to
        + b"\nfrom: "
        + sender
        + b"\nnonce: "
        + nonce
        + b"\nreceiver-eph: "
        + receiver_eph
        + b"\nsender-eph: "
        + sender_eph
        + b"\n"
    )


def check_herd(up, down, keys):
    """The captured transfer, both directions. Returns (sender, receiver, body length)."""
    hello, auth, body = (up.split(b"\n", 2) + [b"", b""])[:3]
    downlines = down.split(b"\n")
    require(
        len(downlines) == 5 and downlines[3:] == [b"RECEIVED", b""],
        "herd.down: not greeting, hello, auth, RECEIVED",
    )
    greeting = re.fullmatch(rb"REPRIEVE-HERD 2 " + NAME + rb" ([0-9a-f]{32})", downlines[0])
    rhello = re.fullmatch(rb"HERD-HELLO " + NAME + rb" " + HEX64, downlines[1])
    rauth = re.fullmatch(rb"HERD-AUTH ([0-9a-f]{128})", downlines[2])
    shello = re.fullmatch(rb"HERD-HELLO " + NAME + rb" " + HEX64, hello)
    sauth = re.fullmatch(rb"HERD-AUTH ([0-9a-f]{128})", auth)
    require(
        all((greeting, rhello, rauth, shello, sauth)), "herd: the handshake lines are malformed"
    )
    receiver, nonce = greeting.groups()
    sender, seph = shello.groups()
    require(rhello.group(1) == receiver, "herd: the receiver's hello names another unit")
    require(sender != receiver, "herd: a transfer to itself")
    reph = rhello.group(2)
    # The receiver signs toward the sender, and the sender toward the receiver.
    authenticate(
        keys,
        receiver.decode(),
        bytes.fromhex(rauth.group(1).decode()),
        transcript(sender, receiver, nonce, reph, seph),
        "herd receiver signature",
    )
    authenticate(
        keys,
        sender.decode(),
        bytes.fromhex(sauth.group(1).decode()),
        transcript(receiver, sender, nonce, reph, seph),
        "herd sender signature",
    )
    require(len(body) >= 4, "herd.up: no body length")
    size = int.from_bytes(body[:4], "big")
    require(
        1 <= size <= CASE_MAX and len(body) == 4 + size + 16,
        "herd.up: the body is not its declared length plus the tag",
    )
    return sender.decode(), receiver.decode(), size


def verify(pack, roster, say=print):
    keys = roster_keys(read(roster, 65536))
    manifest = read(pack / "MANIFEST", 8192)
    sig = read(pack / "MANIFEST.sig", 256)
    require(
        re.fullmatch(rb"[0-9a-f]{128}\n", sig) is not None,
        "MANIFEST.sig: not 128 hex digits and a line end",
    )
    signer, digests = parse_manifest(manifest)
    authenticate(keys, signer, bytes.fromhex(sig[:128].decode()), manifest, "MANIFEST")
    say(f"PASS  MANIFEST is signed by {signer}'s active pinned key")
    require(
        sorted(digests) == sorted(FILES), f"MANIFEST: lists {sorted(digests)}, not {sorted(FILES)}"
    )
    data = {}
    for name in FILES:
        data[name] = read(pack / name)
        require(
            hashlib.sha256(data[name]).hexdigest() == digests[name],
            f"{name}: its SHA-256 is not the one signed",
        )
    say(f"PASS  all {len(FILES)} files have the SHA-256 the manifest signs")

    meta, request = parse_case(data["export.case"])
    require(
        parse_meta(data["case.meta"], "case.meta") == meta,
        "case.meta: differs from the record in export.case",
    )
    require(
        data["request.bin"] == request, "request.bin: differs from the request block in export.case"
    )
    require(
        meta.get("origin") == "local" and meta.get("status") == "LOCAL, UNPROVEN",
        "export.case: not a local case",
    )
    say(
        f"PASS  case {meta['case']}: export, record and request agree; {len(request)} bytes, "
        f"request-sha256 {meta['request-sha256'][:16]}..."
    )

    c, route = meta["case"], meta.get("route", "")
    lines = data["reprieved.log"].decode("ascii", "replace").split("\n")
    starts = [i for i, line in enumerate(lines) if line.startswith(f"case {c}: pid ")]
    require(len(starts) == 1, f"reprieved.log: not one fault line for case {c}")
    # the case's own lines: indented, up to the next unindented line
    log = []
    for line in lines[starts[0] + 1 :]:
        if not line.startswith("  "):
            break
        log.append(line)
    tids = [m.group(1) for m in (re.fullmatch(r"  faulting thread (\d+)", x) for x in log) if m]
    require(len(tids) == 1, f"reprieved.log: case {c} names no faulting thread")
    require(
        any(
            re.fullmatch(rf"  thread {tids[0]}: .* signo {re.escape(meta.get('signal', ''))}", x)
            for x in log
        ),
        f"reprieved.log: case {c}'s faulting thread does not have signal {meta.get('signal')}",
    )
    require(
        any(
            re.fullmatch(
                rf"  fault rip 0x[0-9a-f]+ = (?:\S*/)?{re.escape(meta.get('fault-object', ''))} "
                rf"\+{re.escape(meta.get('fault-offset', ''))} .*",
                x,
            )
            for x in log
        ),
        f"reprieved.log: case {c}'s fault site is not {meta.get('fault-object')} "
        f"+{meta.get('fault-offset')}",
    )
    require(
        any(
            re.fullmatch(
                rf"  RECOVERED via {re.escape(route)}: {len(request)} bytes -> \S+/case-{c}\.bin",
                line,
            )
            for line in log
        ),
        f"reprieved.log: no recovery of case {c} via {route} with {len(request)} bytes",
    )
    require(
        any(
            line.startswith(f"  record case-{c}.meta: LOCAL, UNPROVEN, armed {meta.get('armed')}: ")
            for line in log
        ),
        f"reprieved.log: no record line for case {c} armed {meta.get('armed')}",
    )
    say(
        f"PASS  the supervisor's log records case {c}: signal {meta.get('signal')} at "
        f"{meta.get('fault-object')} +{meta.get('fault-offset')}, recovered via {route}, "
        f"armed {meta.get('armed')}"
    )

    received = parse_meta(data["received.meta"], "received.meta")
    require(
        received.get("origin") == "import"
        and received.get("status") == "IMPORTED, PROVEN"
        and received.get("armed") == "yes",
        "received.meta: not stored IMPORTED, PROVEN and armed",
    )
    require(
        received.get("verdict") == "FATAL ALONE" and received.get("crashes") == "3/3",
        "received.meta: no FATAL ALONE re-proof with 3/3 clean-start crashes",
    )
    for k in ("request-sha256", "binary-sha256", "request-bytes"):
        require(
            received.get(k) == meta.get(k), f"received.meta: {k} differs from the exported case"
        )
    # item 3 arms the door on the minimised bytes, not on the full request, so
    # the signed record must bind the minimised artifact's length and digest,
    # and the signed pack carries those bytes. The minimiser only removes bytes,
    # so the form is the request or the request with bytes removed (its bounded
    # search may remove none); when shorter, it has another SHA-256.
    min_bytes = received.get("minimised-bytes")
    min_sha = received.get("minimised-sha256")
    require(
        re.fullmatch(r"[0-9]{1,9}", min_bytes or "") is not None,
        "received.meta: no minimised-bytes (the armed record must bind the minimised length)",
    )
    require(
        re.fullmatch(r"[0-9a-f]{64}", min_sha or "") is not None,
        "received.meta: no minimised-sha256 (the armed record must bind the minimised digest)",
    )
    require(
        1 <= int(min_bytes) <= REQUEST_MAX,
        "received.meta: minimised-bytes out of range",
    )
    require(
        int(min_bytes) <= int(received["request-bytes"]),
        "received.meta: the minimised form is longer than the request",
    )
    minimised = data["minimised.bin"]
    require(
        len(minimised) == int(min_bytes),
        f"minimised.bin: {len(minimised)} bytes, but received.meta binds {min_bytes}",
    )
    require(
        hashlib.sha256(minimised).hexdigest() == min_sha,
        "minimised.bin: its SHA-256 is not the one received.meta binds",
    )
    rest = iter(request)
    require(
        all(b in rest for b in minimised),
        "minimised.bin: not the request with bytes removed",
    )
    removed = len(request) - len(minimised)
    form = (
        "unreduced (the whole request)"
        if removed == 0
        else f"the request with {removed} bytes removed"
    )
    say(
        "PASS  the receiving unit's record: re-proved FATAL ALONE (3/3) and armed; "
        f"bound to the {min_bytes}-byte minimised form in minimised.bin "
        f"(sha256 {min_sha[:16]}...), {form}"
    )

    sender, receiver, size = check_herd(data["herd.up"], data["herd.down"], keys)
    require(sender == signer, f"herd: sent by {sender}, but the pack is signed by {signer}")
    require(
        size == len(data["export.case"]),
        f"herd: the body is {size} bytes, export.case {len(data['export.case'])}",
    )
    say(
        f"PASS  herd handshake {sender} -> {receiver}: both signatures verify under active pinned keys; "
        f"the encrypted body is export.case's length"
    )


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("pack", type=Path)
    parser.add_argument(
        "--roster", required=True, type=Path, help="the pinned roster, from a channel you trust"
    )
    args = parser.parse_args()
    try:
        verify(args.pack, args.roster)
    except (OSError, Refused) as error:
        print(f"FAIL  {error}")
        return 1
    print(
        "VERIFIED. Not proven by this pack: that the encrypted body is export.case (the session key never"
    )
    print(
        "leaves the two units), or that the receiving unit's record came from that body. The record"
    )
    print(
        "claims a FATAL ALONE re-proof and arming; checking that claim means re-running the re-proof,"
    )
    print("which needs the QNX target.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
