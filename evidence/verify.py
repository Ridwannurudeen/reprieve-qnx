#!/usr/bin/env python3
"""Verify a Reprieve evidence pack with no QNX SDK: Python 3 and the
cryptography package only.

Usage: verify.py <pack directory> --roster <roster file>
       verify.py --fleet <directory> --roster <roster file> --operators <file>
                 [--units <k>] [--n <n>]

The roster is the trust anchor: the Herd roster that pins each unit's Ed25519
public key ("<name> <key hex> [active|revoked]" per line). Get it through a
channel you trust, not from the pack. Exit 0 when every check passes, 1 when
any fails, 2 on bad usage.

--fleet checks a directory that holds one pack per unit the roster pins, in a
subdirectory named for the unit (build/run_fleet_capture.sh). --operators pins
the operator who signed the antidote, in the same format; get it through a
channel you trust too. --units and --n, when given, are the number of units and
the campaign size the fleet must have.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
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
        path.is_file() and not path.is_symlink(),
        f"{path.name}: missing, or not a regular file",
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
    defaults to active. Other entry shapes are ignored. A NUL byte or an
    overlong physical line (except a comment marked in the first 255 bytes)
    causes the whole file to be refused."""
    keys = {}
    for raw in data.split(b"\n"):
        require(b"\x00" not in raw, "roster or operators file contains a NUL byte")
        require(
            len(raw) <= 255 or b"#" in raw[:255],
            "roster or operators entry line exceeds 255 bytes",
        )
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
    """The signature must verify under one of name's pinned keys, and no
    verifying entry may be revoked: a revoked line refuses the signer wherever
    it is, even after an active line for the same key (as the antidote reader
    does)."""
    verified = []
    for key, active in keys.get(name, []):
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        except InvalidSignature:
            continue
        verified.append(active)
    require(all(verified), f"{what}: signed by {name}'s revoked key")
    if not verified:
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
    require(
        all(c == 10 or 32 <= c <= 126 for c in data), f"{what}: not printable ASCII"
    )
    return data[:-1].split(b"\n")


def parse_meta(data, what):
    lines = ascii_lines(data, what)
    require(lines[0] == b"reprieve-meta: 1", f"{what}: not a case record")
    return records(lines[1:], what)


def parse_case(data, what="export.case"):
    """The strict reading reprieve-cases applies on import."""
    require(len(data) <= CASE_MAX, f"{what}: larger than a case file can be")
    lines = ascii_lines(data, what)
    require(all(len(line) <= 320 for line in lines), f"{what}: a line over 320 bytes")
    require(
        lines[0] == b"REPRIEVE-CASE 1" and lines[-1] == b"end",
        f"{what}: not a case file",
    )
    body = lines[1:-1]
    require(body.count(b"request:") == 1, f"{what}: no request block, or two")
    at = body.index(b"request:")
    meta = records(body[:at], what)
    block = body[at + 1 :]
    for i, line in enumerate(block):
        require(
            re.fullmatch(rb"(?: [0-9a-f]{2}){1,16}", line) is not None
            and (i == len(block) - 1 or len(line) == 48),
            f"{what}: the request block is not canonical hex",
        )
    request = bytes.fromhex(b"".join(block).decode())
    require(1 <= len(request) <= REQUEST_MAX, f"{what}: request size out of range")
    require(
        meta.get("request-bytes") == str(len(request)),
        f"{what}: request-bytes disagrees with the block",
    )
    require(
        meta.get("request-sha256") == hashlib.sha256(request).hexdigest(),
        f"{what}: request-sha256 disagrees with the block",
    )
    require(
        re.fullmatch(r"[0-9a-f]{64}", meta.get("binary-sha256", "")) is not None,
        f"{what}: no binary digest",
    )
    require(
        re.fullmatch(r"(?:0|[1-9][0-9]{0,8})", meta.get("case", "")) is not None,
        f"{what}: no case number",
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
    greeting = re.fullmatch(
        rb"REPRIEVE-HERD 2 " + NAME + rb" ([0-9a-f]{32})", downlines[0]
    )
    rhello = re.fullmatch(rb"HERD-HELLO " + NAME + rb" " + HEX64, downlines[1])
    rauth = re.fullmatch(rb"HERD-AUTH ([0-9a-f]{128})", downlines[2])
    shello = re.fullmatch(rb"HERD-HELLO " + NAME + rb" " + HEX64, hello)
    sauth = re.fullmatch(rb"HERD-AUTH ([0-9a-f]{128})", auth)
    require(
        all((greeting, rhello, rauth, shello, sauth)),
        "herd: the handshake lines are malformed",
    )
    receiver, nonce = greeting.groups()
    sender, seph = shello.groups()
    require(
        rhello.group(1) == receiver, "herd: the receiver's hello names another unit"
    )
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


def signed_manifest(pack, keys, where=""):
    """The pack's MANIFEST, signed by its signer's active pinned key. Returns
    (signer, digests). where prefixes every reason (a fleet names the unit's
    directory)."""
    manifest = read(pack / "MANIFEST", 8192)
    sig = read(pack / "MANIFEST.sig", 256)
    require(
        re.fullmatch(rb"[0-9a-f]{128}\n", sig) is not None,
        f"{where}MANIFEST.sig: not 128 hex digits and a line end",
    )
    try:
        signer, digests = parse_manifest(manifest)
    except Refused as error:
        raise Refused(f"{where}{error}") from None
    authenticate(
        keys, signer, bytes.fromhex(sig[:128].decode()), manifest, f"{where}MANIFEST"
    )
    return signer, digests


def signed_file(pack, name, digests, where=""):
    data = read(pack / name)
    require(
        hashlib.sha256(data).hexdigest() == digests.get(name),
        f"{where}{name}: its SHA-256 is not the one signed",
    )
    return data


def check_signed(pack, keys, files, where=""):
    """The pack's MANIFEST is signed by its signer's active pinned key and
    lists exactly files, each with the SHA-256 it signs. Returns (signer, data)."""
    signer, digests = signed_manifest(pack, keys, where)
    require(
        sorted(digests) == sorted(files),
        f"{where}MANIFEST: lists {sorted(digests)}, not {sorted(files)}",
    )
    return signer, {name: signed_file(pack, name, digests, where) for name in files}


def check_local(data, say):
    """The origin unit's case: export.case, case.meta, request.bin and its
    supervisor's own log lines agree. Returns (record, request)."""
    meta, request = parse_case(data["export.case"])
    require(
        parse_meta(data["case.meta"], "case.meta") == meta,
        "case.meta: differs from the record in export.case",
    )
    require(
        data["request.bin"] == request,
        "request.bin: differs from the request block in export.case",
    )
    require(
        meta.get("origin") == "local" and meta.get("status") == "LOCAL, UNPROVEN",
        "export.case: not a local case",
    )
    require(
        meta.get("armed") == "yes",
        "export.case: the local case is not armed (armed: yes)",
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
    tids = [
        m.group(1)
        for m in (re.fullmatch(r"  faulting thread (\d+)", x) for x in log)
        if m
    ]
    require(len(tids) == 1, f"reprieved.log: case {c} names no faulting thread")
    require(
        any(
            re.fullmatch(
                rf"  thread {tids[0]}: .* signo {re.escape(meta.get('signal', ''))}", x
            )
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
            line.startswith(
                f"  record case-{c}.meta: LOCAL, UNPROVEN, armed {meta.get('armed')}: "
            )
            for line in log
        ),
        f"reprieved.log: no record line for case {c} armed {meta.get('armed')}",
    )
    say(
        f"PASS  the supervisor's log records case {c}: signal {meta.get('signal')} at "
        f"{meta.get('fault-object')} +{meta.get('fault-offset')}, recovered via {route}, "
        f"armed {meta.get('armed')}"
    )

    return meta, request


def check_undriven(record, what, strict):
    """No clean start went undriven. The supervisor writes the count into every
    imported record; a legacy pack (captured before it did) may lack the line,
    but a line that is there must read 0."""
    value = record.get("undriven")
    require(
        value == "0" if value is not None else not strict,
        f"{what}: undriven is {value}, not 0",
    )


def check_receiver_log(log, case, result, where):
    """The supervisor's lines for one imported case, once each and in the order
    it works: stored unproven, re-proof started, verdict. Returns the index of
    the first and of the last."""
    steps = (
        ("stored", f"  import: stored as case-{case}, IMPORTED, UNPROVEN, not armed"),
        ("re-proof started", rf"  import case-{case}: re-proof in flight \(pid [0-9]+\)"),
        ("verdict", re.escape(f"  re-proof case-{case}: {result}")),
    )
    at = []
    for label, pattern in steps:
        found = [i for i, line in enumerate(log) if re.fullmatch(pattern, line)]
        require(
            len(found) == 1,
            f"{where}reprieved.log: not exactly one case-{case} {label} line",
        )
        at.append(found[0])
    require(
        at == sorted(at),
        f"{where}reprieved.log: case-{case}'s lines are out of order",
    )
    return at[0], at[-1]

def check_proven(received, meta, request, minimised, say, strict=False):
    """A receiving unit's record of an imported case: re-proved FATAL ALONE,
    armed, and bound to the minimised bytes it armed on."""
    require(
        received.get("origin") == "import"
        and received.get("status") == "IMPORTED, PROVEN"
        and received.get("armed") == "yes",
        "received.meta: not stored IMPORTED, PROVEN and armed",
    )
    check_undriven(received, "received.meta", strict)
    require(received.get("case") == "0", "received.meta: not case 0")
    require(
        received.get("verdict") == "FATAL ALONE" and received.get("crashes") == "3/3",
        "received.meta: no FATAL ALONE re-proof with 3/3 clean-start crashes",
    )
    for k in ("request-sha256", "binary-sha256", "request-bytes"):
        require(
            received.get(k) == meta.get(k),
            f"received.meta: {k} differs from the exported case",
        )
    # The re-proof's minimiser arms the door on the minimised bytes, so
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


def verify(pack, roster, say=print):
    keys = roster_keys(read(roster, 65536))
    signer, data = check_signed(pack, keys, FILES)
    say(f"PASS  MANIFEST is signed by {signer}'s active pinned key")
    say(f"PASS  all {len(FILES)} files have the SHA-256 the manifest signs")
    meta, request = check_local(data, say)
    check_proven(
        parse_meta(data["received.meta"], "received.meta"),
        meta,
        request,
        data["minimised.bin"],
        say,
    )

    sender, receiver, size = check_herd(data["herd.up"], data["herd.down"], keys)
    require(
        sender == signer, f"herd: sent by {sender}, but the pack is signed by {signer}"
    )
    require(
        size == len(data["export.case"]),
        f"herd: the body is {size} bytes, export.case {len(data['export.case'])}",
    )
    say(
        f"PASS  herd handshake {sender} -> {receiver}: both signatures verify under active pinned keys; "
        f"the encrypted body is export.case's length"
    )
    return {"kind": "pack", "manifest": {"verified": True, "units": [signer]}}


ORIGIN_FILES = (
    "unit.meta",
    "unit.txt",
    "reprieved.log",
    "campaign.txt",
    "campaign.log",
    "antidote.ad",
    "case.meta",
    "request.bin",
    "export.case",
    "harmless.ad",
)
RECEIVER_FILES = (
    "unit.meta",
    "unit.txt",
    "reprieved.log",
    "campaign.txt",
    "campaign.log",
    "antidote.ad",
    "operators",
    "received.meta",
    "minimised.bin",
)
DECLINER_FILES = RECEIVER_FILES + ("harmless.ad", "declined.meta")
SEND = re.compile(r"send (poison|good)\.id3: (ok|refused|lost): (.*)")
FAULT_LINE = re.compile(r"case [0-9]+: pid ")
CAMPAIGN_KEYS = (
    "arm",
    "n",
    "crashes",
    "refused",
    "rewound",
    "good_answered",
    "good_sent",
    "poison_lost",
    "poison_ebadmsg",
    "poison_admitted",
    "cases",
    "cases_before",
    "armed_cases",
    "rearmed",
    "service_runs",
    "same_pid",
    "holder_restarts",
    "core_files_new",
)
PIN_KEYS = (
    "reprieve-fleet-pins",
    "run",
    "record",
    "commit",
    "units",
    "operators-sha256",
    "n",
    "exposures",
    "crashes",
)


def parse_antidote(data, what):
    """An antidote file, strictly in the layout of src/antidote.h. Returns
    (operator, sequence, target, case bytes, signed bytes, signature)."""
    require(
        data.startswith(b"REPRIEVE-ANTIDOTE 1\n"), f"{what}: not a version 1 antidote"
    )
    head = re.match(
        rb"REPRIEVE-ANTIDOTE 1\noperator: "
        + NAME
        + rb"\nsequence: ([1-9][0-9]{0,17})\n"
        rb"target-sha256: " + HEX64 + rb"\ncase-bytes: ([1-9][0-9]{0,17})\n",
        data,
    )
    require(head is not None, f"{what}: a malformed header")
    size = int(head.group(4))
    require(
        size <= CASE_MAX and len(data) - head.end() == size + 64,
        f"{what}: its size does not match the declared length and one signature",
    )
    end = head.end() + size
    return (
        head.group(1).decode(),
        int(head.group(2)),
        head.group(3).decode(),
        data[head.end() : end],
        data[:end],
        data[end:],
    )


def parse_unit(data, what):
    lines = ascii_lines(data, what)
    require(lines[0] == b"reprieve-fleet-unit: 1", f"{what}: not a fleet unit record")
    unit = records(lines[1:], what)
    require(
        sorted(k for k in unit if k != "policy")
        == ["harmless", "order", "record", "role", "unit"],
        f"{what}: not its five keys",
    )
    require(
        "policy" not in unit or unit["policy"] in ("secure", "baseline"),
        f"{what}: policy is not secure or baseline",
    )
    require(
        re.fullmatch(r"[1-9][0-9]?", unit["order"]) is not None, f"{what}: no order"
    )
    require(unit["role"] in ("origin", "receiver"), f"{what}: no role")
    require(unit["harmless"] in ("yes", "no"), f"{what}: no harmless offer")
    require(unit["record"] in ("yes", "no"), f"{what}: no record mark")
    require(
        unit["role"] == "receiver" or unit["harmless"] == "no",
        f"{what}: the origin is never offered its own harmless case",
    )
    return unit


# The writer's own line, exactly: radio_rm_write prints one of these three, and
# each gives the send's outcome (the guest's send derives the label from it).
# Any other text is refused, never read for a word it contains.
WRITER = {
    "radio_rm_write: wrote 47 bytes": "ok",
    "radio_rm_write: write failed: Bad message": "refused",
    "radio_rm_write: write failed: No such process": "lost",
}


def parse_sends(lines, what):
    """'send <tag>: ok|refused|lost: <the writer's own line>' lines. Returns
    (tag, outcome) pairs. The writer's text must be one of the three exact
    lines of WRITER, and the line's label must be the outcome that line gives."""
    sends = []
    for line in lines:
        m = SEND.fullmatch(line.decode())
        require(
            m is not None,
            f"{what}: a send line that is not 'send <tag>: ok|refused|lost: ...'",
        )
        tag, label, writer = m.groups()
        require(
            writer in WRITER,
            f"{what}: a send whose writer line is not one of the writer's three exact lines",
        )
        require(
            label == WRITER[writer],
            f"{what}: a send labelled {label}, but its own line says the outcome was {WRITER[writer]}",
        )
        sends.append((tag, label))
    return sends


# Every line of a unit.txt, by the capture step that writes it
# (build/fleet_capture_guest.sh): the same for every unit, then the origin's
# and the receivers'. Nothing else is a line of the note.
ROLE_LINE = {
    "origin": "role: origin. reprieved and /dev/radio (radio_rm ledger) on a fresh boot",
    "receiver": "role: receiver. reprieved and /dev/radio (radio_rm ledger) on a fresh boot",
}
ORIGIN_EXITED = "the service exited with status 139"
ORIGIN_NOTES = [
    ORIGIN_EXITED,
    "the operator signed case 0 as the antidote (sequence 1) and a harmless case "
    "(sequence 2)",
]


def receiver_notes(operator, sequence, target, harmless_sequence):
    """The take and case lines a receiver's note holds, in order, built from the
    origin's antidote: the antidote is taken and proved as case 0; a unit that
    was offered the harmless case (harmless_sequence is not None) then takes it
    and declines it as case 1."""

    def take(name, seq):
        return (
            f"take {name}.ad: stored: operator {operator} sequence {seq} "
            f"target {target[:16]}, IMPORTED, UNPROVEN, not armed (exit 0)"
        )

    notes = [
        take("antidote", sequence),
        "case 0: IMPORTED, PROVEN, verdict FATAL ALONE 3/3, armed yes",
    ]
    if harmless_sequence is not None:
        notes += [
            take("harmless", harmless_sequence),
            "case 1: IMPORTED, NOT REPRODUCED, verdict NOT REPRODUCED 0/3, armed no",
        ]
    return notes


def check_note_lines(lines, role, where, notes):
    """Every line of unit.txt is the role line (first, once), a send, or one of
    notes, the lines only this role writes. The origin's two notes appear once
    each; a receiver's are exactly notes, in order (its antidote's content, not
    only its shape)."""
    require(
        lines[0].decode() == ROLE_LINE[role],
        f"{where}unit.txt: does not open with its role line",
    )
    others = []
    for raw in lines[1:]:
        if raw.startswith(b"send "):
            continue  # parse_sends holds it to the writer's exact lines
        line = raw.decode()
        require(
            line in notes,
            f"{where}unit.txt: a line that is not one of the lines the capture writes",
        )
        others.append(line)
    if role == "origin":
        for what, line in zip(("its exit status", "what the operator signed"), notes):
            require(
                others.count(line) == 1,
                f"{where}unit.txt: the origin's note of {what} is not there exactly once",
            )
    else:
        require(
            others == notes,
            f"{where}unit.txt: its take and case lines are not exactly the antidote "
            "taken and proved as case 0, then (if offered) the harmless case taken "
            "and declined as case 1, each with the origin's sequence and target",
        )


def unit_order(lines, sends):
    """The unit's lines as the order check sees them: the role line and the
    notes as text, each send as ('send', tag, outcome)."""
    pending = iter(sends)
    return [
        ("send",) + next(pending) if raw.startswith(b"send ") else raw.decode()
        for raw in lines
    ]


def unit_layout(role, notes):
    """Every line of a unit.txt, in the order build/fleet_capture_guest.sh
    writes it. notes are the role's own lines (ORIGIN_NOTES, or receiver_notes:
    take and case 0, then take and case 1 if the harmless case was offered)."""
    good, refused = ("send", "good", "ok"), ("send", "poison", "refused")
    if role == "origin":
        exited, signed = notes
        return [
            ROLE_LINE[role],
            good,
            ("send", "poison", "lost"),
            exited,
            refused,
            good,
            signed,
        ]
    layout = [ROLE_LINE[role], good, notes[0], notes[1], refused, good]
    if len(notes) > 2:
        layout += [notes[2], notes[3], good, refused]
    return layout


def check_sends(text, role, expected, where, notes):
    """The unit's sends, as its unit.txt notes them; its poison sends must be
    exactly expected, in order, and its other lines exactly notes
    (check_note_lines). Returns (poison sends, lost)."""
    lines = ascii_lines(text, f"{where}unit.txt")
    check_note_lines(lines, role, where, notes)
    sends = parse_sends(
        [line for line in lines if line.startswith(b"send ")], f"{where}unit.txt"
    )
    poison = [r for tag, r in sends if tag == "poison"]
    lost = sum(r == "lost" for tag, r in sends)
    require("ok" not in poison, f"{where}unit.txt: a poison was admitted")
    if role == "origin":
        require(
            poison[:1] == ["lost"],
            f"{where}unit.txt: the origin's first poison did not kill the service",
        )
        require(
            lost == 1, f"{where}unit.txt: {lost} lost send(s); the origin dies once"
        )
    else:
        require(lost == 0, f"{where}unit.txt: a receiver lost a send to a crash")
    require(
        all(r == "ok" for tag, r in sends if tag == "good"),
        f"{where}unit.txt: a good tag was not served",
    )
    require(
        poison == expected,
        f"{where}unit.txt: its poison sends were {poison}, not {expected}",
    )
    # The capture writes unit.txt in one pass, so its order is fixed too: the
    # notes sit among the sends exactly where the capture puts them.
    require(
        unit_order(lines, sends) == unit_layout(role, notes),
        f"{where}unit.txt: its lines are not in the order the capture writes them",
    )
    return len(poison), lost


def check_campaign(text, trial_log, log, role, target, where, rearm_entries=None):
    """The unit's campaign on its own armed case, recounted from its every send
    (campaign.txt) and from what the campaign's restarted supervisor added to a
    copy of the unit's log (campaign.log): every poison refused at the door, no
    crash, and the CAMPAIGN line agrees. Returns the poisons sent."""
    lines = ascii_lines(text, f"{where}campaign.txt")
    final = re.fullmatch(rb"== campaign n=([1-9][0-9]*): 0 failed", lines[-1])
    require(
        len(lines) >= 2 and lines[-2].startswith(b"CAMPAIGN ") and final is not None,
        f"{where}campaign.txt: not one CAMPAIGN line and the suite's '0 failed' line at its end",
    )
    for line in lines[:-2]:
        require(
            line.startswith(b"send "),
            f"{where}campaign.txt: a line before its CAMPAIGN line that is not a send",
        )
    sends = parse_sends(lines[:-2], f"{where}campaign.txt")
    n = int(final.group(1))
    require(
        [tag for tag, _ in sends] == ["good", "poison", "good"] * n,
        f"{where}campaign.txt: its sends are not {n} poisons, each between two good tags",
    )
    poison = [r for tag, r in sends if tag == "poison"]
    lost = poison.count("lost")
    require("ok" not in poison, f"{where}campaign.txt: a poison was admitted")
    require(lost == 0, f"{where}campaign.txt: {lost} poison(s) lost to a crash")
    require(
        all(r == "ok" for tag, r in sends if tag == "good"),
        f"{where}campaign.txt: a good tag was not served",
    )
    counts = {}
    words = lines[-2].decode().split(" ")[1:]
    require(
        all(words),
        f"{where}campaign.txt: its CAMPAIGN line is not single-spaced",
    )
    for word in words:
        key, _, value = word.partition("=")
        require(
            key not in counts,
            f"{where}campaign.txt: the {key} count is given twice",
        )
        counts[key] = value
    require(
        sorted(counts) == sorted(CAMPAIGN_KEYS),
        f"{where}campaign.txt: its counts are not exactly the campaign's",
    )
    # The campaign's supervisor starts on a copy of the unit's own spool and
    # re-arms the door from its records. The origin's spool holds its own crash's
    # case (cases_before counts that crash's fault line), armed on the request:
    # one entry. A receiver's holds the antidote it re-proved, armed on the
    # request and its minimised form: two entries, or one when the minimised
    # form is the request itself; a declined case adds none. The supervisor
    # that wrote the committed placeholder packs counted two entries even then,
    # so the caller allows both counts for an unshrunk receiver of such a pack
    # (no policy pinned, not the run of record), and one count only otherwise.
    # cases is the fault lines in the log after the campaign: no new one.
    origin = role == "origin"
    entries = rearm_entries or ((1,) if origin else (2,))
    require(
        counts["rearmed"] in [str(e) for e in entries],
        f"{where}campaign.txt: rearmed={counts['rearmed']}, expected {' or '.join(map(str, entries))}",
    )
    rearmed = int(counts["rearmed"])
    for key, want in (
        ("arm", "armed"),
        ("n", n),
        ("crashes", lost),
        ("refused", poison.count("refused")),
        ("rewound", 0),
        ("poison_lost", lost),
        ("poison_ebadmsg", poison.count("refused")),
        ("poison_admitted", 0),
        ("good_sent", 2 * n),
        ("good_answered", 2 * n),
        ("core_files_new", 0),
        ("cases_before", 1 if origin else 0),
        ("cases", 1 if origin else 0),
        ("armed_cases", 1),
        ("same_pid", "yes"),
        ("holder_restarts", 0),
        ("service_runs", 1),
    ):
        require(
            counts[key] == str(want),
            f"{where}campaign.txt: {key}={counts[key]}, expected {want}",
        )

    require(log.endswith(b"\n"), f"{where}campaign.log: ends mid-line")
    require(
        log.startswith(trial_log),
        f"{where}campaign.log: does not begin with the unit's reprieved.log",
    )
    tail = log[len(trial_log) :].decode("ascii", "replace")
    added = tail.split("\n")[:-1]
    faults = sum(FAULT_LINE.match(line) is not None for line in added)
    require(
        faults == lost,
        f"{where}campaign.log: {faults} fault line(s) in the campaign, but {lost} poison(s) lost",
    )
    # Exactly one service, subscribed then dead, under the candidate's target,
    # each on the same pid: the restarted supervisor re-arms the door, one
    # service subscribes to it, and that same service dies when the campaign
    # stops it. No second service, no mid-campaign death and no mid-campaign
    # import.
    block = re.fullmatch(
        rf"  spool: {rearmed} case\(s\) re-armed, 1 known executable\(s\)\n"
        rf"  door: pid ([0-9]+) subscribed; executable sha256 {re.escape(target)}; 1 of 64 slots used\n"
        rf"  service: pid \1 registered 1 ledger slot\(s\); 1 of 64 slots used\n"
        rf"  service: pid \1 died; slot freed; 0 of 64 slots used\n",
        tail,
    )
    require(
        block is not None,
        f"{where}campaign.log: not exactly one spool line, one subscription and one "
        f"matching death for the campaign's own service",
    )
    return len(poison)


def read_pins(path):
    """The fleet's pins (build/run_fleet_capture.sh writes them beside the
    packs): the units and their keys, the operator key file's SHA-256, and the
    counts the run must give. Returns (pins, the file's SHA-256)."""
    data = read(path, 65536)
    what = path.name

    def strict(pairs):
        keys = [k for k, _ in pairs]
        require(len(keys) == len(set(keys)), f"{what}: a key twice")
        return dict(pairs)

    try:
        pins = json.loads(data, object_pairs_hook=strict)
    except (ValueError, RecursionError):
        raise Refused(f"{what}: not JSON") from None
    require(
        isinstance(pins, dict)
        and sorted(k for k in pins if k != "policy") == sorted(PIN_KEYS),
        f"{what}: not exactly its keys {', '.join(PIN_KEYS)}",
    )
    require(
        "policy" not in pins or pins["policy"] in ("secure", "baseline"),
        f"{what}: policy is not secure or baseline",
    )
    require(
        type(pins["reprieve-fleet-pins"]) is int and pins["reprieve-fleet-pins"] == 1,
        f"{what}: not version 1 fleet pins",
    )
    require(
        isinstance(pins["run"], str)
        and re.fullmatch(r"[a-z0-9-]{1,64}", pins["run"]) is not None,
        f"{what}: run is not a run name",
    )
    require(type(pins["record"]) is bool, f"{what}: record is not true or false")
    require(
        isinstance(pins["commit"], str)
        and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", pins["commit"]) is not None,
        f"{what}: commit is not a commit id",
    )
    units = pins["units"]
    require(
        isinstance(units, dict)
        and 2 <= len(units) <= 26
        and all(
            re.fullmatch(r"unit-[a-z]", u) is not None
            and isinstance(k, str)
            and re.fullmatch(r"[0-9a-f]{64}", k) is not None
            for u, k in units.items()
        ),
        f"{what}: units are not names and keys",
    )
    require(
        isinstance(pins["operators-sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", pins["operators-sha256"]) is not None,
        f"{what}: operators-sha256 is not a SHA-256",
    )
    for key, least in (("n", 1), ("exposures", 1), ("crashes", 0)):
        require(
            type(pins[key]) is int and pins[key] >= least,
            f"{what}: {key} is not a whole number of at least {least}",
        )
    return pins, hashlib.sha256(data).hexdigest()


def verify_fleet(fleet, roster, operators, pins, say=print, units=None, n=None, pins_sha256=None):
    """A set of packs, one per unit, recorded one at a time, against the pins
    the run published outside the packs. Returns the fleet's counts (units,
    exposures to the poison and crashes), whether it is the run of record, and
    the SHA-256 of the pins, roster and operators files."""
    pinned_run, pins_sha = read_pins(pins)
    if pins_sha256 is not None:
        pins_sha256 = pins_sha256.lower()
        require(
            re.fullmatch(r"[0-9a-f]{64}", pins_sha256) is not None,
            "--pins-sha256: not a SHA-256 hex digest",
        )
        require(
            pins_sha == pins_sha256,
            f"{pins.name}: sha256 {pins_sha}, not the published {pins_sha256}",
        )
    roster_data = read(roster, 65536)
    operators_data = read(operators, 65536)
    keys = roster_keys(roster_data)
    ops = roster_keys(operators_data)
    pinned = [key for entries in keys.values() for key, _ in entries]
    require(len(pinned) == len(set(pinned)), "the roster pins one key for two units")
    require(
        keys == {u: [(bytes.fromhex(k), True)] for u, k in pinned_run["units"].items()},
        f"roster: not exactly the units and keys the pins hold ({pins.name})",
    )
    require(
        hashlib.sha256(operators_data).hexdigest() == pinned_run["operators-sha256"],
        f"operators: not the operator key file the pins hold ({pins.name})",
    )
    say(
        f"PASS  the roster and the operator key are the ones {pins.name} pins "
        f"(its sha256 {pins_sha})"
    )
    say(
        f"PASS  {pins.name} pins the code commit {pinned_run['commit']} "
        "(the runner's record of what it archived; the format is all this checks)"
    )
    names = sorted(
        u for u, entries in keys.items() if any(active for _, active in entries)
    )
    for p in fleet.iterdir():
        require(not (p.is_dir() and p.is_symlink()), f"{p.name}: a symlinked directory")
    packs = sorted(p.name for p in fleet.iterdir() if p.is_dir())
    for p in fleet.iterdir():
        require(
            p.is_dir()
            or p.resolve() in (roster.resolve(), operators.resolve())
            or (
                p.name in ("fleet-report.json", "fleet-report.js")
                and p.is_file()
                and not p.is_symlink()
            ),
            f"{p.name}: a file at the fleet's root that is neither its roster nor its operators",
        )
    for u in names:
        require(u in packs, f"{u}: no pack")
    for p in packs:
        require(p in keys, f"{p}: a pack the roster does not pin")
        require(
            any(active for _, active in keys[p]),
            f"{p}: a pack whose roster key is revoked",
        )

    fleet_units = {}
    for u in names:
        where = f"{u}/"
        signer, digests = signed_manifest(fleet / u, keys, where)
        require(signer == u, f"{where}MANIFEST: signed as {signer}")
        require("unit.meta" in digests, f"{where}MANIFEST: lists no unit.meta")
        unit = parse_unit(
            signed_file(fleet / u, "unit.meta", digests, where), f"{where}unit.meta"
        )
        require(
            unit.get("policy") == pinned_run.get("policy"),
            f"{where}unit.meta: policy differs from the pins",
        )
        if unit["role"] == "origin":
            files = ORIGIN_FILES
        elif unit["harmless"] == "yes":
            files = DECLINER_FILES
        else:
            files = RECEIVER_FILES
        if pinned_run.get("policy") == "secure" and unit["role"] == "origin":
            # the denial checks run on the first unit, unit-a, and nowhere else
            require(
                u == "unit-a",
                f"{where}unit.meta: the origin of a secure run is unit-a",
            )
            files += ("secpol_denials.log",)
        signer, data = check_signed(fleet / u, keys, files, where)
        if "secpol_denials.log" in data:
            require(
                data["secpol_denials.log"] == b"secpol denials: 20 passed, 0 failed\n",
                f"{where}secpol_denials.log: not exactly 'secpol denials: 20 passed, 0 failed'",
            )
        held = sorted(p.name for p in (fleet / u).iterdir())
        require(
            held == sorted(files + ("MANIFEST", "MANIFEST.sig")),
            f"{where} holds {held}, not exactly its manifest's files",
        )
        require(unit["unit"] == u, f"{where}unit.meta: names {unit['unit']}")
        fleet_units[u] = (unit, data)
    say(f"PASS  {len(names)} packs, each sealed by its own unit's active pinned key")
    if "policy" in pinned_run:
        if pinned_run["policy"] == "secure":
            require(
                "unit-a" in fleet_units
                and fleet_units["unit-a"][0]["role"] == "origin"
                and "secpol_denials.log" in fleet_units["unit-a"][1],
                "secure policy: no unit-a denial evidence",
            )
            say(
                "PASS  policy: secure, in the pins and in every unit.meta; unit-a's signed "
                "secpol_denials.log reads 'secpol denials: 20 passed, 0 failed'"
            )
        else:
            say("PASS  policy: baseline, in the pins and in every unit.meta")
    marks = sorted({fleet_units[u][0]["record"] for u in names})
    require(len(marks) == 1, "the units disagree on whether this is the run of record")
    record = marks[0] == "yes"
    require(
        record == pinned_run["record"],
        f"the pins say record {str(pinned_run['record']).lower()}, the packs record {marks[0]}",
    )
    require(
        units is None or len(names) == units,
        f"{len(names)} units, not the {units} expected",
    )
    order = sorted(fleet_units, key=lambda u: int(fleet_units[u][0]["order"]))
    orders = sorted(int(fleet_units[u][0]["order"]) for u in names)
    require(
        orders == list(range(1, len(names) + 1)),
        f"the units' orders are {orders}, not 1 to {len(names)}",
    )
    origin = order[0]
    require(
        [u for u in names if fleet_units[u][0]["role"] == "origin"] == [origin],
        "the first unit is not the one origin",
    )
    offered = [u for u in names if fleet_units[u][0]["harmless"] == "yes"]
    require(
        len(offered) == 1,
        f"1 unit offered the signed harmless case, not {len(offered)}",
    )

    odata = fleet_units[origin][1]
    meta, request = check_local(odata, say)
    antidote = odata["antidote.ad"]
    for u in order:
        require(
            fleet_units[u][1]["antidote.ad"] == antidote,
            f"{u}/antidote.ad: differs from {origin}'s",
        )
    op, sequence, target, case, signed, sig = parse_antidote(antidote, "antidote.ad")
    authenticate(ops, op, sig, signed, "antidote.ad")
    require(
        case == odata["export.case"],
        f"antidote.ad: its case is not {origin}'s export.case",
    )
    require(
        target == meta["binary-sha256"],
        "antidote.ad: target-sha256 is not the case's binary-sha256",
    )
    say(
        f"PASS  every unit holds the same antidote: {origin}'s case, signed by operator {op} "
        f"(sequence {sequence}) for executable {target[:16]}..."
    )
    harmless = odata["harmless.ad"]
    hop, hsequence, htarget, hcase, hsigned, hsig = parse_antidote(
        harmless, "harmless.ad"
    )
    authenticate(ops, hop, hsig, hsigned, "harmless.ad")
    require(
        hop == op, f"harmless.ad: signed by operator {hop}, not the antidote's {op}"
    )
    require(
        hsequence > sequence,
        f"harmless.ad: sequence {hsequence} is not above the antidote's {sequence}",
    )
    require(htarget == target, "harmless.ad: not for the antidote's executable")
    hmeta, hrequest = parse_case(hcase, "harmless.ad")
    require(
        hmeta["binary-sha256"] == target,
        "harmless.ad: its case names another executable",
    )
    require(hrequest != request, "harmless.ad: its request is the poison's")

    legacy_packs = "policy" not in pinned_run and not pinned_run["record"]
    rearmed_seen = {}
    shrunk_seen = {}
    exposures = crashes = 0
    unit_reports = []
    for u in order:
        unit, data = fleet_units[u]
        where = f"{u}/"
        if unit["role"] == "receiver":
            require(
                roster_keys(data["operators"]) == ops,
                f"{where}operators: does not pin exactly the trusted operator key",
            )
        # the origin: its first poison kills the service, the restarted service
        # refuses the next; unit-b: refused before and after it declines the
        # harmless case; every other receiver: refused once
        if unit["role"] == "origin":
            expected = ["lost", "refused"]
        elif unit["harmless"] == "yes":
            expected = ["refused", "refused"]
        else:
            expected = ["refused"]
        if unit["role"] == "origin":
            notes = ORIGIN_NOTES
        else:
            notes = receiver_notes(
                op, sequence, target, hsequence if unit["harmless"] == "yes" else None
            )
        sent, lost = check_sends(data["unit.txt"], unit["role"], expected, where, notes)
        require(
            data["reprieved.log"].endswith(b"\n"),
            f"{where}reprieved.log: ends mid-line",
        )
        log = data["reprieved.log"].decode("ascii", "replace").split("\n")
        faults = sum(FAULT_LINE.match(line) is not None for line in log)
        require(
            faults == lost,
            f"{where}reprieved.log: {faults} fault line(s), but unit.txt has {lost} lost send(s)",
        )
        if unit["role"] == "receiver":
            unit_say = lambda line, u=u: say(line.replace("PASS  ", f"PASS  {u}: ", 1))
            try:
                check_proven(
                    parse_meta(data["received.meta"], "received.meta"),
                    meta,
                    request,
                    data["minimised.bin"],
                    unit_say,
                    strict=not legacy_packs,
                )
            except Refused as error:
                raise Refused(f"{u}: {error}") from None
            _, armed_at = check_receiver_log(
                log, 0, "FATAL ALONE 3/3; armed", where
            )
        if unit["harmless"] == "yes":
            require(
                data["harmless.ad"] == harmless,
                f"{where}harmless.ad: differs from {origin}'s",
            )
            declined = parse_meta(data["declined.meta"], f"{where}declined.meta")
            require(
                declined.get("origin") == "import"
                and declined.get("status") == "IMPORTED, NOT REPRODUCED"
                and declined.get("armed") == "no",
                f"{where}declined.meta: not stored IMPORTED, NOT REPRODUCED, unarmed",
            )
            require(declined.get("case") == "1", f"{where}declined.meta: not case 1")
            check_undriven(declined, f"{where}declined.meta", not legacy_packs)
            require(
                declined.get("verdict") == "NOT REPRODUCED"
                and declined.get("crashes") == "0/3",
                f"{where}declined.meta: no NOT REPRODUCED re-proof with 0/3 crashes",
            )
            for k in ("request-sha256", "request-bytes", "binary-sha256"):
                require(
                    declined.get(k) == hmeta.get(k),
                    f"{where}declined.meta: {k} differs from the harmless case",
                )
            declined_at, _ = check_receiver_log(
                log, 1, "NOT REPRODUCED 0/3; not armed", where
            )
            require(
                declined_at > armed_at,
                f"{where}reprieved.log: case 1 is stored before case 0 has its verdict",
            )
            say(
                f"PASS  {u}: the signed harmless case re-proved NOT REPRODUCED (0/3) and was declined"
            )
        # The entries the unit's supervisor re-armed from its spool, from this
        # unit's own records: the origin arms its request; a receiver arms its
        # request, and its minimised form only when that differs from the request.
        # Only a legacy pack (no policy pinned, not the run of record) may count
        # the minimised form twice when it is the request itself.
        entries = (1,)
        shrunk = None
        if unit["role"] == "receiver":
            held = parse_meta(data["received.meta"], f"{where}received.meta")
            shrunk = (
                held.get("minimised-sha256") is not None
                and held.get("minimised-sha256") != held.get("request-sha256")
            )
            if shrunk:
                entries = (2,)
            elif legacy_packs:
                entries = (1, 2)
        cn = check_campaign(
            data["campaign.txt"],
            data["reprieved.log"],
            data["campaign.log"],
            unit["role"],
            target,
            where,
            entries,
        )
        if shrunk is not None:
            # every receiver takes the same antidote, so all of them minimised
            # it or none did
            require(
                shrunk_seen.setdefault("first", (u, shrunk))[1] == shrunk,
                f"{where}received.meta: its minimised form "
                f"{'differs from' if shrunk else 'is'} the request, but "
                f"{shrunk_seen['first'][0]}'s "
                f"{'is' if shrunk else 'differs from'} the request, on the same antidote",
            )
            # every receiver that minimised (or did not) re-arms the same count
            count = int(
                re.search(rb" rearmed=([0-9]+)(?: |\n)", data["campaign.txt"]).group(1)
            )
            require(
                rearmed_seen.setdefault(shrunk, (u, count))[1] == count,
                f"{where}campaign.txt: rearmed={count}, but {rearmed_seen[shrunk][0]}'s "
                f"is {rearmed_seen[shrunk][1]}, for a receiver whose minimised form "
                f"{'differs from' if shrunk else 'is'} the request",
            )
        if u == origin:
            require(n is None or cn == n, f"n={cn}, not the {n} expected")
            first_n = cn
        require(
            cn == first_n, f"{where}campaign.txt: n={cn}, but {origin}'s is {first_n}"
        )
        say(
            f"PASS  {u} (unit {unit['order']}, {unit['role']}): {sent} poison send(s) in its trial, "
            f"{lost} crash(es); then the campaign, recounted from its sends and its supervisor's "
            f"log: {cn} poisons, {cn} refused, 0 crashes, its case re-armed from the unit's spool"
        )
        exposures += sent + cn
        crashes += lost
        unit_reports.append(
            {
                "unit": u,
                "order": int(unit["order"]),
                "role": unit["role"],
                "exposures": sent + cn,
                "crashes": lost,
                "verdict": (
                    {"verdict": "FATAL ALONE", "crashes": "3/3", "armed": True}
                    if unit["role"] == "receiver"
                    else None
                ),
                "harmless_decline": (
                    {"verdict": "NOT REPRODUCED", "crashes": "0/3", "armed": False}
                    if unit["harmless"] == "yes"
                    else None
                ),
            }
        )
    require(
        first_n == pinned_run["n"], f"n={first_n}, but the pins hold {pinned_run['n']}"
    )
    require(
        exposures == pinned_run["exposures"],
        f"{exposures} exposures, but the pins hold {pinned_run['exposures']}",
    )
    require(
        crashes == pinned_run["crashes"],
        f"{crashes} crash(es), but the pins hold {pinned_run['crashes']}",
    )
    say(
        f"PASS  fleet: {len(names)} units, {exposures} exposures to the poison, {crashes} crash "
        f"of the running service, as {pins.name} pins"
    )
    result = {
        "units": len(names),
        "exposures": exposures,
        "crashes": crashes,
        "record": record,
        "commit": pinned_run["commit"],
        "pins": pins_sha,
        "roster": hashlib.sha256(roster_data).hexdigest(),
        "operators": hashlib.sha256(operators_data).hexdigest(),
        "unit_reports": unit_reports,
        "manifest": {"verified": True, "units": order},
    }
    if "policy" in pinned_run:
        result["policy"] = pinned_run["policy"]
    if pinned_run.get("policy") == "secure":
        result["denials"] = {"unit": "unit-a", "passed": 20, "failed": 0}
    return result


def write_reports(report, json_path, script_path):
    pending = []
    outputs = [p for p in (json_path, script_path) if p is not None]
    failure, errors = None, []
    try:
        encoded = json.dumps(report, indent=2, ensure_ascii=True)
        for output, data in (
            (json_path, encoded + "\n"),
            (script_path, "window.REPRIEVE_REPORT = " + encoded + ";\n"),
        ):
            if output is not None:
                with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stream:
                    pending.append((stream.name, output))
                    stream.write(data.encode("utf-8"))
        for temporary, output in pending:
            os.replace(temporary, output)
    except BaseException as error:
        failure = error
    finally:
        for temporary, output in pending:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            except OSError as error:
                errors.append(f"{temporary}: {error}")
    if failure is not None or errors:
        for output in outputs:
            try:
                os.unlink(output)
            except FileNotFoundError:
                pass
            except OSError as error:
                errors.append(f"{output}: {error}")
        if errors:
            reason = str(failure) or type(failure).__name__ if failure is not None else "report cleanup failed"
            raise Refused("; ".join([reason] + errors)) from failure
        raise failure


def main():
    outputs, inputs, roots = [], [], []
    words = sys.argv[1:]
    position = 0
    while position < len(words):
        word = words[position]
        position += 1
        if word == "--":
            roots.extend((value, False) for value in words[position:])
            break
        option, equals, value = word.partition("=")
        if option.startswith("--"):
            if option == "--help":
                continue
            if not equals:
                if position == len(words) or words[position].startswith("--"):
                    continue
                value = words[position]
                position += 1
            if option in ("--json", "--report-js"):
                outputs.append(value)
            elif option in ("--roster", "--operators", "--pins"):
                inputs.append(value)
            elif option == "--fleet":
                roots.append((value, True))
            elif option not in ("--n", "--units", "--pins-sha256"):
                roots.append((value, False))
        elif word != "-h":
            roots.append((word, False))
    try:
        for value in outputs:
            if not value:
                raise ValueError("empty report output path")
        resolved = {}
        for value in inputs + [value for value, fleet in roots] + outputs:
            resolved[value] = Path(os.path.realpath(value))
        protected = {resolved[value] for value in inputs}
        directories = [
            (Path(os.path.abspath(value)), resolved[value], fleet)
            for value, fleet in roots
        ]
        for root, fleet in roots if outputs else ():
            value = root
            try:
                entries = os.scandir(root)
            except (FileNotFoundError, NotADirectoryError):
                continue
            with entries:
                for entry in entries:
                    directory = entry.is_dir()
                    if fleet and not directory and entry.name in (
                        "fleet-report.json", "fleet-report.js"
                    ):
                        continue
                    value = entry.path
                    protected.add(Path(os.path.realpath(value)))
                    if fleet and directory:
                        with os.scandir(entry.path) as files:
                            for file in files:
                                value = file.path
                                protected.add(Path(os.path.realpath(value)))
        collisions, safe = [], []
        for output in outputs:
            value = output
            destination = resolved[output]
            absolute = Path(os.path.abspath(output))
            if any(destination.is_relative_to(path) for path in protected) or any(
                path.is_relative_to(root)
                and not (
                    fleet and path.parent == root
                    and absolute.name in ("fleet-report.json", "fleet-report.js")
                )
                for lexical, real, fleet in directories
                for path, root in ((absolute, lexical), (destination, real))
            ):
                collisions.append(
                    f"{output}: report output must not overwrite evidence or trust inputs"
                )
                continue
            try:
                info = os.lstat(output)
            except FileNotFoundError:
                safe.append(output)
                continue
            if stat.S_ISLNK(info.st_mode) or (
                stat.S_ISREG(info.st_mode) and info.st_nlink > 1
            ):
                collisions.append(
                    f"{output}: report output must not overwrite evidence or trust inputs"
                )
                continue
            safe.append(output)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"FAIL  report path {value}: {error}", file=sys.stderr)
        raise SystemExit(2) from None
    errors = collisions
    for output in safe:
        try:
            os.unlink(output)
        except FileNotFoundError:
            pass
        except OSError as error:
            errors.append(f"{output}: {error}")
    if errors:
        print("FAIL  report output: " + "; ".join(errors), file=sys.stderr)
        raise SystemExit(2)

    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("pack", type=Path, nargs="?")
    parser.add_argument(
        "--roster",
        required=True,
        type=Path,
        help="the pinned roster, from a channel you trust",
    )
    parser.add_argument("--fleet", type=Path, help="a directory of packs, one per unit")
    parser.add_argument(
        "--operators",
        type=Path,
        help="the operator's pinned key, from a channel you trust",
    )
    parser.add_argument(
        "--pins",
        type=Path,
        help="the fleet's pins (evidence/fleet-pins.json); check its SHA-256 against the published one",
    )
    parser.add_argument(
        "--pins-sha256",
        type=str,
        help="the published SHA-256 of the pins file; fail when the file's digest differs",
    )
    parser.add_argument(
        "--units", type=int, help="the number of units the fleet must have"
    )
    parser.add_argument(
        "--n", type=int, help="the campaign size every unit must have faced"
    )
    parser.add_argument(
        "--json", type=Path, help="write the verification report as JSON"
    )
    parser.add_argument(
        "--report-js", type=Path, help="write the offline replay report script"
    )
    report_paths = (None, None)
    parsing = True
    failure_report = {
        "schema": "reprieve-report-v1",
        "verified": False,
        "record": False,
        "failures": ["verification has not completed"],
        "manifest": {"verified": False},
    }
    try:
        args = parser.parse_args()
        parsing = False
        if args.fleet is None:
            if (
                args.pack is None
                or args.operators
                or args.pins
                or args.units
                or args.n
                or args.pins_sha256
            ):
                parser.error("give one pack, or --fleet with --operators and --pins")
        elif args.pack is not None or args.operators is None or args.pins is None:
            parser.error("give one pack, or --fleet with --operators and --pins")
        outputs = [p for p in (args.json, args.report_js) if p is not None]
        protected = [p.resolve() for p in (args.roster, args.operators, args.pins) if p]
        for output in outputs:
            destination = output.resolve()
            if (
                destination in protected
                or output.is_symlink()
                or (output.is_file() and output.stat().st_nlink > 1)
                or (args.pack and destination.is_relative_to(args.pack.resolve()))
                or (
                    args.fleet
                    and destination.is_relative_to(args.fleet.resolve())
                    and not (
                        destination.parent == args.fleet.resolve()
                        and output.name in ("fleet-report.json", "fleet-report.js")
                    )
                )
            ):
                parser.error(
                    "report output must not overwrite evidence or trust inputs"
                )
        if len(outputs) == 2 and outputs[0].resolve() == outputs[1].resolve():
            parser.error("--json and --report-js need different output paths")
        report_paths = (args.json, args.report_js)
        if args.fleet is not None:
            counts = verify_fleet(
                args.fleet,
                args.roster,
                args.operators,
                args.pins,
                units=args.units,
                n=args.n,
                pins_sha256=args.pins_sha256,
            )
        else:
            counts = verify(args.pack, args.roster)
        report = {**failure_report, **counts, "verified": True, "failures": []}
        if args.fleet is not None:
            print(
                f"FLEET VERIFIED: {counts['units']} units, {counts['exposures']} exposures to the "
                f"poison, {counts['crashes']} crash of the running service. An exposure is one send"
            )
            print(
                "of the poison to a unit's live service; a crash is that service dying. Each re-proof"
            )
            print(
                "crashes three clean copies by design; those are the re-proof's runs, not counted here."
            )
            print(
                "Not proven by these packs: that the units ran one at a time (the runner boots one"
            )
            print(
                "guest at a time; the packs carry no clock), or anything a unit's sealer could not also"
            )
            print(
                "write. The re-proof verdicts are the units' records; checking them means re-running"
            )
            print("the re-proof, which needs the QNX target.")
            print(
                f"Pins: {args.pins.name} sha256 {counts['pins']} (roster sha256 {counts['roster']},"
            )
            print(
                f"operators sha256 {counts['operators']}). They anchor the keys, the counts and the"
            )
            print(
                f"code commit the runner recorded ({counts['commit']}) only if that first digest matches the one"
            )
            print("published outside this repository.")
            if counts["record"]:
                print("Every pack and the pins say: the run of record.")
            else:
                print(
                    "NOT THE RUN OF RECORD: every pack and the pins say so. Quote no number from it."
                )
        else:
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
        write_reports(report, *report_paths)
        return 0
    except BaseException as error:
        if parsing and isinstance(error, SystemExit) and error.code == 0:
            raise
        errors = []
        try:
            failure_report["failures"] = [str(error) or type(error).__name__]
        except BaseException as format_error:
            failure_report["failures"] = [type(error).__name__]
            errors.append(
                f"report output: {type(format_error).__name__} formatting failure"
            )
        try:
            write_reports(failure_report, *report_paths)
        except BaseException as output_error:
            errors.append(f"report output: {output_error}")
        if not isinstance(error, SystemExit):
            print(f"FAIL  {failure_report['failures'][0]}")
        for reason in errors:
            print(f"FAIL  {reason}")
        if isinstance(error, SystemExit) and error.code != 0:
            raise
        return 1


if __name__ == "__main__":
    sys.exit(main())
