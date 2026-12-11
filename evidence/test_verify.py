"""Tests for verify.py on synthetic packs: no QNX run and no SDK needed.

Run: cd evidence && python3 -m unittest test_verify
"""

import contextlib
import errno
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import verify

REQUEST = bytes(range(47))
# A shorter still-crashing form of the request, as the re-proof's minimiser would
# produce: fewer bytes, so a legitimately different SHA-256.
MINIMISED = bytes(range(32))


def can_symlink():
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.symlink(tmp, os.path.join(tmp, "link"), target_is_directory=True)
        except OSError:
            return False
    return True


# Native Windows refuses symlinks without a privilege (WinError 1314).
SYMLINKS = can_symlink()
NO_SYMLINKS = "this platform refuses to create symlinks"


def public_hex(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


FAULT = ("signal: 11", "fault-object: radio_rm", "fault-offset: 0x9f90")


def minimised_lines():
    return (
        f"minimised-bytes: {len(MINIMISED)}",
        "minimised-sha256: " + hashlib.sha256(MINIMISED).hexdigest(),
    )


def case_lines(origin, status, armed, request, extra=(), case=0):
    lines = [
        f"case: {case}",
        f"origin: {origin}",
        f"status: {status}",
        f"armed: {armed}",
        "route: client",
    ]
    lines += list(extra)
    lines += [
        f"request-bytes: {len(request)}",
        "truncated: no",
        "binary-sha256: " + "ab" * 32,
        "request-sha256: " + hashlib.sha256(request).hexdigest(),
    ]
    return lines


def export_of(lines, request):
    hexed = [
        " ".join(f"{b:02x}" for b in request[i : i + 16])
        for i in range(0, len(request), 16)
    ]
    body = (
        ["REPRIEVE-CASE 1"] + lines + ["request:"] + [" " + h for h in hexed] + ["end"]
    )
    return ("\n".join(body) + "\n").encode()


LOCAL_LOG = (
    "case 0: pid 77 (radio_rm) faulted\n"
    "  thread 1: state 3 why 1 flags 0x1 signo 11\n"
    "  faulting thread 1\n"
    "  fault rip 0x28ac2b7f90 = /tmp/radio_rm +0x9f90 (load base 0x28ac2ae000)\n"
    f"  RECOVERED via client: {len(REQUEST)} bytes -> /tmp/spool/case-0.bin\n"
    "  record case-0.meta: LOCAL, UNPROVEN, armed yes: this machine saw it\n"
).encode()


class Pack:
    """A valid pack: unit-a saw the crash, sent the case to unit-b, and sealed it."""

    def __init__(self, root):
        self.dir = Path(root) / "pack"
        self.dir.mkdir()
        self.roster = Path(root) / "roster"
        self.a, self.b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.signer = self.a
        self.request = REQUEST
        local = case_lines("local", "LOCAL, UNPROVEN", "yes", REQUEST, FAULT)
        self.files = {
            "demo.txt": b"a demonstration run\n",
            "case.meta": ("reprieve-meta: 1\n" + "\n".join(local) + "\n").encode(),
            "request.bin": REQUEST,
            "export.case": export_of(local, REQUEST),
            "reprieved.log": LOCAL_LOG,
            "received.meta": (
                "reprieve-meta: 1\n"
                + "\n".join(
                    case_lines(
                        "import",
                        "IMPORTED, PROVEN",
                        "yes",
                        REQUEST,
                        ("verdict: FATAL ALONE", "crashes: 3/3") + minimised_lines(),
                    )
                )
                + "\n"
            ).encode(),
            "minimised.bin": MINIMISED,
        }
        self.herd()
        self.roster_text = (
            f"unit-a {public_hex(self.a)} active\nunit-b {public_hex(self.b)} active\n"
        )

    def herd(
        self, sender=b"unit-a", receiver=b"unit-b", body_len=None, receiver_key=None
    ):
        nonce = os.urandom(16).hex().encode()
        reph, seph = os.urandom(32).hex().encode(), os.urandom(32).hex().encode()
        rsig = (
            (receiver_key or self.b)
            .sign(verify.transcript(sender, receiver, nonce, reph, seph))
            .hex()
            .encode()
        )
        ssig = (
            self.a.sign(verify.transcript(receiver, sender, nonce, reph, seph))
            .hex()
            .encode()
        )
        n = len(self.files["export.case"]) if body_len is None else body_len
        self.files["herd.up"] = (
            b"HERD-HELLO "
            + sender
            + b" "
            + seph
            + b"\nHERD-AUTH "
            + ssig
            + b"\n"
            + n.to_bytes(4, "big")
            + os.urandom(n + 16)
        )
        self.files["herd.down"] = (
            b"REPRIEVE-HERD 2 "
            + receiver
            + b" "
            + nonce
            + b"\nHERD-HELLO "
            + receiver
            + b" "
            + reph
            + b"\nHERD-AUTH "
            + rsig
            + b"\nRECEIVED\n"
        )

    def write(self, names=None):
        names = verify.FILES if names is None else names
        for name, data in self.files.items():
            (self.dir / name).write_bytes(data)
        manifest = "REPRIEVE-EVIDENCE 1\nsigner: unit-a\n" + "".join(
            f"{hashlib.sha256(self.files[n]).hexdigest()}  {n}\n" for n in names
        )
        (self.dir / "MANIFEST").write_bytes(manifest.encode())
        (self.dir / "MANIFEST.sig").write_bytes(
            self.signer.sign(manifest.encode()).hex().encode() + b"\n"
        )
        self.roster.write_text(self.roster_text)
        return self


class CaseMetadataTests(unittest.TestCase):
    def test_exported_case_ids_are_canonical_decimal(self):
        request = b"A"
        for value in ("0", "57", "999999999", "00", "057", "+57", "1000000000"):
            with self.subTest(case=value):
                data = export_of(case_lines("LOCAL", "UNPROVEN", "no", request, case=value), request)
                if value in ("0", "57", "999999999"):
                    meta, _ = verify.parse_case(data)
                    self.assertEqual(meta["case"], value)
                else:
                    with self.assertRaisesRegex(verify.Refused, "no case number"):
                        verify.parse_case(data)


class RosterTextTests(unittest.TestCase):
    def test_long_comments_and_unterminated_records(self):
        public = b"0" * 64
        text = b"# " + b"x" * 300 + b"\nunit-a " + public
        self.assertEqual(verify.roster_keys(text), {"unit-a": [(bytes(32), True)]})

    def test_non_text_and_overlong_entries_fail_closed(self):
        for text, error in (
            (b"# comment" + bytes([0]), "NUL byte"),
            (b" " * 256, "exceeds 255 bytes"),
        ):
            with self.subTest(error=error):
                with self.assertRaisesRegex(verify.Refused, error):
                    verify.roster_keys(text)


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.pack = Pack(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def verdict(self):
        verify.verify(self.pack.dir, self.pack.roster, say=lambda line: None)

    def refused(self, fragment):
        with self.assertRaises(verify.Refused) as caught:
            self.verdict()
        self.assertIn(fragment, str(caught.exception))

    def test_valid_pack_verifies(self):
        self.pack.write()
        self.verdict()

    def test_single_pack_json_report(self):
        self.pack.write()
        report = Path(self.tmp.name) / "report.json"
        argv = sys.argv
        sys.argv = [
            "verify.py",
            str(self.pack.dir),
            "--roster",
            str(self.pack.roster),
            "--json",
            str(report),
        ]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verify.main(), 0)
        finally:
            sys.argv = argv
        result = json.loads(report.read_text())
        self.assertEqual(result["schema"], "reprieve-report-v1")
        self.assertIs(result["verified"], True)
        self.assertEqual(result["kind"], "pack")
        self.assertIs(result["manifest"]["verified"], True)
        self.assertNotIn("units", result)

    @unittest.skipUnless(SYMLINKS, NO_SYMLINKS)
    def test_lexical_pack_containment_survives_nested_symlinks(self):
        self.pack.write()
        first = Path(self.tmp.name) / "first"
        second = Path(self.tmp.name) / "second"
        first.mkdir()
        second.mkdir()
        (self.pack.dir / "escape").symlink_to(first, target_is_directory=True)
        (first / "nested").symlink_to(second, target_is_directory=True)
        target = second / "report.json"
        target.write_bytes(b"preserve this file\n")
        before = {
            p: p.read_bytes()
            for p in Path(self.tmp.name).rglob("*") if p.is_file()
        }
        arguments = [
            "verify.py", str(self.pack.dir), "--roster", str(self.pack.roster),
            "--json", str(self.pack.dir / "escape" / "nested" / target.name),
        ]
        with (
            patch.object(sys, "argv", arguments),
            patch.object(os, "unlink") as unlink,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as caught:
                verify.main()
        self.assertEqual(caught.exception.code, 2)
        unlink.assert_not_called()
        for path, data in before.items():
            self.assertEqual(path.read_bytes(), data)

    def test_each_changed_file_is_refused(self):
        for name in verify.FILES:
            with self.subTest(name=name):
                self.pack.write()
                path = self.pack.dir / name
                data = bytearray(path.read_bytes())
                data[-2] ^= 1
                path.write_bytes(bytes(data))
                self.refused(f"{name}: its SHA-256 is not the one signed")

    def test_changed_manifest_is_refused(self):
        self.pack.write()
        m = self.pack.dir / "MANIFEST"
        m.write_bytes(m.read_bytes().replace(b"signer: unit-a", b"signer: unit-b"))
        self.refused("MANIFEST: no key pinned for unit-b verifies it")

    def test_signer_not_in_roster(self):
        self.pack.roster_text = f"unit-b {public_hex(self.pack.b)} active\n"
        self.pack.write()
        self.refused("no key pinned for unit-a")

    def test_revoked_signer(self):
        self.pack.roster_text = f"unit-a {public_hex(self.pack.a)} revoked\nunit-b {public_hex(self.pack.b)} active\n"
        self.pack.write()
        self.refused("revoked key")

    def test_revoked_after_an_active_line_for_the_same_key(self):
        a = public_hex(self.pack.a)
        self.pack.roster_text = (
            f"unit-a {a} active\nunit-a {a} revoked\n"
            f"unit-b {public_hex(self.pack.b)} active\n"
        )
        self.pack.write()
        self.refused("revoked key")

    def test_mistyped_status_is_no_entry(self):
        self.pack.roster_text = f"unit-a {public_hex(self.pack.a)} actve\nunit-b {public_hex(self.pack.b)} active\n"
        self.pack.write()
        self.refused("no key pinned for unit-a")

    def test_signed_by_another_key(self):
        self.pack.signer = Ed25519PrivateKey.generate()
        self.pack.write()
        self.refused("MANIFEST: no key pinned for unit-a verifies it")

    def test_missing_file_in_manifest(self):
        self.pack.write(names=[n for n in verify.FILES if n != "demo.txt"])
        self.refused("MANIFEST: lists")

    def test_request_differs_from_export(self):
        self.pack.files["request.bin"] = REQUEST[:-1] + b"\xff"
        self.pack.write()
        self.refused("request.bin: differs")

    def test_export_digest_wrong(self):
        local = case_lines("local", "LOCAL, UNPROVEN", "yes", REQUEST, FAULT)
        self.pack.files["export.case"] = export_of(local, REQUEST[:-1] + b"\x00")
        self.pack.herd()
        self.pack.write()
        self.refused("request-sha256 disagrees")

    def test_local_case_not_armed(self):
        local = case_lines("local", "LOCAL, UNPROVEN", "no", REQUEST, FAULT)
        self.pack.files["case.meta"] = ("reprieve-meta: 1\n" + "\n".join(local) + "\n").encode()
        self.pack.files["export.case"] = export_of(local, REQUEST)
        self.pack.files["reprieved.log"] = self.pack.files["reprieved.log"].replace(
            b"armed yes", b"armed no"
        )
        self.pack.herd()
        self.pack.write()
        self.refused("the local case is not armed")

    def test_received_undriven_not_zero(self):
        self.pack.files["received.meta"] = self.pack.files["received.meta"].replace(
            b"crashes: 3/3\n", b"crashes: 3/3\nundriven: 1\n"
        )
        self.pack.write()
        self.refused("received.meta: undriven is 1, not 0")

    def log_with(self, old, new):
        log = self.pack.files["reprieved.log"]
        assert old in log
        self.pack.files["reprieved.log"] = log.replace(old, new)
        self.pack.write()

    def test_log_with_another_signal(self):
        self.log_with(b"signo 11", b"signo 6")
        self.refused("does not have signal 11")

    def test_log_with_another_fault_site(self):
        self.log_with(b"/tmp/radio_rm +0x9f90", b"/tmp/radio_rm +0x9f94")
        self.refused("fault site is not radio_rm +0x9f90")

    def test_log_with_another_fault_object(self):
        self.log_with(b"/tmp/radio_rm +0x9f90", b"/tmp/libc.so.6 +0x9f90")
        self.refused("fault site is not radio_rm +0x9f90")

    def test_log_with_a_fault_object_that_only_ends_the_same(self):
        self.log_with(b"/tmp/radio_rm +0x9f90", b"/tmp/not_radio_rm +0x9f90")
        self.refused("fault site is not radio_rm +0x9f90")

    def test_log_names_no_faulting_thread(self):
        self.log_with(b"  faulting thread 1\n", b"")
        self.refused("names no faulting thread")

    def test_recovery_logged_for_another_case(self):
        self.log_with(b"  RECOVERED", b"case 1: pid 78 (radio_rm) faulted\n  RECOVERED")
        self.refused("reprieved.log: no recovery")

    def test_log_without_the_recovery(self):
        self.log_with(
            b"  RECOVERED via client", b"  LOST: request not recovered\n  was"
        )
        self.refused("reprieved.log: no recovery")

    def test_receiver_unproven(self):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(case_lines("import", "IMPORTED, UNPROVEN", "no", REQUEST))
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("received.meta: not stored IMPORTED, PROVEN and armed")

    def test_receiver_armed_but_no_verdict(self):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(case_lines("import", "IMPORTED, PROVEN", "yes", REQUEST))
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("received.meta: no FATAL ALONE re-proof")

    def test_receiver_verdict_not_fatal_alone(self):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(
                case_lines(
                    "import",
                    "IMPORTED, NOT REPRODUCED",
                    "no",
                    REQUEST,
                    ("verdict: NOT REPRODUCED", "crashes: 0/3"),
                )
            )
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("received.meta: not stored IMPORTED, PROVEN and armed")

    def test_receiver_missing_minimised_binding(self):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(
                case_lines(
                    "import",
                    "IMPORTED, PROVEN",
                    "yes",
                    REQUEST,
                    ("verdict: FATAL ALONE", "crashes: 3/3"),
                )
            )
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("received.meta: no minimised-bytes")

    def test_receiver_malformed_minimised_bytes(self):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(
                case_lines(
                    "import",
                    "IMPORTED, PROVEN",
                    "yes",
                    REQUEST,
                    ("verdict: FATAL ALONE", "crashes: 3/3") + ("minimised-bytes: x",),
                )
            )
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("received.meta: no minimised-bytes")

    def test_receiver_minimised_digest_mismatch(self):
        # A shorter form must have a different digest than the full request;
        # here the shorter length is paired with the original request's digest.
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(
                case_lines(
                    "import",
                    "IMPORTED, PROVEN",
                    "yes",
                    REQUEST,
                    (
                        "verdict: FATAL ALONE",
                        "crashes: 3/3",
                        f"minimised-bytes: {len(MINIMISED)}",
                        "minimised-sha256: " + hashlib.sha256(REQUEST).hexdigest(),
                    ),
                )
            )
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("minimised.bin: its SHA-256 is not the one received.meta binds")

    def test_receiver_minimised_longer_than_the_request(self):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(
                case_lines(
                    "import",
                    "IMPORTED, PROVEN",
                    "yes",
                    REQUEST,
                    (
                        "verdict: FATAL ALONE",
                        "crashes: 3/3",
                        f"minimised-bytes: {len(REQUEST) * 2}",
                        "minimised-sha256: " + hashlib.sha256(MINIMISED).hexdigest(),
                    ),
                )
            )
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("received.meta: the minimised form is longer than the request")

    def received_binding(self, minimised):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(
                case_lines(
                    "import",
                    "IMPORTED, PROVEN",
                    "yes",
                    REQUEST,
                    (
                        "verdict: FATAL ALONE",
                        "crashes: 3/3",
                        f"minimised-bytes: {len(minimised)}",
                        "minimised-sha256: " + hashlib.sha256(minimised).hexdigest(),
                    ),
                )
            )
            + "\n"
        ).encode()

    def test_receiver_minimised_digest_malformed_or_missing(self):
        for line in (
            "minimised-sha256: " + "AB" * 32,
            "minimised-sha256: " + "ab" * 31,
            None,
        ):
            with self.subTest(line=line):
                extra = (
                    "verdict: FATAL ALONE",
                    "crashes: 3/3",
                    f"minimised-bytes: {len(MINIMISED)}",
                )
                if line is not None:
                    extra += (line,)
                self.pack.files["received.meta"] = (
                    "reprieve-meta: 1\n"
                    + "\n".join(
                        case_lines("import", "IMPORTED, PROVEN", "yes", REQUEST, extra)
                    )
                    + "\n"
                ).encode()
                self.pack.write()
                self.refused("received.meta: no minimised-sha256")

    def test_minimised_bytes_not_signed(self):
        self.pack.write(names=[n for n in verify.FILES if n != "minimised.bin"])
        self.refused("MANIFEST: lists")

    def test_minimised_bytes_shorter_than_bound(self):
        self.pack.files["minimised.bin"] = MINIMISED[:-1]
        self.pack.write()
        self.refused(
            f"minimised.bin: {len(MINIMISED) - 1} bytes, but received.meta binds {len(MINIMISED)}"
        )

    def test_minimised_bytes_differ_from_bound(self):
        # same length, still the request with bytes removed, but not the bound bytes
        self.pack.files["minimised.bin"] = REQUEST[1 : len(MINIMISED) + 1]
        self.pack.write()
        self.refused("minimised.bin: its SHA-256 is not the one received.meta binds")

    def test_minimised_bytes_not_from_the_request(self):
        other = b"\xff" * len(MINIMISED)
        self.received_binding(other)
        self.pack.files["minimised.bin"] = other
        self.pack.write()
        self.refused("minimised.bin: not the request with bytes removed")

    def test_unreduced_minimised_form_verifies(self):
        self.received_binding(REQUEST)
        self.pack.files["minimised.bin"] = REQUEST
        self.pack.write()
        self.verdict()

    def test_shorter_minimised_form_verifies(self):
        # every other byte: shorter, so another digest, and still the request with bytes removed
        self.received_binding(REQUEST[::2])
        self.pack.files["minimised.bin"] = REQUEST[::2]
        self.pack.write()
        self.verdict()

    def said(self):
        lines = []
        verify.verify(self.pack.dir, self.pack.roster, say=lines.append)
        return "\n".join(lines)

    def test_unreduced_minimised_form_is_called_unreduced(self):
        self.received_binding(REQUEST)
        self.pack.files["minimised.bin"] = REQUEST
        self.pack.write()
        out = self.said()
        self.assertIn("unreduced (the whole request)", out)
        self.assertNotIn("bytes removed", out)

    def test_shorter_minimised_form_names_the_bytes_removed(self):
        self.received_binding(REQUEST[::2])
        self.pack.files["minimised.bin"] = REQUEST[::2]
        self.pack.write()
        removed = len(REQUEST) - len(REQUEST[::2])
        self.assertIn(f"the request with {removed} bytes removed", self.said())

    def test_receiver_fatal_alone_with_two_of_three_crashes(self):
        self.pack.files["received.meta"] = (
            "reprieve-meta: 1\n"
            + "\n".join(
                case_lines(
                    "import",
                    "IMPORTED, PROVEN",
                    "yes",
                    REQUEST,
                    ("verdict: FATAL ALONE", "crashes: 2/3") + minimised_lines(),
                )
            )
            + "\n"
        ).encode()
        self.pack.write()
        self.refused(
            "received.meta: no FATAL ALONE re-proof with 3/3 clean-start crashes"
        )

    def test_minimised_length_zero(self):
        self.received_binding(b"")
        self.pack.files["minimised.bin"] = b""
        self.pack.write()
        self.refused("received.meta: minimised-bytes out of range")

    def test_receiver_signature_by_another_key(self):
        self.pack.herd(receiver_key=Ed25519PrivateKey.generate())
        self.pack.write()
        self.refused("herd receiver signature")

    def test_body_length_not_the_case(self):
        self.pack.herd(body_len=len(self.pack.files["export.case"]) + 1)
        self.pack.write()
        self.refused("herd: the body is")

    def test_sender_is_not_the_signer(self):
        self.pack.herd(sender=b"unit-c")
        self.pack.roster_text += f"unit-c {public_hex(self.pack.a)} active\n"
        self.pack.write()
        self.refused("herd: sent by unit-c")

    def test_trailing_bytes_after_the_answer(self):
        self.pack.write()
        self.pack.files["herd.down"] += b"STORED\n"
        self.pack.write()
        self.refused("herd.down: not greeting, hello, auth, RECEIVED")


# A harmless tag: what the operator signs as the harmless case.
GOOD = b"ID3 a harmless tag\x00\x01"
BINARY = "ab" * 32


def antidote_of(key, sequence, case, operator="ops", target=BINARY):
    """An antidote file, laid out as src/antidote.h says, signed by key."""
    signed = (
        f"REPRIEVE-ANTIDOTE 1\noperator: {operator}\nsequence: {sequence}\n"
        f"target-sha256: {target}\ncase-bytes: {len(case)}\n"
    ).encode() + case
    return signed + key.sign(signed)


def campaign_of(size, sends=None, **change):
    """A unit's campaign.txt: every send, its CAMPAIGN line (a receiver's
    counts unless changed) and the suite's last line."""
    if sends is None:
        sends = [SENT_GOOD, SENT_REFUSED, SENT_GOOD] * size
    counts = dict(
        arm="armed",
        n=size,
        crashes=0,
        refused=size,
        rewound=0,
        good_answered=2 * size,
        good_sent=2 * size,
        poison_lost=0,
        poison_ebadmsg=size,
        poison_admitted=0,
        cases=0,
        service_runs=1,
        same_pid="yes",
        holder_restarts=0,
        core_files_new=0,
        cases_before=0,
        armed_cases=1,
        rearmed=2,
    )
    counts.update(change)
    line = "CAMPAIGN " + " ".join(f"{k}={v}" for k, v in counts.items())
    return "".join(
        f"{x}\n" for x in sends + [line, f"== campaign n={size}: 0 failed"]
    ).encode()


def campaign_log_of(log, rearmed, faults=""):
    """A unit's campaign.log: its trial log, then what the campaign's restarted
    supervisor appended to the copy of it."""
    return (
        log
        + (
            f"  spool: {rearmed} case(s) re-armed, 1 known executable(s)\n"
            f"  door: pid 90 subscribed; executable sha256 {BINARY}; 1 of 64 slots used\n"
            "  service: pid 90 registered 1 ledger slot(s); 1 of 64 slots used\n"
            + faults
            + "  service: pid 90 died; slot freed; 0 of 64 slots used\n"
        ).encode()
    )


def meta_of(lines):
    return ("reprieve-meta: 1\n" + "\n".join(lines) + "\n").encode()


SENT_GOOD = "send good.id3: ok: radio_rm_write: wrote 47 bytes"
SENT_REFUSED = "send poison.id3: refused: radio_rm_write: write failed: Bad message"
SENT_LOST = "send poison.id3: lost: radio_rm_write: write failed: No such process"
ROLE_ORIGIN = "role: origin. reprieved and /dev/radio (radio_rm ledger) on a fresh boot"
ROLE_RECEIVER = "role: receiver. reprieved and /dev/radio (radio_rm ledger) on a fresh boot"
EXITED = "the service exited with status 139"
SIGNED = "the operator signed case 0 as the antidote (sequence 1) and a harmless case (sequence 2)"
TAKE_ANTIDOTE = "take antidote.ad: stored: operator ops sequence 1 target abababababababab, IMPORTED, UNPROVEN, not armed (exit 0)"
TAKE_HARMLESS = "take harmless.ad: stored: operator ops sequence 2 target abababababababab, IMPORTED, UNPROVEN, not armed (exit 0)"
CASE_ARMED = "case 0: IMPORTED, PROVEN, verdict FATAL ALONE 3/3, armed yes"
CASE_DECLINED = "case 1: IMPORTED, NOT REPRODUCED, verdict NOT REPRODUCED 0/3, armed no"


class Fleet:
    """A valid fleet of three units, recorded one at a time: unit-a died once
    and its case became the operator's antidote; unit-b and unit-c took it from
    a file, re-proved and armed it; unit-b declined a signed harmless case; each
    faced a campaign of N poisons with no crash and sealed its own pack."""

    N = 5

    def __init__(self, root, units=3, policy=None):
        self.root = Path(root)
        self.dir = self.root / "fleet"
        self.dir.mkdir()
        self.roster = self.root / "roster"
        self.operators = self.root / "operators"
        self.op = Ed25519PrivateKey.generate()
        self.keys = {
            f"unit-{chr(ord('a') + i)}": Ed25519PrivateKey.generate()
            for i in range(units)
        }
        self.signers = dict(self.keys)
        local = case_lines("local", "LOCAL, UNPROVEN", "yes", REQUEST, FAULT)
        self.export = export_of(local, REQUEST)
        self.good_case = export_of(
            case_lines("local", "LOCAL, UNPROVEN", "no", GOOD), GOOD
        )
        antidote = antidote_of(self.op, 1, self.export)
        harmless = antidote_of(self.op, 2, self.good_case)
        received = meta_of(
            case_lines(
                "import",
                "IMPORTED, PROVEN",
                "yes",
                REQUEST,
                ("verdict: FATAL ALONE", "crashes: 3/3", "undriven: 0")
                + minimised_lines(),
            )
        )
        receiver_log = (
            "reprieved: holding the dumper slot\n"
            "  door: pid 80 subscribed; executable sha256 "
            + BINARY
            + "; 1 of 8 slots used\n"
            "  import: stored as case-0, IMPORTED, UNPROVEN, not armed\n"
            "  import case-0: re-proof in flight (pid 81)\n"
            "  re-proof case-0: FATAL ALONE 3/3; armed\n"
        )
        self.packs = {
            "unit-a": {
                "unit.meta": self.unit_meta("unit-a", 1, "origin", "no"),
                "unit.txt": "\n".join(
                    [ROLE_ORIGIN, SENT_GOOD, SENT_LOST, EXITED, SENT_REFUSED, SENT_GOOD, SIGNED]
                ).encode()
                + b"\n",
                "reprieved.log": LOCAL_LOG,
                "campaign.txt": campaign_of(self.N, cases=1, cases_before=1, rearmed=1),
                "campaign.log": campaign_log_of(LOCAL_LOG, 1),
                "antidote.ad": antidote,
                "case.meta": meta_of(local),
                "request.bin": REQUEST,
                "export.case": self.export,
                "harmless.ad": harmless,
            },
        }
        for order, unit in enumerate(list(self.keys)[1:], 2):
            offered = unit == "unit-b"
            sends = [SENT_GOOD, TAKE_ANTIDOTE, CASE_ARMED, SENT_REFUSED, SENT_GOOD]
            log = receiver_log
            files = {
                "unit.meta": self.unit_meta(
                    unit, order, "receiver", "yes" if offered else "no"
                ),
                "campaign.txt": campaign_of(self.N),
                "antidote.ad": antidote,
                "operators": f"ops {public_hex(self.op)} active\n".encode(),
                "received.meta": received,
                "minimised.bin": MINIMISED,
            }
            if offered:
                sends += [TAKE_HARMLESS, CASE_DECLINED, SENT_GOOD, SENT_REFUSED]
                log += (
                    "  import: stored as case-1, IMPORTED, UNPROVEN, not armed\n"
                    "  import case-1: re-proof in flight (pid 82)\n"
                    "  re-proof case-1: NOT REPRODUCED 0/3; not armed\n"
                )
                files["harmless.ad"] = harmless
                files["declined.meta"] = meta_of(
                    case_lines(
                        "import",
                        "IMPORTED, NOT REPRODUCED",
                        "no",
                        GOOD,
                        ("verdict: NOT REPRODUCED", "crashes: 0/3", "undriven: 0"),
                        case=1,
                    )
                )
            files["unit.txt"] = "\n".join([ROLE_RECEIVER] + sends).encode() + b"\n"
            files["reprieved.log"] = log.encode()
            files["campaign.log"] = campaign_log_of(log.encode(), 2)
            self.packs[unit] = files
        self.roster_text = "".join(
            f"{u} {public_hex(k)} active\n" for u, k in self.keys.items()
        )
        self.operators_text = f"ops {public_hex(self.op)} active\n"
        self.pins_path = self.root / "fleet-pins.json"
        # None: the pins follow the fixture's roster and operator key as a test
        # changes them; a test of the pins sets them, or changes some values
        self.pins = None
        self.pin_changes = {}
        if policy is not None:
            self.pin_changes["policy"] = policy
            for files in self.packs.values():
                files["unit.meta"] += f"policy: {policy}\n".encode()
            if policy == "secure":
                self.packs["unit-a"]["secpol_denials.log"] = (
                    b"secpol denials: 20 passed, 0 failed\n"
                )

    def current_pins(self):
        pins = {
            "reprieve-fleet-pins": 1,
            "run": "test",
            "record": False,
            "commit": "0" * 40,
            "units": {
                u: entries[0][0].hex()
                for u, entries in verify.roster_keys(self.roster_text.encode()).items()
            },
            "operators-sha256": hashlib.sha256(
                self.operators_text.encode()
            ).hexdigest(),
            "n": self.N,
            "exposures": len(self.packs) + 2 + len(self.packs) * self.N,
            "crashes": 1,
        }
        pins.update(self.pin_changes)
        return pins

    @staticmethod
    def unit_meta(unit, order, role, harmless):
        return (
            f"reprieve-fleet-unit: 1\nunit: {unit}\norder: {order}\nrole: {role}\n"
            f"harmless: {harmless}\nrecord: no\n"
        ).encode()

    def write(self):
        for unit, files in self.packs.items():
            d = self.dir / unit
            d.mkdir(exist_ok=True)
            for old in d.iterdir():
                old.unlink()
            for name, data in files.items():
                (d / name).write_bytes(data)
            manifest = f"REPRIEVE-EVIDENCE 1\nsigner: {unit}\n" + "".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                for name, data in files.items()
            )
            (d / "MANIFEST").write_bytes(manifest.encode())
            (d / "MANIFEST.sig").write_bytes(
                self.signers[unit].sign(manifest.encode()).hex().encode() + b"\n"
            )
        self.roster.write_bytes(self.roster_text.encode())
        self.operators.write_bytes(self.operators_text.encode())
        pins = self.pins if self.pins is not None else self.current_pins()
        self.pins_path.write_bytes((json.dumps(pins, indent=2) + "\n").encode())
        return self


class FleetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fleet = Fleet(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def verdict(self, **expect):
        self.fleet.write()
        return verify.verify_fleet(
            self.fleet.dir,
            self.fleet.roster,
            self.fleet.operators,
            self.fleet.pins_path,
            say=lambda line: None,
            **expect,
        )

    def refused(self, fragment, **expect):
        with self.assertRaises(verify.Refused) as caught:
            self.verdict(**expect)
        self.assertIn(fragment, str(caught.exception))

    def edit(self, unit, name, old, new):
        data = self.fleet.packs[unit][name]
        self.assertIn(old, data)
        self.fleet.packs[unit][name] = data.replace(old, new)

    def fleet_of(self, **options):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fleet = Fleet(tmp.name, **options)

    def main_reports(self, extra=()):
        report = self.fleet.root / "fleet-report.json"
        script = self.fleet.root / "fleet-report.js"
        argv = sys.argv
        sys.argv = [
            "verify.py",
            "--fleet",
            str(self.fleet.dir),
            "--roster",
            str(self.fleet.roster),
            "--operators",
            str(self.fleet.operators),
            "--pins",
            str(self.fleet.pins_path),
        ] + list(extra) + [
            "--json",
            str(report),
            "--report-js",
            str(script),
        ]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                status = verify.main()
        finally:
            sys.argv = argv
        if not report.exists():
            self.assertFalse(script.exists())
            return status, None
        raw = report.read_text()
        self.assertEqual(
            script.read_text(), "window.REPRIEVE_REPORT = " + raw.rstrip("\n") + ";\n"
        )
        return status, json.loads(raw)

    def test_two_twelve_and_twenty_six_unit_fleets_verify(self):
        for size in (2, 12, 26):
            with self.subTest(units=size):
                self.fleet_of(units=size)
                counts = self.verdict(units=size, n=Fleet.N)
                self.assertEqual(counts["units"], size)
                self.assertEqual(counts["exposures"], size + 2 + size * Fleet.N)
                self.assertEqual(counts["crashes"], 1)

    def test_unit_names_and_counts_outside_the_range_refused(self):
        for names in (
            ("unit-a",),
            ("unit-a", "unit-aa"),
            tuple(f"unit-{i}" for i in range(27)),
        ):
            with self.subTest(names=names):
                pins = self.fleet.current_pins()
                pins["units"] = {
                    name: public_hex(self.fleet.keys["unit-a"]) for name in names
                }
                self.fleet.pins = pins
                self.refused("units are not names and keys")

    def test_secure_policy_verifies_signed_denials(self):
        self.fleet_of(policy="secure")
        counts = self.verdict()
        self.assertEqual(counts["policy"], "secure")
        self.assertEqual(
            counts["denials"], {"unit": "unit-a", "passed": 20, "failed": 0}
        )

    def test_policy_is_printed_when_pinned(self):
        for policy, fragment in (
            ("secure", "policy: secure"),
            ("baseline", "policy: baseline"),
        ):
            with self.subTest(policy=policy):
                self.fleet_of(policy=policy)
                lines = []
                self.fleet.write()
                verify.verify_fleet(
                    self.fleet.dir,
                    self.fleet.roster,
                    self.fleet.operators,
                    self.fleet.pins_path,
                    say=lines.append,
                )
                printed = [line for line in lines if fragment in line]
                self.assertEqual(len(printed), 1)
                self.assertEqual(
                    "secpol denials: 20 passed, 0 failed" in printed[0],
                    policy == "secure",
                )

    def test_baseline_policy_verifies_without_denials(self):
        self.fleet_of(policy="baseline")
        counts = self.verdict()
        self.assertEqual(counts["policy"], "baseline")
        self.assertNotIn("denials", counts)

    def test_absent_policy_retains_no_policy_claim(self):
        counts = self.verdict()
        self.assertNotIn("policy", counts)
        self.assertNotIn("denials", counts)

    def test_secure_policy_missing_signed_denials_refused(self):
        self.fleet_of(policy="secure")
        del self.fleet.packs["unit-a"]["secpol_denials.log"]
        self.refused("unit-a/MANIFEST: lists")

    def test_secure_policy_unsigned_denials_refused(self):
        self.fleet_of(policy="secure")
        del self.fleet.packs["unit-a"]["secpol_denials.log"]
        self.fleet.write()
        (self.fleet.dir / "unit-a" / "secpol_denials.log").write_bytes(
            b"secpol denials: 20 passed, 0 failed\n"
        )
        self.refused_as_written("unit-a/MANIFEST: lists")

    def test_secure_policy_tampered_denials_refused(self):
        self.fleet_of(policy="secure")
        self.fleet.write()
        (self.fleet.dir / "unit-a" / "secpol_denials.log").write_bytes(
            b"secpol denials: 19 passed, 1 failed\n"
        )
        self.refused_as_written(
            "unit-a/secpol_denials.log: its SHA-256 is not the one signed"
        )

    def test_secure_policy_missing_denials_file_refused(self):
        self.fleet_of(policy="secure")
        self.fleet.write()
        (self.fleet.dir / "unit-a" / "secpol_denials.log").unlink()
        self.refused_as_written("secpol_denials.log: missing, or not a regular file")

    def test_secure_policy_signed_wrong_denials_refused(self):
        for text in (
            b"secpol denials: 19 passed, 1 failed\n",
            b"secpol denials: 20 passed, 0 failed\nextra\n",
            b"secpol denials: 20 passed, 0 failed\n" * 2,
            b"secpol denials: 20 passed, 0 failed",
        ):
            with self.subTest(text=text):
                self.fleet_of(policy="secure")
                self.fleet.packs["unit-a"]["secpol_denials.log"] = text
                self.refused("secpol_denials.log")

    def test_baseline_packs_against_secure_pin_refused(self):
        self.fleet_of(policy="baseline")
        self.fleet.pin_changes["policy"] = "secure"
        self.refused("policy")

    def test_unit_policy_must_match_pins_and_other_units(self):
        for pinned, unit_policy in (
            (None, "baseline"),
            ("baseline", None),
            ("baseline", "secure"),
        ):
            with self.subTest(pinned=pinned, unit_policy=unit_policy):
                self.fleet_of(policy=pinned)
                meta = self.fleet.packs["unit-c"]["unit.meta"]
                if pinned is not None:
                    meta = meta.replace(f"policy: {pinned}\n".encode(), b"")
                if unit_policy is not None:
                    meta += f"policy: {unit_policy}\n".encode()
                self.fleet.packs["unit-c"]["unit.meta"] = meta
                self.refused("policy")

    def test_unknown_policy_refused(self):
        self.fleet.pin_changes["policy"] = "unknown"
        self.refused("policy")
        self.fleet.pin_changes.clear()
        self.fleet.packs["unit-a"]["unit.meta"] += b"policy: unknown\n"
        self.refused("policy")

    def test_json_and_script_report_round_trip(self):
        self.fleet_of(policy="secure")
        self.fleet.write()
        status, report = self.main_reports()
        self.assertEqual(status, 0)
        self.assertEqual(report["schema"], "reprieve-report-v1")
        self.assertIs(report["verified"], True)
        self.assertIs(report["record"], False)
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["commit"], "0" * 40)
        self.assertEqual(report["policy"], "secure")
        self.assertEqual(
            report["manifest"], {"verified": True, "units": list(self.fleet.packs)}
        )
        self.assertEqual(
            report["denials"], {"unit": "unit-a", "passed": 20, "failed": 0}
        )
        self.assertEqual(
            (report["units"], report["exposures"], report["crashes"]), (3, 20, 1)
        )
        for key, path in (
            ("pins", self.fleet.pins_path),
            ("roster", self.fleet.roster),
            ("operators", self.fleet.operators),
        ):
            self.assertEqual(report[key], hashlib.sha256(path.read_bytes()).hexdigest())
        units = report["unit_reports"]
        self.assertEqual([u["unit"] for u in units], ["unit-a", "unit-b", "unit-c"])
        self.assertEqual([u["order"] for u in units], [1, 2, 3])
        self.assertEqual([u["role"] for u in units], ["origin", "receiver", "receiver"])
        self.assertEqual([u["exposures"] for u in units], [7, 7, 6])
        self.assertEqual([u["crashes"] for u in units], [1, 0, 0])
        self.assertIsNone(units[0]["verdict"])
        self.assertIsNone(units[0]["harmless_decline"])
        self.assertEqual(
            units[1]["verdict"],
            {"verdict": "FATAL ALONE", "crashes": "3/3", "armed": True},
        )
        self.assertEqual(units[2]["verdict"], units[1]["verdict"])
        self.assertEqual(
            units[1]["harmless_decline"],
            {"verdict": "NOT REPRODUCED", "crashes": "0/3", "armed": False},
        )
        self.assertIsNone(units[2]["harmless_decline"])

    def test_failure_report_claims_no_unverified_values(self):
        self.fleet.write()
        (self.fleet.dir / "unit-c" / "unit.txt").write_bytes(b"unverified input\n")
        status, report = self.main_reports()
        self.assertEqual(status, 1)
        self.assertEqual(report["schema"], "reprieve-report-v1")
        self.assertIs(report["verified"], False)
        self.assertIs(report["record"], False)
        self.assertEqual(report["manifest"], {"verified": False})
        self.assertTrue(any("SHA-256" in reason for reason in report["failures"]))
        for key in (
            "commit",
            "policy",
            "units",
            "unit_reports",
            "exposures",
            "crashes",
            "denials",
            "pins",
            "roster",
            "operators",
        ):
            self.assertNotIn(key, report)

    def test_reports_inside_fleet_allow_reverification(self):
        self.fleet.write()
        argv = sys.argv
        sys.argv = [
            "verify.py",
            "--fleet",
            str(self.fleet.dir),
            "--roster",
            str(self.fleet.roster),
            "--operators",
            str(self.fleet.operators),
            "--pins",
            str(self.fleet.pins_path),
            "--json",
            str(self.fleet.dir / "fleet-report.json"),
            "--report-js",
            str(self.fleet.dir / "fleet-report.js"),
        ]
        try:
            for _ in range(2):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(verify.main(), 0)
        finally:
            sys.argv = argv

    def successful_record_reports(self):
        for unit in self.fleet.packs:
            self.edit(unit, "unit.meta", b"record: no", b"record: yes")
        self.fleet.pin_changes["record"] = True
        self.fleet.write()
        status, report = self.main_reports()
        self.assertEqual(status, 0)
        self.assertIs(report["verified"], True)
        self.assertIs(report["record"], True)

    def assert_failed_report(self, report):
        self.assertIs(report["verified"], False)
        self.assertIs(report["record"], False)
        self.assertEqual(report["manifest"], {"verified": False})
        self.assertTrue(report["failures"])
        self.assertEqual(
            set(report), {"schema", "verified", "record", "failures", "manifest"}
        )

    def test_nested_pins_are_refused_at_json_boundary(self):
        self.fleet.write()
        self.fleet.pins_path.write_bytes(b"[" * 10000 + b"0" + b"]" * 10000)
        with self.assertRaises(verify.Refused) as caught:
            verify.read_pins(self.fleet.pins_path)
        self.assertIn("not JSON", str(caught.exception))

    def test_malformed_pins_replace_successful_record_reports(self):
        for data in (b"[" * 10000 + b"0" + b"]" * 10000, b"{not json"):
            with self.subTest(size=len(data)):
                self.fleet_of(policy="secure")
                self.successful_record_reports()
                self.fleet.pins_path.write_bytes(data)
                status, report = self.main_reports()
                self.assertEqual(status, 1)
                self.assert_failed_report(report)
                self.assertIn("not JSON", report["failures"][0])

    def test_reports_absent_until_verification_finishes(self):
        self.successful_record_reports()

        def fail(*args, **kwargs):
            for name in ("fleet-report.json", "fleet-report.js"):
                self.assertFalse((self.fleet.root / name).exists())
            raise RuntimeError("verification failed")

        with patch.object(verify, "verify_fleet", side_effect=fail):
            status, report = self.main_reports()
        self.assertEqual(status, 1)
        self.assert_failed_report(report)

    def test_roster_lookup_errors_revoke_reports_before_parsing(self):
        for code in (errno.ELOOP, errno.EACCES, errno.EIO):
            for extra in ((), ("--n", "invalid")):
                for lookup in ("stat", "realpath"):
                    with self.subTest(code=code, arguments=extra, lookup=lookup):
                        self.fleet_of(policy="secure")
                        self.successful_record_reports()
                        before = self.fleet.roster.read_bytes()
                        owner = Path if lookup == "stat" else os.path
                        original = getattr(owner, lookup)

                        def fail(path, *args, **kwargs):
                            if isinstance(path, Path) and path == self.fleet.roster:
                                raise OSError(code, "roster lookup failed", str(path))
                            return original(path, *args, **kwargs)

                        with patch.object(owner, lookup, new=fail):
                            if extra:
                                with contextlib.redirect_stderr(io.StringIO()):
                                    with self.assertRaises(SystemExit) as caught:
                                        self.main_reports(extra)
                                self.assertEqual(caught.exception.code, 2)
                            else:
                                status, report = self.main_reports()
                                self.assertEqual(status, 1)
                                if report is not None:
                                    self.assert_failed_report(report)
                        self.assertEqual(self.fleet.roster.read_bytes(), before)
                        for name in ("fleet-report.json", "fleet-report.js"):
                            path = self.fleet.root / name
                            if path.exists():
                                data = path.read_text()
                                if path.suffix == ".js":
                                    data = data[len("window.REPRIEVE_REPORT = ") : -2]
                                self.assert_failed_report(json.loads(data))

    def test_output_stat_loop_replaces_successful_reports(self):
        self.successful_record_reports()
        stat = Path.stat

        def fail(path, *args, **kwargs):
            if path == self.fleet.root / "fleet-report.js":
                raise OSError(errno.ELOOP, "output lookup failed", str(path))
            return stat(path, *args, **kwargs)

        with patch.object(Path, "stat", new=fail):
            status, report = self.main_reports()
        self.assertEqual(status, 1)
        self.assertIsNone(report)

    def test_raw_outputs_revoked_for_invalid_and_duplicate_arguments(self):
        for extra in (
            ("--n", "invalid"),
            ("--n",),
            ("--unknown",),
            (str(self.fleet.dir),),
        ):
            with self.subTest(arguments=extra):
                self.fleet_of(policy="secure")
                self.successful_record_reports()
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        self.main_reports(extra)
                self.assertEqual(caught.exception.code, 2)
                for name in ("fleet-report.json", "fleet-report.js"):
                    self.assertFalse((self.fleet.root / name).exists())
        self.fleet_of(policy="secure")
        self.successful_record_reports()
        report = self.fleet.root / "fleet-report.json"
        script = self.fleet.root / "fleet-report.js"
        for equals in (False, True):
            report.write_bytes(b'{"verified":true,"record":true}')
            script.write_bytes(b'window.REPRIEVE_REPORT = {"verified":true};')
            arguments = (
                [f"--json={report}", f"--report-js={report}", f"--json={script}"]
                if equals
                else [
                    "--json",
                    str(report),
                    "--json",
                    str(script),
                    "--report-js",
                    str(script),
                ]
            )
            with (
                patch.object(
                    sys,
                    "argv",
                    ["verify.py", "--roster", str(self.fleet.roster)] + arguments,
                ),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as caught:
                    verify.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertFalse(report.exists())
            self.assertFalse(script.exists())

    def test_raw_guard_failure_deletes_nothing(self):
        for code in (errno.ELOOP, errno.EACCES, errno.EIO):
            self.fleet_of(policy="secure")
            self.successful_record_reports()
            realpath = os.path.realpath
            before = {
                p: p.read_bytes()
                for p in (
                    self.fleet.roster,
                    self.fleet.root / "fleet-report.json",
                    self.fleet.root / "fleet-report.js",
                )
            }

            def fail(path, *args, **kwargs):
                if str(path) == str(self.fleet.roster):
                    raise OSError(code, "raw lookup failed", str(path))
                return realpath(path, *args, **kwargs)

            with (
                patch.object(os.path, "realpath", new=fail),
                patch.object(os, "unlink") as unlink,
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                with self.assertRaises(SystemExit) as caught:
                    self.main_reports(("--n", "invalid"))
            self.assertEqual(caught.exception.code, 2)
            self.assertIn(str(self.fleet.roster), errors.getvalue())
            unlink.assert_not_called()
            for path, data in before.items():
                self.assertEqual(path.read_bytes(), data)

    def test_unlink_errors_refuse_before_verification(self):
        for code in (errno.EACCES, errno.EIO, errno.EISDIR):
            self.fleet_of(policy="secure")
            self.successful_record_reports()
            output = self.fleet.root / "fleet-report.json"
            unlink = os.unlink

            def fail(path, *args, **kwargs):
                if str(path) == str(output):
                    raise OSError(code, "unlink failed", str(path))
                return unlink(path, *args, **kwargs)

            with (
                patch.object(os, "unlink", new=fail),
                patch.object(verify, "verify_fleet") as check,
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                with self.assertRaises(SystemExit) as caught:
                    self.main_reports()
            self.assertEqual(caught.exception.code, 2)
            self.assertIn(str(output), errors.getvalue())
            check.assert_not_called()

    def test_directory_output_is_refused_and_safe_peer_removed(self):
        for name, peer in (("fleet-report.json", "fleet-report.js"),
                           ("fleet-report.js", "fleet-report.json")):
            with self.subTest(directory=name):
                self.fleet_of(policy="secure")
                self.successful_record_reports()
                report = self.fleet.root / name
                report.unlink()
                report.mkdir()
                with contextlib.redirect_stderr(io.StringIO()) as errors:
                    with self.assertRaises(SystemExit) as caught:
                        self.main_reports()
                self.assertEqual(caught.exception.code, 2)
                self.assertIn(str(report), errors.getvalue())
                self.assertTrue(report.is_dir())
                self.assertFalse((self.fleet.root / peer).exists())

    def test_reports_published_atomically_at_end(self):
        self.successful_record_reports()
        replace = os.replace
        seen = []

        def publish(source, target):
            source, target = Path(source), Path(target)
            self.assertEqual(source.parent, target.parent)
            self.assertFalse(target.exists())
            data = source.read_text()
            if target.suffix == ".js":
                data = data[len("window.REPRIEVE_REPORT = ") : -2]
            self.assertIs(json.loads(data)["verified"], True)
            seen.append(target)
            return replace(source, target)

        with patch.object(os, "replace", new=publish):
            self.assertEqual(self.main_reports()[0], 0)
        self.assertEqual(
            seen,
            [
                self.fleet.root / "fleet-report.json",
                self.fleet.root / "fleet-report.js",
            ],
        )
        self.assertEqual(
            sorted(p.name for p in self.fleet.root.iterdir()),
            [
                "fleet",
                "fleet-pins.json",
                "fleet-report.js",
                "fleet-report.json",
                "operators",
                "roster",
            ],
        )

    def test_publication_failures_clear_both_reports(self):
        for failure in (
            OSError("publication failed"),
            KeyboardInterrupt(),
            SystemExit(0),
        ):
            for failed_encoding in (False, True):
                with self.subTest(
                    error=type(failure).__name__, failed_encoding=failed_encoding
                ):
                    self.fleet_of(policy="secure")
                    self.successful_record_reports()
                    replace, dumps = os.replace, json.dumps

                    def publish(source, target):
                        if (
                            Path(target).suffix == ".js"
                            and b'"verified": true' in Path(source).read_bytes()
                        ):
                            raise failure
                        return replace(source, target)

                    def encode(report, **kwargs):
                        if failed_encoding and not report["verified"]:
                            raise ValueError("failure encoding failed")
                        return dumps(report, **kwargs)

                    with (
                        patch.object(os, "replace", new=publish),
                        patch.object(json, "dumps", new=encode),
                    ):
                        status, report = self.main_reports()
                    self.assertEqual(status, 1)
                    if failed_encoding:
                        self.assertIsNone(report)
                    else:
                        self.assert_failed_report(report)
                    expected = ["fleet", "fleet-pins.json", "operators", "roster"]
                    if not failed_encoding:
                        expected += ["fleet-report.js", "fleet-report.json"]
                    self.assertEqual(
                        sorted(p.name for p in self.fleet.root.iterdir()),
                        sorted(expected),
                    )

    def test_publication_cleanup_attempts_every_output(self):
        self.successful_record_reports()
        report = self.fleet.root / "fleet-report.json"
        script = self.fleet.root / "fleet-report.js"
        replace, unlink, dumps = os.replace, os.unlink, json.dumps
        attempts = []

        def publish(source, target):
            replace(source, target)
            if Path(target) == script:
                raise KeyboardInterrupt()

        def remove(path, *args, **kwargs):
            attempts.append(Path(path))
            if Path(path) == report and script in attempts:
                raise PermissionError("report removal refused")
            return unlink(path, *args, **kwargs)

        def encode(value, **kwargs):
            if not value["verified"]:
                raise ValueError("failure encoding refused")
            return dumps(value, **kwargs)

        arguments = ["verify.py", "--fleet", str(self.fleet.dir),
                     "--roster", str(self.fleet.roster),
                     "--operators", str(self.fleet.operators),
                     "--pins", str(self.fleet.pins_path),
                     "--json", str(report), "--report-js", str(script)]
        with (
            patch.object(sys, "argv", arguments),
            patch.object(os, "replace", new=publish),
            patch.object(os, "unlink", new=remove),
            patch.object(json, "dumps", new=encode),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(verify.main(), 1)
        self.assertFalse(script.exists())
        self.assertGreaterEqual(attempts.count(script), 2)
        self.assertFalse(any(p.name.startswith("tmp") for p in self.fleet.root.iterdir()))

    def test_empty_output_values_are_usage_errors(self):
        self.fleet.write()
        for flag in ("--json", "--report-js"):
            with (
                patch.object(sys, "argv", ["verify.py", f"{flag}=", "--roster", str(self.fleet.roster), str(self.fleet.dir)]),
                patch.object(verify, "verify") as check,
                contextlib.redirect_stderr(io.StringIO()),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as caught:
                    verify.main()
            self.assertEqual(caught.exception.code, 2)
            check.assert_not_called()

    def test_raw_guards_preserve_inputs_and_revoke_safe_peer(self):
        self.successful_record_reports()
        sources = [
            self.fleet.roster,
            self.fleet.operators,
            self.fleet.pins_path,
            self.fleet.dir / "unit-a" / "unit.meta",
        ]
        for flag in ("--json", "--report-js"):
            for source in sources:
                for equals in (False, True):
                    with self.subTest(flag=flag, source=source, equals=equals):
                        before = source.read_bytes()
                        arguments = [
                            "verify.py",
                            "--fleet",
                            str(self.fleet.dir),
                            "--roster",
                            str(self.fleet.roster),
                            "--operators",
                            str(self.fleet.operators),
                            "--pins",
                            str(self.fleet.pins_path),
                            "--n",
                            "invalid",
                            "--json",
                            str(self.fleet.root / "fleet-report.json"),
                        ]
                        arguments += (
                            [f"{flag}={source}"] if equals else [flag, str(source)]
                        )
                        with (
                            patch.object(sys, "argv", arguments),
                            patch.object(os, "unlink") as unlink,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            with self.assertRaises(SystemExit) as caught:
                                verify.main()
                        self.assertEqual(caught.exception.code, 2)
                        unlink.assert_called_once_with(
                            str(self.fleet.root / "fleet-report.json")
                        )
                        self.assertEqual(source.read_bytes(), before)

    def test_input_collision_revokes_successful_peer_report(self):
        for flag, peer in (("--json", "fleet-report.js"),
                           ("--report-js", "fleet-report.json")):
            for first in (False, True):
                with self.subTest(flag=flag, collision_first=first):
                    self.fleet_of(policy="secure")
                    self.successful_record_reports()
                    before = self.fleet.roster.read_bytes()
                    safe_flag = "--report-js" if flag == "--json" else "--json"
                    collision = [flag, str(self.fleet.roster)]
                    safe = [safe_flag, str(self.fleet.root / peer)]
                    arguments = ["verify.py", "--roster", str(self.fleet.roster)]
                    arguments += collision + safe if first else safe + collision
                    with (
                        patch.object(sys, "argv", arguments),
                        contextlib.redirect_stderr(io.StringIO()),
                    ):
                        with self.assertRaises(SystemExit) as caught:
                            verify.main()
                    self.assertEqual(caught.exception.code, 2)
                    self.assertEqual(self.fleet.roster.read_bytes(), before)
                    self.assertFalse((self.fleet.root / peer).exists())

    @unittest.skipUnless(SYMLINKS, NO_SYMLINKS)
    def test_symlinked_unit_outputs_preserve_all_evidence(self):
        for external_output in (False, True):
            with self.subTest(external_output=external_output):
                self.fleet_of(policy="secure")
                self.fleet.write()
                unit = self.fleet.dir / "unit-a"
                external = self.fleet.root / "external-pack"
                unit.rename(external)
                unit.symlink_to(external, target_is_directory=True)
                before = {
                    p: p.read_bytes()
                    for p in self.fleet.root.rglob("*") if p.is_file()
                }
                output = (external if external_output else unit) / "unit.meta"
                arguments = [
                    "verify.py", "--fleet", str(self.fleet.dir),
                    "--roster", str(self.fleet.roster),
                    "--operators", str(self.fleet.operators),
                    "--pins", str(self.fleet.pins_path), f"--json={output}",
                ]
                with (
                    patch.object(sys, "argv", arguments),
                    patch.object(os, "unlink") as unlink,
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    with self.assertRaises(SystemExit) as caught:
                        verify.main()
                self.assertEqual(caught.exception.code, 2)
                unlink.assert_not_called()
                self.assertTrue(unit.is_symlink())
                for path, data in before.items():
                    self.assertEqual(path.read_bytes(), data)

    def test_report_output_cannot_overwrite_inputs(self):
        self.fleet.write()
        original_argv = sys.argv
        base = [
            "verify.py",
            "--fleet",
            str(self.fleet.dir),
            "--roster",
            str(self.fleet.roster),
            "--operators",
            str(self.fleet.operators),
            "--pins",
            str(self.fleet.pins_path),
        ]
        try:
            for flag in ("--json", "--report-js"):
                for path in (
                    self.fleet.roster,
                    self.fleet.operators,
                    self.fleet.pins_path,
                    self.fleet.dir / "unit-a" / "unit.meta",
                ):
                    with self.subTest(flag=flag, path=path):
                        before = path.read_bytes()
                        sys.argv = base + [flag, str(path)]
                        with contextlib.redirect_stderr(io.StringIO()):
                            with self.assertRaises(SystemExit) as caught:
                                verify.main()
                        self.assertEqual(caught.exception.code, 2)
                        self.assertEqual(path.read_bytes(), before)
            shared = self.fleet.root / "shared-report"
            shared.write_bytes(b"keep this\n")
            sys.argv = base + ["--json", str(shared), "--report-js", str(shared)]
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    verify.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertFalse(shared.exists())
        finally:
            sys.argv = original_argv

    def test_report_output_hard_link_cannot_overwrite_roster(self):
        self.fleet.write()
        before = self.fleet.roster.read_bytes()
        report = self.fleet.root / "report.json"
        os.link(self.fleet.roster, report)
        original_argv = sys.argv
        sys.argv = [
            "verify.py",
            "--fleet",
            str(self.fleet.dir),
            "--roster",
            str(self.fleet.roster),
            "--operators",
            str(self.fleet.operators),
            "--pins",
            str(self.fleet.pins_path),
            "--json",
            str(report),
        ]
        try:
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as caught:
                    verify.main()
            self.assertEqual(caught.exception.code, 2)
        finally:
            sys.argv = original_argv
            self.assertEqual(self.fleet.roster.read_bytes(), before)

    def test_report_output_write_failure_returns_nonzero(self):
        self.fleet.write()
        original_argv = sys.argv
        try:
            for flag in ("--json", "--report-js"):
                with self.subTest(flag=flag):
                    sys.argv = [
                        "verify.py",
                        "--fleet",
                        str(self.fleet.dir),
                        "--roster",
                        str(self.fleet.roster),
                        "--operators",
                        str(self.fleet.operators),
                        "--pins",
                        str(self.fleet.pins_path),
                        flag,
                        str(self.fleet.root / "missing" / "report"),
                    ]
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        self.assertEqual(verify.main(), 1)
                    self.assertIn("FAIL  report output:", out.getvalue())
        finally:
            sys.argv = original_argv

    def test_valid_fleet_verifies_with_its_counts(self):
        n = Fleet.N
        counts = self.verdict(units=3, n=n)
        self.assertEqual(
            (counts["units"], counts["exposures"], counts["crashes"], counts["record"]),
            (3, 2 + 1 + 2 + 3 * n, 1, False),
        )

    def test_expected_counts_differ(self):
        self.refused("3 units, not the 4 expected", units=4)
        self.refused(f"n={Fleet.N}, not the 7 expected", n=7)

    def test_each_changed_file_is_refused(self):
        for unit, files in self.fleet.packs.items():
            for name in files:
                with self.subTest(unit=unit, name=name):
                    self.fleet.write()
                    path = self.fleet.dir / unit / name
                    data = bytearray(path.read_bytes())
                    data[-2] ^= 1
                    path.write_bytes(bytes(data))
                    with self.assertRaises(verify.Refused) as caught:
                        verify.verify_fleet(
                            self.fleet.dir,
                            self.fleet.roster,
                            self.fleet.operators,
                            self.fleet.pins_path,
                            say=lambda line: None,
                        )
                    self.assertIn(
                        f"{unit}/{name}: its SHA-256 is not the one signed",
                        str(caught.exception),
                    )

    def test_a_missing_pack_is_refused(self):
        del self.fleet.packs["unit-c"]
        self.refused("unit-c: no pack")

    def test_a_pack_no_roster_entry_pins(self):
        self.fleet.roster_text = "".join(
            line + "\n"
            for line in self.fleet.roster_text.splitlines()
            if not line.startswith("unit-c")
        )
        self.refused("unit-c: a pack the roster does not pin")

    def test_a_missing_file_is_refused(self):
        del self.fleet.packs["unit-b"]["minimised.bin"]
        self.refused("unit-b/MANIFEST: lists")

    def test_a_pack_sealed_by_another_units_key(self):
        self.fleet.signers["unit-c"] = self.fleet.keys["unit-b"]
        self.refused("unit-c/MANIFEST: no key pinned for unit-c verifies it")

    def test_two_units_sharing_a_key(self):
        self.fleet.keys["unit-c"] = self.fleet.keys["unit-b"]
        self.fleet.signers["unit-c"] = self.fleet.keys["unit-b"]
        self.fleet.roster_text = "".join(
            f"{u} {public_hex(k)} active\n" for u, k in self.fleet.keys.items()
        )
        self.refused("the roster pins one key for two units")

    def test_unit_meta_names_another_unit(self):
        self.edit("unit-c", "unit.meta", b"unit: unit-c", b"unit: unit-b")
        self.refused("unit-c/unit.meta: names unit-b")

    def test_orders_not_one_to_k(self):
        self.edit("unit-c", "unit.meta", b"order: 3", b"order: 2")
        self.refused("the units' orders are [1, 2, 2], not 1 to 3")

    def test_origin_not_first(self):
        self.edit("unit-a", "unit.meta", b"order: 1", b"order: 4")
        self.edit("unit-c", "unit.meta", b"order: 3", b"order: 1")
        self.refused("not 1 to 3")

    def test_two_origins(self):
        self.edit("unit-c", "unit.meta", b"role: receiver", b"role: origin")
        self.refused("unit-c/MANIFEST: lists")

    def test_antidote_differs_between_units(self):
        self.fleet.packs["unit-c"]["antidote.ad"] = antidote_of(
            self.fleet.op, 3, self.fleet.export
        )
        self.refused("unit-c/antidote.ad: differs from unit-a's")

    def test_antidote_signed_by_an_unpinned_key(self):
        forged = antidote_of(Ed25519PrivateKey.generate(), 1, self.fleet.export)
        for files in self.fleet.packs.values():
            files["antidote.ad"] = forged
        self.refused("antidote.ad: no key pinned for ops verifies it")

    def test_antidote_signed_by_a_unit_key(self):
        forged = antidote_of(
            self.fleet.keys["unit-a"], 1, self.fleet.export, operator="unit-a"
        )
        for files in self.fleet.packs.values():
            files["antidote.ad"] = forged
        self.refused("antidote.ad: no key pinned for unit-a verifies it")

    def test_operator_revoked(self):
        self.fleet.operators_text = f"ops {public_hex(self.fleet.op)} revoked\n"
        self.refused("antidote.ad: signed by ops's revoked key")

    def test_operator_revoked_after_an_active_line(self):
        op = public_hex(self.fleet.op)
        self.fleet.operators_text = f"ops {op} active\nops {op} revoked\n"
        self.refused("antidote.ad: signed by ops's revoked key")

    def test_antidote_malformed(self):
        for files in self.fleet.packs.values():
            files["antidote.ad"] = files["antidote.ad"] + b"x"
        self.refused(
            "antidote.ad: its size does not match the declared length and one signature"
        )
        for files in self.fleet.packs.values():
            files["antidote.ad"] = files["antidote.ad"].replace(
                b"REPRIEVE-ANTIDOTE 1", b"REPRIEVE-ANTIDOTE 2"
            )
        self.refused("antidote.ad: not a version 1 antidote")

    def test_antidote_is_not_the_origins_case(self):
        other = export_of(
            case_lines("local", "LOCAL, UNPROVEN", "yes", REQUEST[:-1], FAULT),
            REQUEST[:-1],
        )
        forged = antidote_of(self.fleet.op, 1, other)
        for files in self.fleet.packs.values():
            files["antidote.ad"] = forged
        self.refused("antidote.ad: its case is not unit-a's export.case")

    def test_antidote_for_another_executable(self):
        forged = antidote_of(self.fleet.op, 1, self.fleet.export, target="cd" * 32)
        for files in self.fleet.packs.values():
            files["antidote.ad"] = forged
        self.refused("antidote.ad: target-sha256 is not the case's binary-sha256")

    def test_receiver_pins_another_operator(self):
        other = public_hex(Ed25519PrivateKey.generate())
        self.fleet.packs["unit-c"]["operators"] = f"ops {other} active\n".encode()
        self.refused("unit-c/operators: does not pin exactly the trusted operator key")

    def test_receiver_pins_an_extra_operator(self):
        other = public_hex(Ed25519PrivateKey.generate())
        self.fleet.packs["unit-c"]["operators"] += f"ops2 {other} active\n".encode()
        self.refused("unit-c/operators: does not pin exactly the trusted operator key")

    def test_receiver_not_proven(self):
        self.edit(
            "unit-c",
            "received.meta",
            b"status: IMPORTED, PROVEN",
            b"status: IMPORTED, UNPROVEN",
        )
        self.refused("unit-c: received.meta: not stored IMPORTED, PROVEN and armed")

    def test_receiver_minimised_not_bound(self):
        self.fleet.packs["unit-c"]["minimised.bin"] = MINIMISED[:-1]
        self.refused("unit-c: minimised.bin")

    def test_receiver_for_another_executable(self):
        self.edit(
            "unit-c",
            "received.meta",
            b"binary-sha256: " + b"ab" * 32,
            b"binary-sha256: " + b"cd" * 32,
        )
        self.refused(
            "unit-c: received.meta: binary-sha256 differs from the exported case"
        )

    def test_receiver_log_without_its_reproof(self):
        self.edit(
            "unit-c",
            "reprieved.log",
            b"  re-proof case-0: FATAL ALONE 3/3; armed\n",
            b"",
        )
        self.refused(
            "unit-c/reprieved.log: not exactly one case-0 verdict line"
        )

    def test_receiver_log_with_a_crash(self):
        self.fleet.packs["unit-c"]["reprieved.log"] += (
            b"case 1: pid 90 (radio_rm) faulted\n  faulting thread 1\n"
        )
        self.refused(
            "unit-c/reprieved.log: 1 fault line(s), but unit.txt has 0 lost send(s)"
        )

    def test_receiver_lost_a_send(self):
        self.edit("unit-c", "unit.txt", SENT_REFUSED.encode(), SENT_LOST.encode())
        self.refused("unit-c/unit.txt: a receiver lost a send to a crash")

    def test_origin_did_not_die(self):
        self.edit("unit-a", "unit.txt", SENT_LOST.encode(), SENT_REFUSED.encode())
        self.refused(
            "unit-a/unit.txt: the origin's first poison did not kill the service"
        )

    def test_origin_died_twice(self):
        self.edit("unit-a", "unit.txt", SENT_REFUSED.encode(), SENT_LOST.encode())
        self.refused("unit-a/unit.txt: 2 lost send(s)")

    def test_origin_log_with_a_second_fault(self):
        self.fleet.packs["unit-a"]["reprieved.log"] += (
            b"case 1: pid 90 (radio_rm) faulted\n"
        )
        self.refused(
            "unit-a/reprieved.log: 2 fault line(s), but unit.txt has 1 lost send(s)"
        )

    def test_a_poison_admitted(self):
        self.edit(
            "unit-b",
            "unit.txt",
            SENT_REFUSED.encode(),
            b"send poison.id3: ok: radio_rm_write: wrote 47 bytes",
        )
        self.refused("unit-b/unit.txt: a poison was admitted")

    def test_a_good_tag_not_served(self):
        self.edit(
            "unit-b",
            "unit.txt",
            SENT_GOOD.encode(),
            b"send good.id3: refused: radio_rm_write: write failed: Bad message",
        )
        self.refused("unit-b/unit.txt: a good tag was not served")

    def test_a_send_line_not_understood(self):
        self.fleet.packs["unit-b"]["unit.txt"] += b"send poison.id3: maybe: ?\n"
        self.refused(
            "unit-b/unit.txt: a send line that is not 'send <tag>: ok|refused|lost: ...'"
        )

    def test_campaign_with_a_crash(self):
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(
            Fleet.N,
            crashes=1,
            refused=Fleet.N - 1,
            poison_lost=1,
            poison_ebadmsg=Fleet.N - 1,
        )
        self.refused("unit-c/campaign.txt: crashes=1, expected 0")

    def test_campaign_counts_unexpected(self):
        n = Fleet.N
        for change, fragment in (
            (dict(refused=n - 1), f"refused={n - 1}, expected {n}"),
            (dict(rewound=1), "rewound=1, expected 0"),
            (
                dict(good_answered=2 * n - 1),
                f"good_answered={2 * n - 1}, expected {2 * n}",
            ),
            (dict(poison_admitted=1), "poison_admitted=1, expected 0"),
            (dict(core_files_new=1), "core_files_new=1, expected 0"),
            (dict(cases=1), "cases=1, expected 0"),
            (dict(same_pid="no"), "same_pid=no, expected yes"),
            (dict(arm="door"), "arm=door, expected armed"),
        ):
            with self.subTest(change=change):
                self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(n, **change)
                self.refused(f"unit-c/campaign.txt: {fragment}")

    def test_campaign_missing_a_count(self):
        self.edit("unit-c", "campaign.txt", b" core_files_new=0", b"")
        self.refused("its counts are not exactly the campaign's")

    def test_campaign_suite_failed(self):
        self.edit("unit-c", "campaign.txt", b": 0 failed", b": 1 failed")
        self.refused(
            "unit-c/campaign.txt: not one CAMPAIGN line and the suite's '0 failed' line"
        )

    def test_campaign_n_differs_between_units(self):
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N + 1)
        self.refused(f"unit-c/campaign.txt: n={Fleet.N + 1}, but unit-a's is {Fleet.N}")

    def test_no_unit_declines(self):
        b = self.fleet.packs["unit-b"]
        del b["harmless.ad"], b["declined.meta"]
        self.edit("unit-b", "unit.meta", b"harmless: yes", b"harmless: no")
        self.refused("1 unit offered the signed harmless case, not 0")

    def test_two_units_decline(self):
        c, b = self.fleet.packs["unit-c"], self.fleet.packs["unit-b"]
        c["harmless.ad"], c["declined.meta"] = b["harmless.ad"], b["declined.meta"]
        self.edit("unit-c", "unit.meta", b"harmless: no", b"harmless: yes")
        self.refused("1 unit offered the signed harmless case, not 2")

    def test_declined_case_armed(self):
        self.edit("unit-b", "declined.meta", b"armed: no", b"armed: yes")
        self.refused(
            "unit-b/declined.meta: not stored IMPORTED, NOT REPRODUCED, unarmed"
        )

    def test_declined_case_with_another_verdict(self):
        self.edit("unit-b", "declined.meta", b"crashes: 0/3", b"crashes: 1/3")
        self.refused(
            "unit-b/declined.meta: no NOT REPRODUCED re-proof with 0/3 crashes"
        )

    def test_declined_case_is_not_the_harmless_case(self):
        self.edit(
            "unit-b",
            "declined.meta",
            hashlib.sha256(GOOD).hexdigest().encode(),
            b"0" * 64,
        )
        self.refused(
            "unit-b/declined.meta: request-sha256 differs from the harmless case"
        )

    def test_declined_log_without_its_reproof(self):
        self.edit(
            "unit-b",
            "reprieved.log",
            b"  re-proof case-1: NOT REPRODUCED 0/3; not armed\n",
            b"",
        )
        self.refused(
            "unit-b/reprieved.log: not exactly one case-1 verdict line"
        )

    def test_harmless_case_differs_from_the_origins(self):
        self.fleet.packs["unit-b"]["harmless.ad"] = antidote_of(
            self.fleet.op, 3, self.fleet.good_case
        )
        self.refused("unit-b/harmless.ad: differs from unit-a's")

    def test_harmless_case_not_after_the_antidote(self):
        harmless = antidote_of(self.fleet.op, 1, self.fleet.good_case)
        self.fleet.packs["unit-a"]["harmless.ad"] = harmless
        self.fleet.packs["unit-b"]["harmless.ad"] = harmless
        self.refused("harmless.ad: sequence 1 is not above the antidote's 1")

    def test_harmless_case_is_the_poison(self):
        harmless = antidote_of(self.fleet.op, 2, self.fleet.export)
        self.fleet.packs["unit-a"]["harmless.ad"] = harmless
        self.fleet.packs["unit-b"]["harmless.ad"] = harmless
        self.refused("harmless.ad: its request is the poison's")

    def test_a_pack_under_another_units_directory(self):
        self.fleet.write()
        b, c = self.fleet.dir / "unit-b", self.fleet.dir / "unit-c"
        b.rename(self.fleet.dir / "swap")
        c.rename(b)
        (self.fleet.dir / "swap").rename(c)
        with self.assertRaises(verify.Refused) as caught:
            verify.verify_fleet(
                self.fleet.dir,
                self.fleet.roster,
                self.fleet.operators,
                self.fleet.pins_path,
                say=lambda line: None,
            )
        self.assertIn("unit-b/MANIFEST: signed as unit-c", str(caught.exception))

    def test_origin_not_first_in_a_complete_order(self):
        self.edit("unit-a", "unit.meta", b"order: 1", b"order: 3")
        self.edit("unit-c", "unit.meta", b"order: 3", b"order: 1")
        self.refused("the first unit is not the one origin")

    def test_unit_meta_refusals(self):
        for unit, old, new, fragment in (
            (
                "unit-c",
                b"reprieve-fleet-unit: 1",
                b"reprieve-fleet-unit: 2",
                "not a fleet unit record",
            ),
            (
                "unit-c",
                b"harmless: no\n",
                b"harmless: no\nextra: 1\n",
                "not its five keys",
            ),
            ("unit-c", b"order: 3", b"order: 03", "no order"),
            ("unit-c", b"role: receiver", b"role: unknown", "no role"),
            ("unit-c", b"harmless: no", b"harmless: maybe", "no harmless offer"),
            (
                "unit-a",
                b"harmless: no",
                b"harmless: yes",
                "the origin is never offered",
            ),
        ):
            with self.subTest(new=new):
                self.setUp()
                self.edit(unit, "unit.meta", old, new)
                self.refused(f"{unit}/unit.meta: {fragment}")

    def test_manifest_without_a_unit_record(self):
        del self.fleet.packs["unit-c"]["unit.meta"]
        self.refused("unit-c/MANIFEST: lists no unit.meta")

    def test_antidote_header_malformed(self):
        for files in self.fleet.packs.values():
            files["antidote.ad"] = files["antidote.ad"].replace(
                b"sequence: 1\n", b"sequence: 01\n"
            )
        self.refused("antidote.ad: a malformed header")

    def test_harmless_case_under_another_operator(self):
        other = Ed25519PrivateKey.generate()
        harmless = antidote_of(other, 2, self.fleet.good_case, operator="ops2")
        self.fleet.packs["unit-a"]["harmless.ad"] = harmless
        self.fleet.packs["unit-b"]["harmless.ad"] = harmless
        self.fleet.operators_text += f"ops2 {public_hex(other)} active\n"
        for unit in ("unit-b", "unit-c"):
            self.fleet.packs[unit]["operators"] = self.fleet.operators_text.encode()
        self.refused("harmless.ad: signed by operator ops2, not the antidote's ops")

    def test_harmless_case_signed_by_an_unpinned_key(self):
        harmless = antidote_of(Ed25519PrivateKey.generate(), 2, self.fleet.good_case)
        self.fleet.packs["unit-a"]["harmless.ad"] = harmless
        self.fleet.packs["unit-b"]["harmless.ad"] = harmless
        self.refused("harmless.ad: no key pinned for ops verifies it")

    def test_harmless_case_for_another_executable(self):
        harmless = antidote_of(self.fleet.op, 2, self.fleet.good_case, target="cd" * 32)
        self.fleet.packs["unit-a"]["harmless.ad"] = harmless
        self.fleet.packs["unit-b"]["harmless.ad"] = harmless
        self.refused("harmless.ad: not for the antidote's executable")

    def test_harmless_case_naming_another_executable(self):
        case = self.fleet.good_case.replace(
            b"binary-sha256: " + b"ab" * 32, b"binary-sha256: " + b"cd" * 32
        )
        harmless = antidote_of(self.fleet.op, 2, case)
        self.fleet.packs["unit-a"]["harmless.ad"] = harmless
        self.fleet.packs["unit-b"]["harmless.ad"] = harmless
        self.refused("harmless.ad: its case names another executable")

    def test_receiver_log_without_the_import(self):
        self.edit(
            "unit-c",
            "reprieved.log",
            b"  import: stored as case-0, IMPORTED, UNPROVEN, not armed\n",
            b"",
        )
        self.refused("unit-c/reprieved.log: not exactly one case-0 stored line")

    def test_receiver_log_lines_out_of_order(self):
        stored = b"  import: stored as case-0, IMPORTED, UNPROVEN, not armed\n"
        started = b"  import case-0: re-proof in flight (pid 81)\n"
        self.edit("unit-c", "reprieved.log", stored + started, started + stored)
        self.refused("unit-c/reprieved.log: case-0's lines are out of order")

    def test_receiver_log_line_twice(self):
        stored = b"  import: stored as case-0, IMPORTED, UNPROVEN, not armed\n"
        self.edit("unit-c", "reprieved.log", stored, stored + stored)
        self.refused("unit-c/reprieved.log: not exactly one case-0 stored line")

    def test_declined_stored_before_the_armed_verdict(self):
        log = self.fleet.packs["unit-b"]["reprieved.log"].decode().split("\n")
        first = [i for i, x in enumerate(log) if "case-1" in x and "stored" in x][0]
        line = log.pop(first)
        verdict = [i for i, x in enumerate(log) if x.startswith("  re-proof case-0")][0]
        log.insert(verdict, line)
        self.fleet.packs["unit-b"]["reprieved.log"] = "\n".join(log).encode()
        self.refused("case 1 is stored before case 0 has its verdict")

    def test_received_case_number(self):
        self.edit("unit-c", "received.meta", b"case: 0\n", b"case: 2\n")
        self.refused("unit-c: received.meta: not case 0")

    def test_declined_case_number(self):
        self.edit("unit-b", "declined.meta", b"case: 1\n", b"case: 0\n")
        self.refused("unit-b/declined.meta: not case 1")

    def test_receiver_undriven_not_zero(self):
        self.edit("unit-c", "received.meta", b"undriven: 0\n", b"undriven: 1\n")
        self.refused("unit-c: received.meta: undriven is 1, not 0")

    def test_declined_undriven_not_zero(self):
        self.edit("unit-b", "declined.meta", b"undriven: 0\n", b"undriven: 2\n")
        self.refused("unit-b/declined.meta: undriven is 2, not 0")

    def test_secure_pack_without_an_undriven_count(self):
        self.fleet_of(policy="secure")
        self.edit("unit-c", "received.meta", b"undriven: 0\n", b"")
        self.refused("unit-c: received.meta: undriven is None, not 0")

    @unittest.skipUnless(SYMLINKS, NO_SYMLINKS)
    def test_unit_directory_that_is_a_symlink(self):
        self.fleet.write()
        unit = self.fleet.dir / "unit-c"
        elsewhere = self.fleet.root / "elsewhere"
        unit.rename(elsewhere)
        unit.symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(verify.Refused) as caught:
            verify.verify_fleet(
                self.fleet.dir,
                self.fleet.roster,
                self.fleet.operators,
                self.fleet.pins_path,
                say=lambda line: None,
            )
        self.assertIn("unit-c: a symlinked directory", str(caught.exception))

    def refused_as_written(self, fragment):
        with self.assertRaises(verify.Refused) as caught:
            verify.verify_fleet(
                self.fleet.dir,
                self.fleet.roster,
                self.fleet.operators,
                self.fleet.pins_path,
                say=lambda line: None,
            )
        self.assertIn(fragment, str(caught.exception))

    def test_a_file_the_manifest_does_not_list(self):
        self.fleet.write()
        (self.fleet.dir / "unit-a" / "notes.txt").write_bytes(b"not sealed\n")
        self.refused_as_written("unit-a/ holds ")

    def test_a_stray_file_at_the_fleet_root(self):
        self.fleet.write()
        (self.fleet.dir / "notes.txt").write_bytes(b"not sealed\n")
        self.refused_as_written("notes.txt: a file at the fleet's root")

    def test_roster_and_operators_beside_the_packs(self):
        self.fleet.roster = self.fleet.dir / "roster"
        self.fleet.operators = self.fleet.dir / "operators"
        self.assertEqual(self.verdict()["units"], 3)

    def test_log_ending_mid_line(self):
        self.fleet.packs["unit-c"]["reprieved.log"] += b"  servi"
        self.refused("unit-c/reprieved.log: ends mid-line")

    def test_more_campaign_counts_unexpected(self):
        n = Fleet.N
        for change, fragment in (
            (dict(poison_lost=1), "poison_lost=1, expected 0"),
            (dict(poison_ebadmsg=n - 1), f"poison_ebadmsg={n - 1}, expected {n}"),
            (dict(good_sent=2 * n - 1), f"good_sent={2 * n - 1}, expected {2 * n}"),
            (dict(holder_restarts=1), "holder_restarts=1, expected 0"),
            (dict(service_runs=2), "service_runs=2, expected 1"),
            (dict(n=n + 1), f"n={n + 1}, expected {n}"),
        ):
            with self.subTest(change=change):
                self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(n, **change)
                self.refused(f"unit-c/campaign.txt: {fragment}")

    def test_main_verifies_a_fleet(self):
        self.fleet.write()
        argv = sys.argv
        sys.argv = [
            "verify.py",
            "--fleet",
            str(self.fleet.dir),
            "--roster",
            str(self.fleet.roster),
            "--operators",
            str(self.fleet.operators),
            "--pins",
            str(self.fleet.pins_path),
            "--units",
            "3",
            "--n",
            str(Fleet.N),
        ]
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(verify.main(), 0)
            self.assertIn(
                f"3 units, {2 + 1 + 2 + 3 * Fleet.N} exposures to the poison, 1 crash",
                out.getvalue(),
            )
            digest = hashlib.sha256(self.fleet.pins_path.read_bytes()).hexdigest()
            self.assertIn(f"fleet-pins.json sha256 {digest}", out.getvalue())
            self.assertIn("NOT THE RUN OF RECORD", out.getvalue())
            sys.argv[-1] = str(Fleet.N + 1)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(verify.main(), 1)
        finally:
            sys.argv = argv

    def test_main_requires_the_pins(self):
        self.fleet.write()
        argv = sys.argv
        sys.argv = [
            "verify.py",
            "--fleet",
            str(self.fleet.dir),
            "--roster",
            str(self.fleet.roster),
            "--operators",
            str(self.fleet.operators),
        ]
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    verify.main()
            self.assertEqual(caught.exception.code, 2)
        finally:
            sys.argv = argv

    # the campaign's counts come from its own sends and supervisor log

    def test_campaign_cases_raised_together(self):
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(
            Fleet.N, cases=7, cases_before=7
        )
        self.refused("unit-c/campaign.txt: cases_before=7, expected 0")

    def test_campaign_origin_without_its_case(self):
        self.fleet.packs["unit-a"]["campaign.txt"] = campaign_of(Fleet.N, rearmed=1)
        self.refused("unit-a/campaign.txt: cases_before=0, expected 1")

    def test_campaign_rearmed_not_the_roles(self):
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, rearmed=1)
        self.refused("unit-c/campaign.txt: rearmed=1, expected 2")
        self.setUp()
        self.fleet.packs["unit-a"]["campaign.txt"] = campaign_of(
            Fleet.N, cases=1, cases_before=1
        )
        self.refused("unit-a/campaign.txt: rearmed=2, expected 1")

    def unshrunk_receiver(self, unit, rearmed):
        """unit's re-proof minimised nothing: its minimised bytes are the request."""
        pack = self.fleet.packs[unit]
        pack["minimised.bin"] = REQUEST
        meta = pack["received.meta"].decode()
        meta = meta.replace(
            f"minimised-bytes: {len(MINIMISED)}", f"minimised-bytes: {len(REQUEST)}"
        ).replace(
            "minimised-sha256: " + hashlib.sha256(MINIMISED).hexdigest(),
            "minimised-sha256: " + hashlib.sha256(REQUEST).hexdigest(),
        )
        pack["received.meta"] = meta.encode()
        pack["campaign.txt"] = campaign_of(Fleet.N, rearmed=rearmed)
        pack["campaign.log"] = pack["campaign.log"].replace(
            b"  spool: 2 case(s) re-armed", f"  spool: {rearmed} case(s) re-armed".encode()
        )

    def unshrunk_receivers(self, rearmed):
        """every receiver of the antidote minimised nothing."""
        self.unshrunk_receiver("unit-b", rearmed)
        self.unshrunk_receiver("unit-c", rearmed)

    def test_legacy_unshrunk_receiver_may_rearm_one_entry_or_two(self):
        # no policy pinned and not the run of record: the placeholder packs'
        # older supervisor counted the request twice when nothing shrank
        for rearmed in (1, 2):
            with self.subTest(rearmed=rearmed):
                self.setUp()
                self.unshrunk_receivers(rearmed)
                self.verdict()

    def test_pinned_policy_unshrunk_receiver_must_rearm_one_entry(self):
        for policy in ("baseline", "secure"):
            with self.subTest(policy=policy):
                self.fleet_of(policy=policy)
                self.unshrunk_receivers(1)
                self.verdict()
                self.fleet_of(policy=policy)
                self.unshrunk_receiver("unit-c", 2)
                self.refused("unit-c/campaign.txt: rearmed=2, expected 1")

    def test_run_of_record_unshrunk_receiver_must_rearm_one_entry(self):
        def of_record(rearmed):
            self.fleet_of()
            for files in self.fleet.packs.values():
                files["unit.meta"] = files["unit.meta"].replace(
                    b"record: no", b"record: yes"
                )
            self.fleet.pin_changes["record"] = True
            self.unshrunk_receiver("unit-c", rearmed)

        of_record(1)
        self.unshrunk_receiver("unit-b", 1)
        self.verdict()
        of_record(2)
        self.refused("unit-c/campaign.txt: rearmed=2, expected 1")

    def test_receivers_must_agree_on_the_rearmed_count(self):
        # legacy packs allow either count for an unshrunk receiver, but the same
        # one for every unshrunk receiver of the fleet
        self.fleet_of(units=4)
        self.unshrunk_receiver("unit-b", 1)
        self.unshrunk_receiver("unit-c", 1)
        self.unshrunk_receiver("unit-d", 2)
        self.refused("unit-d/campaign.txt: rearmed=2, but unit-b's is 1")
        self.fleet_of(units=4)
        for unit in ("unit-b", "unit-c", "unit-d"):
            self.unshrunk_receiver(unit, 2)
        self.verdict()

    def test_receivers_of_one_antidote_must_all_shrink_it_or_none(self):
        # a shrunk and an unshrunk receiver each have a self-consistent count,
        # but they cannot both have taken the same antidote
        for options in ({}, {"policy": "baseline"}, {"policy": "secure"}):
            with self.subTest(**options):
                self.fleet_of(**options)
                self.unshrunk_receiver("unit-c", 1)
                self.refused(
                    "unit-c/received.meta: its minimised form is the request, but "
                    "unit-b's differs from the request, on the same antidote"
                )
                self.fleet_of(**options)
                self.unshrunk_receiver("unit-b", 1)
                self.refused(
                    "unit-c/received.meta: its minimised form differs from the request, "
                    "but unit-b's is the request, on the same antidote"
                )

    def test_the_unit_a_check_is_made_once(self):
        source = Path(verify.__file__).read_text()
        self.assertEqual(source.count("secure policy: no unit-a denial evidence"), 1)

    def test_secure_policy_without_unit_a_refused_and_no_pass_line(self):
        self.fleet_of(policy="secure")
        fleet = self.fleet
        fleet.keys["unit-x"] = fleet.keys.pop("unit-a")
        fleet.signers["unit-x"] = fleet.signers.pop("unit-a")
        fleet.packs["unit-x"] = fleet.packs.pop("unit-a")
        fleet.packs["unit-x"]["unit.meta"] = fleet.packs["unit-x"]["unit.meta"].replace(
            b"unit: unit-a", b"unit: unit-x"
        )
        fleet.roster_text = fleet.roster_text.replace("unit-a ", "unit-x ")
        lines = []
        fleet.write()
        with self.assertRaises(verify.Refused) as caught:
            verify.verify_fleet(
                fleet.dir,
                fleet.roster,
                fleet.operators,
                fleet.pins_path,
                say=lines.append,
            )
        self.assertIn("the origin of a secure run is unit-a", str(caught.exception))
        self.assertEqual([line for line in lines if "policy: secure" in line], [])

    def test_shrunk_receiver_must_rearm_both_entries(self):
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, rearmed=1)
        self.fleet.packs["unit-c"]["campaign.log"] = self.fleet.packs["unit-c"][
            "campaign.log"
        ].replace(b"  spool: 2 case(s) re-armed", b"  spool: 1 case(s) re-armed")
        self.refused("unit-c/campaign.txt: rearmed=1, expected 2")

    def test_unshrunk_receiver_rearming_three_refused(self):
        self.unshrunk_receiver("unit-c", 3)
        self.refused("unit-c/campaign.txt: rearmed=3, expected 1 or 2")

    def test_campaign_armed_cases_not_one(self):
        self.fleet.packs["unit-b"]["campaign.txt"] = campaign_of(
            Fleet.N, armed_cases=2
        )
        self.refused("unit-b/campaign.txt: armed_cases=2, expected 1")

    def test_campaign_without_a_rearmed_count(self):
        self.edit("unit-c", "campaign.txt", b" rearmed=2", b"")
        self.refused("its counts are not exactly the campaign's")

    def test_campaign_n_raised_without_the_sends(self):
        n = 1000
        text = campaign_of(n, sends=[SENT_GOOD, SENT_REFUSED, SENT_GOOD] * Fleet.N)
        self.fleet.packs["unit-c"]["campaign.txt"] = text
        self.refused(
            f"unit-c/campaign.txt: its sends are not {n} poisons, each between two good tags"
        )

    def test_campaign_send_lost_but_counted_refused(self):
        sends = [SENT_GOOD, SENT_REFUSED, SENT_GOOD] * Fleet.N
        sends[1] = SENT_LOST
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, sends=sends)
        self.refused("unit-c/campaign.txt: 1 poison(s) lost to a crash")

    def test_campaign_send_admitted(self):
        sends = [SENT_GOOD, SENT_REFUSED, SENT_GOOD] * Fleet.N
        sends[4] = "send poison.id3: ok: radio_rm_write: wrote 47 bytes"
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, sends=sends)
        self.refused("unit-c/campaign.txt: a poison was admitted")

    def test_campaign_good_tag_not_served(self):
        sends = [SENT_GOOD, SENT_REFUSED, SENT_GOOD] * Fleet.N
        sends[0] = "send good.id3: lost: radio_rm_write: write failed: No such process"
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, sends=sends)
        self.refused("unit-c/campaign.txt: a good tag was not served")

    def test_campaign_line_not_a_send(self):
        sends = [SENT_GOOD, SENT_REFUSED, SENT_GOOD] * Fleet.N
        sends[2] = "free_kb=12"
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, sends=sends)
        self.refused("unit-c/campaign.txt: a line before its CAMPAIGN line that is not a send")

    def test_campaign_log_not_the_trial_log_continued(self):
        self.fleet.packs["unit-c"]["campaign.log"] = campaign_log_of(b"", 2)
        self.refused("unit-c/campaign.log: does not begin with the unit's reprieved.log")

    def test_campaign_log_rearmed_otherwise(self):
        log = self.fleet.packs["unit-c"]["reprieved.log"]
        self.fleet.packs["unit-c"]["campaign.log"] = campaign_log_of(log, 1)
        self.refused(
            "not exactly one spool line, one subscription and one matching death"
        )

    def test_campaign_log_with_a_crash(self):
        log = self.fleet.packs["unit-c"]["reprieved.log"]
        self.fleet.packs["unit-c"]["campaign.log"] = campaign_log_of(
            log, 2, faults="case 1: pid 90 (./radio_rm) faulted\n"
        )
        self.refused("unit-c/campaign.log: 1 fault line(s) in the campaign")

    def test_campaign_log_two_services_or_another_executable(self):
        log = self.fleet.packs["unit-c"]["reprieved.log"]
        second = f"  door: pid 91 subscribed; executable sha256 {BINARY}; 1 of 64 slots used\n"
        self.fleet.packs["unit-c"]["campaign.log"] = campaign_log_of(
            log, 2, faults=second
        )
        self.refused(
            "not exactly one spool line, one subscription and one matching death"
        )
        self.setUp()
        log = self.fleet.packs["unit-c"]["reprieved.log"]
        data = campaign_log_of(log, 2)
        at = data.rindex(BINARY.encode())
        self.fleet.packs["unit-c"]["campaign.log"] = (
            data[:at] + b"cd" * 32 + data[at + len(BINARY) :]
        )
        self.refused(
            "not exactly one spool line, one subscription and one matching death"
        )

    def test_campaign_log_ending_mid_line(self):
        self.fleet.packs["unit-c"]["campaign.log"] += b"  servi"
        self.refused("unit-c/campaign.log: ends mid-line")

    # every receiver faces the poison in its own trial, an exact count

    def test_receiver_never_faced_the_poison(self):
        self.edit("unit-c", "unit.txt", SENT_REFUSED.encode() + b"\n", b"")
        self.refused("unit-c/unit.txt: its poison sends were [], not ['refused']")

    def test_decliner_faced_the_poison_once(self):
        text = self.fleet.packs["unit-b"]["unit.txt"]
        self.fleet.packs["unit-b"]["unit.txt"] = text.replace(
            SENT_REFUSED.encode() + b"\n", b"", 1
        )
        self.refused(
            "unit-b/unit.txt: its poison sends were ['refused'], not ['refused', 'refused']"
        )

    def test_a_poison_send_added(self):
        self.fleet.packs["unit-c"]["unit.txt"] += SENT_REFUSED.encode() + b"\n"
        self.refused(
            "unit-c/unit.txt: its poison sends were ['refused', 'refused'], not ['refused']"
        )

    # the pins, held outside the packs, anchor the keys and the counts

    def test_pins_missing(self):
        self.fleet.write()
        self.fleet.pins_path.unlink()
        self.refused_as_written("fleet-pins.json: missing, or not a regular file")

    def test_a_whole_fleet_rekeyed_with_a_bigger_n(self):
        pins = self.fleet.current_pins()

        class Bigger(Fleet):
            N = 40

        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        self.fleet = Bigger(other.name)
        self.fleet.pins = pins
        self.refused("roster: not exactly the units and keys the pins hold")

    def test_a_forged_fourth_unit(self):
        self.fleet.pins = self.fleet.current_pins()
        self.fleet.keys["unit-d"] = Ed25519PrivateKey.generate()
        self.fleet.signers["unit-d"] = self.fleet.keys["unit-d"]
        self.fleet.packs["unit-d"] = dict(self.fleet.packs["unit-c"])
        self.fleet.packs["unit-d"]["unit.meta"] = Fleet.unit_meta(
            "unit-d", 4, "receiver", "no"
        )
        self.fleet.roster_text += f"unit-d {public_hex(self.fleet.keys['unit-d'])} active\n"
        self.refused("roster: not exactly the units and keys the pins hold")

    def test_roster_with_a_revoked_extra_key(self):
        other = public_hex(Ed25519PrivateKey.generate())
        self.fleet.pins = self.fleet.current_pins()
        self.fleet.roster_text += f"unit-c {other} revoked\n"
        self.refused("roster: not exactly the units and keys the pins hold")

    def test_pins_operator_key_differs(self):
        self.fleet.pin_changes["operators-sha256"] = "00" * 32
        self.refused("operators: not the operator key file the pins hold")

    def test_pins_counts_differ(self):
        for change, fragment in (
            (dict(n=7), f"n={Fleet.N}, but the pins hold 7"),
            (dict(exposures=1000), f"{2 + 2 + 1 + 3 * Fleet.N} exposures, but the pins hold 1000"),
            (dict(crashes=0), "1 crash(es), but the pins hold 0"),
        ):
            with self.subTest(change=change):
                self.setUp()
                self.fleet.pin_changes.update(change)
                self.refused(fragment)

    def test_pins_malformed(self):
        for change, fragment in (
            ({"reprieve-fleet-pins": 2}, "not version 1 fleet pins"),
            ({"n": "5"}, "n is not a whole number"),
            ({"n": True}, "n is not a whole number"),
            ({"exposures": 0}, "exposures is not a whole number"),
            ({"record": "no"}, "record is not true or false"),
            ({"run": "a b"}, "run is not a run name"),
            ({"units": {"unit-a": "xyz"}}, "units are not names and keys"),
            ({"operators-sha256": "ab"}, "operators-sha256 is not a SHA-256"),
            ({"extra": 1}, "not exactly its keys"),
        ):
            with self.subTest(change=change):
                self.setUp()
                self.fleet.pin_changes.update(change)
                self.refused(f"fleet-pins.json: {fragment}")
        self.setUp()
        self.fleet.write()
        self.fleet.pins_path.write_text("{not json")
        self.refused_as_written("fleet-pins.json: not JSON")

    # each pack says, under its seal, whether it is the run of record

    def test_record_marks(self):
        self.edit("unit-c", "unit.meta", b"record: no", b"record: maybe")
        self.refused("unit-c/unit.meta: no record mark")
        self.setUp()
        self.edit("unit-c", "unit.meta", b"record: no", b"record: yes")
        self.refused("the units disagree on whether this is the run of record")
        self.setUp()
        self.fleet.pin_changes["record"] = True
        self.refused("the pins say record true, the packs record no")

    def test_run_of_record_verifies(self):
        for unit in self.fleet.packs:
            self.edit(unit, "unit.meta", b"record: no", b"record: yes")
        self.fleet.pin_changes["record"] = True
        self.assertTrue(self.verdict()["record"])

    # NB1: the CAMPAIGN line must carry exactly its keys, none repeated

    def test_campaign_repeated_key_refused(self):
        self.edit("unit-a", "campaign.txt", b"crashes=0", b"crashes=7 crashes=0")
        self.refused("unit-a/campaign.txt: the crashes count is given twice")

    def test_campaign_unknown_key_refused(self):
        self.edit(
            "unit-a",
            "campaign.txt",
            b" cases_before=1",
            b" used_kb=812 free_after_kb=99 cases_before=1",
        )
        self.refused("its counts are not exactly the campaign's")

    # NB2: the label on a send line must be the outcome its own line gives

    def test_campaign_send_labeled_refused_but_lost(self):
        sends = [SENT_GOOD, SENT_REFUSED, SENT_GOOD] * Fleet.N
        sends[1] = "send poison.id3: refused: radio_rm_write: write failed: No such process"
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, sends=sends)
        self.refused("labelled refused, but")

    def test_trial_send_labeled_refused_but_served(self):
        self.edit(
            "unit-c",
            "unit.txt",
            SENT_REFUSED.encode(),
            b"send poison.id3: refused: radio_rm_write: wrote 47 bytes",
        )
        self.refused("labelled refused, but")

    # a send's writer text is one of exactly three lines, each with its label

    def campaign_with(self, index, line):
        sends = [SENT_GOOD, SENT_REFUSED, SENT_GOOD] * Fleet.N
        sends[index] = line
        self.fleet.packs["unit-c"]["campaign.txt"] = campaign_of(Fleet.N, sends=sends)

    def test_campaign_writer_line_not_one_of_the_three(self):
        for label, index, line in (
            ("served and refused in one line", 1,
             "send poison.id3: refused: radio_rm_write: wrote 47 bytes; write failed: Bad message"),
            ("no writer prefix", 1, "send poison.id3: refused: Bad message"),
            ("a served tag of another size", 0,
             "send good.id3: ok: radio_rm_write: wrote 9999 bytes"),
            ("a crash text with the refusal appended", 1,
             "send poison.id3: refused: radio_rm_write: write failed: No such process; Bad message"),
            ("a wrong prefix on a served tag", 0,
             "send good.id3: ok: other: wrote 47 bytes"),
            ("trailing text after the served line", 0,
             "send good.id3: ok: radio_rm_write: wrote 47 bytes and more"),
        ):
            with self.subTest(label=label):
                self.setUp()
                self.campaign_with(index, line)
                self.refused("campaign.txt: a send whose writer line is not one of")

    def test_trial_writer_line_not_one_of_the_three(self):
        self.edit(
            "unit-c",
            "unit.txt",
            SENT_REFUSED.encode(),
            b"send poison.id3: refused: radio_rm_write: write failed: No such process; Bad message",
        )
        self.refused("unit.txt: a send whose writer line is not one of")

    # every line of unit.txt is one of the lines the capture writes

    def test_unit_txt_lines_outside_the_template(self):
        for label, unit, old, new in (
            ("a send line with initial spaces", "unit-c", SENT_GOOD,
             SENT_GOOD + "\n  " + SENT_GOOD),
            ("a resend line", "unit-b", SENT_GOOD,
             SENT_GOOD + "\nresend poison.id3: ok: radio_rm_write: wrote 47 bytes"),
            ("free text", "unit-c", SENT_GOOD, SENT_GOOD + "\nall is well"),
            ("an empty line", "unit-c", SENT_GOOD, SENT_GOOD + "\n"),
            ("a case line with another verdict", "unit-c", CASE_ARMED,
             "case 0: IMPORTED, PROVEN, verdict FATAL ALONE 2/3, armed yes"),
            ("a take line with a short target", "unit-c", "target abababababababab",
             "target abababab"),
            ("a take line with a longer exit status", "unit-c", "(exit 0)", "(exit 12)"),
            ("a second role line", "unit-c", SENT_GOOD, SENT_GOOD + "\n" + ROLE_RECEIVER),
            ("the origin's lines on a receiver", "unit-c", SENT_GOOD, SENT_GOOD + "\n" + EXITED),
            ("the receiver's lines on the origin", "unit-a", SENT_GOOD, SENT_GOOD + "\n" + CASE_ARMED),
        ):
            with self.subTest(label=label):
                self.setUp()
                self.edit(unit, "unit.txt", old.encode(), new.encode())
                self.refused("unit.txt: a line that is not one of the lines the capture writes")

    def test_unit_txt_does_not_open_with_its_role_line(self):
        self.edit("unit-c", "unit.txt", ROLE_RECEIVER.encode() + b"\n", b"")
        self.refused("unit.txt: does not open with its role line")
        self.setUp()
        self.edit("unit-a", "unit.txt", ROLE_ORIGIN.encode(), ROLE_RECEIVER.encode())
        self.refused("unit.txt: does not open with its role line")

    def test_origin_unit_txt_lacks_a_required_line(self):
        for label, line in (("its exit status", EXITED), ("its operator line", SIGNED)):
            with self.subTest(label=label):
                self.setUp()
                self.edit("unit-a", "unit.txt", line.encode() + b"\n", b"")
                self.refused("unit.txt: the origin's note of")

    # the notes sit among the sends where the capture writes them

    def test_unit_txt_lines_out_of_order(self):
        o = [ROLE_ORIGIN, SENT_GOOD, SENT_LOST, EXITED, SENT_REFUSED, SENT_GOOD, SIGNED]
        c = [ROLE_RECEIVER, SENT_GOOD, TAKE_ANTIDOTE, CASE_ARMED, SENT_REFUSED, SENT_GOOD]
        b = c + [TAKE_HARMLESS, CASE_DECLINED, SENT_GOOD, SENT_REFUSED]
        for label, unit, lines in (
            ("the origin's exit noted before the lost send", "unit-a",
             [o[0], o[3], o[1], o[2], o[4], o[5], o[6]]),
            ("the origin's operator note before its sends", "unit-a",
             [o[0], o[6]] + o[1:6]),
            ("a refusal noted before the antidote is taken", "unit-c",
             [c[0], c[1], c[4], c[2], c[3], c[5]]),
            ("the antidote taken before the first good tag", "unit-c",
             [c[0], c[2], c[3], c[1], c[4], c[5]]),
            ("the good tag served before the poison", "unit-c",
             [c[0], c[1], c[2], c[3], c[5], c[4]]),
            ("both poison sends before the harmless case is declined", "unit-b",
             [b[0], b[1], b[2], b[3], b[4], b[9], b[5], b[6], b[7], b[8]]),
            ("both poison sends after the harmless case is declined", "unit-b",
             [b[0], b[1], b[2], b[3], b[5], b[6], b[7], b[4], b[8], b[9]]),
        ):
            with self.subTest(label=label):
                self.setUp()
                self.fleet.packs[unit]["unit.txt"] = ("\n".join(lines) + "\n").encode()
                self.refused("unit.txt: its lines are not in the order the capture writes them")

    # a receiver's take and case lines hold the origin's antidote, not only its shape

    def test_receiver_note_lines_differ_from_the_antidote(self):
        swapped = TAKE_ANTIDOTE + "\n" + CASE_ARMED
        for label, unit, old, new, fragment in (
            ("a harmless take and case for a unit never offered it", "unit-c", SENT_REFUSED,
             SENT_REFUSED + "\n" + TAKE_HARMLESS + "\n" + CASE_DECLINED,
             "a line that is not one of the lines the capture writes"),
            ("the harmless case said to be proved and armed", "unit-b", CASE_DECLINED,
             "case 1: IMPORTED, PROVEN, verdict FATAL ALONE 3/3, armed yes",
             "a line that is not one of the lines the capture writes"),
            ("the antidote's verdict line twice", "unit-c", SENT_REFUSED,
             SENT_REFUSED + "\n" + CASE_ARMED,
             "its take and case lines are not exactly"),
            ("a take line naming another target", "unit-c", "target abababababababab",
             "target 0000000000000000",
             "a line that is not one of the lines the capture writes"),
            ("the harmless take with another sequence", "unit-b", "operator ops sequence 2 target",
             "operator ops sequence 9 target",
             "a line that is not one of the lines the capture writes"),
            ("the antidote take with the harmless sequence", "unit-c", "operator ops sequence 1 target",
             "operator ops sequence 2 target",
             "a line that is not one of the lines the capture writes"),
            ("the offered harmless case not taken", "unit-b", TAKE_HARMLESS + "\n" + CASE_DECLINED + "\n", "",
             "its take and case lines are not exactly"),
            ("the antidote not taken", "unit-c", TAKE_ANTIDOTE + "\n" + CASE_ARMED + "\n", "",
             "its take and case lines are not exactly"),
            ("the case line before its take line", "unit-c", swapped,
             CASE_ARMED + "\n" + TAKE_ANTIDOTE,
             "its take and case lines are not exactly"),
        ):
            with self.subTest(label=label):
                self.setUp()
                self.edit(unit, "unit.txt", old.encode(), new.encode())
                self.refused(fragment)

    # the CAMPAIGN line's words are separated by single spaces

    def test_campaign_line_spacing(self):
        for label, old, new in (
            ("a double space", b" crashes=0", b"  crashes=0"),
            ("a trailing space", b" rearmed=1\n", b" rearmed=1 \n"),
        ):
            with self.subTest(label=label):
                self.setUp()
                self.edit("unit-a", "campaign.txt", old, new)
                self.refused("campaign.txt: its CAMPAIGN line is not single-spaced")

    # the campaign's added supervisor block has one subscription, one death

    def test_campaign_log_block_shape(self):
        died = b"  service: pid 90 died; slot freed; 0 of 64 slots used\n"
        for label, mutate in (
            ("a second service registers and dies", lambda d: d.replace(
                died,
                died
                + b"  service: pid 91 registered 1 ledger slot(s); 1 of 64 slots used\n"
                + b"  service: pid 91 died; slot freed; 0 of 64 slots used\n")),
            ("the service dies twice", lambda d: d.replace(died, died + died)),
            ("the door pid differs from the service's pid", lambda d: d.replace(
                b"  door: pid 90 subscribed", b"  door: pid 91 subscribed")),
            ("an import and a re-arm happen mid-campaign", lambda d: d.replace(
                b"  service: pid 90 died",
                b"  import: stored as case-9, IMPORTED, UNPROVEN, not armed\n"
                b"  re-proof case-9: FATAL ALONE 3/3; armed\n"
                b"  service: pid 90 died")),
            ("the final death line is dropped", lambda d: d.replace(died, b"")),
        ):
            with self.subTest(label=label):
                self.setUp()
                log = self.fleet.packs["unit-c"]["reprieved.log"]
                self.fleet.packs["unit-c"]["campaign.log"] = mutate(
                    campaign_log_of(log, 2)
                )
                self.refused(
                    "not exactly one spool line, one subscription and one matching death"
                )

    # Pins anchor: --pins-sha256 fails when the file's digest does not match

    def test_pins_sha256_mismatch_refused(self):
        self.fleet.write()
        with self.assertRaises(verify.Refused) as caught:
            verify.verify_fleet(
                self.fleet.dir,
                self.fleet.roster,
                self.fleet.operators,
                self.fleet.pins_path,
                say=lambda line: None,
                pins_sha256="0" * 64,
            )
        self.assertIn("not the published", str(caught.exception))

    def test_pins_sha256_matches(self):
        self.fleet.write()
        digest = hashlib.sha256(self.fleet.pins_path.read_bytes()).hexdigest()
        counts = verify.verify_fleet(
            self.fleet.dir,
            self.fleet.roster,
            self.fleet.operators,
            self.fleet.pins_path,
            say=lambda line: None,
            pins_sha256=digest,
        )
        self.assertEqual(counts["pins"], digest)
        self.assertEqual(counts["commit"], "0" * 40)

    def test_pins_without_a_commit(self):
        pins = self.fleet.current_pins()
        del pins["commit"]
        self.fleet.pins = pins
        self.refused("fleet-pins.json: not exactly its keys")

    def test_pins_commit_malformed(self):
        self.fleet.pin_changes["commit"] = "0" * 39
        self.refused("commit is not a commit id")
        self.setUp()
        self.fleet.pin_changes["commit"] = "zz" * 20
        self.refused("commit is not a commit id")

    def test_main_pins_sha256(self):
        self.fleet.write()
        digest = hashlib.sha256(self.fleet.pins_path.read_bytes()).hexdigest()
        argv = sys.argv
        base = [
            "verify.py",
            "--fleet",
            str(self.fleet.dir),
            "--roster",
            str(self.fleet.roster),
            "--operators",
            str(self.fleet.operators),
            "--pins",
            str(self.fleet.pins_path),
            "--units",
            "3",
            "--n",
            str(Fleet.N),
        ]
        try:
            sys.argv = base + ["--pins-sha256", digest]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verify.main(), 0)
            sys.argv = base + ["--pins-sha256", "0" * 64]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verify.main(), 1)
        finally:
            sys.argv = argv


if __name__ == "__main__":
    unittest.main()
