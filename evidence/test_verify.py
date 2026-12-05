"""Tests for verify.py on synthetic packs: no QNX run and no SDK needed.

Run: python3 -m unittest discover -s evidence -p 'test_*.py'
"""

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import verify

REQUEST = bytes(range(47))
# A shorter still-crashing form of the request, as item 3's minimiser would
# produce: fewer bytes, so a legitimately different SHA-256.
MINIMISED = bytes(range(32))


def public_hex(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


FAULT = ("signal: 11", "fault-object: radio_rm", "fault-offset: 0x9f90")


def minimised_lines():
    return (
        f"minimised-bytes: {len(MINIMISED)}",
        "minimised-sha256: " + hashlib.sha256(MINIMISED).hexdigest(),
    )


def case_lines(origin, status, armed, request, extra=()):
    lines = [
        "case: 0",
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
    hexed = [" ".join(f"{b:02x}" for b in request[i : i + 16]) for i in range(0, len(request), 16)]
    body = ["REPRIEVE-CASE 1"] + lines + ["request:"] + [" " + h for h in hexed] + ["end"]
    return ("\n".join(body) + "\n").encode()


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
            "reprieved.log": (
                "case 0: pid 77 (radio_rm) faulted\n"
                "  thread 1: state 3 why 1 flags 0x1 signo 11\n"
                "  faulting thread 1\n"
                "  fault rip 0x28ac2b7f90 = /tmp/radio_rm +0x9f90 (load base 0x28ac2ae000)\n"
                f"  RECOVERED via client: {len(REQUEST)} bytes -> /tmp/spool/case-0.bin\n"
                "  record case-0.meta: LOCAL, UNPROVEN, armed yes: this machine saw it\n"
            ).encode(),
            "received.meta": (
                "reprieve-meta: 1\n"
                + "\n".join(
                    case_lines(
                        "import", "IMPORTED, PROVEN", "yes", REQUEST,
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

    def herd(self, sender=b"unit-a", receiver=b"unit-b", body_len=None, receiver_key=None):
        nonce = os.urandom(16).hex().encode()
        reph, seph = os.urandom(32).hex().encode(), os.urandom(32).hex().encode()
        rsig = (
            (receiver_key or self.b)
            .sign(verify.transcript(sender, receiver, nonce, reph, seph))
            .hex()
            .encode()
        )
        ssig = self.a.sign(verify.transcript(receiver, sender, nonce, reph, seph)).hex().encode()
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
        self.pack.roster_text = (
            f"unit-a {public_hex(self.pack.a)} revoked\nunit-b {public_hex(self.pack.b)} active\n"
        )
        self.pack.write()
        self.refused("revoked key")

    def test_mistyped_status_is_no_entry(self):
        self.pack.roster_text = (
            f"unit-a {public_hex(self.pack.a)} actve\nunit-b {public_hex(self.pack.b)} active\n"
        )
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
        self.log_with(b"  RECOVERED via client", b"  LOST: request not recovered\n  was")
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
                    "import", "IMPORTED, NOT REPRODUCED", "no", REQUEST,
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
                    "import", "IMPORTED, PROVEN", "yes", REQUEST,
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
                    "import", "IMPORTED, PROVEN", "yes", REQUEST,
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
                    "import", "IMPORTED, PROVEN", "yes", REQUEST,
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
                    "import", "IMPORTED, PROVEN", "yes", REQUEST,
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
                    "import", "IMPORTED, PROVEN", "yes", REQUEST,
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
        for line in ("minimised-sha256: " + "AB" * 32, "minimised-sha256: " + "ab" * 31, None):
            with self.subTest(line=line):
                extra = ("verdict: FATAL ALONE", "crashes: 3/3", f"minimised-bytes: {len(MINIMISED)}")
                if line is not None:
                    extra += (line,)
                self.pack.files["received.meta"] = (
                    "reprieve-meta: 1\n"
                    + "\n".join(case_lines("import", "IMPORTED, PROVEN", "yes", REQUEST, extra))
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
        self.refused(f"minimised.bin: {len(MINIMISED) - 1} bytes, but received.meta binds {len(MINIMISED)}")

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
                    "import", "IMPORTED, PROVEN", "yes", REQUEST,
                    ("verdict: FATAL ALONE", "crashes: 2/3") + minimised_lines(),
                )
            )
            + "\n"
        ).encode()
        self.pack.write()
        self.refused("received.meta: no FATAL ALONE re-proof with 3/3 clean-start crashes")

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


if __name__ == "__main__":
    unittest.main()
