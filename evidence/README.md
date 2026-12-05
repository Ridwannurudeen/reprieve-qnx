# Evidence pack: one demonstration run, checkable without the QNX SDK

An evidence pack is what one run of the demonstration leaves behind, sealed by
the unit that saw the crash. `verify.py` checks it on any machine with Python 3
and the `cryptography` package. It needs no QNX SDK and no QNX target.

## What is in a pack

| File | What it is |
|---|---|
| `demo.txt` | what the run did, in order, with each client's own answer |
| `case.meta` | unit-a's case record, as `reprieved` wrote it to its spool |
| `request.bin` | the recovered request, as `reprieved` wrote it |
| `export.case` | the same case exported from `/dev/reprieve/cases/0` |
| `reprieved.log` | unit-a's supervisor log for the run |
| `herd.up`, `herd.down` | both byte streams of the Herd transfer of that case from unit-a to unit-b, kept by a relay |
| `received.meta` | unit-b's record of the case it imported, re-proved and armed |
| `minimised.bin` | the minimised bytes unit-b's re-proof found and armed on |
| `MANIFEST`, `MANIFEST.sig` | the SHA-256 of every file above, signed by unit-a's Herd key |

The run (`build/evidence_guest.sh`): on one QEMU guest, unit-a runs `reprieved`
and `/dev/radio`. A good tag passes, the poison kills the service once, the
restarted service refuses the same bytes at the door, and a good tag still
passes. Then a second supervisor on an empty spool on the same guest, standing
for a second unit (unit-b), receives the case over the Herd on loopback and
stores it `IMPORTED, UNPROVEN`. unit-b then re-proves it on its own copy of the
executable: three clean starts each crash under the request (`FATAL ALONE`,
`3/3`), the request is minimised to the shortest still-crashing form the
bounded search finds (it may be the whole request), and the case is armed on
both: `IMPORTED, PROVEN`, `armed: yes`. unit-a seals the pack
with `tools/evidence_sign`.

## Verify a pack

You need the pack and the **roster**: the Herd roster that pins each unit's
public key. The roster is the trust anchor, so take it from a channel you trust,
not from the pack. The roster that `build/run_evidence.sh` brings back was made
on the same guest as the pack, so the check that script runs is anchored to
that guest: it shows the pack is whole and agrees with itself, not that anyone
independent vouches for the keys.

```sh
python3 -m pip install cryptography      # once; or your system's python3-cryptography
python3 evidence/verify.py <pack directory> --roster <roster file>
```

Each check prints `PASS`, and the last line says `VERIFIED`. The first failure
prints `FAIL` with its reason and exits 1. The verifier's own tests build packs
in memory and change them one way at a time. They need no QNX run:

```sh
python3 -m unittest discover -s evidence -p 'test_*.py'
```

## What verifying proves

- **Who sealed it:** `MANIFEST.sig` verifies under the key the roster pins as
  `active` for the manifest's signer, and every file has the digest the manifest
  signs. A file changed or swapped after sealing fails.
- **The case agrees with itself:** the export, the spool record and the request
  bytes agree. That covers the length, the SHA-256 and every record field. The
  supervisor's own log lines for that case agree with the record too: the
  faulting thread's signal (`signal:`), the fault site (`fault-object:` and
  `fault-offset:`), the recovery route, the byte count and the arming. The case
  is `LOCAL, UNPROVEN`.
- **The transfer was authenticated:** in the captured Herd handshake, the
  receiver's and the sender's Ed25519 signatures both verify under keys the
  roster pins as `active`. Each signature covers this connection's nonce, both
  names and both ephemeral keys. The sender is the unit that sealed the pack,
  and the encrypted body is exactly `export.case`'s length.
- **The receiver armed it only after a re-proof:** unit-b's record is
  `IMPORTED, PROVEN`, `armed: yes`, with `verdict: FATAL ALONE` and
  `crashes: 3/3`, and the same request and executable digests as the exported
  case. A record without that verdict, or not armed, fails. The record binds
  the length and SHA-256 of the minimised bytes it armed on; `minimised.bin`
  must have exactly that length and digest, and must be the request or the
  request with bytes removed; when shorter, it has another digest. The
  verifier says which: unreduced, or how many bytes were removed.

## What it does not prove

- **That the encrypted body is `export.case`.** The body key exists only inside
  the two units for the length of the connection, so no one else can decrypt
  the capture. The match in length is all the pack shows.
- **Anything a dishonest sealer could not also write.** The signature says which
  unit's key sealed the pack, not that the run happened as `demo.txt` says. The
  log, the records and the transcript of a run are only as true as that unit.
- **That the request kills the service again.** unit-a's case is
  `LOCAL, UNPROVEN`: one unit saw this request in flight when the service died.
  unit-b's record says its re-proof crashed three clean starts, but the pack
  holds that record, not the run: it is only as true as the units. Checking it
  means re-running the re-proof on the QNX target. To check the request against
  a build yourself, `tools/case_to_test.py` turns the case into a regression
  test (see `docs/BUILD.md`).
- **Which executable it was.** `binary-sha256` is the digest of the running
  code, as the supervisor read it from the process. It is not a published
  binary, and this repository publishes none.

## Make a pack

On a guest set up as in `docs/BUILD.md`, from WSL:

```sh
REPRIEVE_GUEST_PORT=<port> bash build/run_evidence.sh [name]
```

This builds, runs the demonstration on the guest and brings back the pack and
the roster to `evidence/runs/<name>/`. The private keys stay on the guest and
are deleted with its copy of the run. It then verifies the pack with an emptied
environment and only the system's Python, runs the tests, and checks that the
pack with one request byte changed is refused. `evidence/runs/` is not tracked:
a pack holds the results of a run on QNX, which the SDP licence does not let
this repository publish.
