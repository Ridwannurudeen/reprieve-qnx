# Limits and hazards

Reprieve's claims are deliberately narrow. The list below is what the project
does **not** promise, plus the hazards a builder or a judge should keep in mind.
The positive claims are in [CLAIMS.md](CLAIMS.md); every limit here ties back to a
file or a design decision in this repository.

## Not claimed, and not true of this system

- **Not safety-certified.** Reprieve is a quality-managed reliability layer, not
  an ASIL/safety-certified component, and never runs inside a safety-certified
  path (`README.md` "Honest scope").
- **Not immunity, not a zero-day claim.** The door refuses only a request that is
  byte-identical to one already recovered (plus an imported case's re-proved
  minimised form). A *different* request that reaches the same bug is admitted
  and, if it kills the service, makes its own case. The case is the request, not
  the bug (`docs/PROTECT-YOURS.md` "Limits"; `build/pool_trials.sh`).
- **Not "never restarts".** The service restarts in the restart and door arms;
  only opt-in rewind keeps the same process alive, and only for a single-threaded
  service while a client holds the connection open (`docs/BUILD.md` "Rewind").
- **Not a fix for hang or memory deaths.** Reprieve recovers the request and
  arms the door; it does not detect or repair hangs or memory exhaustion.
- **Stored-poison boot loops are not claimed away.** An imported case stays
  unproven until it is re-proved, but a request that is already armed will be
  refused at the door on every boot; anything beyond that is not promised
  (`docs/BUILD.md` "The re-proof", "The antidote").
- **Units are not shown running together.** The capture records units one at a
  time, each a fresh image booted alone, and the packs carry no clock to prove
  the order (`evidence/README.md` "What it does not prove").
- **No timing or evaluation of QNX software.** The QNX SDP licence bars
  publishing functional or performance evaluations and QNX binaries, so this
  repository carries sources, instructions and Reprieve's own records, logs and
  counts — never a QNX binary or a timing (`README.md` "Honest scope",
  `docs/BUILD.md`).
- **No public incident ran QNX.** Nothing here claims that any real-world
  incident involved QNX.

## Which request in flight becomes the case

This is the honesty boundary that matters most. Without a ledger slot per worker:

- a request is recovered only when **exactly one** client is blocked on the dead
  service; with several in flight, only a ledger slot per worker gives the
  faulting worker's own request;
- a server that answers a client **before** it finishes parsing can have the
  wrong request armed.

`docs/PROTECT-YOURS.md` sets out what each level of adoption gives and what it
does not.

## While the supervisor is down

The door admits every request, so the service behaves exactly as it would without
Reprieve (`docs/PROTECT-YOURS.md` Level 2; `build/hardening_trials.sh`).

## Licence hazards

- **QNX SDP.** Do not disassemble, decompile, `objdump`, strings-dump, debug or
  core any SDP binary; do not publish timings or evaluation results of QNX
  software. Build products stay on the builder's machine; private results go to
  `docs/*-private.md` (gitignored).
- **libid3tag.** The demonstration victim statically links libid3tag 0.15.1b,
  which is GPL-2.0-or-later, so everything in `victim/` is GPL-2.0-or-later
  (`victim/COPYING`, the full text). The rest of the project is MIT (`LICENSE`).

## Running the trials

- One QEMU guest at a time. Several runners share one VM lock; a runner that does
  not find the image it expects stops with a message instead of guessing.
- The campaign's restart arm loses any broadcast that arrives while the service
  is restarting; the "good tags answered" count therefore only ever means what
  the harness could observe (`README.md` "The campaign").
