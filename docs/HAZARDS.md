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
  byte-identical to one already recovered (plus the re-proved
  minimised form of an imported case or of a `reprieved -P` local case). A *different* request that reaches the same bug is admitted
  and, if it kills the service, makes its own case. The case is the request, not
  the bug (`docs/PROTECT-YOURS.md` "Limits"; `build/pool_trials.sh`).
- **Not "never restarts".** The service restarts in the restart and door arms;
  only opt-in rewind keeps the same process alive, and only for a single-threaded
  service while a client holds the connection open (`docs/BUILD.md` "Rewind").
- **Not a fix for hang or memory deaths.** Reprieve recovers the request and
  arms the door; it does not detect or repair hangs or memory exhaustion. A
  service that opts in with a per-request deadline (`reprieve_deadline_begin`,
  `docs/PROTECT-YOURS.md` "Opt-in extras") turns a bounded spin into a case when
  the deadline passes, but a hang is still only caught where the service set
  that bound itself.
- **SIGABRT is a fault signal.** `abort()`, a failed `assert()`, a raised
  `SIGABRT`, and a deadline overrun all core and are recorded (and armed) as a
  case in every supervised process: SIGABRT is in the supervisor's fault set
  (`src/reprieved.c` `is_fault_signal`).
- **A stored poison is refused only once it is armed.** A request that is armed
  is refused at the door on every boot — including one the service itself
  persisted to a file and re-reads at start-up (`victim/radio_rm.c` `store=`;
  `build/bootloop_trials.sh`). A poison that is recorded but not yet armed (an
  import awaiting its re-proof) still kills the service again until the re-proof
  arms it (`docs/BUILD.md` "The re-proof", "The antidote"). The `store=`
  boot-loop demonstration requires the image without a security policy: on the
  enforcing image the victim has no filesystem write, so it cannot persist its
  store, and the trial refuses the typed image.
- **A re-proof runs the file at a path, and checks what it started.** The
  supervisor records the path of a service's executable (`/proc/<pid>/exefile`)
  when the service subscribes, and the re-proof starts its clean copies from that
  path. Before a copy counts, the supervisor digests the copy's mapped code and
  compares it with the case's `binary-sha256`. If the file at the path was
  replaced, the copies do not match, the re-proof ends UNPROVEN and the case is not
  armed (`build/door_trials.sh`, `src/reprieved.c` `copy_matches_binary`). The
  check is made when each copy starts, not continuously.
- **The executable digest covers executable segments only.** `exec_digest`
  hashes the ELF header and the executable `PT_LOAD` segments. A replacement with
  the same code and different read-only data digests the same, so it passes the
  re-proof copy check and binds the door as the original does (`docs/BUILD.md`
  "What the executable digest is").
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

A service that has already subscribed keeps the refusal table mapped in its own
address space, so it keeps refusing an armed request while the supervisor is
down. A service that has not yet subscribed (for example, one that only came up
after the supervisor stopped) admits every request until the supervisor returns
and its subscription is retried — its behaviour is then exactly what it would be
without Reprieve (`docs/PROTECT-YOURS.md` Level 2; `build/hardening_trials.sh`).

## The dumper slot

reprieved holds the QNX system's single dumper slot, so the stock core dump is
consumed by Reprieve's capture (a case is recorded, then termination continues)
and is not left beside the case while reprieved runs. Handing the core back off
so both can be kept is on the roadmap, not shipped here.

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
