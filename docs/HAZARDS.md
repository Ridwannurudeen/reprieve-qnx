# Limits and hazards

Reprieve's claims are deliberately narrow. The list below is what the project
does **not** promise, plus the hazards a builder or a judge should keep in mind.
The positive claims are in [CLAIMS.md](CLAIMS.md); every limit here ties back to a
file or a design decision in this repository.

## Not claimed, and not true of this system

- **Not safety-certified.** Reprieve is a quality-managed reliability layer, not
  an ASIL/safety-certified component, and never runs inside a safety-certified
  path (`README.md` "Limits").
- **Not immunity, not a zero-day claim.** The door refuses only a request that is
  byte-identical to one already recovered (plus the re-proved
  minimised form of an imported case or of a `reprieved -P` local case). A *different* request that reaches the same bug is admitted
  and, if it kills the service, makes its own case. The case is the request, not
  the bug (`docs/PROTECT-YOURS.md` "Limits"; `build/pool_trials.sh`). The
  opt-in pre-admission check (below) tries such a request on a trial copy first,
  once a case is armed for the executable; a request that passes a fresh copy is
  still admitted.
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
  counts — never a QNX binary or a timing (`README.md` "Limits",
  `docs/BUILD.md`).
- **No public incident ran QNX.** Nothing here claims that any real-world
  incident involved QNX.

## Which request in flight becomes the case

This is the honesty boundary that matters most. Without a ledger slot per worker:

- a request is recovered only when **exactly one** client is blocked on the dead
  service; with several in flight, only a ledger slot per worker gives the
  faulting worker's own request;
- a server that answers a client **before** it finishes parsing can have the
  wrong request armed;
- on the client route, the supervisor reads the request from the sender's own
  send buffer when the service faults, and trusts that buffer to be readable
  and unchanged since the send. A ledger slot does not depend on the sender's
  buffer: each worker receives its request into its own slot in the service.

`docs/PROTECT-YOURS.md` sets out what each level of adoption gives and what it
does not.

## While the supervisor is down

A service that has already subscribed keeps the refusal table mapped in its own
address space, so it keeps refusing an armed request while the supervisor is
down. A service that has not yet subscribed (for example, one that only came up
after the supervisor stopped) admits every request until the supervisor returns
and its subscription is retried — its behaviour is then exactly what it would be
without Reprieve (`docs/PROTECT-YOURS.md` Level 2; `build/hardening_trials.sh`).

## The pre-admission check (opt-in, `reprieved -A`)

Off by default. With it on, once a case is armed for an executable, a request
the door does not refuse is first run against one trial copy of that executable
on a private device; a copy that faults or stops answering makes the request a
case of its own and the request is refused (`src/reprieved.c` `precheck_ask`,
`build/precheck_trials.sh`). Its limits:

- **Requests are delayed while the service is cautious.** Every request that
  the door does not refuse waits for a trial copy to start and answer, one check
  at a time (up to 8 waiting), and the service thread waits with it. A service
  stays cautious while any case is armed for its executable; a rebuilt or fixed
  executable whose code changed has a different digest and is not cautious.
- **A bug that needs the live service's state can pass a fresh copy.** The copy
  starts clean, so a request that faults only after earlier requests, or only
  with the live service's data, is answered by the copy and admitted. Then the
  existing path applies: one fault of the live service, one case, and the door
  refuses that request from then on.
- **Trial copies fault, and are counted.** A copy that faults is a sandbox
  process with no core dump, started for that one request; each is one line in
  the supervisor's log and in the engine's `precheck.log`, as re-proof copies
  are counted today. On the enforcing image the engine and its copies run in
  the re-proof's types under their own uids (1052, 1053-1084).
- **A hang is judged by a bound, and the refusal is permanent.** A copy that
  has not answered within 2 s is followed by a second copy; if that one also
  does not answer within 2 s, the request is declined and recorded
  `LOCAL, TRIAL HUNG`, and the door refuses those exact bytes for this build
  from then on, as for any armed case. A request that is legitimately slower
  than that on a fresh copy, or two slow starts in a row under load, would be
  refused for good until the case is disarmed or the build changes.
- **Declined cases are bounded.** They may fill the refusal table only up to
  192 of its 256 entries, so 64 stay for the cases of live faults; past that,
  a request a copy faults is admitted and logged. A declined case that could
  not be armed (for example, the spool write failed) is admitted, not refused,
  so the same request is not recorded again as a new case on every retry
  without ever being refused.
- **When the check cannot run, the request is admitted.** If the engine cannot
  start, dies, cannot drive its copy, the queue is full, a process still runs
  under a trial uid on the enforcing image, or no outcome arrives within 8 s,
  the request is admitted unchecked and logged, as it would be without the
  option; if it then kills the live service, that is the one-fault path above.
  The 8 s bound is per job: it runs from the moment the request at the head of
  the queue is queued or handed to the engine, so an engine that never asks
  for work cannot hold a service. A request behind others waits for each job
  ahead of it, and its own (up to two copies), each with its own 8 s bound. An engine that ends before it
  asks for work has every waiting request admitted unchecked; after 3 such
  engines in a row, none is started again until the supervisor restarts, and
  every check is admitted unchecked and logged. A waiting service that is
  signalled is let go and its request admitted, also logged. A service that
  dies while waiting is dropped from the queue; a request of its already on
  a copy is still recorded if the copy faults.
  A copy left alive by an engine that was killed holds the trial uids on the
  enforcing image until an operator removes it, and checks are admitted
  unchecked meanwhile.
- **Tested on the host only.** The guest trial (`build/precheck_trials.sh`)
  runs the stream, the repeat, the restart, a hung copy and a killed engine.
  The backstop expiring, an engine that ends before it asks, a signalled
  waiting service, a service that dies while waiting, the table room for
  declined cases and a declined case that did not arm are exercised only by
  the host harness (`build/test_precheck.py`), with stand-ins for the timer,
  the clock and the kernel calls.
- **Not inside a rewind window.** A rewind-enabled service does not ask for the
  check while a window is open: the message would close it, and rewind already
  survives the fault in place.
- **Not on a thread under a per-request deadline.** A thread that has called
  `reprieve_deadline_begin` and not yet `reprieve_deadline_end` does not ask
  for the check: the wait would count against its deadline, and a deadline
  that expired during the wait would fault the live service on that request
  and arm it, though a copy might have answered it. Its door still refuses
  armed requests.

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
