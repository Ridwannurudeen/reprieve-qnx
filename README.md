# Reprieve

Reprieve stops a QNX service from dying twice on the same request: it recovers the
exact request that was in flight when a service crashed, writes it to a case file
before the dead process is torn down, and refuses that request at the door from
then on. Case files are exported and imported between machines, so one crash can
protect a whole fleet.

**The number.** Sent the same poison tag 1,000 times, a service under our own
relaunch loop crashed 1,000 times; behind Reprieve's door it crashed once and
refused the other 999 (`REPRIEVE_GUEST_PORT=<port> bash build/run_campaign.sh 1000 1`).
Across a fleet of twelve units: 1,214 exposures to the poison, one crash of the
running service, in the run of record, verified against its pins (see the
Evidence section).

Built for QNX 8.0 (SDP 8.0.6, with the 8.0.5 Introspection API). Runs entirely in
QEMU; no hardware is needed.

## How it works

```
 tower --UDP multicast--> tuner (untrusted sender, its own uid and security type)
                            |  write() is a QNX message: the tuner stays REPLY-blocked
                            v
   /dev/radio: radio-metadata resource manager + libid3tag + libreprieve
     ledger slot: each request is received straight into memory the supervisor can read
     door: every request is checked against the refusal table before it is parsed
                            ^
                            |  head unit (a second client that stays connected)

 reprieved: holds the system dumper slot through the Introspection API
   - a service faults: the kernel holds the dead process and notifies reprieved
   - recovers the request: from the one REPLY-blocked client, or from the ledger slot
   - writes case-N.bin and case-N.meta, fsynced, then lets termination continue
   - arms the door: the exact request bytes, bound to the SHA-256 of that executable
 reprieve-cases: /dev/reprieve/cases/N (read, export) and /dev/reprieve/import,
   a separate process so untrusted case files are never parsed inside reprieved
```

QNX makes this practical. A client that sends a message stays blocked until the
server replies, so the request is still in the client's memory when the server dies.
The Introspection API lets a supervisor take the dumper slot and read a held process
before it goes away. A sender that sends and exits at once (hit and run) leaves no
client to read, which is why a service can also link `libreprieve` and receive each
request into a ledger slot the supervisor reads instead.

## QNX capabilities

Each QNX facility Reprieve uses, where it lives in this repository, and what it buys:

| QNX capability | Where in this repository | What it buys |
|---|---|---|
| Introspection API dumper slot (QNX 8.0.5) | `src/reprieved.c` — `register_dumper_event()`, `cont_term()` | The kernel holds a faulting process and notifies `reprieved`, which reads the request and writes the case file before `_PROC_COREDUMP_CONT_TERM` lets termination continue. |
| Synchronous message passing (a REPLY-blocked sender) | `src/reprieved.c` — `read_from_client()`, `strip_io_header()` | With exactly one supported REPLY-blocked sender and an unchanged, readable send buffer, the supervisor can recover the pending request. [QNX buffer semantics](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/msgwrite.html). |
| Resource-manager framework (`dispatch` + `iofunc` + `resmgr_attach`) | `victim/radio_rm.c`; `src/reprieve_cases.c` | The door and the ledger sit on the same `/dev/radio` path the real service serves, and `/dev/reprieve/cases` (read) and `/dev/reprieve/import` (write) keep untrusted case parsing in a separate process. |
| Kernel-stamped sender identity and process introspection | `src/reprieved.c` — `proc_identity()`, `svc_alive()` | A service can register only its own memory (the kernel stamps the sender's pid), and a pid the kernel reuses inherits nothing, because each entry is keyed by pid and start time. |
| Security policy (`secpol` types and spawn credentials) | `src/reprieve_repro.c` — `spawn_copy()`; `build/secpol/*.policy` | On an enforcing image, re-proof copies run under their own least-privilege type and uid, and a copy that cannot be contained is not spawned at all. |
| Shared-memory handles between a service and its supervisor | `src/reprieve.c` — `door_subscribe()`, `reprieve_door_check()`; `include/reprieve.h` | The door matches against a mapped refusal table locally; subscription and periodic refresh contact the supervisor. [QNX shared-memory mechanism](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/shared_memory_handles.html). |

## Honest scope

- **QM, not safety-certified.** Reprieve is a quality-managed reliability layer,
  not an ASIL component. It never runs inside a safety-certified path.
- **Linked, not preloaded.** A service opts in by linking `libreprieve`. Reprieve does
  not inject itself into code that did not ask for it. Without the library the
  supervisor still recovers requests through the blocked client.
- **Exact bytes only.** The door refuses a request only when it is byte-identical to a
  recovered request that killed the same executable (same digest of its running
  code). It never matches patterns, and it never invents a return value: a refused
  request gets `EBADMSG`.
- **A fixed build is never bound.** Refusals are tied to the digest of the
  executable's own mapped code, taken from the process, not to a file at a path, so
  a patched or rebuilt binary starts with no refusals. A refusal is never bound to
  a file replaced under a running service. A re-proof, though, starts its clean
  copies from the path the supervisor read from `/proc/<pid>/exefile` when the
  service subscribed. The supervisor digests each copy's mapped code, and the copy
  counts only when that digest equals the case's `binary-sha256`. A file replaced
  at that path leaves the case UNPROVEN, never proven.
- **What a local crash proves.** Today a case arms when this machine saw that request
  in flight as the service died. A request that happened to be in flight when the
  service died for some other reason is refused too, until the executable changes.
  Proving a case on a sandbox copy before arming it is built: an imported case
  arms only after a clean-copy re-proof verdicts it FATAL ALONE on this machine
  (`reprieve-repro`), and a local crash arms on the request as it was in flight.
- **Which request is captured depends on the server.** Without a ledger slot per
  worker, the request is recovered only when exactly one client is waiting on the
  dead service; with two or more in flight, as on a busy thread pool, only a ledger
  slot per worker gives the faulting request. A server that answers a client before it finishes parsing
  can have the wrong request armed. [docs/PROTECT-YOURS.md](docs/PROTECT-YOURS.md)
  sets out what each level of adoption gives and what it does not.
- **Imported cases are not trusted.** A case from another machine is checked (format,
  lengths, digest, a known executable hash) and stored `IMPORTED, UNPROVEN`. It is
  never armed on the strength of what the file claims: it arms only on a FATAL
  ALONE re-proof, and stays `UNPROVEN` when the re-proof cannot run here.
- **No published performance or QNX binaries.** The QNX SDP licence bars publishing
  functional or performance evaluation results and QNX binaries, so this repository
  carries sources and instructions only.

## Status

| Component | State |
|---|---|
| 1. `reprieved` holds the dumper slot; the case is on disk before termination continues | done |
| 2. `libreprieve` ledger: each request received into memory the supervisor can read | done |
| 3. Proof on a sandbox copy before arming, with a three-way verdict | done |
| 4. Refusal at the door: exact bytes, bound to the digest of the running executable, kept across a supervisor restart | done |
| 5. Case files: `/dev/reprieve/cases/N`, export, import, forged-case rejection | done (an import arms after a FATAL ALONE re-proof on this machine) |
| 6. Demonstration stack: tower, untrusted tuner, `/dev/radio`, head unit | done |

Stretch goals now built:

- **Fleet in QEMU, one unit at a time.** unit-a's case, signed by a pinned
  operator, reaches the other units (unit-b to unit-l in the run of record) as a
  file (`build/run_fleet_capture.sh`).
  Each receiver stores it `IMPORTED, UNPROVEN`, then re-proves the case on its
  own copy and arms it only on a FATAL ALONE verdict; a clean start that cannot
  run leaves it `UNPROVEN` honestly. Separately, two supervisors on one guest
  transfer a case over an authenticated, encrypted Herd connection
  (`build/run_evidence.sh`). The units are never run together. The enforcing
  images arm an imported case the same way, with the re-proof engine and its
  copies under their own uids.
- **In-place rewind, opt-in.** The service survives the fatal request in the same
  process, with every client still connected, and that one request gets `EBADMSG`.
  When it cannot rewind safely, it says so and restarts once.

## The campaign

`build/run_campaign.sh` sends the same poison tag (`poison.id3`) N times to
`/dev/radio`, each copy between two good tags (`good.id3`), one sender at a time.
It runs three arms, each on a fresh service under the same plain relaunch loop,
with a head unit holding a connection throughout. Each send waits until the
service is back, so the restart arm's good-tag count says nothing about tags
sent while it restarts: a broadcast that arrives in that gap is lost. Counts per
arm, identical in three passes at N=100 and in one pass at N=1,000, on the
plain QEMU image; the runner fails on any other count:

| Arm | N | Crashes | Refused at the door | Rewound | Good tags answered |
|---|---|---|---|---|---|
| Restart only (no `reprieved`, no dumper, so no core files) | 100 | 100 | 0 | 0 | 200 of 200 (the harness waits out each restart) |
| Door | 100 | 1 | 99 | 0 | 200 of 200 |
| Door with rewind | 100 | 0 | 99 | 1 | 200 of 200 |
| Restart only | 1,000 | 1,000 | 0 | 0 | 2,000 of 2,000 (the harness waits out each restart) |
| Door | 1,000 | 1 | 999 | 0 | 2,000 of 2,000 |
| Door with rewind | 1,000 | 0 | 999 | 1 | 2,000 of 2,000 |

With opt-in rewind on this single-threaded service, the poison does not crash
it: the same process answered every request, and the head unit never
reconnected. That holds while a client keeps a connection open; once none does,
a service that has rewound restarts itself cleanly. Free space on `/data`,
where the spool and the harness's files live, is read before and after each
arm, and the runner fails if an arm uses more than a fixed 1,024 KB, a bound
that does not grow with N. The head unit's screen log is kept in RAM, outside
that count; the restart arm's own use grows with N (its relaunch loop logs one
line per run). The suite starts the stock dumper if the guest has none, stops it
for each arm, and leaves it stopped when it exits. Run one campaign on a guest at a
time; after an interrupted pass, wait for it to unwind or reboot the guest before
the next run.

## Evidence

`build/run_fleet_capture.sh` records units one at a time, never together: each
is a fresh enforcing (`secure`) QEMU image by default, or a plain one with
`REPRIEVE_FLEET_MODE=baseline`, booted alone, run, sealed and stopped before the
next is built. unit-a dies once under the poison, its supervisor records the
case, and the operator signs it as an antidote. Every other unit (unit-b to
unit-l in the run of record) takes the antidote from a file, re-proves it on its
own copy (`FATAL ALONE`, 3 of 3) and arms it; unit-b also declines an operator-signed harmless case (`NOT
REPRODUCED`, 0 of 3). Then every unit faces the campaign's `armed` arm on its
own case, under a supervisor restarted on a copy of its spool that re-arms the
door from the unit's own record: 100 poisons, each between two good tags,
every one refused, no crash. Only the antidote, the operator's public key and
the signed harmless case travel between units.

Each unit seals its own pack. `evidence/verify.py --fleet` checks the set with
Python and `cryptography` only, no QNX SDK: one pack per unit, each signed with
that unit's own key; the same operator-signed antidote, carrying unit-a's case,
in every pack; each receiver pinning exactly that operator; each unit's
verdicts, and its supervisor log agreeing with them; each campaign recounted
from its every send and its supervisor's log; and every count, down to "N
units, M exposures to the poison, one crash", against pins the capture run
writes outside the packs (`evidence/fleet-pins.json`: the units' keys, the
operator key's digest, the code commit and the counts). The verifier prints the
pins' SHA-256 and takes `--pins-sha256 <hex>` to fail unless it matches the
digest published with the run of record, in the submission text and in a signed
tag the maintainer makes on the commit that holds the pins. CI also checks, for
the run of record, that the code is unchanged since the commit the pins name
(see evidence/README.md). An exposure is one send of the
poison to a unit's live service; a crash is that service dying (each re-proof's
three crashing clean copies are its own runs and are not counted).
`.github/workflows/verify.yml` runs the verifier and its tests over the
committed packs in `evidence/packs/` on every push.
[evidence/README.md](evidence/README.md) lists every check, and what the packs
do not prove: among them, that the units ran one at a time, which the runner
does but the packs carry no clock to show.

The packs in `evidence/packs/` are the run of record: twelve units, 1,214
exposures to the poison, one crash of the running service. Each pack and the
pins say so in signed or pinned fields, the verifier's last line says it, and
[evidence/README.md](evidence/README.md) gives the code commit and the pins'
digest.

## For judges

Everything Reprieve claims is in [docs/CLAIMS.md](docs/CLAIMS.md), each with the
trial or file that shows it; [docs/HAZARDS.md](docs/HAZARDS.md) lists what is not
claimed. The headline claims, and how to check each one:

Prerequisites for the commands that boot a guest: the QNX SDK environment sourced in WSL,
`bash build/fetch_libid3tag.sh` then `bash build/build_libid3tag.sh` (the victim's parser), and a
booted guest (`bash build/build_secpol_image.sh build|boot <mode>`). The runners that drive one
guest read `REPRIEVE_GUEST_PORT`; `build/run_antidote_trials.sh` and the secure-image runners
read `REPRIEVE_SECPOL_PORT` instead.

| Claim | Where it is shown | How to check it |
|---|---|---|
| The supervisor writes the case to disk before the dead process is torn down | `src/reprieved.c`; `build/run_trials.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_trials.sh`; it ends `0 failed` |
| The door refuses the exact request bytes with `EBADMSG`; a rebuilt or fixed executable is never bound | `build/door_trials.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_door_trials.sh door` |
| 1,000 sends: 1,000 crashes alone vs 1 crash + 999 refused behind the door | `build/run_campaign.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_campaign.sh 1000 1` |
| An imported case arms only after a FATAL ALONE re-proof on the same machine | `build/run_antidote_trials.sh` | `REPRIEVE_SECPOL_PORT=<port> bash build/run_antidote_trials.sh plain 3` |
| A recovered case becomes a passing or failing regression test | `tools/case_to_test.py` | `REPRIEVE_GUEST_PORT=<port> bash build/run_case_test_trials.sh` |
| The committed evidence packs verify with Python and no QNX SDK | `evidence/verify.py` | the command below |

### Verify the committed packs (no QNX SDK)

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r evidence/requirements.txt
python evidence/verify.py --fleet evidence/packs \
  --roster evidence/packs/roster --operators evidence/packs/operators \
  --pins evidence/fleet-pins.json --units 12 --n 100 \
  --pins-sha256 "$(cat evidence/fleet-pins.sha256)"
```

This is the same check CI runs on every push, and it is the only check here that
needs no QNX SDP and no QEMU guest. It ends with `FLEET VERIFIED` and the packs'
counts. Whether the packs now committed are the run of record is not said here:
the verifier's last line and [evidence/README.md](evidence/README.md) state it,
and that file lists every check and what the packs do not prove.

### Quickstart

[docs/QUICKSTART.md](docs/QUICKSTART.md) takes one worked example —
`examples/pool_rm.c`, a thread-pool resource manager with a planted bug — from a
bare process to a door check and a ledger slot, and prints the pass/fail lines.

## Build and run

See [docs/BUILD.md](docs/BUILD.md): the QNX SDP and QEMU setup, the one-time
libid3tag cross-build, the recovery and door trials, and the demonstration stack.
To put a server of your own behind Reprieve, see
[docs/PROTECT-YOURS.md](docs/PROTECT-YOURS.md).

## Layout

| Path | What it is | Licence |
|---|---|---|
| `include/`, `src/reprieve.c` | `libreprieve`: the ledger and the door check a service links | MIT |
| `src/reprieved.c` | the supervisor daemon | MIT |
| `src/reprieve_cases.c` | the case-file resource manager | MIT |
| `src/sha256.c` | SHA-256, so the door needs no crypto library on the target | MIT |
| `src/reprieve_repro.c` | `reprieve-repro`, the re-proof engine: re-runs a request against clean-start copies and reports a verdict | MIT |
| `src/reprieve_antidote.c`, `src/antidote.h` | `reprieve-antidote`: a signed case file that travels one way, from the operator to a unit | MIT |
| `src/reprieve_herd.c`, `src/herd.c`, `src/herd.h` | `reprieve-herd`: sends and receives cases between vehicles over an authenticated, encrypted connection; the roster and handshake code | MIT |
| `src/rewind.c` | opt-in rewind: restores a single-threaded service in place after a fault | MIT |
| `src/svcslot.c`, `src/svcslot.h` | the supervisor's table of registered services | MIT |
| `markdown/` | the published codelab (a crash loop broken by one poison request) | MIT |
| `.github/` | the CI workflow that verifies the committed packs and runs the verifier's tests | MIT |
| `victim/` | the demonstration stack built on libid3tag 0.15.1b (CVE-2017-11550) | GPL-2.0-or-later |
| `examples/` | `pool_rm.c`, a thread-pool resource manager: the worked example for protecting your own server | MIT |
| `tools/` | test-fixture generators, `rm_send` (one request, one answer), `case_to_test.py` (a case into a regression test) and `evidence_sign` | MIT |
| `evidence/` | the evidence-pack verifier, which needs no QNX SDK, its tests, and the committed fleet packs (`evidence/packs/`) | MIT |
| `build/` | WSL cross-build and guest drivers (QNX SDP + QEMU) | MIT |
| `docs/` | build notes (private engineering notes are gitignored) | |

The demonstration victim is our own service. It uses the public libid3tag 0.15.1b
release, which carries a known, public bug (CVE-2017-11550, a NULL dereference on a
tag with an unknown text encoding); the fixed build applies Debian's patch for it.

## Impact

UN Regulation No. 155 (cybersecurity and cybersecurity management
systems) and No. 156 (software update management) both entered into force on
22 January 2021
([R155](https://eur-lex.europa.eu/eli/reg/2021/387/oj/eng),
[R156](https://eur-lex.europa.eu/eli/reg/2021/388/oj/eng)).
EU implementation dates depend on vehicle category and approval route; R156’s final phase covers new completed vehicles from 7 July 2029.
([R155 implementation](https://eur-lex.europa.eu/eli/reg/2019/2144/oj/eng),
[R156 Article 2](https://eur-lex.europa.eu/legal-content/EN/ALL/?uri=CELEX%3A32022R2236)).
QNX publishes that its
software is embedded in more than 275 million vehicles on the road
([QNX](https://www.nasdaq.com/press-release/qnx-embedded-technology-now-powering-more-275-million-vehicles-road-2025-12-16)).
PCA Cyber Security’s July 2025 PerfektBlue advisory describes vulnerabilities enabling one-click remote code execution through BlueSDK.
([Primary advisory](https://pcacybersecurity.com/resources/advisory/perfekt-blue)).
Reprieve addresses one slice of that problem: it recovers
the exact request that was in flight when a service crashed and refuses it at the
door after restart, so one poison does not become a repeating outage.

## Prior art

Reprieve stands on a long line of recovery research and claims none of these ideas
as new:

- **Restart:** microreboot (OSDI 2004), the MINIX 3 reincarnation server (DSN 2007),
  CuriOS (OSDI 2008), and QNX's own restart tools.
- **Rollback with an error reply:** Rx (SOSP 2005), STEM (USENIX 2005), ASSURE
  (ASPLOS 2009), and OSIRIS (DSN 2016), whose recovery windows close when a server
  sends any message; Reprieve's rewind adopts that rule.
- **Blaming and refusing the input, and sharing it:** Vigilante (SOSP 2005),
  Sweeper (EuroSys 2007), Bouncer (SOSP 2007), and Exchange's poison message queue.

Alongside that research,
[Crash Desk](https://github.com/Midknight56/crashdesk) turns a dumper-completion
notification into durable capsules and parses QNX core notes into symbols and
source lines, and
[coredump-workbench](https://github.com/yesheng701/coredump-workbench) pairs shared
symbols with QNX core analysis and GDB integration.

[Faultline](https://github.com/zuhairhalawa/faultline) combines fault injection, recovery diagnosis and service supervision.
[Phoenix](https://github.com/wongang2/qnx-phoenix-driver) restarts a camera driver after process death.
Reprieve focuses on automatic request capture and refusal after restart.
