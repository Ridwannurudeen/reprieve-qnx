# Reprieve

**No QNX service should die twice on the same request.**

Reprieve is a crash supervisor for QNX 8.0 services. No rules to write. The
crash writes the refusal. When a QNX service dies on a request, Reprieve
recovers that exact request, writes it to a case file before the dead process
is torn down, and refuses it at the door from then on. The case can travel to
other units as a signed antidote, and each unit proves it on clean copies of its
own executable before it arms.

**Why QNX.** The sender is still blocked, holding the exact bytes. The kernel
kept the evidence. Capture needs no change to the service when one client is
waiting; refusal is one call the service makes
([`victim/radio_rm.c:152`](victim/radio_rm.c#L152)). The trade-off: capture
holds the system's single dumper slot, so while Reprieve runs the stock core
dump is not kept beside the case ([Limits](#limits)).

| One poison tag, sent 1,000 times (plain image) | Crashes | Refused at the door |
|---|---|---|
| Restart only, under our own relaunch loop | 1,000 | 0 |
| Reprieve | 1 | 999 |

**One-byte variants: 9 of 9 refused.** After the first fault, a request can be tried on a fresh
copy of the service first, so a variant that reaches the same bug faults the
copy, not the live service. Opt-in (`reprieved -A`): in its trial, after one
live fault, 9 of 9 one-byte variants are refused and 10 of 10 good tags answered,
on the plain and the enforcing images ([claim 16a](docs/CLAIMS.md)).

**The fleet:** 12 units, recorded one at a time on an enforcing security policy.
One live service crashed once. The eleven other units each proved the fault on
clean copies of their own executable, then refused the request at the door
before parsing: 1,214 exposures to the poison, 1 crash. Signed, pinned and
verified in CI.

The bug is real: CVE-2017-11550 in libid3tag 0.15.1b, the public ID3 parser our
demonstration radio service links. Built for QNX 8.0 (SDP 8.0.6, with the 8.0.5
Introspection API) and run in QEMU; no hardware is needed. Runs on both
architectures QNX ships on: x86_64 and aarch64; rewind is x86_64 only; the fleet
run of record is x86_64.

**Watch the film:** https://youtu.be/XsTiynEt1-g (notes in
[evidence/README.md, "The film"](evidence/README.md#the-film)).

### Verify in one minute, without QNX

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r evidence/requirements.txt
python evidence/verify.py --fleet evidence/packs \
  --roster evidence/packs/roster --operators evidence/packs/operators \
  --pins evidence/fleet-pins.json --units 12 --n 100 \
  --pins-sha256 9f4c3ca81f955afda29e61ce1ca8b263a267dc75499177c70f745b482ccd811d
```

The digest is written out so the check does not trust this checkout: compare it
with the one published in the Devpost entry and on the film's end card. The
signed tag `reprieve-run-of-record-2026-12-11` holds the same value in
`evidence/fleet-pins.sha256`.

It ends `FLEET VERIFIED: 12 units, 1214 exposures to the poison, 1 crash of the
running service.` CI runs the same check on every push. It needs no QNX SDP and
no QEMU guest; [evidence/README.md](evidence/README.md) lists every check, what
the packs do not prove, and how to
[replay the run offline](evidence/README.md#save-a-report-and-replay-it-offline).

## For judges

| Criterion | What Reprieve shows | Evidence |
|---|---|---|
| Technological Implementation | A supervisor holds the QNX dumper slot through the Introspection API, reads the request from the REPLY-blocked sender or a ledger slot, and has the case on disk before termination continues. The door matches exact bytes bound to the SHA-256 of the running code. Built for x86_64 and aarch64le; on an aarch64le guest the recovery trials pass 78 checks, the door trials 77 and case import 26, with 0 failed. | `src/reprieved.c` (`handle_case`, `read_from_client`, `cont_term`); `src/reprieve.c` (`reprieve_door_check`); `src/arch_regs.h`; `build/run_trials.sh`; claims 1 to 5 in [docs/CLAIMS.md](docs/CLAIMS.md); [docs/BUILD.md, "aarch64le"](docs/BUILD.md#aarch64le) |
| Design | One call to adopt the door; three levels of adoption; cases you can read, export, sign and turn into a regression test; a fleet anyone can verify in a minute without QNX. | [docs/PROTECT-YOURS.md](docs/PROTECT-YOURS.md); [docs/QUICKSTART.md](docs/QUICKSTART.md); `tools/case_to_test.py`; [Verify in one minute](#verify-in-one-minute-without-qnx); [Features](#features) |
| Potential Impact | Public head-unit failures, and each shape trialled on QNX 8.0: a request that keeps arriving, a failure that outlives the input (here, a stored poison read again at every start), an input that hangs the service. 12 units, 1,214 exposures, 1 crash. | [Impact](#impact); `build/run_campaign.sh`; `build/run_bootloop_trials.sh`; `build/run_deadline_trials.sh`; `evidence/packs/` |
| Innovation & AI Creativity | The refusal comes from the crash itself: the request is taken from the kernel's still-blocked sender, with no recording and no hand-written rule, then proven on clean copies before another unit trusts it. On a busy server the worker's ledger slot names it instead. With the opt-in pre-admission check, a variant that faults a trial copy is refused before it reaches the live service. | [Prior art](#prior-art); `src/reprieve_repro.c`; `src/reprieve_antidote.c`; claims 7 to 9 and 16a in [docs/CLAIMS.md](docs/CLAIMS.md); `build/run_precheck_trials.sh` |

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
| The door refuses the exact request bytes with `EBADMSG`; a changed executable digest starts with no inherited refusals | `build/door_trials.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_door_trials.sh door` |
| 1,000 sends: 1,000 crashes alone vs 1 crash + 999 refused behind the door | `build/run_campaign.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_campaign.sh 1000 1` |
| An imported case arms only after a FATAL ALONE re-proof on the same machine | `build/run_antidote_trials.sh` | `REPRIEVE_SECPOL_PORT=<port> bash build/run_antidote_trials.sh plain 3` |
| A recovered case becomes a passing or failing regression test | `tools/case_to_test.py` | `REPRIEVE_GUEST_PORT=<port> bash build/run_case_test_trials.sh` |
| A stored poison that the service re-reads at start-up no longer loops it: 3 deaths in 3 starts without Reprieve; with Reprieve one death, then the stored poison is refused at start-up and good tags are served, also after a supervisor restart (plain image) | `victim/radio_rm.c` `store=`; `build/bootloop_trials.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_bootloop_trials.sh`; it ends `0 failed` |
| An opt-in per-request deadline turns a spin into a case: one death, then that request is refused and ordinary requests are still served (plain image) | `examples/pool_rm.c` `spin`; `build/deadline_trials.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_deadline_trials.sh`; it ends `0 failed` |
| With the opt-in pre-admission check, after one live fault, 9 one-byte variants of the poison are refused and recorded as their own cases and 10 good tags are answered, with no further live fault (plain and enforcing images; claim 16a) | `src/reprieved.c` (`precheck_ask`); `build/precheck_trials.sh` | `REPRIEVE_GUEST_PORT=<port> bash build/run_precheck_trials.sh` on a guest booted in either mode; it ends `0 failed` |
| Capture, the door and case import also run on aarch64le: 78, 77 and 26 checks passed, 0 failed (plain aarch64le guest) | `src/arch_regs.h`; [docs/BUILD.md, "aarch64le"](docs/BUILD.md#aarch64le) | With `REPRIEVE_ARCH=aarch64le` and its own `REPRIEVE_WORK` and `REPRIEVE_ID3_DIR`: `build/run_trials.sh`, then `build/run_door_trials.sh door` and, after a reboot, `import`, on a guest from `bash build/build_aarch64_image.sh build` then `boot`; each ends `0 failed` |
| The committed evidence packs verify with Python and no QNX SDK | `evidence/verify.py` | [the command above](#verify-in-one-minute-without-qnx) |

### Quickstart

[docs/QUICKSTART.md](docs/QUICKSTART.md) takes one worked example —
`examples/pool_rm.c`, a thread-pool resource manager with a planted bug — from a
bare process to a door check and a ledger slot, and prints the pass/fail lines.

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

## Impact

Car head units have failed this way in public. Nothing here claims
that any of these incidents involved QNX.

- **A broadcast that keeps arriving.** Mazda said that between 24 and 31
  January 2022 a Seattle-area radio station sent image files with no file
  extension, which caused an issue on some 2014-2017 vehicles
  ([The Register](https://www.theregister.com/2022/02/10/mazda_radios_images/)).
  Owners reported head units stuck on that one station and restarting in a loop
  ([KUOW](https://www.kuow.org/stories/we-didn-t-mean-to-ruin-your-mazda-s-stereo-852f),
  The Register).
- **A failure that outlives the input.** On 8 February, after the window Mazda
  gives, drivers were still stuck and waiting for a replacement part (KUOW).
  Mazda's remedy was free replacement parts (The Register).
- **One input that freezes the unit.** In 2019 a podcast whose title contained
  `%I` froze a 2016 Mazda 6 head unit whenever it played. A former developer of
  its software said the interface then stopped sending its heartbeat, so the
  system restarted it. According to Mazda, a firmware update fixes it
  ([99% Invisible](https://99percentinvisible.org/episode/the-roman-mars-mazda-virus/)).

Reprieve is trialled against each of these shapes on QNX 8.0:

| Shape | What Reprieve does | Trial | Limit |
|---|---|---|---|
| A request that keeps arriving | The door: one crash, then the same request is refused before it is parsed. 1,000 sends, 1 crash, 999 refused. | `build/run_campaign.sh 1000 1` | Exact bytes |
| A failure that outlives the input | One way it happens: the service stores the input and reads it again at every start. The door at start-up: a stored poison that kills the service 3 times in 3 starts without Reprieve kills it once, then is refused at start-up while good tags are served, also after a supervisor restart. | `build/run_bootloop_trials.sh` | Plain image; refused only once armed |
| An input that hangs the service | The opt-in per-request deadline: the overrun aborts the worker, the request becomes a case and is refused from then on, and ordinary requests are still served. | `build/run_deadline_trials.sh` (`examples/pool_rm.c`) | Plain image; only where the service sets the bound |

Each case file records the exact request, the sender's pid, uid and security
type, and the SHA-256 of the code it killed: a record of what reached the unit.
UN Regulations No. 155 (cybersecurity) and No. 156 (software updates) entered
into force on 22 January 2021
([R155](https://eur-lex.europa.eu/eli/reg/2021/387/oj/eng),
[R156](https://eur-lex.europa.eu/eli/reg/2021/388/oj/eng)). QNX publishes that
its software is embedded in more than 275 million vehicles on the road
([QNX](https://www.nasdaq.com/press-release/qnx-embedded-technology-now-powering-more-275-million-vehicles-road-2025-12-16)).

## Features

| Feature | Default or opt-in | Shown on the plain image | Shown on the secure (enforcing) image |
|---|---|---|---|
| Capture: the request recovered from the one REPLY-blocked client, the case on disk before teardown | Default; no change to the service | `build/run_trials.sh` | `build/run_secpol_trials.sh secure` |
| Ledger: the faulting worker's own request, on a busy server | Opt-in: the service receives each request into a slot | `build/run_pool_trials.sh` | the fleet (`radio_rm ledger`) |
| Door: exact-bytes refusal with `EBADMSG`, before the parse | Default once the service makes one call, `reprieve_door_check()` | `build/run_campaign.sh`; `build/run_door_trials.sh door` | the fleet's campaign arm |
| Antidotes: signed cases between units, re-proved on clean copies before they arm | Default for every import; a unit pins its operator's key | `build/run_antidote_trials.sh plain 3` | `build/run_antidote_trials.sh secure 3`; the fleet |
| Herd: cases sent between units over an authenticated, encrypted connection, stored unproven and re-proved before they arm | Opt-in: `reprieve-herd` and a pinned roster | `build/run_evidence.sh` | `build/run_secpol_trials.sh secure` (`build/secpol_herd.sh`) |
| Pre-admission check: once a case is armed for the executable, each request the door does not refuse is first run on one trial copy; a request that faults or hangs the copy is refused and becomes its own case | Opt-in: `reprieved -A`; the service waits for the copy | `build/run_precheck_trials.sh` | `build/run_precheck_trials.sh` (no Reprieve component denied) |
| Rewind: the same process survives the fatal request | Opt-in; single-threaded services | the campaign's rewind arm; `build/run_rewind_trials.sh` | test-secure image only |
| Per-request deadline: an overrun becomes a case | Opt-in: `reprieve_deadline_begin()` and `reprieve_deadline_end()` | `build/run_deadline_trials.sh` | not shown |
| Boot-loop guard: stored input checked at the door at start-up | Opt-in: the service passes what it re-reads at start-up through the same door call | `build/run_bootloop_trials.sh` | not shown: there the victim has no filesystem write |

Every row above is shown on x86_64. On a plain aarch64le guest, capture, the
door and case import are shown too (`build/run_trials.sh`,
`build/run_door_trials.sh door` and `import`;
[docs/BUILD.md, "aarch64le"](docs/BUILD.md#aarch64le)); rewind is x86_64 only.

The opt-in features are trialled one at a time. Do not combine rewind with the
deadline ([docs/PROTECT-YOURS.md](docs/PROTECT-YOURS.md), "Opt-in extras").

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

## Limits

- **The dumper slot.** Reprieve holds the QNX system's single dumper slot, so
  while it runs the stock core dump is consumed by its capture and not kept
  beside the case. Keeping both is on the roadmap, not shipped here.
- **Exact bytes.** The door refuses only a request byte-identical to one that
  killed the same executable (or the re-proved minimised form of an imported
  case or a `reprieved -P` local case). A different request that reaches the
  same bug costs one more crash and makes its own case, unless the opt-in
  pre-admission check (`reprieved -A`) is on and the request faults a trial
  copy first. A bug that needs the live service's state can pass a fresh copy
  ([docs/HAZARDS.md](docs/HAZARDS.md)). A changed executable digest starts with
  no inherited refusals; a rebuild that changes only read-only data keeps the
  same digest and its refusals ([docs/HAZARDS.md](docs/HAZARDS.md)).
- **Which request is captured.** Without a ledger slot, the request is recovered
  only when exactly one client is waiting; on a busy thread pool only a slot per
  worker names the faulting request. A server that replies before it parses can
  have the wrong request armed
  ([docs/PROTECT-YOURS.md](docs/PROTECT-YOURS.md)).
- **What arms a case.** A local case arms on the request in flight when the
  service died; `reprieved -P` re-proves it on clean copies. An imported case is
  never armed on what the file claims: it arms only on a FATAL ALONE re-proof on
  this machine.
- **Units recorded one at a time.** The fleet is twelve boots of one build, each
  alone; the packs carry no clock to show the order.
- **Two architectures, not every feature on both.** Built for x86_64 and
  aarch64le. On aarch64le, capture, the door and case import are shown on a
  plain guest; rewind is x86_64 only, and the enforcing image, the fleet and the
  other trials are x86_64. The hackathon rules allow a project that runs "on any target
  hardware QNX supports, including QEMU", and every trial here runs in QEMU.
- **QM, not safety-certified.** Reprieve is a quality-managed reliability layer,
  not an ASIL component. It never runs inside a safety-certified path.
- **Linked, not preloaded.** A service opts in by linking `libreprieve`; nothing
  is injected into code that did not ask for it.
- **No published performance or QNX binaries.** The QNX SDP licence bars
  publishing functional or performance evaluation results and QNX binaries, so
  this repository carries sources and instructions only.

Every limit, with the file or design decision behind it, is in
[docs/HAZARDS.md](docs/HAZARDS.md).

## Prior art

Restarting a failed service, rolling back with an error reply, and refusing an
input that caused a crash are all prior work:

- **Restart:** microreboot (OSDI 2004), the MINIX 3 reincarnation server (DSN 2007),
  CuriOS (OSDI 2008), and QNX's own restart tools.
- **Rollback with an error reply:** Rx (SOSP 2005), STEM (USENIX 2005), ASSURE
  (ASPLOS 2009), and OSIRIS (DSN 2016), whose recovery windows close when a server
  sends any message; Reprieve's rewind adopts that rule.
- **Blaming and refusing the input, and sharing it:** Vigilante (SOSP 2005),
  Sweeper (EuroSys 2007), Bouncer (SOSP 2007), and Exchange's poison message queue.

Reprieve adds three things on QNX. It takes the request from the kernel's
still-blocked sender at the moment the service dies, through the dumper slot, so
capture needs no recording, no replay log and no compiler pass. It proves a case
on clean copies of the same executable before another unit trusts it. And it moves
cases between units as signed antidotes, which each unit proves again before it
arms. Neighbouring approaches take other routes: message rules written by hand,
guards made at fuzz time, and crash collection that sends reports one way, to a
developer. With Reprieve there is no rule to write: the crash writes the
refusal. With the opt-in pre-admission check, a variant that
faults a trial copy is refused too, without anyone writing a rule.

Alongside that research,
[Crash Desk](https://github.com/Midknight56/crashdesk) turns a dumper-completion
notification into durable capsules and parses QNX core notes into symbols and
source lines.

[Faultline](https://github.com/zuhairhalawa/faultline) combines fault injection, recovery diagnosis and service supervision.
[Phoenix](https://github.com/wongang2/qnx-phoenix-driver) restarts a camera driver after process death.
Reprieve focuses on automatic request capture and refusal after restart.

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
