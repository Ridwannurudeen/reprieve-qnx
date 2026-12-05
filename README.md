# Reprieve

*Working title: a name check is pending before this repository is made public.*

Reprieve stops a QNX service from dying twice on the same request. When a service
crashes, Reprieve recovers the exact request that was in flight, writes it to a case
file before the dead process is torn down, and refuses that request at the door from
then on. Case files are exported and imported between machines, so one crash can
protect a whole fleet.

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
  a patched or rebuilt binary starts with no refusals and replacing the file under
  a running service changes nothing.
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
  never armed on the strength of what the file claims.
- **No published performance or QNX binaries.** The QNX SDP licence bars publishing
  functional or performance evaluation results and QNX binaries, so this repository
  carries sources and instructions only.

## Status

| Must-ship | State |
|---|---|
| 1. `reprieved` holds the dumper slot; the case is on disk before termination continues | done |
| 2. `libreprieve` ledger: each request received into memory the supervisor can read | done |
| 3. Proof on a sandbox copy before arming, with a three-way verdict | done |
| 4. Refusal at the door: exact bytes, bound to the digest of the running executable, kept across a supervisor restart | done |
| 5. Case files: `/dev/reprieve/cases/N`, export, import, forged-case rejection | done (an import arms after a FATAL ALONE re-proof on this machine) |
| 6. Demonstration stack: tower, untrusted tuner, `/dev/radio`, head unit | done |

Stretch goals now built:

- **Two-vehicle fleet in QEMU.** One vehicle's case reaches the other over signed
  messages from a pinned roster. The receiver stores it `IMPORTED, UNPROVEN`; on
  the plain image it then re-proves the case on its own copy and arms it only on
  a FATAL ALONE verdict (on the enforcing image it stays unproven for now).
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
arm, identical in three rounds at N=100 and in one round at N=1,000, on the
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
line per run). The suite stops the guest's dumper and starts it again when it
exits. Run one campaign on a guest at a time; after an interrupted round, wait
for it to unwind or reboot the guest before the next run.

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
| `victim/` | the demonstration stack built on libid3tag 0.15.1b (CVE-2017-11550) | GPL-2.0-or-later |
| `examples/` | `pool_rm.c`, a thread-pool resource manager: the worked example for protecting your own server | MIT |
| `tools/` | test-fixture generators, `rm_send` (one request, one answer), `case_to_test.py` (a case into a regression test) and `evidence_sign` | MIT |
| `evidence/` | the evidence-pack verifier, which needs no QNX SDK, and its tests | MIT |
| `build/` | WSL cross-build and guest drivers (QNX SDP + QEMU) | MIT |
| `docs/` | build notes (private engineering notes are gitignored) | |

The demonstration victim is our own service. It uses the public libid3tag 0.15.1b
release, which carries a known, public bug (CVE-2017-11550, a NULL dereference on a
tag with an unknown text encoding); the fixed build applies Debian's patch for it.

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

What Reprieve adds is an open implementation of this combination on a production
RTOS, with no compiler pass and no kernel change: QNX's synchronous message passing
makes the reply the commit point, and the Introspection API is the capture route.
