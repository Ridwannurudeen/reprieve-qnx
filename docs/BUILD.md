# Building Reprieve

Reprieve cross-compiles for a QNX 8.0 x86_64 target with the QNX SDP toolchain
and runs in a QEMU guest. All build and trial logic lives in `build/`.

## Prerequisites

- **QNX SDP 8.0** (with the 8.0.5/8.0.6 patchsets and `libintrospection`),
  installed so that `source $HOME/qnx800/qnxsdp-env.sh` puts `qcc` on `PATH`.
- **A QEMU guest** reachable over SSH at `root@127.0.0.1:2222`, built with
  `mkqnximage --secure-procfs=no`. Binaries are copied to the guest `/tmp`.
- **libid3tag 0.15.1b, cross-built for the target** (the demonstration victim's
  ID3 parser; it is never linked into `libreprieve` or `reprieved`). The build
  expects the vulnerable build at `/home/arsandbox/work/id3/vuln/.libs/libid3tag.a`
  and the patched build at `/home/arsandbox/work/id3/patched/.libs/libid3tag.a`,
  each with its headers in the same directory.

### One-time libid3tag cross-build

libid3tag is pulled from the Debian pool (`libid3tag_0.15.1b.orig.tar.gz`) and is
not vendored in this repository. Build two copies — the stock (vulnerable) build
that reproduces CVE-2017-11550, and a patched build that survives the same input:

```sh
# vulnerable build
tar xf libid3tag_0.15.1b.orig.tar.gz
cd libid3tag-0.15.1b
./configure --host=x86_64-pc-nto-qnx8.0.0 CC=ntox86_64-gcc
make
# -> .libs/libid3tag.a  (install at /home/arsandbox/work/id3/vuln/)

# patched build: the CVE-2017-11550 fix (Debian 11_unknown_encoding) adds a NULL
# check after id3_parse_string() in compat.c, so id3_ucs4_length() is never
# handed a NULL pointer. Apply it, then rebuild into /home/arsandbox/work/id3/patched/.
```

The vulnerable parser links with `-lz`.

## Build and copy to the guest

```sh
bash build/build.sh
```

This produces, from this repository's sources:

- `libreprieve.a` — the in-service ledger, the door and the opt-in rewind, a
  static library (`src/reprieve.c`, `src/rewind.c`, `src/sha256.c`); a service
  that uses rewind links it with `-lintrospection`.
- `reprieved` — the supervisor daemon (`src/reprieved.c` and the service table
  it keys on pid and start time, `src/svcslot.c`; linked with `-lintrospection`).
- `reprieve-cases` — the `/dev/reprieve` case-file resource manager
  (`src/reprieve_cases.c`); `reprieved` starts it from its own directory.
- `radio_rm`, `radio_rm_write` — the demonstration victim stack (`victim/`),
  with `radio_rm` linking `libreprieve.a` and the vulnerable libid3tag. The
  resmgr's receive buffer is `REPRIEVE_REQUEST_MAX` (65,536 bytes) and a longer
  write is refused with `EMSGSIZE` rather than parsed cut short.
- `radio_rm_fixed` (the same source linked with the patched libid3tag) and
  `radio_rm_rebuilt` (the same source, still vulnerable, built with `-O2`): two
  rebuilds whose executables hash differently, for the door's binding trials.
- `good.id3`, `poison.id3`, `big_poison.id3`, and 20 numbered variants of each
  poison — test fixtures (`tools/make_tags.py`).

and copies the binaries and fixtures to the guest directory. Environment
overrides: `REPRIEVE_WORK` (host build directory), `REPRIEVE_GUEST_DIR` (guest
directory, default `/tmp`), `REPRIEVE_GUEST_PORT` (default 2222).

## Enforcing security policy

Run these commands inside WSL Ubuntu-24.04 as `arsandbox`, from this repository.
The image builder owns only `~/vm-secpol` on SSH port 2223 and the optional
`~/vm-secpol-baseline` on port 2227. It checks a running QEMU's disk ownership
before stopping it. Building recreates that image's disk, including its data
partition; stop the image before building.

```sh
bash build/build_secpol_image.sh stop secure
bash build/build_secpol_image.sh build secure
bash build/build_secpol_image.sh boot secure
bash build/run_secpol_trials.sh secure 3
```

The builder concatenates `build/secpol/platform.policy` and
`build/secpol/reprieve.policy`, validates them with `secpolcompile`, and builds
with `mkqnximage --secpol=secure --policy=...`. No mutable-policy option is used.
`secpol -Q` in the guest must report an immutable policy. Compiled policies,
filesystem images and executables remain under the WSL VM/build directories.
The checked-in policy contains the reasons for the component grants.

`secure` is the product image. It excludes `build/secpol/test.policy` and the
`reprieve_probe_t` type. The supervisor can read memory only for the tuner and
radio UIDs (1009 and 1013), never UID 0. Its wider process-query grant is for
thread metadata: the client recovery route enumerates every process to find
blocked senders, including OS services and the audit observer.

The full trial image requires the explicit `test-secure` mode:

```sh
bash build/build_secpol_image.sh stop secure
bash build/build_secpol_image.sh build test-secure
bash build/build_secpol_image.sh boot test-secure
bash build/run_secpol_trials.sh test-secure 3
```

This mode appends only `build/secpol/test.policy`, uses hostname `reprieve-test`,
and embeds `/proc/boot/reprieve-test-policy` with a `TEST IMAGE ONLY` warning.
The test file grants the probe's device/mapping/ledger abilities and supervisor
query/read access to non-root trial UIDs 1016 and 1001. It adds no root-memory
grant. The test file also permits cross-UID SIGPIPE delivery for harness
pipelines. Trial writers retain the administrative type for fixture-file access;
all product components keep their own types. Both policy images share the same VM directory and port; rebuilding
`secure` recreates its inputs without the test file or marker. The trial runner
rejects an image whose policy marking does not match the requested mode.

The platform policy starts from the SDP generator's QEMU boot policy. To examine
new workload requirements, build and boot mode `develop` instead of `secure`;
this uses the SDP's `open` mode with the same initial policy and component
launches. Read `/dev/secpolgenerate/policy`, `unused` and `errors`, then review
each proposed rule. Open mode permits policy generation and is not an enforcing
deployment. In secure mode, the monitor starts after `secpolpush`, as UID 40,
without the generator's `-u` or `-t` options, and only observes errors.

`build/runtime_types.sh` selects typed launches from the image marker. The test
drivers remain administrative processes; the product processes use these
identities:

| Component | Security type | UID:GID |
|---|---|---|
| Supervisor | `reprieved_t` | `1010:1010` |
| Case manager | `reprieve_cases_t` | `1011:1010` |
| Re-proof engine | `reprieve_repro_t` | `1017:1010` |
| Re-proof clean-start copy | `reprieve_repro_copy_t` | `per copy, cycling 1020-1051:1010` |
| Herd | `reprieve_herd_t` | `1012:1010` |
| Radio resource manager | `radio_rm_t` | `1013:1013` |
| Tuner | `radio_tuner_t` | `1009:1009` |
| Tower | `tower_t` | `1014:1014` |
| Head unit | `headunit_t` | `1015:1015` |

The supervisor's case-manager child type is forced by `default_spawn_type`;
`runtime_types.sh` passes `-c 1011:1010` to select the parser credentials through
spawn attributes. Without `-c`, the parser inherits the daemon's credentials.
The re-proof engine and each of its clean-start copies are spawned with an
explicit type and uid set at spawn (`settypeid`, `spawn_setuid` in
`build/secpol/reprieve.policy`; `secpol_posix_spawnattr_settypeid` in
`src/reprieved.c` and `src/reprieve_repro.c`). If either cannot be set, the
process is not started, and anything the re-proof spawns without an explicit
type lands in the copy type (`default_spawn_type`). Each copy gets a uid from a
reserved range, cycling within one engine. A copy's uid is not fresh across
re-proofs: every engine restarts its sequence at 1020, and a copy left alive by
a dead re-proof or a supervisor restart could share a uid with the next
re-proof's copies. The supervisor therefore refuses to start a re-proof while
any process runs under a re-proof uid (1017 or 1020-1051), on the enforcing
image. That fails closed — reprieved cannot signal, so one stale process halts
re-proofs until an operator removes it, drops imports beyond the queue depth
while held, and loses held cases on a supervisor restart. The copy type, which
parses the
untrusted imported request, is granted no dumper, spawn or peer-memory ability,
no signal ability and no connection to the supervisor. While a re-proof runs,
its engine holds a SIGKILL (signal 9) grant that QNX scopes only by signal
number, not by target; in practice that is bounded by the engine killing only
the copies it spawned and has not yet reaped, and by only the supervisor's type,
or the administrator, being able to enter the engine's type. The antidote
trials show re-proof arming armed on both enforcing images: an imported case
that re-proves FATAL ALONE arms on the secure and test-secure image alike.
The shared spool group permits
reading evidence and appending to the log. The parser cannot modify evidence
files or remove them from the supervisor-owned directory. The group-writable
import node permits the Herd to submit cases without granting it the spool.

The spool is a separate QNX6 filesystem served by `reprieve_spool_t` at
`/var/reprieve`, backed by a root-owned mode-0600 image. QNX channel permissions
operate per resource-manager channel, not per filename. A separate filesystem
channel therefore prevents the Herd and network-facing components from opening
spool files even if their DAC credentials would permit a read. Ordinary
filesystem access for the Herd's UID-owned keys/roster and the tower's fixtures
still follows DAC. Rewind's memory-read ability is bounded by UID 1013; this also
permits reads of other processes using that UID. Give unrelated services
different UIDs.

`run_secpol_trials.sh` builds with `-Wall`. Product mode runs regression, stack,
Herd, import after an actual QEMU restart using Herd's local export, and typed
denials. The full door suite needs its second test sender UID; rewind and
hardening need the test probe type, so they require `test-secure`. Test mode
runs every suite, including rejection, both rewind paths and hardening. Baseline
runs every product suite without policy denials. The runner stops on failure
and keeps logs beside its WSL build directory. The denial harness checks a real permission error and a matching
PID/type/ability audit entry, with valid-object positive controls. The stack
checks the case's sender UID and numeric security type against `radio_tuner_t`
and checks refusal of the repeated poison. Sender identity is recorded; the door
continues to match request bytes and the running executable's digest.
The denial set includes a positive control on a live root process's exact
address followed by the supervisor type's audited refusal to read that address.

After deployment, `sh /tmp/secpol/secpol_credentials.sh /tmp/secpol` tests
malformed options, actual parser credentials, parser restart and default
inheritance. It owns the dumper slot and stops existing trial daemons.

For the non-policy comparison:

```sh
bash build/build_secpol_image.sh build baseline
bash build/build_secpol_image.sh boot baseline
bash build/run_secpol_trials.sh baseline 3
```

To build only the stack, Herd and policy test tools for the enforcing guest,
run `bash build/build_secpol_tests.sh`. The normal host suite wrappers also work
with `REPRIEVE_GUEST_PORT=2223`, `REPRIEVE_GUEST_DIR=/tmp/secpol` and
`REPRIEVE_WORK=$HOME/work/reprieve-secpol-build`. Never publish the resulting QNX
binaries or evaluation logs; keep local results in `docs/*-private.md`.

## Run the end-to-end recovery trials

```sh
bash build/run_trials.sh
```

This builds, copies `build/trials.sh` into the guest directory, and runs it there.
The trials start the supervisor on a spool under that directory, drive the victim
with normal and hit-and-run clients (small and 6 KB payloads, via `write()` and
`devctl()`), and report counts: independent crash count (each victim's exit
status), dumper cases, recovery route, lost, byte-identical recoveries, and
refused. Each iteration sends a different poison variant, because the door refuses
a request it has already seen kill the service; refused should be 0 here.

## Run the door and case-file trials

```sh
bash build/run_door_trials.sh door     # one boot
# reboot the guest
bash build/run_door_trials.sh import   # the fresh boot
```

`door` runs `build/door_trials.sh` on the guest in two phases. The first drives
the door end to end: a poison kills the service once; the restarted service
refuses the same bytes by `write()` and `devctl()`, from hit-and-run, normal and
non-root senders; good tags pass; the patched and the rebuilt executables are not
bound by the old cases; refusals survive a supervisor restart; and a fault in
`reprieve-cases` gets no case. It then exports case 0. The host checks the
exported digest against `sha256sum` of the fixture, and `tools/make_case_files.py`
forges and corrupts copies of the export, which the second phase imports.
`import` empties the spool, imports the exported case, and checks it is stored
unarmed. This image keeps `/tmp` across reboots, so the phase starts from an empty
spool, standing for a vehicle that never saw the crash. Each check prints
expected, got, and PASS or FAIL.

## Run the demonstration stack

```sh
bash build/stack_demo.sh
```

This runs `build/build_stack.sh` (which reuses `build/build.sh` and adds `tower`,
`tuner` and `headunit` from `victim/`), then runs `build/stack_guest.sh` on the
guest. It starts `reprieved` after stopping the stock dumper, `/dev/radio` in
ledger mode under a plain relaunch loop (a stand-in for any supervisor that
restarts a dead service, not part of Reprieve), the head unit, the tuner as an
untrusted sender (uid 1009, and type `radio_tuner_t` on a secpol image) and the
tower, which multicasts good ID3 tags, then `poison.id3`, then good tags again.
It prints the case `reprieved` wrote, a `cmp` of each case file against
`poison.id3`, the tuner's reconnects, every head-unit screen, and the counts.

- `tower [-g group] [-p port] [-I if_addr] [-i interval_ms] [-n good_tags] [-m burst] [-x poison_file [-a after]]`:
  default group `239.255.10.1:5010` on `127.0.0.1`; SIGUSR1 sends the poison
  file on command. With `-m burst` it sends that many good tags and then waits
  for SIGUSR1, which sends the poison and the next burst, so the tag counts of a
  trial are exact; without it the tower plays on its interval forever.
- `tuner [-g group] [-p port] [-I if_addr]`: writes each tag to `/dev/radio`;
  prints its counts on SIGINT or SIGTERM.
- `headunit [poll_ms]`: the status screen, from `devctl(RADIO_DCMD_STATUS)`.

## Rewind: same-process survival (opt-in)

A service can survive the request that would have killed it: same pid, every
client still connected, and that one request gets `EBADMSG`. Rewind is off unless
the service turns it on:

```c
reprieve_rewind_enable(slot, budget, flags);   /* after register + claim */
...
reprieve_rewind_dispatch(ctp);                 /* instead of dispatch_handler() */
```

```sh
# the demonstration victim, with rewind and a budget of 10:
./radio_rm ledger rewind=10
./radio_rm ledger rewind ucontext     # leave the handler the other way
./radio_rm ledger rewind ackfirst     # reply before parsing: a fault then crashes
```

- **The window is one received message.** Before the handler runs, the library
  copies every writable private mapping of the service (data, bss, heap, and the
  worker's stack above the dispatch frame) into a mapping of its own, reads the
  region list with `introspection_get_virtual_regions()` on itself, makes the
  copy read-only and checksums it.
- **A fault on the worker inside the window** (SIGSEGV, SIGBUS, SIGILL, SIGFPE,
  raised by the kernel) restores that copy on a per-thread alternate stack,
  resets FPU control state, reports the case to `reprieved`, and replies
  `MsgError(rcvid, EBADMSG)`. The service returns to its dispatch loop: same pid,
  same connections, same channel.
- **The window closes at the first output-capable call**: any message send,
  reply, error, write into a client, event, pulse, signal or receive, and any
  mapping change. Those calls are interposed by the library, so libc's own
  resource-manager replies close the window too. A fault after that is not
  rewound: it takes the default action, the crash path records the case, and the
  launcher restarts the service, exactly as without rewind.
- **The supervisor still gets the case.** No dumper event fires for a handled
  fault, so the service reports it by message (`REPRIEVE_MSG_REWOUND`, the
  request bytes following the header). `reprieved` resolves the fault address in
  the live process, records the case with `outcome: rewound` and `route: rewind`,
  arms the door, and only then replies; the service answers its sender after
  that. The next copy of the same bytes is refused at the door with no fault at
  all.
- **Budget.** `budget` bounds the rewinds of one process. When it is spent, the
  next fault crashes as without rewind. The victim restarts itself cleanly at
  its next idle point after any rewound fault (a new process, a fresh layout), or
  at once when the case could not be recorded; `idle` means no client holds an
  open connection, so a client that never disconnects delays the restart.
- **Not restored, and not observed:** timers, signal dispositions, abilities,
  rlimits, scheduling, runmask, sync objects, and connections opened inside the
  window. A rewind restores earlier corruption faithfully, so this is a QM
  feature: every verdict but FATAL ALONE still restarts the service.
- **Cost is not zero.** One eager memcpy of the writable footprint per armed
  request (a few hundred KB for the victim). Trusted requests queue behind it in
  a single-threaded service. No timings are published. `mallopt` keeps a request
  from mapping or trimming the heap mid-window: allocations below 64 MB come
  from an arena grown once at enable and never given back, so the service's
  memory high-water mark rises by that arena.

```sh
bash build/run_rewind_trials.sh         # one round, both ways out of the handler
bash build/run_rewind_trials.sh 3       # three rounds
```

The trials drive the victim with good tags, poisons by `write()` and `devctl()`,
a sender that exits immediately, a spent budget, a reply-before-parse service and
a supervisor that has gone away. Each check prints expected, got and PASS/FAIL.

The last section runs `rewind_probe`, a one-request service built only for the
trials (`build/rewind_probe.c`). The victim's trigger reads through NULL and
writes nothing, so its trials would pass even if the restore never happened.
`rewind_probe` writes to its data, bss and heap and then faults; the status line
it serves must show the values the previous request left. That is the check that
the copy is actually put back.

## Supervisor and door hardening trials

```sh
bash build/run_hardening_trials.sh
```

`build/hardening_trials.sh` runs on the guest and checks each hardening limit
directly, with one section per limit; it prints `expected | got | PASS/FAIL` and
exits non-zero when a check fails:

- **The executable digest, not a path.** A service is started from a copy of
  `radio_rm`; the file at that path is then replaced with `radio_rm_rebuilt`
  while the service runs. The poison still kills it, and its case is bound to the
  digest the supervisor logged for the *running* process, not to the replaced
  file. A service started from the replaced bytes has a different digest, is not
  refused, and makes its own case.
- **A service that starts before the supervisor.** A case is made first; then a
  service starts with no supervisor (it now starts and admits), the supervisor
  comes back and re-arms the spool, and the still-running service refuses the
  poison without restarting. The trial waits for the service's subscription line
  before it sends the poison, and checks the head unit's counts either side: the
  poison is refused *at the door* (one more door refusal) and *not rewound* (the
  rewind count unchanged), so a rewound request cannot pass for a refused one.
- **A refresh in a window.** `rewind_probe`'s `s` request sleeps 150 ms inside its
  rewind window, longer than the door's 100 ms retry interval, so the door check
  after it always finds a refresh due: it must return without asking (a message
  would close the window) and without keeping the door's one-at-a-time flag. With
  no supervisor that request is admitted; when the supervisor starts, the
  service's next dispatch still subscribes, which is what a lost flag would make
  impossible.
- **A refresh costs nothing.** Ten seconds of steady traffic through a service
  that already refuses the poison: exactly one subscription, exactly one ledger
  registration and the same mapping count as before the traffic (read from
  `/proc/<pid>/pmap`), and the poison is still refused at the end. A refresh that
  mapped the table again would add one 20 KiB mapping every 250 ms and log every
  time.
- **An unopened handle is retried.** `door_handle_probe` injects resource
  exhaustion (`EAGAIN`, `EMFILE`, `ENFILE`, `ENOMEM`) into handle opens, then opens
  the real handle. The supervisor must log one subscription and one registration
  throughout. Only `ESRCH` permits discarding a handle that no longer exists.
- **A restarted supervisor.** A rewind-enabled service rewinds a poison; the
  supervisor is killed and started again (re-arming the case); the running
  service still refuses it, then rewinds a *new* poison, which can only have been
  armed by the new table, and refuses that one too with no second fault.
- **Service slots.** A `SIGKILL` frees the service's slot at once (the process
  manager's death event), and 70 start-and-`SIGKILL` cycles leave the table small
  with every death logged as a freed slot; a crash after them still recovers
  through the ledger.
- **The service key.** `build/slot_probe.c` drives the supervisor's table code on
  the guest: the same pid with another start time is a different service and
  inherits nothing, and a dead process's slot is freed. A literal pid collision
  needs the kernel to hand a dead pid out again, one full generation of the pid
  counter (measured on the guest: 2^19 process starts); the probe drives the same
  key with the kernel's own start times instead.
- **The request bound.** A 65,535-byte request (`max_poison.id3`) kills the
  service, is recorded whole (`request-bytes: 65535`, `truncated: no`) and
  byte-identical, and is refused by `write()` and `devctl()` afterwards. One byte
  over the bound (`over_poison.id3`, 65,537 bytes) is refused with `EMSGSIZE`
  and the service stays up.

## Thread-pool trials: which requests in flight become cases

```sh
REPRIEVE_GUEST_PORT=<port> bash build/run_pool_trials.sh [rounds]   # default 1
```

The new runners (`run_pool_trials.sh`, `run_case_test_trials.sh`,
`run_evidence.sh` and the `build_pool.sh` and `build_evidence.sh` they call)
have no default guest: set `REPRIEVE_GUEST_PORT` to your own guest's ssh port,
or they stop with a message.

`build/build_pool.sh` builds `examples/pool_rm.c` four ways: `pool_rm` with no
Reprieve, `pool_rm_door` (relinked, one door check), `pool_rm_ledger` (and a
ledger slot per worker) and `pool_rm_fixed` (the parser bug fixed). It also
builds `tools/rm_send`, a client that sends one file as one request and prints
the answer. `build/pool_trials.sh` then runs on the guest. Its requests can park
on a worker until released, so each scenario holds exactly the requests it
wants in flight, and the poison faults only when the trial says so. The
scenarios are:

- capture only, with one request in flight
- one door check, with one request in flight
- one door check, with four requests in flight and one queued
- the ledger, with four requests in flight and one queued
- the ledger, with a sender that exits while its request is held
- the ledger, with a server that answers the poison before parsing it, and one
  or two other clients in flight
- the ledger, with a worker that faults after its request is answered, outside
  any request (devctl `0x550` schedules that tidy-up, which has its own planted
  bug)
- one door check and no ledger, with the held sender and the two early answers
  above

Each check prints expected, got, and PASS or FAIL, and the suite exits non-zero
when one fails. A plain relaunch loop restarts the service, and its exit
statuses count the deaths independently of the supervisor.
[PROTECT-YOURS.md](PROTECT-YOURS.md) explains what the scenarios show.

## Turn a case into a regression test

```sh
python3 tools/case_to_test.py <exported case> <test.sh> --path /dev/radio [--write | --devctl 0x...]
sh <test.sh> ./your_build [args]
```

The tool runs on any host with Python 3 and needs no QNX SDK. It reads a case
exported from `/dev/reprieve/cases/<n>` and checks it strictly: the format,
every field once, the hex block, and the length and SHA-256 of the request. It
refuses a case whose request may have been cut short, and a request that was
not an I/O message. A `devctl` case needs its command number, `--devctl`,
because a case does not carry it. A ledger case records `io: unknown`, because
the supervisor read it from the service's own memory, so it needs `--write` or
`--devctl` to say how to send it. The output is one POSIX `sh` script with the
request inside it, written to a fresh `mktemp` directory when it runs and
checked for its length. On the guest, the script starts the build you name,
sends the request once with `rm_send` (beside the script, or `RM_SEND`), and
gives a verdict:

- `PASS`, exit 0: the service answered, with success or an error, and is still
  running
- `FAIL`, exit 1: the service died by a signal (exit status above 128), or its
  path went away, or it answered and then died by a signal other than the
  test's own stop
- exit 2: no verdict

**The service must run in the foreground and must not fork.** The script
watches, and stops, only the process it started, so a server that daemonizes,
or exits with a status of 128 or less, gives no verdict. When a child it left
behind still serves the path, the script says so and leaves it for you to
stop. The script stops the service with SIGTERM, then SIGKILL after 1 s, so a
service that ignores SIGTERM cannot hang it. There is also no verdict for a
request that was never sent (`rm_send` prints `noopen` or `nosend`), a request
with no answer within 5 s (the service is then stopped, which also frees the
client), a client that lost the server while the service runs, a running
supervisor (an armed door would refuse the request rather than test the
build), and a path that is already served.

```sh
REPRIEVE_GUEST_PORT=<port> bash build/run_case_test_trials.sh [rounds]   # default 1
```

This makes one real case per service on the guest: `/dev/radio` by `write()`,
and `/dev/pool`. It exports both, generates the tests on this host, and checks
that changed, cut-short, `raw`, command-less `devctl`, `io: unknown` without a
way to send it, and malformed cases get no test. Then it runs each test on the
guest against the vulnerable and the fixed builds. It also checks each kind of
no verdict, by its exact reason line: a request the service holds, also with
a service that ignores SIGTERM, a service that forks and leaves a child
serving, a service that refuses the open, a client that lost the server, and a
running supervisor. A service that answers and then faults when stopped is
FAIL. `examples/pool_rm.c`'s options `-n`, `-i` and `-t` stand in for those
servers. A build that rejects the request with `EBADMSG` passes; that, and the
lost server, are trialled with a stand-in client that prints the answer.
Last, it checks that `rm_send` refuses option values that are not whole
numbers in range.

## Evidence pack

```sh
REPRIEVE_GUEST_PORT=<port> bash build/run_evidence.sh [name]   # default demo
```

This builds the Herd tools and `tools/evidence_sign`, then runs
`build/evidence_guest.sh` on the guest. In that run, a good tag passes, the
poison kills the service once, the same bytes are refused, and a good tag
passes again. Then a second supervisor on an empty spool receives the case over
the Herd through a relay that keeps both streams; the run waits for the
relay to listen, and stops it, failing, if it has not finished 10 s after the
transfer. The first unit's key seals the pack, and `evidence_sign` is checked
to refuse, leaving no manifest behind, when a signature file is already there
or a path is too long. The script brings back the pack and the roster to
`evidence/runs/<name>/` (gitignored); the private keys stay on the guest and
are deleted there. It then checks the pack with `evidence/verify.py` under an
emptied environment, runs the verifier's tests, and checks that the pack with
one request byte changed fails. [evidence/README.md](../evidence/README.md)
says what a pack proves and what it does not.

## Running the daemon directly

```sh
reprieved [-c uid:gid] [spool_dir]     # default spool: /var/reprieve
```

The stock `/system/bin/dumper` holds the dumper slot; stop it (`slay dumper`)
before starting `reprieved`, which otherwise exits with an EBUSY message. The
supervisor writes `reprieved.log`, `case-<n>.bin` (the recovered request) and
`case-<n>.meta` (the case record) into the spool directory. It resumes case
numbering past any cases already there and re-arms the door from the records. It
starts `reprieve-cases` from its own directory; that process exits when the
supervisor does.

`-c uid:gid` sets the case parser's real, effective and saved user/group IDs,
including when it restarts after a fault. IDs must be decimal integers in the
target's nonnegative signed 32-bit range. Malformed or duplicate options fail
before creating the spool or registering the dumper. With no option, the child
inherits credentials regardless of the daemon's UID. The selected credentials
must have read access to the spool and append access to its log; the deployment
policy must authorize that credential change.

## Run the fleet demo: two vehicles, one tower

The fleet is two QEMU guests on this host, each built with `mkqnximage` and each
with two NICs: `vtnet0` for QEMU user networking (SSH forwarded from the host) and
`vtnet1` for the fleet segment. The segment is a virtual Ethernet cable between
the guests: a QEMU `dgram` netdev per guest, so a frame one sends is a frame the
other receives, with no echo back to the sender. `vehicle-a` is
`root@127.0.0.1:2224` at `10.77.0.1`, `vehicle-b` `root@127.0.0.1:2225` at
`10.77.0.2`. Nothing on the segment is routed to the host or beyond it.

```sh
bash build/fleet_vm.sh create a     # once per vehicle, ~/vm-fleet-a, ~/vm-fleet-b
bash build/fleet_vm.sh create b
bash build/fleet_vm.sh boot a       # also sets the segment address
bash build/fleet_vm.sh boot b
bash build/fleet_demo.sh            # builds once, copies to both, runs both scenes
bash build/fleet_vm.sh stop a
bash build/fleet_vm.sh stop b
```

`build/build_fleet.sh` builds the whole stack once and copies the same bytes to
both guests (`/tmp/fleet` by default): `reprieved`, `reprieve-cases`,
`reprieve-herd`, `herd_forge`, `herd_proxy`, the victim stack and its fixtures,
and the guest script. A vehicle imports a case only for an executable it has seen
run, by SHA-256, so the two must run byte-identical binaries; the demo compares
six of them on both before it starts. A binary that is still running cannot be
overwritten on QNX, so before it copies, the demo stops whatever an earlier run
left behind with the `reset` step already on the guests.

`build/fleet_demo.sh` runs two scenes and prints counts per vehicle:

- **Scene 2, two vehicles, one broadcast.** `vehicle-a` runs `/dev/radio` under a
  plain relaunch loop with no Reprieve (the stock dumper holds the dumper slot);
  `vehicle-b` runs the same service under `reprieved`, in ledger mode. The tower
  on `vehicle-a`'s segment address multicasts to both tuners. Each SIGUSR1 sends
  the poison and then a burst of good tags. `vehicle-a`'s service dies on every
  poison; `vehicle-b`'s dies once, refuses the same bytes at the door from then
  on, and keeps its service, its clients and its tag stream.
- **Scene 3, the Herd.** `vehicle-b` shares its case over the segment;
  `vehicle-a`, which then starts Reprieve on an empty spool, imports it. The
  import is stored `IMPORTED, UNPROVEN`, not armed. Then, in order:
  - every wire fault is fired at `vehicle-b` (`herd_forge`), and every one gets
    the same answer on the wire; what each one was refused for is read back from
    `vehicle-b`'s own log and compared with the design, line by line;
  - a forged good tag that is well formed is stored, still not armed;
  - both vehicles' rosters are rewritten: `vehicle-b`'s old key marked `revoked`
    and its replacement pinned `active`; `vehicle-a`, still running, refuses the
    old key at once, refuses `vehicle-b` while it still authenticates with it,
    and then accepts the new key after `vehicle-b` is restarted on it;
  - a proxy copies the whole transfer: the case arrives, and the copy holds no
    case plaintext; a proxy that changes one ciphertext byte gets it refused; a
    roster member that greets as `vehicle-b` gets nothing after its hello;
  - three stalled connections do not stop an honest transfer; after the deadline
    they are dropped; eight stalled connections fill the cap and a ninth is
    refused at it, and the fleet recovers once they are gone;
  - then the poison comes again: the unarmed import refuses nothing, so
    `vehicle-a`'s service dies once and its own case (armed) refuses it from then
    on; that case goes back to `vehicle-b`, which already has it.

Both guests keep the same `/tmp` across a reboot on this image, so `reset` (the
demo's first step) empties the spool, the logs and the dumper's core directory
before each scene, and gives the stock dumper back on a vehicle that is not
running Reprieve.

The earlier suites run against either guest with the port (and directory)
overrides; `fleet_vm.sh stop a` then `boot a` is a real reboot of that vehicle:

```sh
REPRIEVE_GUEST_PORT=2224 bash build/run_trials.sh
REPRIEVE_GUEST_PORT=2224 bash build/stack_demo.sh
REPRIEVE_GUEST_DIR=/tmp/door REPRIEVE_GUEST_PORT=2224 bash build/run_door_trials.sh door
bash build/fleet_vm.sh stop a && bash build/fleet_vm.sh boot a
REPRIEVE_GUEST_DIR=/tmp/door REPRIEVE_GUEST_PORT=2224 bash build/run_door_trials.sh import
```

## The Herd: a case file from another vehicle

`reprieve-herd` (`src/reprieve_herd.c`, protocol in `src/herd.h`) shares cases
over the segment. Push, one case file per TCP connection on port 5011, inside a
channel that authenticates both vehicles and encrypts the case.

```sh
reprieve-herd keygen <keyfile>          # new Ed25519 key, mode 0600; prints the public key
reprieve-herd pubkey <keyfile>
reprieve-herd roster <roster>           # each entry, and whether it is active or revoked
reprieve-herd serve -n <self> -k <keyfile> -r <roster> [-l addr[:port]]
reprieve-herd share -n <self> -k <keyfile> -r <roster> [-i interval_ms] <name>@<addr>[:port]...
reprieve-herd send  -n <self> -k <keyfile> -r <roster> <name>@<addr>[:port] <case file>
```

`serve` needs its own key because it signs: both sides authenticate each other,
so all three commands take the roster and a private key.

- **The channel.** One transfer is
  `REPRIEVE-HERD 2 <receiver> <nonce>` from the receiver, a `HERD-HELLO` line with
  each side's ephemeral X25519 public key, a `HERD-AUTH` line with each side's
  Ed25519 signature, then a 4-byte length and that many bytes of
  ChaCha20-Poly1305 ciphertext, and finally the one answer. Each signature covers
  the version, both names, this connection's nonce and both ephemeral keys, so it
  is bound to this connection and to this pair of vehicles: a captured handshake
  does not answer a fresh nonce, a transfer signed for one vehicle does not
  verify at another, and a relay that swaps in its own ephemeral keys has to sign
  for a vehicle whose key it does not hold. The body key and IV come from
  HKDF-SHA256 over the X25519 secret, salted with the nonce and bound to both
  names; the declared length is the ciphertext's associated data, so a length
  that does not match the body fails the tag as well. The receiver signs first and
  the sender verifies it *before* sending anything, so a sender cannot be made to
  hand a case to an impostor.
- **What a receiver accepts.** The sender must be pinned in its roster as
  `active`, must not be the receiver itself, its signature must verify over that
  transcript, and the body must be a case file of 1 to `REPRIEVE_CASE_FILE_MAX`
  bytes (270,336 by default, four bytes per request byte plus record room) that
  decrypts and ends in the case file's `end` line.
- **One answer, and where the reasons go.** Whatever happened — stored, already
  known, refused by the import, refused long before it — the wire gets the same
  line, `RECEIVED`. The import's own verdict (`File exists`, `No such file or
  directory`, `Bad message`, ...) says whether a case, or the binary that died, is
  known here, so it is written to the serving vehicle's log and never sent back.
  `send` and `share` therefore report delivery, not the import's verdict: read the
  receiver's log for that (`herd: from <ip> as <name>: STORED|REJECTED <why>`).
- **The roster.** `<name> <public key hex> [active|revoked]` per line; `#` starts
  a comment; a line with any other third word is ignored, so a typo cannot enable
  a key. The roster is read afresh for every transfer, so an edit takes effect
  while the daemons run. To rotate a vehicle's key: pin the new key as `active`,
  mark the old line `revoked` (a name may have several lines), install the new key
  file and restart that vehicle's `serve`. A revoked entry that signs correctly is
  refused as `revoked key`; a sender also refuses a receiver that authenticates
  with a revoked key.
- **Several at once, but not without a bound.** `serve` accepts in a loop and
  hands each connection to its own thread, up to `HERD_MAX_CONNS` (8) at once; a
  connection beyond the cap is closed at once and counted as `busy`. Every
  connection has a hard wall-clock deadline (`HERD_DEADLINE_S`, 6 s) as well as a
  5-second per-read timeout, so a peer that dribbles a byte at a time is dropped
  when the deadline passes; a stalled peer holds one slot for those seconds, not
  the fleet. The cap protects the vehicle, not the Herd's availability: slots are
  taken before a peer authenticates, so anyone who can reach the port can keep all
  eight full by reopening stalled connections, and honest transfers wait until they
  stop.
- **What happens next.** The accepted bytes go unchanged to
  `/dev/reprieve/import`. `reprieve-herd` never parses the case file; the import
  resmgr does, strictly, and `reprieved` re-checks the length and digest, checks
  that the binary hash belongs to an executable this machine has run, and stores
  it `IMPORTED, UNPROVEN`, not armed, whatever the file claims. A signature says
  which vehicle sent a case, not that the case is true. Only the vehicle that saw
  the crash shares that case: `share` skips a case whose record says
  `origin: import`.
- **How arming works, and does not.** An imported case arms only after a re-proof
  on the importing vehicle (item 3): `reprieved` runs the exact request against
  clean copies of the executable and arms it only on a FATAL ALONE verdict, on
  the full request and its minimised form. The demo shows the honest negative —
  when the imported case does not stop the poison, the vehicle then makes its
  own case.
- **The roster and the keys are local files** owned by root (`/tmp/fleet/herd/` in
  the demo); a key never leaves its vehicle, only public keys are pinned. There is
  no clock and no third-party attestation: pinning and status are whatever the
  operator writes.

`tools/herd_forge.c` (built as `herd_forge`) makes the transfers a receiver must
refuse, one per mode. Every mode prints the receiver's answer, which is always
`RECEIVED`; the reason is read from the receiver's log.

| Mode | What it sends |
|---|---|
| `flip` | a signed, sealed case with one ciphertext byte changed |
| `replay` | a whole transfer captured on one connection, again on a new one |
| `relay` | a transfer sealed and signed for another receiver, sent to this one |
| `oversize` | a length of 65537 bytes declared |
| `truncate` | a length and half the body, then the connection closes |
| `slow` | a handshake that stops after the hello, held open for N seconds |

An unknown signer, a key used under another vehicle's name, and a transfer signed
as the receiver itself need no tool: `reprieve-herd send` with a key that is in no
roster, and with an intruder key under a pinned name, are both refused.

`tools/herd_proxy.c` (built as `herd_proxy`) is the on-path attacker:

| Mode | What it does |
|---|---|
| `relay` | copies a connection both ways into `<prefix>.up`/`.down`: the case arrives, the copy holds only ciphertext |
| `tamper` | `relay`, with one byte of the first body ciphertext changed: the tag check fails |
| `impostor` | greets as a named vehicle and answers the handshake with its own key: the sender refuses it and sends nothing |

## The antidote: one case, one way, from the operator

`reprieve-antidote` (`src/reprieve_antidote.c`, format in `src/antidote.h`)
carries one case file from the operator to every unit as a single signed
datagram on the operator's own multicast group (`239.255.20.1:5020`), or as the
same bytes in a file. There is no handshake and no return path: a unit never
answers, so a transmitter learns nothing from sending.

```sh
reprieve-antidote keygen <keyfile>      # new operator Ed25519 key, mode 0600; prints the public key
reprieve-antidote pubkey <keyfile>
reprieve-antidote sign -n <operator> -k <keyfile> -q <sequence> -t <target sha256> <case file> <out>
reprieve-antidote send [-g group] [-p port] [-I if_addr] <antidote>...
reprieve-antidote receive -o <operators> -s <state> [-g group] [-p port] [-I if_addr]
reprieve-antidote receive -o <operators> -s <state> --from <path>
```

- **What is signed.** Every byte but the signature: the `REPRIEVE-ANTIDOTE 1`
  line, the operator's name, a sequence number, the SHA-256 of the executable
  the case is for, the case length and the case file itself. The first line is
  signed too, so nothing the Herd signs can verify as an antidote. Operator keys
  are pinned in their own operators file (`<name> <public key hex>
  [active|revoked]`), never in the vehicles' roster, so a vehicle key cannot sign
  an antidote.
- **What a unit takes, in this order.** At most 8192 bytes from the group (one
  datagram; a file may carry any case up to `REPRIEVE_CASE_FILE_MAX`), in
  exactly the layout; an operator pinned `active` whose key verifies the
  signature; a sequence above the last one this unit took from that operator; a
  case that ends in its `end` line and whose `binary-sha256` is the signed
  target. Anything else is dropped with one log line that says why. The sequence
  is read only after the signature verifies.
- **Where it goes.** The case goes unchanged to `/dev/reprieve/import`, which
  parses it strictly and stores it `IMPORTED, UNPROVEN`, not armed, only for an
  executable this unit has run. A case the unit already holds, or one for a binary
  it has never run, is refused there and logged with the errno's name (`EEXIST`,
  `ENOENT`, ...).
- **The sequence fails closed.** Under a lock on the state (so a `--from` run and
  the group receiver never both take one sequence), the newer sequence is saved
  before the case is written: written under its own temporary name, fsynced,
  renamed into place and its directory fsynced. If it cannot be saved, nothing is
  imported. The sequence stays used when the import stores the case or refuses it
  for what it is (`EINVAL`, `EBADMSG`, `ENOENT`, `EEXIST`, `EFBIG`); any other
  answer puts the old sequence back and the antidote is held back, as it is when
  the import node is not there, the operators file cannot be read, or the state
  cannot be locked or saved. A held-back antidote whose sequence was put back
  (or never moved) counts when it is sent again. A body that does not end in its
  end line, or names another executable, is dropped without using the sequence
  up. If the new sequence was renamed into place but its directory could not be
  synced, the receiver logs that and goes on to the import: the sequence is in
  force. A power cut before the directory reaches the disk can bring back an
  earlier sequence, so a signed antidote that was dropped as older, or never
  received, may be accepted after it; it is still operator-signed and stored
  unarmed.
- **What fails closed costs.** A crash, kill or power loss after the new sequence
  is saved and before the import answers, or a restore that cannot be saved,
  leaves that sequence used and no case stored: the operator resends the case
  under a newer sequence. The reverse (the case manager dies after the supervisor
  stored the case, before the answer arrives) puts the old sequence back with the
  case stored; sending it again is refused as `EEXIST`.
- **Strictly in order.** A unit takes only a sequence above the last one it took
  from that operator, so antidotes that arrive out of order (a later one first)
  lose the earlier one: resend it under a newer sequence.
- **One owner for the state.** The receiver refuses to start on a state directory
  another uid owns, since the state and lock files it made there (mode 0600)
  would lock the owner out; at start it also removes temporary state files a
  killed run left behind. Run `--from` as the receiver's own uid, and on an
  enforcing unit in its type:
  `on -T reprieve_antidote_t -u 1019:1010 reprieve-antidote receive -o <operators> -s <state> --from <path>`.
- **The log.** One line per antidote, two spaces first, naming its source
  (`from <ip>` or the file): `dropped: <why>`, `stored: operator <name> sequence
  <n> target <16 hex>, IMPORTED, UNPROVEN, not armed`, or `held back: <why>`. On
  SIGTERM the receiver prints `  ANTIDOTE received= stored= dropped= held=`. With
  `--from` the exit status is 0 stored, 1 dropped or held back, 2 usage or I/O.
- **Unarmed, like every import, until re-proved.** An imported case arms only
  after a re-proof on the unit (item 3) verdicts it FATAL ALONE: the unit runs
  the exact request against clean copies of the executable before arming.
- **On an enforcing image** the receiver runs as uid 1019 in
  `reprieve_antidote_t`: it may use files on `/data` its uid can open, the network
  stack (`io_sock_t`, the whole stack, not one group: the program joins only its
  group) and the case resource manager. The spool, `/dev/radio`, the supervisor's
  channel (`name_open` of `reprieve_sup`) and creating a channel of its own (so
  the dumper slot too) are denied and audited by the trials; beside that, the
  supervisor itself refuses an import from anyone but its own case manager
  (`EPERM`).

`tools/antidote_forge.c` (built as `antidote_forge`) makes what a unit must drop:

| Mode | What it makes |
|---|---|
| `signature` | the last signature byte changed |
| `case` | the first case byte changed, the signature left as it was |
| `sequence` | the sequence raised to 999999999999999999, the signature left as it was |
| `short` | the last byte cut off |
| `long` | one byte added after the signature |
| `version` | the format line says version 2 |
| `oversize` | the antidote and filler, one byte over the datagram limit |
| `pad <case> <bytes> <out>` | the case padded with note lines to exactly that size, to sign an antidote of an exact size |
| `send <file>` | the file as one raw datagram on the group via 127.0.0.1, whatever its size |

The antidote trials run on one guest, on the plain image and on the enforcing
ones (`build/build_secpol_image.sh`'s images, moved with `REPRIEVE_SECPOL_VM`,
`REPRIEVE_SECPOL_PORT` and `REPRIEVE_SECPOL_MEM`). Each round runs every case in
`build/antidote_trials.sh`; the enforcing images also run its denials. Then the
guest reboots and the unit's state is checked again:

```sh
bash build/run_antidote_trials.sh plain 3
bash build/run_antidote_trials.sh secure 3
bash build/run_antidote_trials.sh test-secure 3
```

The demo puts four units on one segment: a QEMU socket multicast network that
every guest joins (`10.78.0.N`, SSH on `2239+N`), each guest a qcow2 overlay on
one base image. Unit 1 is the station's tower and the operator; units 2 and 3 are
on the air for the first poison and each dies once; unit 4 comes on later and
takes the antidote the operator signed from unit 2's case. Then the forged copy,
the replay and an antidote at the datagram limit cross the segment, and the
poison comes again:

```sh
for n in 1 2 3 4; do bash build/antidote_vm.sh create $n; bash build/antidote_vm.sh boot $n segment; done
bash build/antidote_demo.sh
for n in 1 2 3 4; do bash build/antidote_vm.sh stop $n; done
```

`build/antidote_vm.sh boot <n> cable` instead gives units 1 and 2 the fleet
demo's two-guest cable, so `REPRIEVE_FLEET_PORT_A=2240 REPRIEVE_FLEET_PORT_B=2241
bash build/fleet_demo.sh` runs on them.

## The re-proof: sandbox re-run, verdicts and delta-debug (item 3)

`reprieve-repro` is the item 3 re-proof engine. It re-runs the exact recovered
request against clean starts of the binary that crashed and classifies it:

```sh
./reprieve-repro radio_rm poison.id3 -runs=3            # FATAL ALONE / ...
./reprieve-repro radio_rm poison.id3 -runs=3 -min       # also delta-debug
```

`-runs N` clean-start copies each feed the request through the real parse path
on a private `/dev/repro/<pid>-<n>` device; a fault-signal death is a crash.
The verdict is FATAL ALONE (N/N), STATE-DEPENDENT (some), NOT REPRODUCED
(none), or UNPROVEN when at least one clean start could not run: it could not
be spawned, its device never appeared, or its device name could not be opened
or is answered by a server other than the copy (`UNDRIVEN`, an honest "could not re-prove here"; the count is carried
by the report). With
`-min`, a FATAL ALONE request is delta-debugged to the smallest
still-crashing input the bounded search finds and written to
`<request.bin>.min`. It runs in its own process, so it never stalls the
supervisor's dumper slot. Each copy is started as `<exe> dev=<path> nodoor`:
it mounts a private device so it never touches the live `/dev/radio`, and it
does not consult the door, so a request already armed still reaches the parse
path (see `victim/radio_rm.c`, `dev=<path>` and `nodoor`). A service that is
re-proved must accept both words.

What this is for: an imported case (item 5) is armed only after a FATAL ALONE
re-proof on this machine, and a fixed build's refusal can be said to retire only
once a re-proof shows the request no longer crashes it. The import path in
`reprieved` starts `reprieve-repro` for each new import and arms the case on the
reported verdict; the engine stays independent of the supervisor and reports its
verdict back by message, so it never stalls the dumper slot. Re-proofs run one
at a time, in import order, and each copy gets its own uid from a reserved
range, cycling within one engine. A copy left alive by a dead re-proof or a
supervisor restart is not fresh against the next re-proof's copies, so the
supervisor refuses to start a re-proof, on the enforcing image, while any
process still runs under a re-proof uid (1017, 1020-1051); that fails closed —
one stale process halts re-proofs until an operator removes it, imports beyond
the queue depth are dropped while held, and held cases are lost on a supervisor
restart. The supervisor checks the verdict against the
reported counts and the runs it asked for: FATAL ALONE arms only with every
clean start crashed and none undriven, and a verdict that disagrees with its
counts is left UNPROVEN. A re-proof that ends without a verdict leaves its case
unproven, and the next one starts.

```sh
bash build/run_repro_trials.sh
```

runs the re-proof trials on the guest: poison re-proved FATAL ALONE 3/3,
good tag NOT REPRODUCED, patched build NOT REPRODUCED, the 6 KB poison FATAL
ALONE with its minimised file re-proved, the 47-byte poison minimised, and an
unspawnable binary, a copy whose device name it does not serve, a copy that
hangs in its parse (the write times out), a copy killed by a non-fault
signal, and a copy that answers the write with an error and keeps serving
(reaped, no live stub left), each left UNPROVEN honestly (every clean start
undriven), never a fabricated verdict. Counts stay private.

## The door (refusal at the door)

A service checks every request before parsing it, and answers `EBADMSG` when it
is refused:

```c
/* Returns -1 to admit the request, or the number of the case that refuses it. */
long reprieve_door_check(const void *req, size_t len);
```

The demonstration victim does this in both handlers, between `resmgr_msgget()`
and the parse.

- **What is refused:** the exact bytes of a recovered request (compared by length,
  then FNV-1a, then SHA-256), and only while the service's own executable has the
  digest of the executable that died. A rebuilt or fixed executable digests
  differently and is not bound by old cases, so a fixed build retires them without
  anyone acting. Saying a refusal was retired *because a fixed build survives the
  request* needs item 3's re-proof, which is wired (see the re-proof section).
- **What the executable digest is.** `reprieved` reads the ELF header at the
  process's load base (`debug_process_t.base_address`) and each read-only,
  executable `PT_LOAD` segment from the process's own address space with the
  Introspection API, and hashes those bytes (plus each segment's address, size
  and flags). It never opens `/proc/<pid>/exefile`'s path, so replacing the file
  on disk after the service started cannot change what the door binds to; the
  running process keeps the bytes it mapped. Two builds of the same source at
  different addresses (ASLR, or `-O2`) digest the same only when their code is
  identical.
- **The sender is recorded, not matched.** A request that kills a clean copy kills
  it whoever sends it. The case record holds the sender's pid, uid, euid and
  security type id (`introspection_get_proc_info()`) when exactly one client was
  blocked on the dead service. A hit-and-run sender has gone by then, so its
  identity is `unknown`. On an image without a security policy the type id is 0.
- **How the table reaches the service:** `reprieved` keeps one anonymous
  shared-memory table, stamped with its identity: 64 random bits chosen at start
  (from `/dev/urandom`, or the start time and pid where it is not available),
  written into the table header and into every reply. A service subscribes by
  message (`reprieve_register()` does it; otherwise the first door check does)
  and sends the id of the table it already holds. `reprieved` then digests the
  subscriber's running executable, once per process, and replies with a
  `shm_create_handle()` handle that only that pid can open, read-only. A reply
  with no handle means "the table you hold is mine": nothing is mapped, nothing
  is re-registered, no digest is read and nothing is logged, so a refresh against
  the same supervisor costs one small message. Entries are only appended: an
  entry is written, then `count` is published with release order. The service
  checks magic, version, capacity and the id through the descriptor before
  mapping anything, then maps read-only and clamps `count`. A handle the service
  cannot open is kept and opened on the next try rather than asking for another:
  unconsumed handles count against the creator's `RLIMIT_SHM_HANDLES_NP`
  allowance. Opening consumes the handle. The library retains it on resource
  exhaustion and requests another only if `ESRCH` says it no longer exists, so
  failed opens cannot accumulate handles in the supervisor. If it cannot
  subscribe or the table is bad, the door admits everything, which is how a
  service behaves without Reprieve.
- **The subscription is kept, not tried once.** A service that started before the
  supervisor, or one whose supervisor restarted, would otherwise keep an open
  door for the rest of its life. The door check therefore asks for the table
  again at most every 250 ms (100 ms while it has none): a running service
  follows a restarted supervisor, including the cases that supervisor re-armed
  from the spool, and needs no restart of its own. When the identity differs the
  new table is mapped separately. A write lock waits for current readers before
  publishing the table and its digest and unmapping the old table. A check holds
  the read lock for its whole traversal, so it cannot mix entries from different
  tables. There are at most two mappings during replacement and one afterwards;
  a refresh maps nothing at all. The admit path costs a clock read and a read
  lock per request, never a message. With rewind enabled, the ask
  happens between windows (`reprieve_rewind_dispatch()`), never inside one,
  because a message would close the window; a check inside a window returns
  without taking the door's one-at-a-time flag, so a handler that outlives the
  retry interval cannot stop the door asking later.
- **The service table.** One entry per process that registered a ledger slot or
  subscribed, keyed by pid *and* the kernel's start time for that process. A pid
  the kernel hands out again cannot match an old entry, so a new process never
  inherits a dead service's ledger address or executable digest. `reprieved` asks
  the process manager for `PROCMGR_EVENT_PROCESS_DEATH`, so a service killed by a
  signal, or one that exits without unregistering, frees its slot the moment it
  dies; an entry whose process is gone is also freed on the next look-up, which
  is the backstop if the image cannot deliver that event. 64 such deaths, or
  more, cannot fill the table.
- **When a case is armed:** a local case is armed when its request was recovered
  and written, is within `REPRIEVE_REQUEST_MAX` (65,536 bytes) and complete, and
  the executable's digest is known (the service subscribed). Arming happens
  before termination continues, so the restarted service already sees it. The
  case is marked `LOCAL, UNPROVEN`: this machine saw the crash, and nothing has
  re-proved it. A request that was in flight when the service died for some other
  reason is refused too, until the executable changes. Telling those apart is
  item 3's job.
- **The request bound.** A ledger slot is `REPRIEVE_REQUEST_MAX` bytes, and so is
  `reprieved`'s recovery buffer and the victim's resmgr receive buffer
  (`resmgr_attr_t.msg_max_size`, the largest message the resource manager takes
  in one piece). The victim refuses a larger request with `EMSGSIZE` instead of
  parsing a cut-short one, so a slot and a case always hold the whole request.
  The case-file limit follows from the same constant (hex is three bytes per
  request byte); the Herd's body limit follows from the case-file limit.

## The case-file resource manager

| Path | What it does |
|---|---|
| `/dev/reprieve/cases/` | lists the case numbers that have a record |
| `/dev/reprieve/cases/<n>` | read-only: case n as a case file, generated at `open()` |
| `/dev/reprieve/import` | write-only, owner/group: write a case file to import it |

A case file is ASCII: `REPRIEVE-CASE 1`, then the case record's `key: value` lines
(case, origin, status, armed, route, sender, binary and request digests, and so
on), then a `request:` hex block, then `end`. Export is `cat
/dev/reprieve/cases/<n>`. Import is `cat file > /dev/reprieve/import`; the write
that delivers the `end` line returns the result.

Import is validated strictly in `reprieve-cases`, a separate process, so
untrusted text is never parsed inside the process that holds the dumper slot. It
checks printable ASCII, line length, the format line, `key: value` syntax with
each key once, one hex block in canonical form, `request-bytes` equal to the
decoded length, and the SHA-256 of the decoded bytes equal to `request-sha256`
(`EINVAL`, `EBADMSG`, or `EFBIG` over the case-file limit). Only that child may hand a case to
`reprieved`. The daemon re-checks length and digest, then checks what only it
knows: that the binary hash belongs to an executable that has run on this machine
(`ENOENT`), and that the case is new (`EEXIST`). Rejections are logged. A file
that never delivers a final `end` line can only be judged at close: nothing is
stored and the rejection is logged, but the writer is not told.

An accepted import is stored `IMPORTED, UNPROVEN`, `armed: no`, whatever the file
claims; its status, verdict and counts are display text. It is then re-proved on
this machine (item 3): a FATAL ALONE verdict arms it (`IMPORTED, PROVEN`) on the
full request and the minimised bytes; NOT REPRODUCED or STATE-DEPENDENT leaves
it unarmed, with the verdict recorded. Until the re-proof reports, it refuses
nothing.
