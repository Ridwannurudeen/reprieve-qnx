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
- `reprieved` — the supervisor daemon (`src/reprieved.c`, linked with
  `-lintrospection`).
- `reprieve-cases` — the `/dev/reprieve` case-file resource manager
  (`src/reprieve_cases.c`); `reprieved` starts it from its own directory.
- `radio_rm`, `radio_rm_write` — the demonstration victim stack (`victim/`),
  with `radio_rm` linking `libreprieve.a` and the vulnerable libid3tag.
- `radio_rm_fixed` (the same source linked with the patched libid3tag) and
  `radio_rm_rebuilt` (the same source, still vulnerable, built with `-O2`): two
  rebuilds whose executables hash differently, for the door's binding trials.
- `good.id3`, `poison.id3`, `big_poison.id3`, and 20 numbered variants of each
  poison — test fixtures (`tools/make_tags.py`).

and copies the binaries and fixtures to the guest directory. Environment
overrides: `REPRIEVE_WORK` (host build directory), `REPRIEVE_GUEST_DIR` (guest
directory, default `/tmp`), `REPRIEVE_GUEST_PORT` (default 2222).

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

## Running the daemon directly

```sh
reprieved [spool_dir]     # default spool: /var/reprieve
```

The stock `/system/bin/dumper` holds the dumper slot; stop it (`slay dumper`)
before starting `reprieved`, which otherwise exits with an EBUSY message. The
supervisor writes `reprieved.log`, `case-<n>.bin` (the recovered request) and
`case-<n>.meta` (the case record) into the spool directory. It resumes case
numbering past any cases already there and re-arms the door from the records. It
starts `reprieve-cases` from its own directory; that process exits when the
supervisor does.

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
  transcript, and the body must be 1 to 65536 bytes that decrypt and end in the
  case file's `end` line.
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
  on the importing vehicle (item 3), which is not built, so an import refuses
  nothing today. The demo shows exactly that: the imported case does not stop the
  poison, and the vehicle then makes its own case.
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
  SHA-256 of the executable that died. A rebuilt or fixed executable hashes
  differently and is not bound by old cases, so a fixed build retires them without
  anyone acting. Saying a refusal was retired *because a fixed build survives the
  request* needs item 3's re-proof, which is not built.
- **The sender is recorded, not matched.** A request that kills a clean copy kills
  it whoever sends it. The case record holds the sender's pid, uid, euid and
  security type id (`introspection_get_proc_info()`) when exactly one client was
  blocked on the dead service. A hit-and-run sender has gone by then, so its
  identity is `unknown`. On an image without a security policy the type id is 0.
- **How the table reaches the service:** `reprieved` keeps one anonymous
  shared-memory table. A service subscribes by message (`reprieve_register()`
  does it; otherwise the first door check does). `reprieved` then hashes the
  subscriber's executable (`/proc/<pid>/exefile`) and replies with a
  `shm_create_handle()` handle that only that pid can open, read-only. Entries are
  only appended: an entry is written, then `count` is published with release
  order. The service maps the table read-only, checks magic, version and capacity
  against the object's real size, and clamps `count`. If it cannot subscribe or
  the table is bad, the door admits everything, which is how a service behaves
  without Reprieve.
- **When a case is armed:** a local case is armed when its request was recovered
  and written, is under 8192 bytes, and the executable's hash is known (the
  service subscribed). Arming happens before termination continues, so the
  restarted service already sees it. The case is marked `LOCAL, UNPROVEN`: this
  machine saw the crash, and nothing has re-proved it. A request that was in
  flight when the service died for some other reason is refused too, until the
  executable changes. Telling those apart is item 3's job.

## The case-file resource manager

| Path | What it does |
|---|---|
| `/dev/reprieve/cases/` | lists the case numbers that have a record |
| `/dev/reprieve/cases/<n>` | read-only: case n as a case file, generated at `open()` |
| `/dev/reprieve/import` | write-only, owner only: write a case file to import it |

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
(`EINVAL`, `EBADMSG`, or `EFBIG` over 64 KiB). Only that child may hand a case to
`reprieved`. The daemon re-checks length and digest, then checks what only it
knows: that the binary hash belongs to an executable that has run on this machine
(`ENOENT`), and that the case is new (`EEXIST`). Rejections are logged. A file
that never delivers a final `end` line can only be judged at close: nothing is
stored and the rejection is logged, but the writer is not told.

An accepted import is stored `IMPORTED, UNPROVEN`, `armed: no`, whatever the file
claims; its status, verdict and counts are display text. Arming an imported case
needs a re-proof on this machine (item 3), which is not built, so for now an
imported case refuses nothing.
