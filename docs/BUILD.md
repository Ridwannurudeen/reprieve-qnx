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

- `libreprieve.a` — the in-service ledger and the door, a static library
  (`src/reprieve.c`, `src/sha256.c`).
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

- `tower [-g group] [-p port] [-I if_addr] [-i interval_ms] [-n good_tags] [-x poison_file [-a after]]`:
  default group `239.255.10.1:5010` on `127.0.0.1`; SIGUSR1 sends the poison
  file on command.
- `tuner [-g group] [-p port] [-I if_addr]`: writes each tag to `/dev/radio`;
  prints its counts on SIGINT or SIGTERM.
- `headunit [poll_ms]`: the status screen, from `devctl(RADIO_DCMD_STATUS)`.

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
