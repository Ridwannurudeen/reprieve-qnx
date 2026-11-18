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
  expects it at `/home/arsandbox/work/id3/vuln/.libs/libid3tag.a` with its
  headers in the same directory.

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

- `libreprieve.a` — the in-service ledger static library (`src/reprieve.c`).
- `reprieved` — the supervisor daemon (`src/reprieved.c`, linked with
  `-lintrospection`).
- `radio_rm`, `radio_rm_write` — the demonstration victim stack (`victim/`),
  with `radio_rm` linking `libreprieve.a` and the vulnerable libid3tag.
- `good.id3`, `poison.id3`, `big_poison.id3` — test fixtures (`tools/make_tags.py`).

and copies the binaries and fixtures to the guest `/tmp`.

## Run the end-to-end recovery trials

```sh
bash build/run_trials.sh
```

This builds, copies `build/trials.sh` to the guest, and runs it. The trials start
the supervisor on a configurable spool, drive the victim with normal and
hit-and-run clients (small and 6 KB payloads, via `write()` and `devctl()`), and
report counts: independent crash count (each victim's exit status), dumper cases,
recovery route, lost, and byte-identical recoveries.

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
supervisor writes `reprieved.log` and `case-<n>.bin` into the spool directory and
resumes case numbering past any cases already there.
