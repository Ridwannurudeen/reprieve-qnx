# Quickstart: protect your own server

This walks one worked example end to end: taking a resource manager that has a
planted crash and putting it behind Reprieve, after the tooling
below is installed. The example server is `examples/pool_rm.c`, a thread-pool
resource manager that is not part of Reprieve: it stands in for *your* server.

## What you need first

Follow [BUILD.md](BUILD.md) up to its "Build and copy to the guest" step:

1. **QNX SDP 8.0** (with the 8.0.5/8.0.6 patchsets and `libintrospection`),
   installed so that `source ${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh` puts `qcc`
   on `PATH`.
2. **A QEMU guest** reachable over SSH. The repository builds and boots its
   plain baseline image, which listens on port 2227. It needs KVM (`/dev/kvm`)
   and an SSH key at `~/.ssh/id_ed25519`, whose public half the image trusts for
   `root`:

   ```sh
   bash build/build_secpol_image.sh build baseline
   bash build/build_secpol_image.sh boot baseline
   ```

   Pass that port as `REPRIEVE_GUEST_PORT=2227` below. Any other guest works
   too if you pass its SSH port.
3. **libid3tag 0.15.1b cross-built**, which the demo victim links:

   ```sh
   bash build/fetch_libid3tag.sh
   bash build/build_libid3tag.sh
   ```

   These leave `vuln/.libs/libid3tag.a` and `patched/.libs/libid3tag.a`, with
   their headers beside them, under `${REPRIEVE_ID3_DIR:-$HOME/work/id3}`.
   BUILD.md explains both steps.

## The example

`examples/pool_rm.c` serves `/dev/pool`, one text request per write. Its parser
writes through `strchr()`'s result, so any line with no `=` is a write through
NULL — a SIGSEGV. Four builds of this one file, from `build/build_pool.sh`:

| Binary | What it is |
|---|---|
| `pool_rm` | no Reprieve at all |
| `pool_rm_door` | links `libreprieve`, one door check before the parse |
| `pool_rm_ledger` | `pool_rm_door` plus a ledger slot per worker thread |
| `pool_rm_fixed` | the parser bug fixed, nothing else changed |

## Run it

```sh
REPRIEVE_GUEST_PORT=2227 bash build/run_pool_trials.sh
```

`run_pool_trials.sh` builds the four variants, copies them to the guest, and runs
`build/pool_trials.sh` there. Each scenario parks requests in flight so the trial
controls exactly which requests are outstanding when the poison faults, then
prints `expected | got | PASS/FAIL` per check and exits non-zero on any failure.

What it shows:

- **`pool_rm` (no Reprieve):** the service dies on the poison and restarts; the
  supervisor can recover the request only through the one REPLY-blocked client.
- **`pool_rm_door`:** the same request, once recovered, is refused with `EBADMSG`
  at the door — the service never re-parses it.
- **`pool_rm_ledger`:** with several requests in flight, the supervisor reads the
  faulting worker's own ledger slot, so it gets the request that actually
  faulted; a sender that exits while its request is held still yields its request.
- **`pool_rm_fixed`:** this build is not started by `run_pool_trials.sh`. A
  regression test built from the recovered case passes on it:
  `REPRIEVE_GUEST_PORT=2227 bash build/run_case_test_trials.sh`.

## Protect your own server

The same two calls are all a service needs, shown on `pool_rm.c`:

```c
reprieve_door_check(req, len);        /* one check before the parse */
reprieve_register(slots, n_slots);    /* one ledger slot per worker (optional) */
```

[PROTECT-YOURS.md](PROTECT-YOURS.md) explains, level by level, what each amount
of adoption gives you and what it does not.

## Next

- The full set of suites is in [BUILD.md](BUILD.md).
- What is (and is not) claimed: [CLAIMS.md](CLAIMS.md) and
  [HAZARDS.md](HAZARDS.md).
- Verify the committed evidence packs with no QNX SDK:
  [evidence/README.md](../evidence/README.md).
