# Reprieve

*Working title — a name check is pending before this repository is made public.*

Reprieve lets a QNX service survive the request that would have killed it: same
process, same clients, an honest error for that one request. Every request that
crashes a service becomes a case file, proved on a sandbox copy and re-provable
by another machine before it is trusted, so one crash can protect a whole fleet.

Built for QNX 8.0 (SDP 8.0.6). Runs entirely in QEMU; hardware is a stretch goal,
not a requirement.

## Honest scope

- **QM, not safety-certified.** Reprieve is a quality-managed reliability layer,
  not an ASIL component. It never runs inside a safety-certified path.
- **Linked, not preloaded.** The in-service ledger is a library a service links
  on purpose. Reprieve does not inject itself into code that did not opt in.
- **Restart unless proven safe.** A service is only kept alive on a request when
  that request is proved *FATAL ALONE* on a sandbox copy. Otherwise Reprieve
  falls back to a clean restart — it never invents return values.
- **No published performance or QNX binaries.** Counts only; no timings, no QNX
  binaries. (The QNX SDP license bars publishing functional/performance
  evaluation results.)

## Layout

| Path | What it is | License |
|---|---|---|
| `include/`, `src/reprieve.c` | `libreprieve` — the in-service ledger a service links, built as a static library | MIT |
| `src/reprieved.c` | the supervisor daemon: holds the dumper slot, recovers the in-flight request, writes a verdict before the process is torn down | MIT |
| `victim/` | the demonstration radio-metadata stack (resource manager + client) that parses untrusted ID3 tags with libid3tag 0.15.1b | GPL-2.0-or-later |
| `tools/` | test-fixture generators | MIT |
| `build/` | WSL cross-build drivers (QNX SDP + QEMU); build output goes to a work directory outside the tree | MIT |
| `docs/` | build and engineering notes (private notes are gitignored) | — |

## Prior art

Reprieve stands on a long line of recovery research — microreboot, rescue points
(ASSURE), recovery windows (OSIRIS), self-certifying alerts (Vigilante), input
filters (Bouncer). Its combination — same-process survival on a microkernel via
the message-passing reply as the commit point, plus a fleet-shared, re-provable
case file — is what is new here. The full comparison lives in the design notes.

## Status

Promoting the validated go/no-go spike into product code, spine first. See
`docs/` for the build plan and the current state of each must-ship item.
