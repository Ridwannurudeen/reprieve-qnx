# What Reprieve claims, and where each claim is shown

Reprieve makes a small, specific set of claims. For every claim below, a
committed file or a trial in this repository shows it directly. Anything not on
this list is either stated as a limit in [HAZARDS.md](HAZARDS.md) or is not
claimed at all. Each claim names the
trial or file that shows it, so a judge can check any of them without taking our
word for it.

| # | Claim | Shown by |
|---|---|---|
| 1 | The supervisor, `reprieved`, takes the system dumper slot through the QNX Introspection API and writes the case file (`case-N.bin` + `case-N.meta`) to disk before the dead process is torn down. | `src/reprieved.c` (`handle_case`); the regression suite `build/run_trials.sh`; `build/hardening_trials.sh` |
| 2 | When exactly one client is blocked on the dead service, the supervisor recovers that client's request through the client route. | `docs/PROTECT-YOURS.md`; the thread-pool trials `build/run_pool_trials.sh` |
| 3 | With several requests in flight, a service that linked `libreprieve`, received each request into a ledger slot and replies only after parsing gives the supervisor the faulting worker's own request. | `docs/PROTECT-YOURS.md` Level 3; `build/pool_trials.sh` |
| 4 | The door answers `EBADMSG` to a request that is byte-identical to a recovered request that killed the same executable (for an imported case, also to its re-proved minimised form), before the service parses it. | `build/run_door_trials.sh door`; `build/door_trials.sh` |
| 5 | A rebuilt or fixed executable is not bound by the old refusal, because the door binds to the SHA-256 of the running code and not to a file path. | `build/door_trials.sh` (the fixed and rebuilt builds); `build/hardening_trials.sh` |
| 6 | With opt-in rewind on a single-threaded service, the fatal request does not crash it: the same process answers every request, no client disconnects, and that one request gets `EBADMSG`. | `build/run_rewind_trials.sh`; `build/rewind_trials.sh`; the campaign's rewind arm |
| 7 | On the plain, secure and test-secure images, an imported case is armed only after the unit re-proves it on its own copy of the executable: three clean starts each crash under the request (a `FATAL ALONE` verdict, 3 of 3). On the secure images the re-proof engine and its copies run under their own uids. | `build/run_antidote_trials.sh plain\|secure\|test-secure 3`; `src/reprieved.c` |
| 8 | A unit that takes the antidote (the operator-signed case) before the poison reaches it is re-proved, armed, and refuses the poison with no death. | `build/run_antidote_trials.sh plain 3` |
| 9 | An operator-signed harmless case is re-proved `NOT REPRODUCED` (0 of 3), left unarmed and declined, and the harmless tag is still served. | `build/run_antidote_trials.sh plain 3` |
| 10 | An imported case is checked (format, lengths, digest, a known executable hash) and stored `IMPORTED, UNPROVEN`; it is never armed on the strength of what the file claims. A forged antidote or case is dropped. | `src/reprieve_cases.c`; `build/door_trials.sh import`; `build/antidote_trials.sh` |
| 11 | Two supervisors on one guest transfer a case over an authenticated, encrypted Herd connection; the receiver stores it unproven and arms it only after its own re-proof. | `build/run_evidence.sh`; `build/secpol_herd.sh`; `evidence/verify.py` |
| 12 | A run's evidence pack is sealed by the unit that saw the crash and is checked by `evidence/verify.py` with Python 3 and the `cryptography` package, with no QNX SDK and no QNX target. | `evidence/verify.py`; `evidence/README.md`; `build/run_evidence.sh` |
| 13 | Campaign, N = 100, three passes on one boot: restart only 100 crashes, 0 refused, 0 rewound; door 1 crash, 99 refused, 0 rewound; door with rewind 0 crashes, 99 refused, 1 rewound. | `build/run_campaign.sh 100 3`; `build/campaign_trials.sh` |
| 14 | Campaign, N = 1,000, one pass: restart only 1,000 crashes, 0 refused, 0 rewound; door 1 crash, 999 refused, 0 rewound; door with rewind 0 crashes, 999 refused, 1 rewound. | `build/run_campaign.sh 1000 1` |
| 15 | A recovered case can be turned into a regression test with `tools/case_to_test.py`: a build that answers the request and stays up passes, and a build that dies on it fails. | `tools/case_to_test.py`; `build/run_case_test_trials.sh` |
| 16 | The door matches exact bytes only: a different request that reaches the same bug is admitted (the one exception is an imported case's re-proved minimised form), and the case is the request, not the bug. | `docs/PROTECT-YOURS.md` "Limits"; `build/pool_trials.sh` scenarios 6, 7, 10 and 11 |
| 17 | While the supervisor is down, a service that has not yet subscribed to the door admits every request, so it behaves as it would without Reprieve. A service that has subscribed keeps refusing its armed requests. | `docs/HAZARDS.md` "While the supervisor is down"; `docs/PROTECT-YOURS.md` Level 2; `build/hardening_trials.sh` |
| 18 | Reprieve is a supervisor, a small library and a case-file resource manager for QNX 8.0 (SDP 8.0.6, with the 8.0.5 Introspection API). It runs entirely in QEMU and needs no hardware. It is a quality-managed reliability layer, not safety-certified. The demonstration is a head-unit stack (tower, untrusted tuner, `/dev/radio`, head unit). The repository holds sources, instructions and the fleet's evidence packs (Reprieve's own records, logs and counts), with no QNX binaries and no timings of QNX software. | `README.md` first paragraphs and "Honest scope" |
| 19 | Reprieve claims none of its ideas as new: restart, rollback with an error reply, and refusing the offending input all have prior work (`README.md` "Prior art"). It adds an open implementation of the combination on a production RTOS, with no compiler pass and no kernel change. The demonstration victim is our own service on libid3tag 0.15.1b, which has the public bug CVE-2017-11550; the fixed build applies Debian's patch. | `README.md` "Prior art" and the paragraph after "Layout"; `victim/` |

One claim is deliberately held back until the run of record exists: the fleet's
"N units, M exposures to the poison, one crash of the running service" headline.
Whether the packs now in `evidence/packs/` are that run is not stated here — each
pack and the pins say it in signed or pinned fields, and
[evidence/README.md](../evidence/README.md) states which they are. The exact N and
M ship with the run of record: the pins are in `evidence/fleet-pins.json`, and
their digest is published outside this repository.
