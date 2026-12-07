# Protect your own server

This is how to put a QNX server of your own behind Reprieve, in three levels.
Each level costs more than the one before and gives more. For each level, this
page says what it gives and what it does not. The worked example is
`examples/pool_rm.c`, a resource manager on the SDP's thread pool. Its four
builds are the four rows of the table below. `build/pool_trials.sh` runs them
on a QEMU guest and checks which requests become cases and which are refused. `build/door_trials.sh` and
`build/hardening_trials.sh` check the door's binding to the executable and its
behaviour with the supervisor down (see `docs/BUILD.md`).

| Level | What you change | What you get |
|---|---|---|
| 0. Nothing | | a crash, a restart, and the same request kills it again |
| 1. Capture | run `reprieved` | a case for every death, holding the request that killed it when the supervisor can tell which one |
| 2. One call | relink, and one door check before the parse | that request is refused from then on, for this executable |
| 3. The ledger | a slot per worker thread | the faulting worker's own request, however many are in flight |

## Level 1: capture only

Run `reprieved` (see `README.md`). It takes the dumper slot, so it is told of
every process that dies by a fault, yours included, and records a case for
each death. It then looks for the request that was in flight. It takes one
only when exactly one client is REPLY-blocked on the dead process, since that
client's request was in flight when it died, and reads it back from the
client. Otherwise the case has route `none` and no request.

**What it gives:** when the request is taken, a case on disk (`case-N.meta`
and `case-N.bin` in the spool) holding the exact bytes, which you can export and turn into a test
(`tools/case_to_test.py`, see `docs/BUILD.md`).

**What it does not give:**
- Refusal. The case is recorded but not armed: the meta says the executable's
  hash is unknown because the process never subscribed to the door. The same
  request kills the restarted server again.
- The request when several are in flight. With two or more clients
  REPLY-blocked, the supervisor cannot tell whose request faulted. It logs
  `client route ambiguous`, and the case has route `none` and no request.
- The request of a client that has already been answered. See the limits below.

## Level 2: relink and one call

Link the library, and check each request at the door before your parser
sees it:

```sh
qcc -Vgcc_ntox86_64 -Wall -Iinclude -o your_rm your_rm.c libreprieve.a -lintrospection
```

`include/` is this repository's `include/` directory (`reprieve.h`), and
`build/build.sh` builds `libreprieve.a` into its work directory
(`REPRIEVE_WORK`, see `docs/BUILD.md`).

```c
#include "reprieve.h"

/* in each handler that parses a request, once the bytes are in buf */
if (reprieve_door_check(buf, n) != -1) {
    return EBADMSG;
}
```

`-lintrospection` is required: the library reads its own process through the
Introspection API, and the link fails without it. Linking `libreprieve.a`
also brings in its rewind object. That object defines `MsgSend`, `MsgReply`,
`mmap` and other message-passing and mapping calls in your executable, as
pass-through wrappers that find libc's own through `dlsym(RTLD_NEXT, ...)`, so
they rely on dynamic linking, the SDP default. If your server defines any of
those names itself, check its link. Rewind itself stays off unless you call
`reprieve_rewind_enable()`.

The first door check subscribes your process to the supervisor's refusal
table. The supervisor then reads the SHA-256 of your mapped executable from
the process itself, not from a path. If your server comes up before the
supervisor, the subscription is retried at a bounded rate, and refusal starts
once the supervisor is running.

**What it gives:** a captured case is armed. From then on the door refuses a
request byte-identical to it, with `EBADMSG`, before the parse runs. It does so
only in an executable with the same digest. Other requests are admitted, and
the server stays up.

**What it does not give:**
- More captures. Which requests become cases is still level 1's rule: one
  client in flight, or none.
- Refusal of a different request that trips the same bug. The door matches
  exact bytes, not the bug.
- Refusal in a rebuilt server. A new build has a new digest, so its door
  admits the old case. That is deliberate: the fix may be in the new build.
  Test the new build against the case with `tools/case_to_test.py`.
- Anything while the supervisor is down. The door admits every request when it
  cannot reach the supervisor's table, so your server behaves as it would
  without Reprieve.

## Level 3: the ledger

Give the supervisor a slot per worker thread to read from, so it does not need
the client. Each worker receives its request straight into its own slot. When a
worker faults, the supervisor reads the slot whose thread id is the faulting
thread's. In `examples/pool_rm.c`, every line that matters is under
`POOL_LEDGER`:

1. **One slot per worker, for the life of the process.** Make the array static
   or heap, with at least as many slots as the pool's `maximum`, and at most
   `REPRIEVE_MAX_SLOTS`. Call `reprieve_register(slots, n)` once, after
   `resmgr_attach` and before `thread_pool_start`.
2. **Claim a slot on the worker's own thread.** The supervisor matches by
   thread id. So `reprieve_claim(slots, i)` must run on the worker that will
   use slot `i`. The example claims lazily, on each worker's first request,
   with an atomic counter for `i`.
3. **Workers never retire.** Set `hi_water` equal to `maximum`. A pool that
   lets idle threads exit and makes new ones would leave slots claimed by dead
   thread ids, and the claims would run out.
4. **Receive into the slot, then set `len`, then check the door, then parse a
   copy.** Use `resmgr_msgget(ctp, slot->data, nbytes, sizeof(msg->i))`, then
   set `slot->len = got`. Parse a copy (the example copies into a per-thread
   buffer), never the slot itself. The slot is read at crash time, so a parser
   that edits it in place, as `strtok` does, would leave a different request in
   the case than the one that arrived.
5. **Refuse a request too big for the slot.** Above `REPRIEVE_REQUEST_MAX`
   (or your own smaller limit), return `EMSGSIZE`. Do not truncate, so a slot
   always holds a whole request.
6. **Empty the slot once the request is answered.** Set `slot->len = 0` before
   the handler returns, on every path after `len` was set. The supervisor reads
   the slot whenever the worker faults. A fault on that worker outside any
   request, in work it does after the reply, would otherwise offer the answered
   request as the one that killed it, and that innocent request would be armed.
   The example clears it in `pool_write`. Scenario 8 of `build/pool_trials.sh`
   faults a worker after its answered request and checks that the case holds
   no request.

**What it gives:** the faulting worker's own request, armed, even when the
pool has every worker busy and more clients queued. The client route still
comes first. When it is ambiguous, because several clients are REPLY-blocked,
the supervisor takes the ledger. In that case the case has no sender pid
(`unknown`), because the supervisor never learned which client sent it. Every
other request in flight dies with the service, as it would without Reprieve.
Resent with the same bytes, each is admitted.

**What it does not give:**
- Survival of the fault. The process still dies and is restarted, and every
  request in flight is lost. `reprieve_rewind_enable()` keeps a server alive
  through the fault, but only a single-threaded one (see `README.md`).
- A request your code did not put in the slot. Requests through `devctl`, a
  `message_attach` handler, or a pulse are covered only where your handler
  receives them into the slot the same way.

## Which requests in flight become cases

The supervisor tries the client route first, at every level. It takes that
route only when exactly one client is REPLY-blocked on the dead process. If
that fails, it takes the ledger, when the service has one. Otherwise it takes
nothing.

| In flight when it died | Level 1 or 2 | Level 3 |
|---|---|---|
| the faulting request alone | its client's request | its client's request |
| it and others, all REPLY-blocked | no request (`ambiguous`) | the faulting worker's slot |
| others queued, SEND-blocked | not counted: a queued client is not in flight | not counted |
| its sender exited while the request was held | still REPLY-blocked until the server dies, so counted as in flight: with one other in flight, no request (`ambiguous`) | the faulting worker's slot when it is ambiguous |
| it was answered before it faulted, one other in flight | the other client's request: wrong (see Limits) | the other client's request: wrong |
| it was answered before it faulted, two or more others in flight | no request (`ambiguous`) | the faulting worker's slot |
| nothing: the worker faulted after its request was answered | no request | no request, when the slot was emptied (step 6) |

A queued client's request has not been received, so it cannot be the request
that faulted. The client route ignores it, and so does this table.

Where each cell is checked: the first row at level 1 by scenario 1, at level
2 by scenario 2, and at level 3 by the evidence run (`build/evidence_guest.sh`,
a ledger service whose case comes by the client route). The second and third
rows by scenarios 3 (level 2) and 4 (level 3). The next three rows by
scenarios 9 to 11 (level 2) and 5 to 7 (level 3). The last row at level 3 by
scenario 8. Level 1 differs from level 2 only in arming, so the level 1 cells
of rows two to six, and both cells of the last row at levels 1 and 2, follow
from the route rule (`handle_case` in `src/reprieved.c`) and are not trialled.

## Limits

**A server that answers before it parses can have the wrong request armed.**
Suppose a handler replies to its client, then goes on working on the request.
That is an early acknowledgement (`ack=` in the example). If it faults after
the reply, its client is no longer REPLY-blocked. The supervisor tries the
client route first, at every level, and takes it whenever exactly one client
is REPLY-blocked. So with exactly one other client in flight, it takes that
client's request, even with a ledger. The case then holds an innocent request,
and it is armed: that request is refused from then on, while the request that
faulted is still admitted and kills the server again. Its next case comes
through the ledger, when no other client is in flight. With two or more others
in flight, the client route is ambiguous and the ledger gives the right
request. Scenarios 6 and 7 of `build/pool_trials.sh` check both cases, and
10 and 11 the same without a ledger. If your server answers early, the client
route cannot be trusted for it. Until the supervisor can prefer a service's
ledger over the client route, reply only after the parse.

**The case is the request, not the bug.** A case is one exact byte string, and
the door is exact match. A different request that reaches the same bug is
admitted, and it gives a case of its own when it kills the server.

**Recorded is not proven.** Every local case is `UNPROVEN`: one unit saw this
request in flight when the server died. An imported case is re-proved on this
machine before arming (`reprieve-repro` runs the exact request against clean
copies of the executable and arms only on a FATAL ALONE verdict). A clean start
that cannot run leaves an import `UNPROVEN` honestly — it is never reported
`NOT REPRODUCED` and never armed. The enforcing images arm an imported case the
same way, with the re-proof engine and its copies under their own uids. A local
case still arms on the request as it was in flight. `tools/case_to_test.py` gives
you the test to run it yourself.

**Requests lost with the server stay lost.** Reprieve takes only the request
that killed the server. The other clients in flight get an error, as they would
without it, and must resend.
