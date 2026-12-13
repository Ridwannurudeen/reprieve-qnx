# Evidence packs, checkable without the QNX SDK

An evidence pack is what a run leaves behind, sealed with a key made on the
unit that ran it. `verify.py` checks packs on any machine with Python 3 and the
`cryptography` package. It needs no QNX SDK and no QNX target. There are two
kinds:

- **The fleet** (`evidence/packs/`, committed): units recorded one at a time,
  one pack per unit, checked as a set. See [The fleet](#the-fleet-units-recorded-one-at-a-time).
- **One demonstration run** (`build/run_evidence.sh`, not committed): one guest,
  two supervisors, a Herd transfer between them. The sections after the fleet
  describe it.

## The fleet: units recorded one at a time

> **The run of record.** The packs in `evidence/packs/` are the run of record:
> 12 units (`unit-a` to `unit-l`), each facing 100 poisons in its campaign, on
> the enforcing `secure` image, captured from code commit F
> `929b867a89d164a496417170e3c54acaecb21ffe` by its full ID. Every pack says so
> under its own seal (`record: yes` and `policy: secure` in `unit.meta`), and so
> do the pins (`"record": true`, `"commit"` F). Verified against those pins:
> **12 units, 1214 exposures to the poison, 1 crash of the running service.**
> The SHA-256 of `evidence/fleet-pins.json` is
> `9f4c3ca81f955afda29e61ce1ca8b263a267dc75499177c70f745b482ccd811d`
> (`evidence/fleet-pins.sha256`). `evidence/packs/fleet-report.json` and
> `fleet-report.js` are the verifier's report of this run for
> `evidence/replay.html`; they are not signed evidence.

`build/run_fleet_capture.sh` records 2 to 26 units (`unit-a` to `unit-z`), one
after another; the steps below are written for 3. Each unit is a fresh QEMU
image, built, booted alone, run, sealed and stopped before the next unit's image
is built. No two units ever run at the same time. The image is the enforcing
`secure` one by default (`REPRIEVE_FLEET_MODE=secure`): the supervisor, the case
manager, the services, the antidote receiver and the re-proof's engine and
copies each run in their own type and uid. The fixture sender runs under its own
uid (1009) but in the operator's administrative login type, which it needs to
read the fixture tags; no type of its own confines it. unit-a also runs
`build/secpol_denials.sh` and seals its result. `REPRIEVE_FLEET_MODE=baseline` records the plain image instead, with
no policy. Each unit's image is checked before it runs: a secure run stops if
the policy is not immutable or has id 0. The pins and every unit's `unit.meta`
name the policy; see [Optional security policy](#optional-security-policy).

1. **unit-a, the origin.** A good tag is served; the poison (`poison.id3`)
   kills `/dev/radio` once; `reprieved` records the case; the restarted service
   refuses the same bytes at the door. The operator, on unit-a, signs the case
   as an antidote (sequence 1), and signs a case that claims the harmless
   `good.id3` is fatal (sequence 2).
2. **unit-b and unit-c, the receivers.** Each pins the operator's public key,
   takes the antidote from a file (`reprieve-antidote receive --from`),
   re-proves it on its own copy of the executable (`FATAL ALONE`, three clean
   copies crash out of three), arms it, and then the poison arrives: refused,
   no death. unit-b alone is then offered the signed harmless case: it
   re-proves `NOT REPRODUCED` (0 of 3) and is declined, left unarmed, and the
   harmless tag is still served.
3. **The campaign, on every unit.** Each unit faces `build/campaign_trials.sh`'s
   `armed` arm on a copy of its own spool: n poisons (100), each between two
   good tags, against its running service with its own case already armed.
   Every poison is refused at the door; the service never dies. The campaign
   runs under a supervisor restarted on a copy of the unit's spool, which
   re-arms the door from the unit's own record of the case (`load_one` in
   `src/reprieved.c`), not under the live supervisor that did the re-proof. The
   live door that the re-proof armed is what the poison sends in step 2 meet.
4. **Each unit seals its own pack** with an Ed25519 key made on that unit for
   this run. The private key never leaves the unit.

Only three files travel between units, as files through the host: the antidote
(`antidote.ad`), the operator's public key (`operator.pub`, the pin) and, to
unit-b only, the signed harmless case (`harmless.ad`). Every unit runs the same
build of the binaries; nothing else of one unit's state reaches another.

### What is in the fleet

`evidence/packs/` holds `roster` (each unit's public key), `operators` (the
operator's public key) and one directory per unit. The generated replay files
`fleet-report.json` and `fleet-report.js` may also be there as regular files;
they are ignored by verification and are not signed evidence. A file at the
root other than those four, or a file in a unit's directory that
its manifest does not list, fails. Beside the packs, `evidence/fleet-pins.json`
holds the pins (see [The pins](#the-pins)).

| File | Units | What it is |
|---|---|---|
| `unit.meta` | all | the unit's name, its place in the order (1 is first), its role, whether it was offered the harmless case, whether this is the run of record, and (secure or baseline) the policy it ran under |
| `unit.txt` | all | what the unit did, in order. Every line is one the capture writes: the role line, a send `send <tag>: ok\|refused\|lost: <the writer's own line>`, or a fixed line of the origin or of a receiver. The writer's own line is one of exactly three: `radio_rm_write: wrote 47 bytes` (ok), `radio_rm_write: write failed: Bad message` (refused), `radio_rm_write: write failed: No such process` (lost) |
| `reprieved.log` | all | the unit's supervisor log |
| `campaign.txt` | all | the campaign's every send, as a `send` line like those in `unit.txt`, then its `CAMPAIGN` line of counts and the suite's last line |
| `campaign.log` | all | the campaign supervisor's log: a copy of the unit's `reprieved.log`, then what the restarted supervisor added during the campaign |
| `antidote.ad` | all | the antidote, byte for byte as the operator signed it |
| `case.meta`, `request.bin`, `export.case` | unit-a | its case record, the recovered request, and the case as exported |
| `harmless.ad` | unit-a, unit-b | the signed harmless case |
| `secpol_denials.log` | unit-a, secure runs only | the one summary line of `build/secpol_denials.sh`, `secpol denials: 20 passed, 0 failed` |
| `operators` | receivers | the operator key the unit pinned before it took the antidote |
| `received.meta`, `minimised.bin` | receivers | the unit's record of the antidote it re-proved and armed, and the minimised bytes it armed on |
| `declined.meta` | unit-b | its record of the harmless case it re-proved and declined |
| `MANIFEST`, `MANIFEST.sig` | all | the SHA-256 of every file above, signed with the unit's own key |

### Verify the fleet

```sh
# once, in a virtual environment (stock Ubuntu needs python3-venv for it); the install CI makes
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r evidence/requirements.txt
python evidence/verify.py --fleet evidence/packs --roster evidence/packs/roster \
    --operators evidence/packs/operators --pins evidence/fleet-pins.json \
    --units 12 --n 100 --pins-sha256 <the digest published with the submission>
```

Each check prints `PASS`; the end is `FLEET VERIFIED` with the fleet's counts
and the code commit the pins name, then the SHA-256 of the pins, the roster and
the operator key file. `--pins-sha256 <hex>` fails unless the pins file has that
digest, so the anchor is checked by the machine instead of by eye: copy the
command with the published digest and it fails closed on any other pins. The
first failure prints `FAIL` with its reason and exits 1; without `--pins` the
verifier refuses to run (exit 2). `.github/workflows/verify.yml` runs this and
the verifier's tests on every push, with the digest it reads from
`evidence/fleet-pins.sha256`.

### Save a report and replay it offline

Add `--json <path>` to save a `reprieve-report-v1` JSON report, or
`--report-js <path>` to save the same JSON as
`window.REPRIEVE_REPORT = <JSON>;` followed by a line end. Both may be given:

```sh
python evidence/verify.py --fleet evidence/packs --roster evidence/packs/roster \
    --operators evidence/packs/operators --pins evidence/fleet-pins.json \
    --json evidence/packs/fleet-report.json \
    --report-js evidence/packs/fleet-report.js
```

On success the report holds the checked fleet counts, each unit's role,
order, exposures, service crashes, recorded re-proof and harmless decline,
the record mark, the recorded commit, the three pin file digests, and the
manifest verification result. It includes the policy and denial summary when
present. These fields are emitted only after the whole fleet passes. On a
verification failure the report instead holds `verified: false`,
`record: false`, an unverified manifest result and the first failure reason
in `failures`; the command still exits 1. Output paths must not overwrite
evidence or trust inputs. Before arguments are parsed, existing report outputs
are removed after checking for input collisions; a raw path-check or deletion
error exits 2. Reports are written only at the end using temporary files in
the same directory and atomic replacement. Verification errors produce failure
reports; a publication error attempts to remove both outputs and reports any
cleanup failures.
A report file is only meaningful when `verify.py` exits 0 and the report says
`verified:true`.

Open `evidence/replay.html` directly from disk. It reads
`./packs/fleet-report.js` if present, or accepts a `fleet-report.json` through
its file picker or by dropping the file onto the page. The page needs no
server, network, SDK or target. It validates the report's structure before
showing fleet counters, an ordered unit timeline and pin digests. A failure
shows a red banner; anything without `record: true` shows
`NOT THE RUN OF RECORD`.

The page displays a report; it does not verify signatures itself. A report is
not signed evidence. Re-run the verifier against the packs and trusted pins
to check it. The timeline shows signed records of re-proofs, not a rerun of
them, and its order comes from unit records, not a clock. Service crash
counts exclude the three clean copies used by each fatal re-proof.

### Optional security policy

The verifier accepts 2 to 26 units named `unit-a` through `unit-z`. Pins may
include `"policy": "baseline"` or `"policy": "secure"`; each signed
`unit.meta` must then include the matching `policy: baseline` or
`policy: secure` line. A missing or different unit policy fails. With no
policy in the pins, unit records must omit it too.

For `secure`, unit-a's signed `MANIFEST` must additionally list
`secpol_denials.log`, whose entire content is exactly
`secpol denials: 20 passed, 0 failed` followed by a newline. Its signature and
file digest are checked before that content is accepted. A missing, changed
or differently worded log fails. The report includes its 20 passed and zero
failed denial checks. This verifies the sealed log's statement, not the
policy's enforcement independently. Baseline packs do not include that log.

### The pins

The capture run writes `evidence/fleet-pins.json` beside the packs, not in
them: each unit's name and public key, the SHA-256 of the operator key file
(`operators`), the commit the run was archived from, the campaign size n, and
the exposures and crashes the run's design gives (the runner works them out
from what it ran, not from the packs), plus the run's name and whether it is
the run of record. The verifier requires all of it: the roster must pin exactly
those units and keys, `operators` must have that digest, and the fleet's units,
n, exposures, crashes and record mark must be the pinned ones. Anyone who swaps
every key and re-seals inflated counts must also rewrite the pins, which
changes their digest.

So the pins are only an anchor if their digest is known from somewhere other
than this repository. The verifier takes it with `--pins-sha256 <hex>` and
fails when the file's digest differs. **To check it as a judge:** pass the
digest published for the run of record, in the project's submission text and on
the film's end card, the same digest the maintainer records in a signed tag
(`git tag -s`) on the evidence commit E of
[The run of record](#the-run-of-record-and-the-code-it-ran): the commit that
holds the pins, not the code commit F they name. If the digest matches, the
keys, counts and code commit the pins name are the ones published at capture
time. If it differs, or no digest was published, the fleet shows only that it
is whole and agrees with itself. The code commit is the runner's record of what
it archived: the verifier checks only its format, and CI checks it against this
history for the run of record, as described next.

### The run of record and the code it ran

The run of record is captured from a final code commit F on `master`, never from
a feature branch or `HEAD` of a working tree:

1. **F** is the final code commit, on `master`.
2. **Capture from F by its full ID.** `git archive` F (all 40 hex digits, not a
   branch name) and give the same ID to the runner as its fifth argument. The
   archive fills `build/COMMIT` with F (`export-subst`), and the runner refuses
   to boot a first unit unless `build/COMMIT` equals the ID it was given. The
   pins record F as `commit`.
3. **E is one evidence-only child commit of F on `master`**: it touches only
   `evidence/`: the packs, `evidence/fleet-pins.json` and the pins' new digest
   in `evidence/fleet-pins.sha256` (CI reads the digest from that file, so the
   workflow needs no edit), and prose in `evidence/README.md` if any. It is
   fast-forwarded and not squashed or rebased with any code change.
4. **The signed tag goes on E**, the commit that holds the pins. Its message
   gives the pins' SHA-256 and "code commit F". The same digest is published in
   the submission text and on the end card.

`evidence/ci_commit_check.sh` runs in CI after a checkout with full history.
When the pins say `"record": true` it requires F to exist in the history, to be
an ancestor of the checked-out commit, and every file that ran or verifies to be
unchanged since F: the source, the build scripts, the verifier and its
dependency list, the workflow and every other file in F's tree. Only these paths
may differ from F:

- the evidence the run wrote: `evidence/packs/`, `evidence/fleet-pins.json` and
  `evidence/fleet-pins.sha256`. This step does not guard them; the published
  pins digest and the verifier do (see [The pins](#the-pins) and
  [What verifying the fleet proves](#what-verifying-the-fleet-proves));
- the documentation: `README.md`, `docs/**/*.md` and `evidence/README.md`;
- this step, `evidence/ci_commit_check.sh`, and its test,
  `evidence/test_ci_commit_check.sh`;
- `build/host_tests.sh`, a host-side test of the runners and of this step. It
  runs on a Linux host with no guest and never ran on the fleet; every other
  file under `build/` is compared.

A file added or deleted anywhere else fails like a changed one, so new code
cannot be added beside the code that ran. When the pins say `"record": false`,
as for a development run, it checks nothing and passes. So the code that ran is
the code at E, and at every later commit that passes.

**This step changed after the signed tag.** At E it let only the evidence and
`evidence/README.md` differ from F, so any later commit, a fix to the project
README included, failed CI. It was then changed to the rule above, so the
project README could be corrected (its opening, a dead link, the film's
address) while the code stays as it ran. Since E, only documentation, these
two files and `build/host_tests.sh` have changed: the code, the verifier, the workflow, the pins and the
packs are byte for byte as at E. A step that may itself change is not its own
anchor, so check the rule by hand from any clone:

```sh
git merge-base --is-ancestor 929b867a89d164a496417170e3c54acaecb21ffe HEAD && echo "F is an ancestor"
git diff --name-only 929b867a89d164a496417170e3c54acaecb21ffe HEAD   # F to now: only the paths above
git diff --name-only 5097e87fc87e511f0272cbf29079ab45eedad327 HEAD   # E to now: only documentation, the two files and build/host_tests.sh
```

`bash evidence/test_ci_commit_check.sh` (Linux, no QNX) shows the rule on this
history: one throwaway commit per case in a scratch clone, where a change to the
documentation passes, and a change to `src/`, to the verifier or to the
workflow, a new file outside the documentation, or a deleted file fails. CI does
not run this test, because adding it to the workflow would change the workflow
that ran. `build/host_tests.sh` checked the old rule ("a later change outside
evidence/ fails, prose included"); that check now states the new one: a later
README prose change passes, and a change under `src/` after it still fails.

### What verifying the fleet proves

Every check fails closed: a missing, extra, changed or swapped file fails.

- **The pins.** The roster, the operator key file and the fleet's counts are
  the ones `evidence/fleet-pins.json` holds; see [The pins](#the-pins).

- **One pack per unit, each sealed by that unit.** There is a pack for every
  unit the roster pins and for no other. Each `MANIFEST` is signed under its
  own unit's active pinned key and names that unit; no key is pinned for two
  units. Every file has the digest its manifest signs, and the files are
  exactly the ones the unit's role calls for.
- **One order, one origin.** The units are numbered 1 to N with no gap or
  repeat, and unit 1 is the only origin.
- **The same antidote everywhere.** Every pack holds byte-identical
  `antidote.ad`. It parses strictly as `src/antidote.h` lays it out, and its
  Ed25519 signature verifies under the operator's active key in `operators`.
  The case it carries is unit-a's `export.case`, byte for byte, and its target
  is that case's executable digest.
- **The origin's case agrees with itself**, as for one demonstration pack:
  record, export, request bytes and the supervisor's own log lines for the case
  (signal, fault site, recovery route, byte count, arming).
- **Signer pinning.** Each receiver pinned exactly the trusted operator key,
  nothing more or else.
- **Each receiver re-proved before arming.** Its record is `IMPORTED, PROVEN`,
  `armed: yes`, `verdict: FATAL ALONE`, `crashes: 3/3`, for the antidote's
  request and executable, bound to the minimised bytes the pack carries. Its
  supervisor log says it stored the import unproven and armed it on that
  verdict.
- **One unit declined the harmless case.** Exactly one unit was offered it. Its
  copy is byte-identical to unit-a's, signed by the same operator under a later
  sequence, for the same executable, and its request is not the poison. That
  unit's record is `IMPORTED, NOT REPRODUCED`, `armed: no`, `crashes: 0/3`,
  for that request, and its log says so.
- **Nothing else in `unit.txt`.** It opens with the unit's role line, and every
  other line is a send, or a line the capture writes for that role: the
  origin's exit status (139, the service's crash) and the operator's signing
  note, once each. A receiver's other lines are exactly, in order: the `take`
  of the antidote with the antidote's own sequence and the first 16 hex digits
  of its target, the `case 0` verdict (`PROVEN`, `FATAL ALONE 3/3`, armed),
  and only for the unit offered the harmless case, its `take` with the
  harmless case's sequence and the same target, and the `case 1` verdict
  (`NOT REPRODUCED 0/3`, not armed). A line of any other text, a send line
  with extra spaces, a line from the other role, or a repeated, missing,
  reordered or altered take or case line fails. So does a note in the wrong
  place among the sends: the whole file is the capture's one fixed sequence for
  the role, and no other order of the same lines passes. The origin's is the
  role line, a good tag served, the poison that kills the service, the exit
  status, the poison refused, a good tag served, the signing note. A
  receiver's is the role line, a good tag served, the antidote's `take` and
  `case 0`, the poison refused, a good tag served, and for the unit offered
  the harmless case the harmless `take` and `case 1`, a good tag served and
  the poison refused again.
- **One crash, and every unit faced the poison.** In `unit.txt`, each unit's
  poison sends are exactly what its role calls for: unit-a's first kills the
  service and the restarted service refuses the second; unit-b's two (before
  and after it declines the harmless case) and unit-c's one are refused. After
  unit-a's first crash, every subsequent poison was refused and every good tag
  was served. Each unit's
  supervisor log has exactly as many fault lines as lost sends, and ends on a
  whole line.
- **No crash in any campaign, recounted from its sends.** Every unit's
  `campaign.txt` holds n poisons, each between two good tags, every poison
  refused and every good tag served; each send's writer line is one of the three
  exact lines above and its label is the outcome that line gives, and the
  `CAMPAIGN` line carries exactly its counts (no repeated or extra key) and agrees with that recount, 0 rewound, one service
  run (the same process throughout), no head-unit restart and no new core file.
  Every unit has the same n. Its `campaign.log` begins with the unit's own
  `reprieved.log`, byte for byte; what the campaign added is exactly one spool
  line, one service subscription and that same service's single death, running
  the antidote's executable.
- **The imported case is what refused.** The campaign's counts separate what
  could be read as "no case": `armed_cases=1` is the armed record in the
  unit's spool, `rearmed` is the door entries the restarted supervisor armed
  from it, and `cases` / `cases_before` count crash records (fault lines) in
  the log after and before the campaign. unit-a: `rearmed=1` (its own case,
  armed on the request), `cases_before=1` (its one crash). A receiver:
  `rearmed=2` when its minimised form differs from the request (the antidote
  it re-proved is armed on both), `rearmed=1` when the minimised form is the
  request itself (one entry, not two); the declined case adds none.
  `cases_before=0`: it never crashed, and its one armed case is the imported
  antidote. The verifier derives each receiver's expected count from that
  receiver's own `received.meta` (request and minimised hashes) and requires
  receivers in the same situation to report the same count. Only packs that pin no `policy` and are not the run of record may show
  `rearmed=2` for an unshrunk request. The log's own
  `spool:` line must give the same `rearmed`.

The fleet's counts are printed as "N units, M exposures to the poison, one
crash". **An exposure** is one send of the poison to a unit's live service:
the sends in each unit's own trial plus n per unit in its campaign. **A crash**
is that service dying. Each positive re-proof also crashes three clean copies of the
executable, by design, on the unit that re-proves; those are the re-proof's
runs, recorded as `crashes: 3/3`, and not counted as crashes of the service.

### What it does not prove

- **That the units ran one at a time.** The runner boots one guest at a time
  and builds a fresh image for each unit, but the packs carry no clock. Never
  read the fleet as units running together.
- **Anything a dishonest sealer could not also write**, as for one pack: each
  pack is only as true as the unit that sealed it, and the roster and operator
  key come from the same run. The pins anchor them only as far as their digest
  matches one published outside this repository.
- **That the verdicts are right.** A receiver's `FATAL ALONE` and the decliner's
  `NOT REPRODUCED` are the units' records of their re-proofs. Checking them
  means re-running the re-proof on the QNX target.
- **Which executable it was**: as for one pack, `binary-sha256` is the digest
  of the running code, not a published binary.

### Make the fleet

On a host set up as in `docs/BUILD.md`, from WSL, with nothing else using the
port:

```sh
REPRIEVE_GUEST_PORT=<port> bash build/run_fleet_capture.sh [units] [n] [name] [record] [commit]
                                    # default 3 100 fleet, not the run of record
```

`REPRIEVE_FLEET_MODE` is `secure` (the default) or `baseline`. `REPRIEVE_SECPOL_VM`
(default `~/vm-fleet-capture`) and `REPRIEVE_SECPOL_MEM` move the guest image. A
fourth argument, `record`, marks every pack and the pins
as the run of record; anything else is refused, and without it they are marked
not the run of record. The fifth argument is the full commit ID the export was
archived from. The run of record requires it, and a given value must equal
`build/COMMIT` (filled in by `git archive`) before the first unit boots, or the
runner exits without booting anything. An export without the substitution (a
plain checkout, or an archive of a tree) is refused the same way. The
packs, `roster` and `operators` come back to `evidence/runs/<name>/packs/` and
the pins to `evidence/runs/<name>/fleet-pins.json`, and the runner verifies them
as a fleet in an emptied environment with the system's Python. It exits
non-zero on any failed check or unexpected count. It also saves
`fleet-report.json` and `fleet-report.js` beside the packs, for
[the offline replay page](#save-a-report-and-replay-it-offline).

### The film

**Watch the film:** https://youtu.be/XsTiynEt1-g

From 1:15 to 1:29 the film shows a real-time screen recording of a separate
live run: executables built from 5097e87 on one plain x86_64 guest. That build
is not the run of record's binary; its executable digest differs.

The address was added after E, in a documentation commit that the run of
record's CI step allows
([The run of record and the code it ran](#the-run-of-record-and-the-code-it-ran)).

Fleet crashes count running-service deaths only. The 1,000-send campaign and the
variant demonstrations are trials separate from the fleet. Refusals bind to executable-code digests, so
a rebuild retaining that digest can retain refusals. Sender identity and request
recovery depend on available evidence. We make no claim about the operating
system in the incidents the project README cites. The signed tag remains on
evidence commit 5097e87.

## One demonstration run

### What is in a pack

| File | What it is |
|---|---|
| `demo.txt` | what the run did, in order, with each client's own answer |
| `case.meta` | unit-a's case record, as `reprieved` wrote it to its spool |
| `request.bin` | the recovered request, as `reprieved` wrote it |
| `export.case` | the same case exported from `/dev/reprieve/cases/0` |
| `reprieved.log` | unit-a's supervisor log for the run |
| `herd.up`, `herd.down` | both byte streams of the Herd transfer of that case from unit-a to unit-b, kept by a relay |
| `received.meta` | unit-b's record of the case it imported, re-proved and armed |
| `minimised.bin` | the minimised bytes unit-b's re-proof found and armed on |
| `MANIFEST`, `MANIFEST.sig` | the SHA-256 of every file above, signed by unit-a's Herd key |

The run (`build/evidence_guest.sh`): on one QEMU guest, unit-a runs `reprieved`
and `/dev/radio`. A good tag passes, the poison kills the service once, the
restarted service refuses the same bytes at the door, and a good tag still
passes. Then a second supervisor on an empty spool on the same guest, standing
for a second unit (unit-b), receives the case over the Herd on loopback and
stores it `IMPORTED, UNPROVEN`. unit-b then re-proves it on its own copy of the
executable: three clean starts each crash under the request (`FATAL ALONE`,
`3/3`), the request is minimised to the shortest still-crashing form the
bounded search finds (it may be the whole request), and the case is armed on
both: `IMPORTED, PROVEN`, `armed: yes`. unit-a seals the pack
with `tools/evidence_sign`.

### Verify a pack

You need the pack and the **roster**: the Herd roster that pins each unit's
public key. The roster is the trust anchor, so take it from a channel you trust,
not from the pack. The roster that `build/run_evidence.sh` brings back was made
on the same guest as the pack, so the check that script runs is anchored to
that guest: it shows the pack is whole and agrees with itself, not that anyone
independent vouches for the keys.

```sh
# once, in a virtual environment (stock Ubuntu needs python3-venv for it); the install CI makes
python3 -m venv .venv && . .venv/bin/activate
python -m pip install --require-hashes -r evidence/requirements.txt
python evidence/verify.py <pack directory> --roster <roster file>
```

Each check prints `PASS`, and the last line says `VERIFIED`. The first failure
prints `FAIL` with its reason and exits 1. The verifier's own tests build packs
in memory and change them one way at a time. They need no QNX run:

```sh
cd evidence && python3 -m unittest test_verify
```

### What verifying proves

- **Who sealed it:** `MANIFEST.sig` verifies under the key the roster pins as
  `active` for the manifest's signer, and every file has the digest the manifest
  signs. A file changed or swapped after sealing fails.
- **The case agrees with itself:** the export, the spool record and the request
  bytes agree. That covers the length, the SHA-256 and every record field. The
  supervisor's own log lines for that case agree with the record too: the
  faulting thread's signal (`signal:`), the fault site (`fault-object:` and
  `fault-offset:`), the recovery route, the byte count and the arming. The case
  is `LOCAL, UNPROVEN`.
- **The transfer was authenticated:** in the captured Herd handshake, the
  receiver's and the sender's Ed25519 signatures both verify under keys the
  roster pins as `active`. Each signature covers this connection's nonce, both
  names and both ephemeral keys. The sender is the unit that sealed the pack,
  and the encrypted body is exactly `export.case`'s length.
- **The receiver armed it only after a re-proof:** unit-b's record is
  `IMPORTED, PROVEN`, `armed: yes`, with `verdict: FATAL ALONE` and
  `crashes: 3/3`, and the same request and executable digests as the exported
  case. A record without that verdict, or not armed, fails. The record binds
  the length and SHA-256 of the minimised bytes it armed on; `minimised.bin`
  must have exactly that length and digest, and must be the request or the
  request with bytes removed; when shorter, it has another digest. The
  verifier says which: unreduced, or how many bytes were removed.

### What it does not prove

- **That the encrypted body is `export.case`.** The body key exists only inside
  the two units for the length of the connection, so no one else can decrypt
  the capture. The match in length is all the pack shows.
- **Anything a dishonest sealer could not also write.** The signature says which
  unit's key sealed the pack, not that the run happened as `demo.txt` says. The
  log, the records and the transcript of a run are only as true as that unit.
- **That the request kills the service again.** unit-a's case is
  `LOCAL, UNPROVEN`: one unit saw this request in flight when the service died.
  unit-b's record says its re-proof crashed three clean starts, but the pack
  holds that record, not the run: it is only as true as the units. Checking it
  means re-running the re-proof on the QNX target. To check the request against
  a build yourself, `tools/case_to_test.py` turns the case into a regression
  test (see `docs/BUILD.md`).
- **Which executable it was.** `binary-sha256` is the digest of the running
  code, as the supervisor read it from the process. It is not a published
  binary, and this repository publishes none.

### Make a pack

On a guest set up as in `docs/BUILD.md`, from WSL:

```sh
REPRIEVE_GUEST_PORT=<port> bash build/run_evidence.sh [name]
```

This builds, runs the demonstration on the guest and brings back the pack and
the roster to `evidence/runs/<name>/`. The private keys stay on the guest and
are deleted with its copy of the run. It then verifies the pack with an emptied
environment and only the system's Python, runs the tests, and checks that the
pack with one request byte changed is refused. `evidence/runs/` is not tracked.
The only packs this repository carries are the fleet's, in `evidence/packs/`.
What they contain:

- Reprieve's own records, logs and counts: `unit.meta`, `unit.txt`,
  `reprieved.log`, `campaign.txt`, `campaign.log`, `case.meta`,
  `received.meta`, `declined.meta`, `export.case`, `secpol_denials.log` (secure
  runs), and the signed `antidote.ad` and `harmless.ad`.
- Request bytes from Reprieve's test fixtures: `request.bin` and
  `minimised.bin` are `poison.id3` from `tools/make_tags.py`; `harmless.ad`
  carries Reprieve's `good.case` fixture.
- Ed25519 public keys and signatures: `roster`, `operators`, `MANIFEST`,
  `MANIFEST.sig`.
- Text the guest produced while running Reprieve: the C library's error
  messages quoted in the writers' lines (for example "Bad message"),
  process-state values Reprieve read through the QNX process interface and
  logged (thread state, signal number, fault address and load base), and
  guest file paths.
- No QNX binary or image bytes, no timestamps and no timings. The free-space
  readings the campaign takes are removed at seal, and the verifier refuses
  them back.
