#!/bin/bash
# Host tests for the trial runners: no QNX, no guest. Each runner is copied into
# a scratch tree whose sibling suites are dummies and whose ssh and scp are
# stubs, so what a runner reports, and which files it owns, are checked without
# a VM. Run on Linux (WSL): bash build/host_tests.sh
# Each check prints expected, got and PASS or FAIL; exits non-zero on a failure.
set -uo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
fails=0
passes=0

check() { # $1 label, $2 expected, $3 got
    if [ "$2" = "$3" ]; then r=PASS; passes=$((passes+1)); else r=FAIL; fails=$((fails+1)); fi
    printf '%-66s | expected %s | got %s | %s\n' "$1" "$2" "$3" "$r"
}

# A scratch tree T: T/src/build/<runner> beside dummy suites, stub ssh, scp and
# sleep first on PATH. Every dummy suite and stubbed guest command appends its
# name to T/calls and exits 1 when that name is a line of T/fail.
tree() { # $1 the runner under test
    T=$(mktemp -d)
    mkdir -p "$T/src/build" "$T/bin"
    cp "$SRC/build/$1" "$T/src/build/"
    : > "$T/calls"
    : > "$T/fail"
    cat > "$T/bin/outcome" <<STUB
#!/bin/bash
echo "\$1" >> "$T/calls"
if grep -qxF "\$1" "$T/fail"; then echo "dummy \$1 | FAIL"; exit 1; fi
echo "dummy \$1 | PASS"
STUB
    for s in run_trials stack_demo build_secpol_tests run_door_trials run_rewind_trials run_hardening_trials \
        run_stale_copy_trials run_queue_liveness_trials build_secpol_image build_antidote build_stack; do
        printf '#!/bin/bash\nexec outcome %s${1:+-$1}\n' "$s" > "$T/src/build/$s.sh"
    done
    cat > "$T/bin/ssh" <<STUB
#!/bin/bash
cmd=\${@: -1}
case "\$cmd" in
    *'secpol -Q'*) outcome policy > /dev/null || exit 1; cat "$T/policy" 2>/dev/null || echo 'policy id:0' ;;
    *secpolgenerate/errors*) exec outcome audit ;;
    *secpolgenerate*) exec outcome audit-clear ;;
    *secpol_herd.sh*) exec outcome herd ;;
    *secpol_denials.sh*) exec outcome denials ;;
    *antidote_trials.sh*) cat "$T/antidote-\${cmd##* }.out" 2>/dev/null; exec outcome "antidote-\${cmd##* }" ;;
    *twoboot_trials.sh*) exec outcome "twoboot-\${cmd##* }" ;;
    *campaign_trials.sh*) outcome campaign-round > /dev/null || exit 1; cat "$T/campaign-round.out" 2>/dev/null ;;
    *'pidin -p dumper arg'*) outcome dumper-check > /dev/null || exit 1; cat "$T/dumper-check.out" 2>/dev/null ;;
    *'fleet_capture_guest.sh'*' origin') exec outcome fleet-origin ;;
    *'fleet_capture_guest.sh'*' receive harmless') exec outcome fleet-receive-harmless ;;
    *'fleet_capture_guest.sh'*' receive ') exec outcome fleet-receive ;;
    *'fleet_capture_guest.sh'*' seal '*)
        echo "\$cmd" >> "$T/seals"
        outcome fleet-seal > /dev/null || exit 1
        u=\$(echo "\$cmd" | sed 's/.* seal \([a-z-]*\) .*/\1/')
        [ -e "$T/nokey" ] || echo "UNIT-KEY \$u \$(printf %s "\$u" | sha256sum | cut -c1-64)" ;;
    *'fleet-pack/MANIFEST'*) printf 'unit.meta\nunit.txt\n' ;;
    *) exec outcome "ssh-\${cmd%% *}" ;;
esac
STUB
    # scp: a copy to this host creates each named file; a copy to the guest
    # records the local files it was given.
    cat > "$T/bin/scp" <<STUB
#!/bin/bash
args=(); while [ \$# -gt 0 ]; do case "\$1" in -o|-P) shift 2 ;; *) args+=("\$1"); shift ;; esac; done
dest=\${args[-1]}
outcome scp > /dev/null || exit 1
for a in "\${args[@]:0:\${#args[@]}-1}"; do
    case "\$dest" in
        *:*) echo "scp-to-guest \$a" >> "$T/calls" ;;
        *) c=x; [ "\${a##*/}" = operator.pub ] && c=\$(printf '%064d' 0)
           if [ -d "\$dest" ]; then echo "\$c" > "\$dest/\${a##*/}"; else echo "\$c" > "\$dest"; fi ;;
    esac
done
STUB
    printf '#!/bin/sh\nexit 0\n' > "$T/bin/sleep"
    chmod +x "$T/bin/"*
}

runner() { # $1 runner, rest: its arguments; sets OUT and RC
    local r=$1
    shift
    OUT=$(cd "$T" && PATH="$T/bin:$PATH" REPRIEVE_WORK="$T/work" REPRIEVE_SECPOL_PORT=2234 \
        bash "$T/src/build/$r" "$@" 2>&1)
    RC=$?
}

# The campaign runner also needs the guest port it refuses to run without.
crunner() { # $1 runner, rest: its arguments; sets OUT and RC
    local r=$1
    shift
    OUT=$(cd "$T" && PATH="$T/bin:$PATH" REPRIEVE_WORK="$T/work" REPRIEVE_GUEST_PORT=2237 \
        bash "$T/src/build/$r" "$@" 2>&1)
    RC=$?
}

called() { grep -cxF "$1" "$T/calls"; }
said() { echo "$OUT" | grep -cE "$1"; }

echo "== run_secpol_trials.sh: every suite runs, failures are kept, dependents are blocked"
tree run_secpol_trials.sh
runner run_secpol_trials.sh baseline 1
check "baseline, all suites pass: exit status" 0 "$RC"
check "  the Herd ran" 1 "$(called herd)"
rm -rf "$T"

tree run_secpol_trials.sh
echo run_trials > "$T/fail"
runner run_secpol_trials.sh baseline 1
check "baseline, regression fails: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  the door still runs" 1 "$(called run_door_trials-door)"
check "  plain import still runs" 1 "$(called run_door_trials-import)"
check "  rewind, hardening, stack and the Herd still run" "1 1 1 1" \
    "$(called run_rewind_trials-1) $(called run_hardening_trials) $(called stack_demo) $(called herd)"
check "  the first failure is named" 1 "$(said '^first failure: round-1-regression$')"
check "  the regression is reported FAIL" 1 "$(said '^round-1-regression +FAIL$')"
check "  the import is reported PASS" 1 "$(said '^round-1-import +PASS$')"
rm -rf "$T"

tree run_secpol_trials.sh
echo run_door_trials-door > "$T/fail"
runner run_secpol_trials.sh baseline 1
check "baseline, the door fails: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  the import of its export is not run" 0 "$(called run_door_trials-import)"
check "  and is reported blocked by the door" 1 "$(said '^round-1-import +BLOCKED by round-1-door$')"
check "  the independent suites still run" "1 1 1" \
    "$(called run_rewind_trials-1) $(called run_hardening_trials) $(called herd)"
rm -rf "$T"

tree run_secpol_trials.sh
echo build_secpol_image-boot > "$T/fail"
runner run_secpol_trials.sh baseline 2
check "baseline, the reboot fails: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  nothing that needs the guest runs after it" "0 0 0 0" \
    "$(called run_door_trials-import) $(called run_rewind_trials-1) $(called run_hardening_trials) $(called herd)"
check "  the image check is reported blocked by the boot" 1 "$(said '^round-1-policy +BLOCKED by round-1-boot$')"
check "  and the import by the image check" 1 "$(said '^round-1-import +BLOCKED by round-1-policy$')"
check "  round 2's regression is reported blocked" 1 "$(said '^round-2-regression +BLOCKED by round-1-')"
check "  the first failure is the boot" 1 "$(said '^first failure: round-1-boot$')"
rm -rf "$T"

tree run_secpol_trials.sh
echo 'policy id:1a2b (immutable)' > "$T/policy"
echo herd > "$T/fail"
runner run_secpol_trials.sh secure 1
check "secure, the Herd fails: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  the import of the Herd's export is not run" 0 "$(called run_door_trials-import)"
check "  and is reported blocked" 1 "$(said '^round-1-import +BLOCKED by round-1-herd')"
check "  the denials suite still runs" 1 "$(called denials)"
rm -rf "$T"

tree run_secpol_trials.sh
echo 'policy id:1a2b (immutable)' > "$T/policy"
echo stack_demo > "$T/fail"
runner run_secpol_trials.sh test-secure 2
check "test-secure, the stack fails in each round: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  both rounds run every other suite" "2 2 2" \
    "$(called run_hardening_trials) $(called herd) $(called denials)"
rm -rf "$T"

echo "== antidote_trials.sh: each image states what it supports for an imported case"
# Inert fixtures: the guest script's status step in a directory that is only
# marked plain or typed; nothing is started.
D=$(mktemp -d)
cp "$SRC/build/antidote_trials.sh" "$SRC/build/runtime_types.sh" "$D/"
check "plain image: re-proof arming" "re-proof arming: armed" \
    "$(sh "$D/antidote_trials.sh" "$D" status 2>&1 | grep '^re-proof arming: ')"
touch "$D/.reprieve-typed"
check "typed image: re-proof arming" "re-proof arming: armed" \
    "$(sh "$D/antidote_trials.sh" "$D" status 2>&1 | grep '^re-proof arming: ')"
rm -rf "$D"

echo "== run_antidote_trials.sh: each mode requires its own image's state"
tree run_antidote_trials.sh
echo 're-proof arming: armed' > "$T/antidote-status.out"
runner run_antidote_trials.sh plain 1
check "plain, the guest re-proves and arms: passes" 0 "$RC"
rm -rf "$T"

tree run_antidote_trials.sh
echo 're-proof arming: unsupported' > "$T/antidote-status.out"
runner run_antidote_trials.sh plain 1
check "plain, the guest reports no re-proof arming: fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any trial runs" 0 "$(called antidote-all)"
rm -rf "$T"

tree run_antidote_trials.sh
echo 'policy id:1a2b (immutable)' > "$T/policy"
echo 're-proof arming: armed' > "$T/antidote-status.out"
runner run_antidote_trials.sh secure 1
check "secure, the guest re-proves and arms: passes" 0 "$RC"
check "  and the trials and denials run" "1 1" "$(called antidote-all) $(called antidote-denials)"
rm -rf "$T"

tree run_antidote_trials.sh
echo 'policy id:1a2b (immutable)' > "$T/policy"
echo 're-proof arming: unsupported' > "$T/antidote-status.out"
runner run_antidote_trials.sh test-secure 1
check "test-secure, the guest reports no re-proof arming: fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any trial runs" 0 "$(called antidote-all)"
rm -rf "$T"

echo "== run_twoboot_trials.sh: one owned evidence directory per round, transfer files removed"
tree run_twoboot_trials.sh
mkdir -p "$T/work.assets"
echo kept > "$T/work.assets/earlier"
runner run_twoboot_trials.sh
check "round 1 passes" 0 "$RC"
check "  its logs are in their own directory" yes "$([ -s "$T/work.runs/round-1/boot2.log" ] && echo yes || echo no)"
check "  the case file and key it carried are gone from the host" 0 \
    "$(find "$T" -name 'twoboot.ad' -o -name 'twoboot.pub' | wc -l)"
check "  and from the guest" 1 "$(called 'ssh-rm')"
check "  a directory it did not create is left alone" kept "$(cat "$T/work.assets/earlier" 2>/dev/null)"
echo mine > "$T/work.runs/round-1/note"
runner run_twoboot_trials.sh
check "round 2 passes" 0 "$RC"
check "  into a directory of its own" yes "$([ -s "$T/work.runs/round-2/boot2.log" ] && echo yes || echo no)"
check "  round 1's directory is untouched" mine "$(cat "$T/work.runs/round-1/note" 2>/dev/null)"
echo twoboot-boot2 > "$T/fail"
runner run_twoboot_trials.sh
check "round 3, boot 2 fails: the run fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  and still removes what it carried" 0 \
    "$(find "$T" -name 'twoboot.ad' -o -name 'twoboot.pub' | wc -l)"
check "  its logs are kept in round-3" yes "$([ -s "$T/work.runs/round-3/boot2.log" ] && echo yes || echo no)"
rm -rf "$T"

echo "== hardening_trials.sh: a missing digest or subscription is a named failure, never a match"
# The guest script itself, on this host, with stub programs that log nothing:
# no service subscribes and no digest is recorded. Only its first section runs.
D=$(mktemp -d)
cp "$SRC/build/hardening_trials.sh" "$SRC/build/runtime_types.sh" "$D/"
mkdir "$D/bin"
printf '#!/bin/sh\necho READY\nexec /bin/sleep 600\n' > "$D/reprieved"
printf '#!/bin/sh\nexec /bin/sleep 600\n' > "$D/radio_rm"
cp "$D/radio_rm" "$D/radio_rm_rebuilt"
echo '# another build' >> "$D/radio_rm_rebuilt"
printf '#!/bin/sh\nexit 0\n' > "$D/radio_rm_write"
printf '#!/bin/sh\nexit 0\n' > "$D/bin/slay"
printf '#!/bin/sh\nexit 0\n' > "$D/bin/sleep"
chmod +x "$D"/* "$D/bin"/*
(cd "$D" && PATH="$D/bin:$PATH" exec setsid sh hardening_trials.sh "$D" > "$D/out" 2>&1) &
bg=$!
disown "$bg"
k=0
while ! grep -q '^== a service that starts before the supervisor' "$D/out" 2>/dev/null && [ "$k" -lt 600 ]; do
    /bin/sleep 0.1; k=$((k+1))
done
pkill -KILL -s "$(ps -o sid= -p "$(pgrep -f "hardening_trials.sh $D" | head -1)" | tr -d ' ')" 2>/dev/null
while kill -0 "$bg" 2>/dev/null; do /bin/sleep 0.1; done
section=$(sed -n '/^== the executable digest/,/^== a service that starts/p' "$D/out")
row() { echo "$section" | grep -F "$1" | grep -oE '(PASS|FAIL)$'; }
check "the section ran to its end" 1 "$(echo "$section" | grep -c '^== a service that starts')"
check "the running service's subscription count is checked" FAIL "$(row 'the running service subscribed to the door once')"
check "the replaced service's subscription count is checked" FAIL "$(row 'the replaced service subscribed to the door once')"
check "no digest: the same-bytes comparison does not pass" FAIL "$(row 'a service running those same bytes digests the same way')"
check "no digest: the different-program comparison does not pass" FAIL "$(row 'and the replaced file is a different program')"
check "no digest: the replaced case's binding does not pass" FAIL "$(row 'its own case is bound to those bytes')"
check "the missing values are named" 4 "$(echo "$section" | grep -c '^hardening: missing ')"
rm -rf "$D"

echo "== route classification: a client route names the sender it read; a ledger route names none"
. "$SRC/build/runtime_types.sh"
rcons() { route_matches_sender "$1" "$2" && echo 0 || echo 1; }
check "client route names the sender it read" 0 "$(rcons client 0)"
check "client route names a typed sender" 0 "$(rcons client 1009)"
check "client route never names an empty sender" 1 "$(rcons client '')"
check "client route never names a non-numeric sender" 1 "$(rcons client abc)"
check "client route never names an unknown sender" 1 "$(rcons client unknown)"
check "ledger route names no sender" 0 "$(rcons ledger unknown)"
check "ledger route never names a sender" 1 "$(rcons ledger 0)"
check "no route is not a sender classification" 0 "$(rcons none unknown)"

echo "== run_campaign.sh: the summary host test (test_run_campaign.sh, NIT 9)"
OUT=$(bash "$SRC/build/test_run_campaign.sh" 2>&1); rc=$?
printf '%s\n' "$OUT"
check "test_run_campaign.sh: all its checks pass" 0 "$rc"

# A clean campaign round log: what a finished guest round prints, with the
# dumper line at the top, three CAMPAIGN arms and the suite's last line.
campaign_log() { # $1 n
  local n=$1
  echo "dumper before the suite: dumper -U 30:30 -d /data/var/dumper -M 1000 -D cores"
  echo "== arm restart: noise the parser skips | expected 1 | got 1 | PASS"
  echo "CAMPAIGN arm=restart n=$n crashes=$n refused=0 rewound=0 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=$n poison_ebadmsg=0 poison_admitted=0 cases=0 service_runs=$((n+1)) same_pid=no holder_restarts=40 free_before_kb=254000 free_after_kb=253990 used_kb=10 core_files_new=0"
  echo "CAMPAIGN arm=door n=$n crashes=1 refused=$((n-1)) rewound=0 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=1 poison_ebadmsg=$((n-1)) poison_admitted=0 cases=1 service_runs=2 same_pid=no holder_restarts=1 free_before_kb=254000 free_after_kb=253980 used_kb=20 core_files_new=0"
  echo "CAMPAIGN arm=rewind n=$n crashes=0 refused=$((n-1)) rewound=1 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=0 poison_ebadmsg=$n poison_admitted=0 cases=1 service_runs=1 same_pid=yes holder_restarts=0 free_before_kb=254000 free_after_kb=253980 used_kb=20 core_files_new=0"
  echo "== campaign n=$n: 0 failed"
}

echo "== run_campaign.sh: an unfinished round stops the run before a second round"
tree run_campaign.sh
crunner run_campaign.sh 5 2
check "an unfinished round fails the run" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  it runs no second round" 1 "$(called campaign-round)"
check "  it says the guest may need a reboot" 1 "$(said 'Reboot the guest')"
rm -rf "$T"

echo "== run_campaign.sh: after a clean round the dumper is re-checked across another session"
tree run_campaign.sh
campaign_log 5 > "$T/campaign-round.out"
printf ' 22 dumper -U 30:30 -d /data/var/dumper -M 1000 -D cores\n' > "$T/dumper-check.out"
crunner run_campaign.sh 5 1
check "a matching dumper recheck passes the run" 0 "$RC"
check "  and says the dumper survived with the same arguments" 1 "$(said 'the dumper is running after the session with the same arguments')"
check "  and the recheck was made" 1 "$(called dumper-check)"
check "  and the summary accepts the round" 1 "$(said 'campaign: every count as expected')"
rm -rf "$T"

tree run_campaign.sh
campaign_log 5 > "$T/campaign-round.out"
: > "$T/dumper-check.out"
crunner run_campaign.sh 5 1
check "a dumper gone after the session fails the run" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  and it reports the dumper did not survive" 1 "$(said 'did not survive the session')"
rm -rf "$T"

echo "== campaign_trials.sh: an interrupted run restarts the dumper through its EXIT trap"
D=$(mktemp -d)
cp "$SRC/build/campaign_trials.sh" "$SRC/build/runtime_types.sh" "$D/"
mkdir "$D/bin"
MARKER="$D/dumper-restarted"
cat > "$D/bin/pidin" <<STUB
#!/bin/sh
case "\$*" in
  *" arg") echo " 42 touch $MARKER" ;;
  *) exit 0 ;;
esac
STUB
printf '#!/bin/sh\nexit 0\n' > "$D/bin/slay"
chmod +x "$D/bin/"*
( cd "$D" && PATH="$D/bin:$PATH" exec sh campaign_trials.sh "$D" 100 > "$D/out" 2>&1 ) &
pid=$!
k=0
while ! grep -q '^== arm restart:' "$D/out" 2>/dev/null && [ $k -lt 400 ]; do
    /bin/sleep 0.05; k=$((k+1))
done
kill -INT "$pid" 2>/dev/null
wait "$pid" 2>/dev/null
k=0
while [ ! -e "$MARKER" ] && [ $k -lt 200 ]; do /bin/sleep 0.05; k=$((k+1)); done
check "the interrupted suite restarts the dumper (EXIT trap ran restore)" yes "$([ -e "$MARKER" ] && echo yes || echo no)"
check "  and the suite did not run to its end" 0 "$(grep -c '^== campaign n=' "$D/out")"
rm -rf "$D"

# The fleet capture's scratch tree: a home with an empty SDK environment, a stub
# qcc, the work directory and a stub verifier that records its arguments.
ftree() {
    tree run_fleet_capture.sh
    mkdir -p "$T/home/qnx800" "$T/work" "$T/src/tools" "$T/src/evidence"
    : > "$T/home/qnx800/qnxsdp-env.sh"
    : > "$T/src/tools/evidence_sign.c"
    printf '%040d\n' 0 > "$T/src/build/COMMIT"
    echo '== campaign n=5: 0 failed' > "$T/campaign-round.out"
    printf '#!/bin/bash\nexec outcome qcc\n' > "$T/bin/qcc"
    chmod +x "$T/bin/qcc"
    cat > "$T/src/evidence/verify.py" <<STUB
import sys
open("$T/calls", "a").write("verify\n")
open("$T/verify-args", "w").write(" ".join(sys.argv[1:]))
sys.exit(1 if "verify" in open("$T/fail").read().split() else 0)
STUB
}

frunner() { # rest: run_fleet_capture.sh's arguments; sets OUT and RC
    OUT=$(cd "$T" && PATH="$T/bin:$PATH" HOME="$T/home" REPRIEVE_WORK="$T/work" REPRIEVE_GUEST_PORT=2237 \
        bash "$T/src/build/run_fleet_capture.sh" "$@" 2>&1)
    RC=$?
}

# build, boot and stop of each unit's image, in order, one word each
images() { sed -n 's/^build_secpol_image-//p' "$T/calls" | tr '\n' ' ' | sed 's/ $//'; }
# the carried files sent to the guest, in order
carried() { sed -n 's/^scp-to-guest .*\.carry\.[^/]*\///p' "$T/calls" | tr '\n' ' ' | sed 's/ $//'; }
pin() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' \
    "$T/src/evidence/runs/fleet/fleet-pins.json" "$1" 2>/dev/null; }

echo "== run_fleet_capture.sh: one unit at a time, only the carried files, pins from the run"
ftree
frunner 3 5
check "3 units, every step passes: exit status" 0 "$RC"
check "  each image is built, booted and stopped before the next is built" \
    "build boot stop build boot stop build boot stop stop" "$(images)"
check "  the origin runs once, each receiver once, unit-b with the harmless case" "1 1 1" \
    "$(called fleet-origin) $(called fleet-receive-harmless) $(called fleet-receive)"
check "  only the antidote and operator key reach a receiver; the harmless case unit-b only" \
    "antidote.ad operator.pub harmless.ad antidote.ad operator.pub" "$(carried)"
check "  every unit is sealed, marked not the run of record" "3 3" \
    "$(wc -l < "$T/seals") $(grep -c ' no$' "$T/seals")"
check "  the roster pins each unit's printed key" 3 \
    "$(grep -c '^unit-[abc] [0-9a-f]\{64\} active$' "$T/src/evidence/runs/fleet/packs/roster")"
check "  the pins: 3 units, n, exposures (2 + 2 + 1 + 3n), 1 crash, not the run of record" \
    "3 5 20 1 False" "$(pin units | grep -o 'unit-' | wc -l) $(pin n) $(pin exposures) $(pin crashes) $(pin record)"
check "  the pins hold the operator key file's digest" \
    "$(sha256sum "$T/src/evidence/runs/fleet/packs/operators" | cut -c1-64)" "$(pin operators-sha256)"
check "  the pins hold the commit the export was archived from" \
    "0000000000000000000000000000000000000000" "$(pin commit)"
check "  the verifier is given the pins, the units and n" 1 \
    "$(grep -c -- "--pins $T/src/evidence/runs/fleet/fleet-pins.json --units 3 --n 5$" "$T/verify-args")"
rm -rf "$T"

ZERO=0000000000000000000000000000000000000000
ftree
frunner 2 4 fleet record $ZERO
check "the run of record, 2 units: passes" 0 "$RC"
check "  every unit is sealed as the run of record; the pins say so, exposures 2 + 2 + 2n" "2 True 12" \
    "$(grep -c ' yes$' "$T/seals") $(pin record) $(pin exposures)"
check "  the pins hold the expected commit" "$ZERO" "$(pin commit)"
rm -rf "$T"

ftree
frunner 3 5 fleet maybe
check "a fourth argument other than 'record' refuses the run" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
rm -rf "$T"

echo "== run_fleet_capture.sh: build/COMMIT is the expected commit before the first unit boots"
ftree
frunner 3 5 fleet record
check "the run of record without its expected commit is refused" 2 "$RC"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
check "  and it names the commit argument" 1 "$(said 'usage: run_fleet_capture.sh')"
rm -rf "$T"

ftree
frunner 3 5 fleet record 1111111111111111111111111111111111111111
check "an expected commit that build/COMMIT does not hold is refused" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
check "  and it says which commits differ" 1 "$(said 'build/COMMIT is not the expected commit')"
rm -rf "$T"

ftree
frunner 3 5 fleet "" 1111111111111111111111111111111111111111
check "a non-record run is held to a given expected commit too" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
rm -rf "$T"

for bad in 000000 ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD "$ZERO "; do
    ftree
    frunner 3 5 fleet record "$bad"
    check "a malformed expected commit '$bad' is refused" 2 "$RC"
    check "  before any image is built" 0 "$(called build_secpol_image-build)"
    rm -rf "$T"
done

ftree
frunner 3 5 fleet record $ZERO extra
check "a sixth argument is refused" 2 "$RC"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
rm -rf "$T"

ftree
printf '$Format:%%H$\n' > "$T/src/build/COMMIT"
frunner 3 5
check "an export whose build/COMMIT is the unsubstituted format is refused" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
check "  and it says build/COMMIT is not a commit id" 1 "$(said 'build/COMMIT is not a commit id')"
rm -rf "$T"

ftree
printf '$Format:%%H$\n' > "$T/src/build/COMMIT"
frunner 3 5 fleet record $ZERO
check "the same export is refused for the run of record" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
rm -rf "$T"

echo "== ci_commit_check.sh: the pinned commit is checked only for the run of record"
cigit() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
cipins() { # $1 record (true|false), $2 commit; writes the pins the check reads
    printf '{"record": %s, "commit": "%s"}\n' "$1" "$2" > evidence/fleet-pins.json
}
cirun() { # sets RC; the check runs in the scratch repository
    CIOUT=$(bash "$SRC/evidence/ci_commit_check.sh" 2>&1); RC=$?
}
G=$(mktemp -d)
HERE=$PWD
(
    cd "$G" && cigit init -q -b master . &&
    mkdir -p evidence/packs src .github/workflows &&
    echo one > src/code.c && echo p > evidence/packs/roster && echo w > .github/workflows/verify.yml &&
    echo d1 > evidence/fleet-pins.sha256 && echo doc > README.md && echo edoc > evidence/README.md && cipins false 0000000000000000000000000000000000000000 &&
    cigit add -A && cigit commit -q -m code
) > /dev/null 2>&1
F=$(cd "$G" && git rev-parse HEAD)
cd "$G"
cirun
check "not the run of record: passes, the commit is not looked up" 0 "$RC"
cipins false 1111111111111111111111111111111111111111
cirun
check "  even for a commit this history does not hold" 0 "$RC"
cipins true "$F"
echo evidence > evidence/packs/roster; echo d2 > evidence/fleet-pins.sha256; echo eprose > evidence/README.md
cigit add -A; cigit commit -q -m evidence
cirun
check "the run of record: an evidence-only child of the commit passes" 0 "$RC"
check "  only the packs, the pins, their digest and evidence/README.md differ" 0 "$(git diff --name-only "$F" HEAD | grep -vcE "^evidence/(packs/roster|fleet-pins\.(json|sha256)|README\.md)$")"
echo changed > .github/workflows/verify.yml; cigit add -A; cigit commit -q -m "change the workflow"
cirun
check "the run of record: a later change to the workflow fails" 1 "$RC"
check "  and says the code differs" 1 "$(echo "$CIOUT" | grep -c 'the code differs from')"
cigit revert --no-edit HEAD > /dev/null
echo prose > README.md; cigit add -A; cigit commit -q -m "prose outside evidence"
cirun
check "the run of record: a later change outside evidence/ fails, prose included" 1 "$RC"
cigit revert --no-edit HEAD > /dev/null
cipins true 1111111111111111111111111111111111111111
cirun
check "the run of record: a commit this history does not hold fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
cipins true "$F"
echo two > src/code.c
cigit add -A; cigit commit -q -m "later code"
cirun
check "the run of record: a later code change fails" 1 "$RC"
check "  and says the code differs" 1 "$(echo "$CIOUT" | grep -c 'the code differs from')"
cigit checkout -q -b side "$F"
echo side > src/side.c; cigit add -A; cigit commit -q -m side
cipins true "$(cigit rev-parse master)"
cirun
check "the run of record: a commit that is not an ancestor fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
cipins maybe "$F"
cirun
check "a pins file with no record mark fails" 1 "$RC"
printf '{"record": "false", "commit": "%s"}\n' "$F" > evidence/fleet-pins.json
cirun
check "a pins file whose record is the string false fails" 1 "$RC"
cd "$HERE"
rm -rf "$G"

echo "== the text outside evidence/ states no pack status; CI's tests run one named module"
check "no prose outside evidence/ calls the packs a placeholder or says they are not the run of record" 0 \
    "$(grep -iEc 'placeholder|development run|not the run of record' "$SRC/README.md" "$SRC/docs/BUILD.md" "$SRC/docs/PROTECT-YOURS.md" "$SRC/docs/item3-plan.md" | grep -vc ':0$')"
S=$(mktemp -d)
cp -r "$SRC/evidence" "$S/evidence"
mkdir -p "$S/evidence/packs" "$S/.github/workflows"
cp "$SRC/.github/workflows/verify.yml" "$S/.github/workflows/"
printf 'open(%s, "w").write("ran")\n' "'$S/marker'" > "$S/evidence/packs/test_planted.py"
: > "$S/evidence/packs/__init__.py"
# the verifier's tests step of the workflow: its working directory and its command
TESTSTEP=$(python3 - "$S/.github/workflows/verify.yml" <<'PY'
import re, sys
m = re.search(r"- name: The verifier's tests\n((?:[ ]{8}.*\n)+)", open(sys.argv[1]).read())
step = {}
for line in m.group(1).splitlines():
    if not line.strip().startswith("#"):
        key, _, value = line.strip().partition(": ")
        step[key] = value
print(step.get("working-directory", "."))
print(step["run"])
PY
)
WD=$(echo "$TESTSTEP" | sed -n 1p)
CMD=$(echo "$TESTSTEP" | sed -n 2p | sed 's/^python /python3 /')
( cd "$S/$WD" && eval "$CMD" ) > "$S/tests.out" 2>&1; RC=$?
check "CI's test step, with a package planted in evidence/packs: the tests pass" 0 "$RC"
check "  and the planted package is never imported" no "$([ -e "$S/marker" ] && echo yes || echo no)"
check "  the step is one named module, not test discovery" 0 "$(echo "$CMD" | grep -c discover)"
( cd "$S" && python3 -B -m unittest discover -s evidence -p 'test_*.py' ) > /dev/null 2>&1
check "  control: test discovery does import the planted package" yes "$([ -e "$S/marker" ] && echo yes || echo no)"
rm -rf "$S"

for step in fleet-origin:1 fleet-receive-harmless:2 fleet-receive:3 campaign-round:1 fleet-seal:1 verify:3; do
    ftree
    echo "${step%:*}" > "$T/fail"
    frunner 3 5
    check "a failing ${step%:*}: the run fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
    check "  no further unit's image is built" "${step#*:}" "$(called build_secpol_image-build)"
    check "  and the guest is stopped last" stop "$(images | sed 's/.* //')"
    rm -rf "$T"
done

ftree
touch "$T/nokey"
frunner 3 5
check "a seal that prints no unit key fails the run" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  it says so" 1 "$(said 'unit-a: the seal printed no public key')"
check "  and builds no further unit" 1 "$(called build_secpol_image-build)"
rm -rf "$T"

ftree
mkdir -p "$T/src/evidence/runs/fleet"
frunner 3 5
check "an existing evidence/runs/<name> refuses the run" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
check "  and says why" 1 "$(said 'fleet already exists$')"
rm -rf "$T"

echo "== host tests: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
