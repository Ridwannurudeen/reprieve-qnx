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
        build_secpol_image build_antidote; do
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
        *) if [ -d "\$dest" ]; then echo x > "\$dest/\${a##*/}"; else echo x > "\$dest"; fi ;;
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
check "typed image: re-proof arming" "re-proof arming: unsupported" \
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
echo 're-proof arming: unsupported' > "$T/antidote-status.out"
runner run_antidote_trials.sh secure 1
check "secure, the guest reports its own state, unsupported: passes" 0 "$RC"
check "  and the trials and denials run" "1 1" "$(called antidote-all) $(called antidote-denials)"
rm -rf "$T"

tree run_antidote_trials.sh
echo 'policy id:1a2b (immutable)' > "$T/policy"
echo 're-proof arming: armed' > "$T/antidote-status.out"
runner run_antidote_trials.sh test-secure 1
check "test-secure, the guest claims plain arming: fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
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

echo "== host tests: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
