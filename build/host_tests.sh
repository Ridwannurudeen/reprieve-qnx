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
    # the image runner also records the mode it was asked for
    printf '#!/bin/bash\necho "$1 ${2:-}" >> "%s/modes"\nexec outcome build_secpol_image${1:+-$1}\n' "$T" > "$T/src/build/build_secpol_image.sh"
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
    *campaign_trials.sh*) outcome campaign-pass > /dev/null || exit 1; cat "$T/campaign-pass.out" 2>/dev/null ;;
    *ensure_stock_dumper*) exec outcome dumper-start ;;
    *'fleet_capture_guest.sh'*' denials') exec outcome fleet-denials ;;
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
check "  the first failure is named" 1 "$(said '^first failure: pass-1-regression$')"
check "  the regression is reported FAIL" 1 "$(said '^pass-1-regression +FAIL$')"
check "  the import is reported PASS" 1 "$(said '^pass-1-import +PASS$')"
rm -rf "$T"

tree run_secpol_trials.sh
echo run_door_trials-door > "$T/fail"
runner run_secpol_trials.sh baseline 1
check "baseline, the door fails: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  the import of its export is not run" 0 "$(called run_door_trials-import)"
check "  and is reported blocked by the door" 1 "$(said '^pass-1-import +BLOCKED by pass-1-door$')"
check "  the independent suites still run" "1 1 1" \
    "$(called run_rewind_trials-1) $(called run_hardening_trials) $(called herd)"
rm -rf "$T"

tree run_secpol_trials.sh
echo build_secpol_image-boot > "$T/fail"
runner run_secpol_trials.sh baseline 2
check "baseline, the reboot fails: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  nothing that needs the guest runs after it" "0 0 0 0" \
    "$(called run_door_trials-import) $(called run_rewind_trials-1) $(called run_hardening_trials) $(called herd)"
check "  the image check is reported blocked by the boot" 1 "$(said '^pass-1-policy +BLOCKED by pass-1-boot$')"
check "  and the import by the image check" 1 "$(said '^pass-1-import +BLOCKED by pass-1-policy$')"
check "  pass 2's regression is reported blocked" 1 "$(said '^pass-2-regression +BLOCKED by pass-1-')"
check "  the first failure is the boot" 1 "$(said '^first failure: pass-1-boot$')"
rm -rf "$T"

tree run_secpol_trials.sh
echo 'policy id:1a2b (immutable)' > "$T/policy"
echo herd > "$T/fail"
runner run_secpol_trials.sh secure 1
check "secure, the Herd fails: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  the import of the Herd's export is not run" 0 "$(called run_door_trials-import)"
check "  and is reported blocked" 1 "$(said '^pass-1-import +BLOCKED by pass-1-herd')"
check "  the denials suite still runs" 1 "$(called denials)"
rm -rf "$T"

tree run_secpol_trials.sh
echo 'policy id:1a2b (immutable)' > "$T/policy"
echo stack_demo > "$T/fail"
runner run_secpol_trials.sh test-secure 2
check "test-secure, the stack fails in each pass: overall failure" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  both passes run every other suite" "2 2 2" \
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

echo "== run_twoboot_trials.sh: one owned evidence directory per pass, transfer files removed"
tree run_twoboot_trials.sh
mkdir -p "$T/work.assets"
echo kept > "$T/work.assets/earlier"
runner run_twoboot_trials.sh
check "pass 1 succeeds" 0 "$RC"
check "  its logs are in their own directory" yes "$([ -s "$T/work.runs/pass-1/boot2.log" ] && echo yes || echo no)"
check "  the case file and key it carried are gone from the host" 0 \
    "$(find "$T" -name 'twoboot.ad' -o -name 'twoboot.pub' | wc -l)"
check "  and from the guest" 1 "$(called 'ssh-rm')"
check "  a directory it did not create is left alone" kept "$(cat "$T/work.assets/earlier" 2>/dev/null)"
echo mine > "$T/work.runs/pass-1/note"
runner run_twoboot_trials.sh
check "pass 2 succeeds" 0 "$RC"
check "  into a directory of its own" yes "$([ -s "$T/work.runs/pass-2/boot2.log" ] && echo yes || echo no)"
check "  pass 1's directory is untouched" mine "$(cat "$T/work.runs/pass-1/note" 2>/dev/null)"
echo twoboot-boot2 > "$T/fail"
runner run_twoboot_trials.sh
check "pass 3, boot 2 fails: the run fails" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  and still removes what it carried" 0 \
    "$(find "$T" -name 'twoboot.ad' -o -name 'twoboot.pub' | wc -l)"
check "  its logs are kept in pass-3" yes "$([ -s "$T/work.runs/pass-3/boot2.log" ] && echo yes || echo no)"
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
k=0
while kill -0 "$bg" 2>/dev/null && [ "$k" -lt 200 ]; do /bin/sleep 0.1; k=$((k+1)); done
check "the stopped hardening test process exits within 200 polls" no "$(kill -0 "$bg" 2>/dev/null && echo yes || echo no)"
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

echo "== run_campaign.sh: the summary host test (test_run_campaign.sh)"
OUT=$(bash "$SRC/build/test_run_campaign.sh" 2>&1); rc=$?
printf '%s\n' "$OUT"
check "test_run_campaign.sh: all its checks pass" 0 "$rc"

# A clean campaign pass log: three CAMPAIGN arms and the suite's last line.
campaign_log() { # $1 n
  local n=$1
  echo "== arm restart: noise the parser skips | expected 1 | got 1 | PASS"
  echo "CAMPAIGN arm=restart n=$n crashes=$n refused=0 rewound=0 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=$n poison_ebadmsg=0 poison_admitted=0 cases=0 service_runs=$((n+1)) same_pid=no holder_restarts=40 free_before_kb=254000 free_after_kb=253990 used_kb=10 core_files_new=0"
  echo "CAMPAIGN arm=door n=$n crashes=1 refused=$((n-1)) rewound=0 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=1 poison_ebadmsg=$((n-1)) poison_admitted=0 cases=1 service_runs=2 same_pid=no holder_restarts=1 free_before_kb=254000 free_after_kb=253980 used_kb=20 core_files_new=0"
  echo "CAMPAIGN arm=rewind n=$n crashes=0 refused=$((n-1)) rewound=1 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=0 poison_ebadmsg=$n poison_admitted=0 cases=1 service_runs=1 same_pid=yes holder_restarts=0 free_before_kb=254000 free_after_kb=253980 used_kb=20 core_files_new=0"
  echo "== campaign n=$n: 0 failed"
}

echo "== run_campaign.sh: an unfinished pass stops the run before a second pass"
tree run_campaign.sh
crunner run_campaign.sh 5 2
check "an unfinished pass fails the run" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  it runs no second pass" 1 "$(called campaign-pass)"
check "  it directs the operator to the guest log" 1 "$(said 'inspect its guest log')"
rm -rf "$T"

echo "== run_campaign.sh: the stock dumper is established before the build and trials"
tree run_campaign.sh
campaign_log 5 > "$T/campaign-pass.out"
crunner run_campaign.sh 5 1
check "successful startup passes the run" 0 "$RC"
check "  the startup check was made once" 1 "$(called dumper-start)"
check "  before the build and pass" 'dumper-start build_stack campaign-pass' \
    "$(grep -E '^(dumper-start|build_stack|campaign-pass)$' "$T/calls" | paste -sd ' ' -)"
check "  and the summary accepts the pass" 1 "$(said 'campaign: every count as expected')"
rm -rf "$T"

tree run_campaign.sh
campaign_log 5 > "$T/campaign-pass.out"
echo dumper-start > "$T/fail"
crunner run_campaign.sh 5 1
check "a dumper startup failure fails the run" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  and reports the startup failure" 1 "$(said 'could not establish the stock dumper')"
check "  before any build or pass" '0 0' "$(called build_stack) $(called campaign-pass)"
rm -rf "$T"

echo "== campaign_trials.sh: direct invocation requires a working stock dumper before any arm"
D=$(mktemp -d)
cp "$SRC/build/campaign_trials.sh" "$D/"
cat > "$D/runtime_types.sh" <<STUB
#!/bin/sh
REPRIEVE_TYPED=0
ensure_stock_dumper() { echo startup > "$D/checked"; return 1; }
STUB
sh "$D/campaign_trials.sh" "$D" 100 > "$D/out" 2>&1; RC=$?
check "direct invocation checks dumper startup" startup "$(cat "$D/checked")"
check "  and fails when startup fails" 1 "$RC"
check "  before any arm" 0 "$(grep -c '^== arm ' "$D/out")"
rm -rf "$D"

echo "== campaign_trials.sh: the enforcing image runs only the armed arm and never touches the stock dumper"
D=$(mktemp -d)
# The host lacks QNX's /dev/shmem; give the copied guest its own scratch files.
mkdir "$D/shmem"
sed "s|/dev/shmem/|$D/shmem/|g" "$SRC/build/campaign_trials.sh" > "$D/campaign_trials.sh"
cat > "$D/runtime_types.sh" <<STUB
#!/bin/sh
REPRIEVE_TYPED=1
REPRIEVE_SPOOL_ROOT=$D
ensure_stock_dumper() { echo startup > "$D/checked"; return 0; }
STUB
sh "$D/campaign_trials.sh" "$D" 5 > "$D/out" 2>&1; RC=$?
check "typed image, no armed arm: refused" "2 1" "$RC $(grep -c 'runs only its armed arm' "$D/out")"
check "  without any dumper check" 0 "$(ls "$D" | grep -c '^checked$')"
mkdir "$D/seed"
(cd "$D" && timeout 60 sh "$D/campaign_trials.sh" "$D" 5 armed "$D/seed" > "$D/out2" 2>&1)
RC=$?
check "typed image, armed arm: no dumper check either" 0 "$(ls "$D" | grep -c '^checked$')"
# the stub guest cannot run the arm to its end, so it exits non-zero; it is
# neither the refusal (2) nor a hang killed by the timeout (124), and the arm
# did start
check "  the stub run's exit status: started the arm, not refused (2), not timed out (124)" "1 1" \
    "$([ "$RC" -ne 0 ] && [ "$RC" -ne 2 ] && [ "$RC" -ne 124 ] && echo 1 || echo "$RC") $(grep -c '^== arm armed' "$D/out2")"
rm -rf "$D"

echo "== campaign_trials.sh: the re-armed count follows each armed case's request and minimised hashes"
D=$(mktemp -d)
rearm_count() { # $1 the spool; prints "armed_cases want_rearmed"
    SPOOL=$1
    eval "$(sed -n '/armed_cases=0; want_rearmed=0/,/^    done$/p' "$SRC/build/campaign_trials.sh")"
    echo "$armed_cases $want_rearmed"
}
meta() { # $1 file, rest: lines
    f=$1; shift; printf '%s\n' "$@" > "$f"
}
mkdir "$D/a" "$D/b" "$D/c" "$D/d" "$D/e"
meta "$D/a/case-0.meta" 'armed: yes' 'request-sha256: aa' 'minimised-sha256: bb'
meta "$D/b/case-0.meta" 'armed: yes' 'request-sha256: aa' 'minimised-sha256: aa'
meta "$D/c/case-0.meta" 'armed: yes' 'request-sha256: aa'
meta "$D/d/case-0.meta" 'armed: no' 'request-sha256: aa' 'minimised-sha256: bb'
meta "$D/e/case-0.meta" 'armed: yes' 'request-sha256: aa' 'minimised-sha256: bb'
meta "$D/e/case-1.meta" 'armed: no' 'request-sha256: cc'
check "a minimised form that differs is a second entry" "1 2" "$(rearm_count "$D/a")"
check "a minimised form equal to the request is not" "1 1" "$(rearm_count "$D/b")"
check "no minimised form: one entry" "1 1" "$(rearm_count "$D/c")"
check "an unarmed case counts for nothing" "0 0" "$(rearm_count "$D/d")"
check "a declined case beside an armed one adds none" "1 2" "$(rearm_count "$D/e")"
rm -rf "$D"

echo "== campaign_trials.sh: the send loop never waits on a pipe, and a stalled suite fails closed"
# The functions as the guest script defines them, run here by sh with stub
# senders: no QNX.
D=$(mktemp -d)
send_body=$(sed -n '/^send() {/,/^}/p' "$SRC/build/campaign_trials.sh" | grep -v '^ *#')
loop_body=$(sed -n '/^  while \[ \$i -lt \$N \]; do$/,/^  done$/p' "$SRC/build/campaign_trials.sh" | grep -v '^ *#')
check "the send function was found" 1 "$(echo "$send_body" | grep -c '^send() {')"
check "the send loop was found" 1 "$(echo "$loop_body" | grep -c 'send \$t.id3')"
check "  send has no command substitution" 0 "$(echo "$send_body" | grep -c '\$([^(]')"
check "  and no pipeline" 0 "$(echo "$send_body" | grep -c '|')"
check "  the loop has no command substitution" 0 "$(echo "$loop_body" | grep -c '\$([^(]')"
check "  and no pipeline" 0 "$(echo "$loop_body" | grep -c '|')"
count_body=$(sed -n '/^count_runs() {/,/^}/p' "$SRC/build/campaign_trials.sh" | grep -v '^ *#')
check "  nor has the run count it uses" 0 "$(echo "$count_body" | grep -c '\$([^(]\||')"
{
    printf 'R_SEND=; SEED=x\nSENDOUT="%s/out"; SENDTMP="%s/t1"; SENDTMP2="%s/t2"; SENDS="%s/sends"\ncd "%s"\n' "$D" "$D" "$D" "$D" "$D"
    printf '%s\n' "$send_body"
    printf 'send good.id3\necho "$SEND_R"\n'
} > "$D/send.sh"
for w in ok refused lost; do
    case $w in
        ok) text='radio_rm_write: wrote 47 bytes' ;;
        refused) text='radio_rm_write: write failed: Bad message' ;;
        lost) text='radio_rm_write: write failed: No such process' ;;
    esac
    printf '#!/bin/sh\necho "%s"\n' "$text" > "$D/radio_rm_write"
    chmod +x "$D/radio_rm_write"
    got=$(sh "$D/send.sh" 2>&1)
    check "send classifies the writer's line: $w" "$w" "$got"
    check "  and keeps its line, as the capture reads it" "send good.id3: $w: $text" "$(tail -1 "$D/sends")"
    rm -f "$D/sends"
done
# bytes outside the printable range become ?, blank ends are dropped
printf '#!/bin/sh\nprintf "a\\001b\\n  \\n"\n' > "$D/radio_rm_write"
chmod +x "$D/radio_rm_write"
sh "$D/send.sh" > /dev/null 2>&1
check "unprintable bytes become ?, blank ends are dropped" "send good.id3: lost: a?b" "$(tail -1 "$D/sends")"
# the watchdog: the suite is a sleeping process, the beat a file
wd_run() { # $1 stall seconds, $2 beats to make (one a second), $3 the suite's life in seconds
    rm -f "$D/released"
    sleep "$3" &
    suite=$!
    echo 0 > "$D/beat"
    (
        BEAT="$D/beat"; STALLED="$D/stalled"; STALL_S=$1
        eval "$(sed -n '/^stall_watchdog() {/,/^}/p' "$SRC/build/campaign_trials.sh")"
        stall_prepare() { :; }
        stall_release() { echo released > "$D/released"; }
        stall_watchdog "$suite"
    ) > "$D/wd.out" 2>&1 &
    wd=$!
    b=1
    while [ "$b" -le "$2" ]; do sleep 1; echo "$b" > "$D/beat"; b=$((b+1)); done
    wait "$wd"; WRC=$?
    kill -0 "$suite" 2>/dev/null && SUITE_ALIVE=yes || SUITE_ALIVE=no
    kill -KILL "$suite" 2>/dev/null
    wait "$suite" 2>/dev/null
}
wd_run 3 0 30
check "no step finished in the bound: the watchdog fails closed" "1 no yes" "$WRC $SUITE_ALIVE $([ -e "$D/released" ] && echo yes || echo no)"
check "  and says so" 1 "$(grep -c '^campaign: no step finished in 3s (last step 0); the suite fails closed$' "$D/wd.out")"
wd_run 3 5 6
check "steps keep finishing: the watchdog stays quiet" "0 no" "$WRC $([ -e "$D/released" ] && echo yes || echo no)"
check "  and writes nothing" 0 "$(wc -c < "$D/wd.out" | tr -d ' ')"
rm -rf "$D"

echo "== campaign_trials.sh: stalled cleanup stops only the suite's process tree"
python3 -B "$SRC/build/test_campaign_cleanup.py"; RC=$?
check "campaign stalled cleanup tests pass" 0 "$RC"

echo "== radio_rm_write.c: request thread failures and bounded waits"
python3 "$SRC/build/test_radio_rm_write.py"; RC=$?
check "request client thread and timeout tests pass" 0 "$RC"

echo "== stock dumper startup regressions"
bash "$SRC/build/test_stock_dumper.sh"; RC=$?
check "stock dumper startup tests pass" 0 "$RC"

echo "== local re-proof refusal metadata regressions"
python3 "$SRC/build/test_local_verdict.py"; RC=$?
check "local re-proof refusal metadata tests pass" 0 "$RC"

echo "== the pre-admission check (reprieved -A), compiled from the source with host doubles"
python3 -B "$SRC/build/test_precheck.py"; RC=$?
check "pre-admission check supervisor and door tests pass" 0 "$RC"
echo "== the pre-admission check: identities, policy and trial (source checks)"
check "the trial engine's uids are 1052 and 1053-1084 (32)" "1052 1053 32" \
    "$(for d in REPRIEVE_TRIAL_UID REPRIEVE_TRIAL_COPY_UID_BASE REPRIEVE_TRIAL_COPY_UID_COUNT; do
        sed -n "s/^#define $d \([0-9]*\).*/\1/p" "$SRC/include/reprieve.h"; done | tr '\n' ' ' | sed 's/ $//')"
check "  the policy lets the supervisor start, see and digest them" 1 \
    "$(grep -c 'nonroot spawn_setuid:1052 xprocess_query:1052-1084 xprocess_mem_read:1053-1084' "$SRC/build/secpol/reprieve.policy")"
check "  and the engine give each copy its own uid" 1 \
    "$(grep -c 'allow reprieve_repro_t self:ability { nonroot spawn_setuid:1053-1084 };' "$SRC/build/secpol/reprieve.policy")"
check "  the engine draws its copies from the trial range" 1 \
    "$(grep -c 'copy_uid_base = REPRIEVE_TRIAL_COPY_UID_BASE;' "$SRC/src/reprieve_repro.c")"
check "the re-proof still counts a hung copy undriven" 1 "$(grep -c '} else if (r != 0) {' "$SRC/src/reprieve_repro.c")"
check "the table flag is set in one place, only with -A" 1 \
    "$(grep -c 'door->flags = REPRIEVE_DOOR_PRECHECK;' "$SRC/src/reprieved.c")"
check "the trial runner defaults to guest port 2236 and builds to the same port" "1 1" \
    "$(grep -c '^PORT=${REPRIEVE_GUEST_PORT:-2236}$' "$SRC/build/run_precheck_trials.sh") $(grep -c '^export REPRIEVE_GUEST_PORT=$PORT$' "$SRC/build/run_precheck_trials.sh")"
check "-P does not re-prove a declined case" 1 \
    "$(grep -c 'if (repro_local && strcmp(rec->origin, "local") == 0 && strcmp(rec->outcome, "declined") != 0) {' "$SRC/src/reprieved.c")"
check "claim 16a is scoped to the trial's stream and names both images" 1 \
    "$(grep -c '^| 16a | .*in that stream the live service does not fault again.*Shown on the plain and the enforcing images' "$SRC/docs/CLAIMS.md")"
check "the trial expects one live fault and nothing admitted unchecked" "1 1" \
    "$(grep -c 'check "live-service faults, option on" 1 ' "$SRC/build/precheck_trials.sh") $(grep -c 'check "requests admitted unchecked" 0 ' "$SRC/build/precheck_trials.sh")"

# The fleet capture's scratch tree: a home with an empty SDK environment, a stub
# qcc, the work directory and a stub verifier that records its arguments.
ftree() {
    tree run_fleet_capture.sh
    mkdir -p "$T/home/qnx800" "$T/work" "$T/src/tools" "$T/src/evidence"
    : > "$T/home/qnx800/qnxsdp-env.sh"
    : > "$T/src/tools/evidence_sign.c"
    printf '%040d\n' 0 > "$T/src/build/COMMIT"
    FMODE=baseline
    echo '== campaign n=5: 0 failed' > "$T/campaign-pass.out"
    printf '#!/bin/bash\nexec outcome qcc\n' > "$T/bin/qcc"
    # the antidote build leaves the denial probe in the work directory
    printf '#!/bin/bash\necho probe > "$REPRIEVE_WORK/secpol_probe"\nexec outcome build_antidote\n' > "$T/src/build/build_antidote.sh"
    chmod +x "$T/bin/qcc"
    cat > "$T/src/evidence/verify.py" <<STUB
import sys
open("$T/calls", "a").write("verify\n")
open("$T/verify-args", "w").write(" ".join(sys.argv[1:]))
sys.exit(1 if "verify" in open("$T/fail").read().split() else 0)
STUB
}

frunner() { # rest: run_fleet_capture.sh's arguments; sets OUT and RC
    OUT=$(cd "$T" && env ${FMODE:+REPRIEVE_FLEET_MODE=$FMODE} PATH="$T/bin:$PATH" HOME="$T/home" \
        REPRIEVE_WORK="$T/work" REPRIEVE_GUEST_PORT=2237 \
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
    "$(grep -c -- "--pins $T/src/evidence/runs/fleet/fleet-pins.json --units 3 --n 5 --json " "$T/verify-args")"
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

echo "== run_fleet_capture.sh: the enforcing (secure) fleet is the default; baseline stays selectable"
SECPOL='policy id:7c21e9a4 (immutable)'
modes_all() { # $1 mode: how many image runs were asked for another mode
    grep -vc " $1\$" "$T/modes"
}
ftree
unset FMODE
echo "$SECPOL" > "$T/policy"
frunner 3 5
check "no mode given, 3 units: the secure run passes" 0 "$RC"
check "  every image is built, booted and stopped as secure (3 x 3 + the final stop)" "10 0" \
    "$(wc -l < "$T/modes" | tr -d ' ') $(modes_all secure)"
check "  the denial checks run once, on unit-a" 1 "$(called fleet-denials)"
check "  their script and probe go to the guest once" "1 1" \
    "$(grep -c 'scp-to-guest .*secpol_denials.sh$' "$T/calls") $(grep -c 'scp-to-guest secpol_probe$' "$T/calls")"
check "  every unit is sealed under the secure policy" "3 3" \
    "$(wc -l < "$T/seals") $(grep -c 'REPRIEVE_FLEET_POLICY=secure ' "$T/seals")"
check "  the pins name the secure policy" secure "$(pin policy)"
check "  the verifier also writes the offline report beside the packs" 1 \
    "$(grep -c -- "--json $T/src/evidence/runs/fleet/packs/fleet-report.json --report-js $T/src/evidence/runs/fleet/packs/fleet-report.js\$" "$T/verify-args")"
rm -rf "$T"

for bad in 'policy id:0' 'policy id:0 (immutable)' 'policy id:00000000 (immutable)' 'policy id:7c21e9a4' '' \
    "$(printf 'extra line\npolicy id:7c21e9a4 (immutable)')" "$(printf 'policy id:7c21e9a4 (immutable)\npolicy id:0')"; do
    ftree
    unset FMODE
    echo "$bad" > "$T/policy"
    frunner 3 5
    check "secure with '$bad' active: the run fails closed" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
    check "  it says the policy is not an enforcing one" 1 "$(said 'unit-a: the secure fleet capture requires an immutable enforcing policy')"
    check "  before the denial checks or the origin run" "0 0" "$(called fleet-denials) $(called fleet-origin)"
    check "  and only the one image is built, booted and stopped" "build boot stop" "$(images)"
    rm -rf "$T"
done

# a second line with no newline after it still counts the one newline of the first
for pair in 'secure:policy id:7c21e9a4 (immutable)\nx' 'baseline:policy id:0\nx'; do
    ftree
    FMODE=${pair%%:*}
    printf "${pair#*:}" > "$T/policy"
    frunner 3 5
    check "$FMODE with a second line and no final newline: the run fails closed" "1 1" \
        "$([ "$RC" -ne 0 ] && echo 1 || echo 0) $(said 'unit-a: the .* fleet capture requires')"
    check "  before the origin run" 0 "$(called fleet-origin)"
    unset FMODE
    rm -rf "$T"
done

for bad in 'policy id:7c21e9a4 (immutable)' 'policy id:7c21e9a4' '' "$(printf 'extra line\npolicy id:0')" \
    "$(printf 'policy id:0\npolicy id:0')" "$(printf 'policy id:0\n')"; do
    ftree
    # the last one prints a blank line after the policy line
    case "$bad" in 'policy id:0') printf 'policy id:0\n\n' > "$T/policy"; bad='policy id:0 and a blank line' ;; *) echo "$bad" > "$T/policy" ;; esac
    frunner 3 5
    check "baseline with '$(echo "$bad" | tr '\n' '|')' active: the run fails closed" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
    check "  it says the baseline needs no active policy" 1 "$(said 'unit-a: the baseline fleet capture requires no active policy')"
    check "  before the origin run, with only the one image built, booted and stopped" "0 build boot stop" \
        "$(called fleet-origin) $(images)"
    rm -rf "$T"
done

ftree
echo policy > "$T/fail"
frunner 3 5
check "baseline with a guest that cannot report its policy: the run fails closed" 1 "$([ "$RC" -ne 0 ] && echo 1 || echo 0)"
check "  it says the image is not the baseline image" 1 "$(said 'unit-a: the image is not the baseline image')"
check "  before the origin run" 0 "$(called fleet-origin)"
rm -rf "$T"

ftree
frunner 2 5
check "baseline, 2 units: passes, on the plain image only (2 x 3 + the final stop)" "0 7 0" \
    "$RC $(grep -c ' baseline$' "$T/modes" | tr -d ' ') $(modes_all baseline)"
check "  no denial checks and no probe" "0 0" "$(called fleet-denials) $(grep -c 'secpol_probe' "$T/calls")"
check "  the pins name the baseline policy" baseline "$(pin policy)"
rm -rf "$T"

ftree
unset FMODE
echo "$SECPOL" > "$T/policy"
frunner 26 2
check "26 units, secure: passes" 0 "$RC"
check "  unit-a to unit-z are sealed and pinned, in order" "26 unit-z 26" \
    "$(wc -l < "$T/seals") $(tail -1 "$T/src/evidence/runs/fleet/packs/roster" | cut -d' ' -f1) $(pin units | grep -o 'unit-' | wc -l)"
check "  exposures 2 + 2 + 24 + 26n" 80 "$(pin exposures)"
rm -rf "$T"

for units in 1 27 100; do
    ftree
    frunner "$units" 5
    check "$units units is refused" 2 "$RC"
    check "  before any image is built" 0 "$(called build_secpol_image-build)"
    rm -rf "$T"
done

ftree
FMODE=maybe
frunner 3 5
check "a mode other than secure or baseline is refused" 2 "$RC"
check "  before any image is built" 0 "$(called build_secpol_image-build)"
rm -rf "$T"

echo "== fleet_capture_guest.sh: the policy it is told must be the image it runs on"
G=$(mktemp -d)
cp "$SRC/build/fleet_capture_guest.sh" "$SRC/build/runtime_types.sh" "$G/"
guestrun() { # $1 policy (empty for none); sets OUT and RC
    OUT=$(cd "$G" && env ${1:+REPRIEVE_FLEET_POLICY=$1} sh fleet_capture_guest.sh "$G" origin 2>&1)
    RC=$?
}
guestrun ""
check "no policy named: refused" "2 1" "$RC $(said 'set REPRIEVE_FLEET_POLICY to secure or baseline')"
guestrun maybe
check "an unknown policy: refused" 2 "$RC"
guestrun secure
check "secure on an image without the marker: refused" "2 1" "$RC $(said 'secure fleet capture runs on the secure image')"
: > "$G/.reprieve-typed"
guestrun baseline
check "baseline on an enforcing image: refused" "2 1" "$RC $(said 'baseline fleet capture runs on the baseline image')"
guestrun secure
check "secure on an enforcing image passes the policy gate" 0 "$(said 'fleet capture runs on the')"
rm -rf "$G"

echo "== fleet_capture_guest.sh: direct invocation fails closed"
G=$(mktemp -d)
mkdir "$G/bin"
cp "$SRC/build/fleet_capture_guest.sh" "$SRC/build/runtime_types.sh" "$G/"
printf '#!/bin/sh\ncat "%s/secpol.out"\n' "$G" > "$G/bin/secpol"
chmod +x "$G/bin/secpol"
: > "$G/.reprieve-typed"
gstep() { # $1 policy line(s) secpol -Q prints, rest: the step and its arguments; sets OUT and RC
    printf '%s\n' "$1" > "$G/secpol.out"
    shift
    OUT=$(cd "$G" && env REPRIEVE_FLEET_POLICY=secure PATH="$G/bin:$PATH" sh fleet_capture_guest.sh "$G" "$@" 2>&1)
    RC=$?
}
for bad in 'policy id:0 (immutable)' 'policy id:7c21e9a4' "$(printf 'noise\npolicy id:7c21e9a4 (immutable)')"; do
    for step in "denials" "origin" "receive" "seal unit-a 1 none no"; do
        gstep "$bad" $step
        check "a secure $step on '$(echo "$bad" | tr '\n' '|')': stops" "1 1" \
            "$RC $(said 'needs an immutable enforcing policy with a non-zero id')"
        check "  before it wrote anything" 0 "$(ls "$G" | grep -c '^fleet-')"
    done
done
gstep 'policy id:7c21e9a4 (immutable)' denials
check "an immutable non-zero policy passes the check" 1 "$(said 'an immutable enforcing policy is active')"
printf '%s\n' 'policy id:7c21e9a4 (immutable)' '' > "$G/secpol.out"
OUT=$(cd "$G" && env REPRIEVE_FLEET_POLICY=secure PATH="$G/bin:$PATH" sh fleet_capture_guest.sh "$G" origin 2>&1); RC=$?
check "a trailing blank line after the policy line is not dropped" "1 1" \
    "$RC $(said 'needs an immutable enforcing policy with a non-zero id')"
printf '%s' 'policy id:7c21e9a4 (immutable)
x' > "$G/secpol.out"
OUT=$(cd "$G" && env REPRIEVE_FLEET_POLICY=secure PATH="$G/bin:$PATH" sh fleet_capture_guest.sh "$G" origin 2>&1); RC=$?
check "a second line with no final newline is not a single line" "1 1" \
    "$RC $(said 'needs an immutable enforcing policy with a non-zero id')"
printf '#!/bin/sh\necho "failed with x"\nexit 3\n' > "$G/bin/secpol"
OUT=$(cd "$G" && env REPRIEVE_FLEET_POLICY=secure PATH="$G/bin:$PATH" sh fleet_capture_guest.sh "$G" origin 2>&1); RC=$?
check "a failing secpol -Q reports its output with a genuine trailing x" "1 1" "$RC $(said 'secpol -Q failed: failed with x$')"
printf '#!/bin/sh\necho "policy id:7c21e9a4 (immutable)"\nexit 3\n' > "$G/bin/secpol"
OUT=$(cd "$G" && env REPRIEVE_FLEET_POLICY=secure PATH="$G/bin:$PATH" sh fleet_capture_guest.sh "$G" origin 2>&1); RC=$?
check "a secpol -Q that fails stops the step, whatever it printed" "1 1" "$RC $(said 'secpol -Q failed')"
printf '#!/bin/sh\ncat "%s/secpol.out"\n' "$G" > "$G/bin/secpol"
cat > "$G/runtime_types.sh" <<STUB
REPRIEVE_TYPED=1
REPRIEVE_TEST_POLICY=1
STUB
gstep 'policy id:7c21e9a4 (immutable)' origin
check "the image with the trial-only test policy is refused" "2 1" \
    "$RC $(said 'refuses the image with the trial-only test policy')"
rm -rf "$G"

echo "== fleet_capture_guest.sh: the baseline path checks secpol -Q as the runner does"
G=$(mktemp -d)
mkdir "$G/bin"
cp "$SRC/build/fleet_capture_guest.sh" "$SRC/build/runtime_types.sh" "$G/"
printf '#!/bin/sh\ncat "%s/secpol.out"\n' "$G" > "$G/bin/secpol"
chmod +x "$G/bin/secpol"
bstep() { # $1 what secpol -Q prints (printf format), rest: the step and its arguments; sets OUT and RC
    printf "$1" > "$G/secpol.out"
    shift
    OUT=$(cd "$G" && env REPRIEVE_FLEET_POLICY=baseline PATH="$G/bin:$PATH" sh fleet_capture_guest.sh "$G" "$@" 2>&1)
    RC=$?
}
for bad in 'policy id:7c21e9a4 (immutable)\n' 'policy id:7c21e9a4\n' 'policy id:0\n\n' 'noise\npolicy id:0\n' \
    'policy id:0\npolicy id:0\n' 'policy id:0\nx' 'policy id:0' ''; do
    for step in origin receive "seal unit-a 1 none no"; do
        bstep "$bad" $step
        check "a baseline $step on '$(printf "$bad" | tr '\n' '|')': stops" "1 1" \
            "$RC $(said 'the baseline fleet capture needs no active policy')"
        check "  before it wrote anything" 0 "$(ls "$G" | grep -c '^fleet-')"
    done
done
bstep 'policy id:0\n' receive
check "the empty policy on the plain image passes the check" "1 0" \
    "$(said 'no policy is active') $(said 'needs no active policy')"
printf '#!/bin/sh\necho "policy id:0"\nexit 3\n' > "$G/bin/secpol"
bstep 'policy id:0\n' origin
check "a secpol -Q that fails stops the baseline step too" "1 1" "$RC $(said 'secpol -Q failed')"
rm -rf "$G"

echo "== fleet_capture_guest.sh: the re-proof refusal count fails closed on a missing or unreadable log"
G=$(mktemp -d)
sed -n '/^reprove_refusals() {$/,/^}$/p' "$SRC/build/fleet_capture_guest.sh" > "$G/fn.sh"
refusals() { # $1 reprieved.log text or '-' for none, $2 repro.log text or '-'; prints "<status> <output>"
    rm -f "$G/reprieved.log" "$G/repro.log"
    [ "$1" = - ] || printf '%b' "$1" > "$G/reprieved.log"
    [ "$2" = - ] || printf '%b' "$2" > "$G/repro.log"
    echo "$(SPOOL=$G; . "$G/fn.sh"; reprove_refusals; echo "status $?")" | tr '\n' ' ' | sed 's/ $//'
}
check "both logs readable, no refusal: a count of 0" "0 status 0" "$(refusals 'a\n' 'b\n')"
check "  a refusal in the supervisor's log counts" "1 status 0" "$(refusals 'type/uid not set\n' 'b\n')"
check "  a refusal in the engine's log counts" "1 status 0" "$(refusals 'a\n' 'type/uid not set\n')"
check "reprieved.log missing: not a count" "unreadable status 1" "$(refusals - 'b\n')"
check "repro.log missing: not a count" "unreadable status 1" "$(refusals 'a\n' -)"
check "both missing: not a count" "unreadable status 1" "$(refusals - -)"
printf 'a\n' > "$G/reprieved.log"; printf 'b\n' > "$G/repro.log"; chmod 000 "$G/repro.log"
if [ -r "$G/repro.log" ]; then
    echo "  (running as a user that reads any file: the unreadable-file check is skipped)"
else
    check "repro.log present but unreadable: not a count" "unreadable status 1" \
        "$(echo "$(SPOOL=$G; . "$G/fn.sh"; reprove_refusals; echo "status $?")" | tr '\n' ' ' | sed 's/ $//')"
fi
chmod 600 "$G/repro.log"
rm -rf "$G"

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
check "the run of record: a later README prose change passes" 0 "$RC"
echo three > src/code.c; cigit add -A; cigit commit -q -m "code beside the prose"
cirun
check "  but a change under src/ after it still fails" 1 "$RC"
cigit revert --no-edit HEAD > /dev/null
cigit revert --no-edit HEAD~1 > /dev/null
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
    "$(grep -iEc 'placeholder|development run|not the run of record' "$SRC/README.md" "$SRC/docs/BUILD.md" "$SRC/docs/PROTECT-YOURS.md" | grep -vc ':0$')"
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

for step in fleet-origin:1 fleet-receive-harmless:2 fleet-receive:3 campaign-pass:1 fleet-seal:1 verify:3; do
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

echo "== offline replay: local assets and the verifier's script report"
OUT=$(PYTHONPATH="$SRC/evidence" python3 -B - "$SRC" 2>&1 <<'PY'
import contextlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from test_verify import Fleet
import verify

source = Path(sys.argv[1])
page = (source / "evidence/replay.html").read_text()
assert "http://" not in page and "https://" not in page, "replay references a network asset"
assert './packs/fleet-report.js' in page, "replay does not load the local script report"
with tempfile.TemporaryDirectory() as root:
    fleet = Fleet(root, policy="secure").write()
    script = Path(root) / "fleet-report.js"
    report = Path(root) / "fleet-report.json"
    sys.argv = [
        "verify.py", "--fleet", str(fleet.dir), "--roster", str(fleet.roster),
        "--operators", str(fleet.operators), "--pins", str(fleet.pins_path),
        "--json", str(report), "--report-js", str(script),
    ]
    with contextlib.redirect_stdout(io.StringIO()):
        assert verify.main() == 0, "synthetic fleet verification failed"
    text = script.read_text()
    prefix = "window.REPRIEVE_REPORT = "
    assert text.startswith(prefix) and text.endswith(";\n"), "report script is not the expected assignment"
    parsed = json.loads(text[len(prefix):-2])
    assert parsed == json.loads(report.read_text()), "JSON and script reports differ"
    assert parsed["schema"] == "reprieve-report-v1" and parsed["verified"] is True
    assert parsed["units"] == 3 and parsed["denials"]["passed"] == 20
    subprocess.run(["node", "-e", r'''
const assert = require("node:assert/strict");
const vm = require("node:vm");
const input = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const scripts = [...input.page.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)];
assert.equal(scripts.length, 2);
assert.match(scripts[0][1], /src="\.\/packs\/fleet-report\.js"/);
const code = scripts[1][2];
class Element {
    constructor(tag) {
        this.tagName = tag;
        this.children = [];
        this.listeners = {};
        this.hidden = false;
        this.value = "";
        this.classes = new Set();
        this.classList = {add: value => this.classes.add(value), remove: value => this.classes.delete(value)};
    }
    set textContent(value) { this.value = String(value); this.children = []; }
    get textContent() { return this.value + this.children.map(child => child.textContent).join(""); }
    set innerHTML(value) { throw new Error("Markup assignment is forbidden"); }
    append(...nodes) { nodes.forEach(node => assert.ok(node instanceof Element)); this.children.push(...nodes); }
    replaceChildren(...nodes) { this.value = ""; this.children = []; this.append(...nodes); }
    addEventListener(type, callback) { (this.listeners[type] ||= []).push(callback); }
    dispatch(type, event = {}) { for (const callback of this.listeners[type] || []) callback(event); }
    contains(node) { return node === this || this.children.some(child => child.contains(node)); }
}
function open(reportScript) {
    const nodes = {};
    for (const match of input.page.matchAll(/<(\w+)[^>]*\bid="([^"]+)"[^>]*>([^<]*)/g)) {
        nodes[match[2]] = new Element(match[1]);
        nodes[match[2]].textContent = match[3];
    }
    const document = new Element("document");
    document.getElementById = id => { assert.ok(nodes[id], id); return nodes[id]; };
    document.createElement = tag => new Element(tag);
    const readers = [];
    class Reader extends Element {
        constructor() { super("reader"); readers.push(this); }
        readAsText(file) { this.file = file; }
    }
    const context = {document, window: {}, FileReader: Reader};
    if (reportScript !== undefined) vm.runInNewContext(reportScript, context, {timeout: 1000});
    vm.runInNewContext(code, context, {timeout: 1000});
    return {nodes, document, readers};
}
const assignment = report => "window.REPRIEVE_REPORT = " + JSON.stringify(report) + ";";
const copy = value => JSON.parse(JSON.stringify(value));
const original = input.report;
const markup = '<img src=x onerror="throw 1">&<script>throw 2</script>';
const failed = {schema: "reprieve-report-v1", verified: false, record: false, failures: [markup], manifest: {verified: false}};
function banners(page, record, verification) {
    assert.equal(page.nodes["record-banner"].hidden, record);
    assert.equal(page.nodes["verification-banner"].hidden, verification);
    assert.equal(page.nodes["record-banner"].textContent, "NOT THE RUN OF RECORD");
}
function rendered(page, report = original) {
    banners(page, report.record, true);
    const output = page.nodes.report;
    assert.equal(output.children.length, 3);
    const counters = output.children[0].children.find(node => node.className === "counters");
    assert.deepEqual(counters.children.map(node => node.children.map(part => part.textContent)), [
        ["Units", String(report.units)], ["Poison exposures", String(report.exposures)], ["Service crashes", String(report.crashes)],
        ...(report.denials ? [["Enforcing denials passed", "20"]] : [])
    ]);
    const units = output.children[1].children[1].children;
    assert.equal(units.length, report.units);
    report.unit_reports.forEach((unit, index) => {
        assert.match(units[index].textContent, new RegExp(unit.unit));
        assert.ok(units[index].textContent.includes(unit.exposures + " poison exposures"));
    });
    assert.match(units[0].textContent, /Captured the request/);
    assert.match(units[1].textContent, /FATAL ALONE 3\/3/);
    assert.match(units[1].textContent, /NOT REPRODUCED 0\/3/);
    for (const key of ["commit", "pins", "roster", "operators"]) assert.ok(output.children[2].textContent.includes(report[key]));
}
function rejected(report) {
    const page = open(assignment(report));
    banners(page, false, false);
    assert.equal(page.nodes["verification-banner"].textContent, "REPORT NOT ACCEPTED");
    assert.equal(page.nodes.report.children.length, 0);
}
function choose(page, text, name = "fleet-report.json", size = text.length) {
    page.nodes["report-file"].files = [{name, size}];
    page.nodes["report-file"].dispatch("change");
    const reader = page.readers[page.readers.length - 1];
    return () => { reader.result = text; reader.dispatch("load"); };
}
const empty = open();
banners(empty, false, false);
assert.equal(empty.nodes["verification-banner"].textContent, "NO VERIFIED REPORT LOADED");
assert.match(empty.nodes.status.textContent, /No local fleet report found/);
rendered(open(input.script));
const record = {...original, record: true};
rendered(open(assignment(record)), record);
const minimum = copy(original);
minimum.unit_reports.forEach(unit => { unit.exposures = 1 + (unit.role === "origin" || unit.harmless_decline !== null ? 2 : 1); });
minimum.exposures = minimum.unit_reports.reduce((sum, unit) => sum + unit.exposures, 0);
rendered(open(assignment(minimum)), minimum);
const baseline = copy(original);
baseline.policy = "baseline";
delete baseline.denials;
rendered(open(assignment(baseline)), baseline);
const failure = open(assignment(failed));
banners(failure, false, false);
assert.equal(failure.nodes["verification-banner"].textContent, "VERIFICATION FAILED");
assert.equal(failure.nodes.report.children[0].children[1].children[0].textContent, markup);
assert.equal(failure.nodes.report.children[0].children[1].children[0].children.length, 0);
for (const bad of [null, [], {}, {...original, schema: "other"}, {...original, record: "true"}, {...original, units: 4}, {...failed, units: 3}, {...failed, record: true}, {...original, denials: {unit: "unit-a", passed: 19, failed: 0}}]) rejected(bad);
for (const alter of [
    report => { report.unit_reports.forEach(unit => { unit.exposures = 1; }); },
    report => { report.unit_reports.forEach(unit => { unit.exposures = unit.role === "origin" || unit.harmless_decline !== null ? 2 : 1; }); },
    report => { report.unit_reports[2].exposures += 1; }
]) {
    const bad = copy(original);
    alter(bad);
    bad.exposures = bad.unit_reports.reduce((sum, unit) => sum + unit.exposures, 0);
    rejected(bad);
}
const picked = open(input.script);
const finish = choose(picked, JSON.stringify(record), markup);
banners(picked, false, false);
assert.equal(picked.nodes.report.children.length, 0);
finish();
rendered(picked, record);
assert.equal(picked.nodes.status.textContent, "Loaded " + markup + ".");
const stale = choose(picked, JSON.stringify(failed));
const oldReader = picked.readers[picked.readers.length - 1];
choose(picked, JSON.stringify(record))();
rendered(picked, record);
stale();
oldReader.dispatch("error");
rendered(picked, record);
const cancelled = choose(picked, JSON.stringify(record));
picked.document.dispatch("drop", {preventDefault() {}, dataTransfer: {files: []}});
cancelled();
banners(picked, false, false);
assert.equal(picked.nodes.report.children.length, 0);
assert.match(picked.nodes.status.textContent, /Drop exactly one/);
choose(picked, "{")();
banners(picked, false, false);
assert.equal(picked.nodes["verification-banner"].textContent, "REPORT NOT ACCEPTED");
const unreadable = choose(picked, JSON.stringify(record));
picked.readers[picked.readers.length - 1].dispatch("error");
assert.match(picked.nodes.status.textContent, /could not be read/);
const before = picked.readers.length;
choose(picked, "{}", "large.json", (1 << 20) + 1);
assert.equal(picked.readers.length, before);
unreadable();
banners(picked, false, false);
assert.equal(picked.nodes.report.children.length, 0);
const dropped = open();
let prevented = 0;
const preventDefault = () => { prevented += 1; };
dropped.nodes["drop-zone"].dispatch("dragenter", {preventDefault});
assert.ok(dropped.nodes["drop-zone"].classes.has("dragging"));
dropped.document.dispatch("drop", {preventDefault, dataTransfer: {files: [{name: "dropped.json", size: input.script.length}]}});
assert.equal(prevented, 2);
assert.ok(!dropped.nodes["drop-zone"].classes.has("dragging"));
dropped.readers[0].result = JSON.stringify(original);
dropped.readers[0].dispatch("load");
rendered(dropped);
'''], input=json.dumps({"page": page, "script": text, "report": parsed}), text=True, check=True, timeout=15)
PY
); rc=$?
[ "$rc" -eq 0 ] || printf '%s\n' "$OUT"
check "offline replay rendering, validation and file selection" 0 "$rc"

echo "== the supervisor's log prints a plain pid, the one the door line prints"
check "no 64-bit pid is printed (%lld) in reprieved.c" 0 "$(grep -c '%lld' "$SRC/src/reprieved.c")"
check "  the fault line and the client line print the plain pid" "1 1" \
    "$(grep -c 'dprintf(fd, "case %d: pid %d (%s) faulted\\n", c, rec.pid, rec.service);' "$SRC/src/reprieved.c") $(grep -c 'client pid %d tid %d REPLY-blocked' "$SRC/src/reprieved.c")"

echo "== a revoked roster line refuses the signer wherever it is (src/herd.c, src/reprieve_antidote.c)"
check "herd_roster_auth never returns OK from inside the roster scan" 0 "$(grep -c 'return HERD_AUTH_OK' "$SRC/src/herd.c")"
check "  it ranks a revoked verifying line above an active one" 1 \
    "$(grep -c 'return revoked_signed ? HERD_AUTH_REVOKED' "$SRC/src/herd.c")"
check "  the Herd trial appends a revoked line after the active one and expects a refusal" 1 \
    "$(grep -c "as sender: REJECTED revoked key' herd-serve.log)" "$SRC/build/secpol_herd.sh")"
check "  the roster and operators readers consume the tail of a long line" "2 1" \
    "$(grep -c 'herd_fgets_cut(line' "$SRC/src/herd.c") $(grep -c 'herd_fgets_cut(line' "$SRC/src/reprieve_antidote.c")"
check "  the Herd and antidote trials each put a long comment line ahead of the entries" "1 1" \
    "$(grep -c "'# %s sender %s revoked" "$SRC/build/secpol_herd.sh") $(grep -c 'pin "# $pad ops' "$SRC/build/antidote_trials.sh")"
echo "== a re-proof copy counts only when its mapped code is the case's binary"
check "the engine asks the supervisor about each copy (definition, one call)" 2 \
    "$(grep -c 'copy_is_bound_binary(pid' "$SRC/src/reprieve_repro.c")"
check "  the supervisor compares the copy's digest with the case in flight" 1 \
    "$(grep -c 'memcmp(d, repro\[0\].binary, 32) == 0 ? EOK : EACCES' "$SRC/src/reprieved.c")"
check "  its policy lets the supervisor read the copies' code" 1 \
    "$(grep -c 'xprocess_mem_read:1009,1013,1020-1051' "$SRC/build/secpol/reprieve.policy")"
check "  the door trial replaces the file and expects an unproven, unarmed case" 1 \
    "$(grep -c 're-proof verdict: unproven, never a verdict on the other program' "$SRC/build/door_trials.sh")"
echo "== recording, case numbers and the engine's arguments (source checks)"
next_number_source=$(awk '/^static int next_case_number\(/ {on=1} on {print} on && /^}/ {on=0}' "$SRC/src/reprieved.c")
for suffix in .meta .bin; do
    check "next_case_number counts canonical $suffix names" 1 \
        "$(grep -cF "reprieve_parse_case_filename(e->d_name, \"$suffix\")" <<< "$next_number_source")"
done
check "a re-proof with a full refusal table records armed: no" 1 \
    "$(grep -c 'rec.armed = room;' "$SRC/src/reprieved.c")"
check "a failed RLIMIT_CORE=0 spawns no copy" 1 \
    "$(grep -c 'copy not spawned\\n", strerror(saved)' "$SRC/src/reprieve_repro.c")"
check "the engine's usage names the options the parser reads" 0 \
    "$(grep -c -E '\[-(runs|timeout|budget|report) ' "$SRC/src/reprieve_repro.c")"
check "  and a timeout of 0 or less is refused" 1 "$(grep -c 'timeout_ms <= 0' "$SRC/src/reprieve_repro.c")"
check "the Herd receiver wants the end line to start a line" 1 \
    "$(grep -c "buf\[n - 5\] != '\\\\n'" "$SRC/src/reprieve_herd.c")"
check "request lengths are bounded by REPRIEVE_REQUEST_MAX, not the receive buffer" 0 \
    "$(grep -c -E '(im|m)->len > sizeof\(req\)' "$SRC/src/reprieved.c")"
check "the Herd key-derivation info buffer holds two full names" 1 \
    "$(grep -c 'char info\[2 \* HERD_NAME_MAX + 24\]' "$SRC/src/herd.c")"

echo "== the roster reader on long lines, compiled from the source (host cc)"
if command -v cc > /dev/null; then
    H=$(mktemp -d)
    {
        printf '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <limits.h>\n#include <dirent.h>\n'
        printf '#define HERD_NAME_MAX 32\n#define HERD_KEY_HEX 64\n#define HERD_LINE_MAX 256\nenum { HERD_LINE_OK, HERD_LINE_LONG, HERD_LINE_BINARY };\n'
        for f in herd_valid_name nibble herd_from_hex herd_fgets_cut roster_line; do
            awk -v f="$f" '$0 ~ "^(static )?(int|char \\*) ?" f "\\(" {on=1} on {print} on && /^}/ {on=0}' "$SRC/src/herd.c"
        done
        cat <<'HARNESS'
#ifdef OLD_READER
/* the reader before the fix: a plain fgets, whose next call starts in the tail of a long line */
#define READ(b, n, f, c) (*(c) = 0, fgets((b), (n), (f)))
#else
#define READ(b, n, f, c) herd_fgets_cut((b), (n), (f), (c))
#endif
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "r");
    char line[HERD_LINE_MAX];
    int cut;
    while (READ(line, sizeof(line), f, &cut) != NULL) {
        char name[HERD_NAME_MAX + 1];
        unsigned char pub[32];
        int revoked;
        if (cut) {
            puts(cut == HERD_LINE_BINARY ? "BINARY" : "CUT");
        } else if (roster_line(line, name, pub, &revoked)) {
            printf("%s %s\n", name, revoked ? "revoked" : "active");
        }
    }
    return 0;
}
HARNESS
    } > "$H/rd.c"
    KEY=$(printf '%064d' 7)
    pad=$(printf '%253s' '' | tr ' ' x)
    printf '# %s sender %s revoked\nsender %s active\n' "$pad" "$KEY" "$KEY" > "$H/comment"
    printf '# %s ops %s revoked\n' "$pad" "$KEY" > "$H/comment-only"
    printf 'sender %s%300s revoked\nreceiver %s active\n' "$KEY" '' "$KEY" > "$H/entry"
    printf '# inert comment\000tail\nreceiver %s active\n' "$KEY" > "$H/binary"
    if cc -O1 -o "$H/new" "$H/rd.c" 2> "$H/cc.err" && cc -O1 -DOLD_READER -o "$H/old" "$H/rd.c" 2>> "$H/cc.err"; then
        check "long comment, pre-fix reader: its tail enters as a revoked entry (the trial fails)" \
            "sender revoked sender active" "$("$H/old" "$H/comment" | tr '\n' ' ' | sed 's/ $//')"
        check "  long comment, the fix: the tail is no entry (the trial passes)" "sender active" \
            "$("$H/new" "$H/comment" | tr '\n' ' ' | sed 's/ $//')"
        check "  a long comment with nothing after it, the fix: no entry" "" "$("$H/new" "$H/comment-only")"
        check "a truncated entry line, pre-fix reader: read by its head as active" "sender active receiver active" \
            "$("$H/old" "$H/entry" | tr '\n' ' ' | sed 's/ $//')"
        check "  a truncated entry line, the fix: flagged cut, so the readers fail closed" "CUT receiver active" \
            "$("$H/new" "$H/entry" | tr '\n' ' ' | sed 's/ $//')"
        check "a non-text comment is rejected without swallowing the next record" "BINARY receiver active" \
            "$("$H/new" "$H/binary" | tr '\n' ' ' | sed 's/ $//')"
    else
        cat "$H/cc.err"
        check "the roster reader harness compiles" 0 1
    fi
    # Pure grammar test: no spool, guest, or earlier version of the parser.
    if cc -std=c11 -Wall -Wextra -Werror -pedantic -I "$SRC/src" \
        -o "$H/case-id" "$SRC/build/test_case_id.c" 2> "$H/cc2.err"; then
        check "canonical case ID grammar" "PASS: case ID filename and resource path grammar" "$("$H/case-id")"
    else
        cat "$H/cc2.err"
        check "the case ID grammar test compiles" 0 1
    fi
    # Exercise the current allocator only with ordinary records and an empty spool.
    {
        printf '#include <dirent.h>\n#include <stdio.h>\n#include "case_id.h"\n'
        printf '%s\n' "$next_number_source"
        printf 'int main(int argc, char **argv) { if (argc != 2) return 1; printf("%%d\\n", next_case_number(argv[1])); return 0; }\n'
    } > "$H/next-id.c"
    if cc -std=c11 -Wall -Wextra -Werror -pedantic -I "$SRC/src" \
        -o "$H/next-id" "$H/next-id.c" 2> "$H/next-id.err"; then
        mkdir "$H/ordinary-spool"
        check "empty spool starts at case zero" 0 "$("$H/next-id" "$H/ordinary-spool")"
        : > "$H/ordinary-spool/case-3.meta"
        check "case numbering resumes after the highest record" 4 "$("$H/next-id" "$H/ordinary-spool")"
        : > "$H/ordinary-spool/case-8.bin"
        check "a higher request without a record still reserves its ID" 9 "$("$H/next-id" "$H/ordinary-spool")"
    else
        cat "$H/next-id.err"
        check "the current case-number harness compiles" 0 1
    fi
    rm -rf "$H"
else
    check "a host C compiler is available for the reader tests" present missing
fi
echo "== host tests: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
