#!/bin/sh
# Run in the enforcing guest; retain each exact probe and audit record for inspection.
[ "$#" = 1 ] || { echo 'usage: sh secpol_denials.sh <guest-dir>'; exit 2; }
DIR=$1
cd "$DIR" || exit 1
. ./runtime_types.sh
[ "$REPRIEVE_TYPED" = 1 ] || { echo 'FAIL: enforcing image marker absent'; exit 1; }
[ -r /dev/secpolgenerate/errors ] || { echo 'FAIL: policy audit unavailable'; exit 1; }
SPOOL=/var/reprieve/denials
fails=0
passes=0
SUP=
HOLD=
ROOT_HOLD=
RADIO_HOLD=

cleanup() {
    [ -z "$SUP" ] || kill "$SUP" 2>/dev/null
    [ -z "$HOLD" ] || kill "$HOLD" 2>/dev/null
    [ -z "$ROOT_HOLD" ] || kill "$ROOT_HOLD" 2>/dev/null
    [ -z "$RADIO_HOLD" ] || kill "$RADIO_HOLD" 2>/dev/null
    slay -f reprieve-cases 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

fail() {
    echo "FAIL: $*"
    fails=$((fails+1))
}

# A positive control must succeed on the exact object used by the denied trial.
allowed() {
    "$@" > secpol-control.out 2>&1
    status=$?
    if [ "$status" != 1 ] || ! grep -q '^ALLOWED ' secpol-control.out; then
        cat secpol-control.out
        fail "positive control: $*"
        return 1
    fi
}

denied() { # type, uid, audit operation, then probe arguments
    type=$1; uid=$2; operation=$3
    shift 3
    case "$type" in
        reprieved_t|reprieve_cases_t|reprieve_repro_t|reprieve_repro_copy_t|reprieve_herd_t) gid=1010 ;;
        *) gid=$uid ;;
    esac
    out=secpol-denial-$type.out
    audit=secpol-denial-$type.audit
    if ! secpolgenerate -C clear errors; then
        fail "$type: cannot clear policy audit"
        return
    fi
    on -T "$type" -u "$uid:$gid" ./secpol_probe "$@" > "$out" 2>&1
    status=$?
    cat "$out"
    pid=$(sed -n 's/^TYPE pid=\([0-9][0-9]*\) type=[0-9][0-9]* uid=[0-9][0-9]*$/\1/p' "$out")
    typeid=$(sed -n 's/^TYPE pid=[0-9][0-9]* type=\([0-9][0-9]*\) uid=[0-9][0-9]*$/\1/p' "$out")
    if [ "$status" != 0 ] || [ -z "$pid" ] || [ -z "$typeid" ] || [ "$typeid" = 0 ] ||
       ! grep -q "^TYPE pid=$pid type=$typeid uid=$uid\$" "$out" ||
       ! grep -Eq '^DENIED .* (EACCES|EPERM) errno=' "$out"; then
        fail "$type: probe did not prove a typed permission denial"
        return
    fi
    # The monitor flushes asynchronously. A missing audit is a failed trial.
    k=0
    while [ "$k" -lt 40 ]; do
        sleep 0.1
        if ! cat /dev/secpolgenerate/errors > "$audit"; then
            fail "$type: cannot read policy audit"
            return
        fi
        if grep -F "pid:$pid type:$type)" "$audit" | grep -F "failed to use ability $operation" > /dev/null; then
            echo "PASS: $type denied $* with matching pid/type/operation audit"
            passes=$((passes+1))
            return
        fi
        k=$((k+1))
    done
    cat "$audit"
    fail "$type: no matching policy audit for pid $pid and $operation"
}

# Stale product instances must not supply the paths or hold the dumper slot.
slay -f reprieved reprieve-cases radio_rm radio_rm_fixed radio_rm_rebuilt radio_rm_write tuner tower headunit reprieve-herd dumper 2>/dev/null
k=0
while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
[ ! -e /dev/reprieve/import ] || { echo 'FAIL: stale case resource manager'; exit 1; }
mkdir -p "$SPOOL" || exit 1
chown 1010:1010 "$SPOOL" || exit 1
chmod 750 "$SPOOL" || exit 1
printf 'secpol denial fixture\n' > "$SPOOL/protected" || exit 1
chown 1010:1010 "$SPOOL/protected" || exit 1
chmod 640 "$SPOOL/protected" || exit 1
$R_SUP ./reprieved $R_CASES "$SPOOL" > secpol-denials-supervisor.out 2>&1 &
SUP=$!
k=0
while { ! grep -q READY secpol-denials-supervisor.out || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
    sleep 0.05; k=$((k+1))
done
if ! grep -q READY secpol-denials-supervisor.out || [ ! -e /dev/reprieve/import ]; then
    cat secpol-denials-supervisor.out
    echo 'FAIL: denial supervisor not ready'
    exit 1
fi
on -T user_root_t -u 1015:1015 ./secpol_probe hold > secpol-denials-hold.out 2>&1 &
HOLD=$!
k=0
while ! grep -q '^HOLD ' secpol-denials-hold.out && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
target=$(sed -n 's/^HOLD pid=\([0-9][0-9]*\) address=.*/\1/p' secpol-denials-hold.out)
address=$(sed -n 's/^HOLD pid=[0-9][0-9]* address=\(.*\)$/\1/p' secpol-denials-hold.out)
[ -n "$target" ] && [ -n "$address" ] || { echo 'FAIL: live memory fixture unavailable'; exit 1; }
grep -q "^TYPE pid=$target type=[0-9][0-9]* uid=1015\$" secpol-denials-hold.out ||
    { echo 'FAIL: memory fixture uid is not 1015'; exit 1; }

allowed ./secpol_probe memory "$target" "$address" && denied reprieved_t 1010 xprocess_mem_read memory "$target" "$address"
# Root memory must remain outside the supervisor's product and test grants.
on -T user_root_t -u 0:0 ./secpol_probe hold > secpol-denials-root.out 2>&1 &
ROOT_HOLD=$!
k=0
while ! grep -q '^HOLD ' secpol-denials-root.out && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
target_root=$(sed -n 's/^HOLD pid=\([0-9][0-9]*\) address=.*/\1/p' secpol-denials-root.out)
address_root=$(sed -n 's/^HOLD pid=[0-9][0-9]* address=\(.*\)$/\1/p' secpol-denials-root.out)
[ -n "$target_root" ] && [ -n "$address_root" ] || { echo 'FAIL: root memory fixture unavailable'; exit 1; }
grep -q "^TYPE pid=$target_root type=[0-9][0-9]* uid=0\$" secpol-denials-root.out ||
    { echo 'FAIL: root memory fixture uid is not 0'; exit 1; }
allowed ./secpol_probe memory "$target_root" "$address_root" &&
    denied reprieved_t 1010 xprocess_mem_read memory "$target_root" "$address_root"
denied reprieve_cases_t 1011 dumper dumper
# Same DAC identity, broader administrative type: the file is genuinely readable.
allowed on -T user_root_t -u 1012:1010 ./secpol_probe open "$SPOOL/protected" r &&
    denied reprieve_herd_t 1012 channel_connect:reprieve_spool_t open "$SPOOL/protected" r
# The copy also parses untrusted bytes; denying it the spool too is defence in
# depth, proven here rather than skipped.
allowed on -T user_root_t -u 1020:1010 ./secpol_probe open "$SPOOL/protected" r &&
    denied reprieve_repro_copy_t 1020 channel_connect:reprieve_spool_t open "$SPOOL/protected" r
allowed ./secpol_probe memory "$target" "$address" && denied radio_rm_t 1013 xprocess_mem_read memory "$target" "$address"
if allowed ./secpol_probe open /dev/reprieve/import w; then
    denied radio_tuner_t 1009 channel_connect:reprieve_cases_t open /dev/reprieve/import w
    denied tower_t 1014 channel_connect:reprieve_cases_t open /dev/reprieve/import w
    denied headunit_t 1015 channel_connect:reprieve_cases_t open /dev/reprieve/import w
fi
# The re-proof copy parses untrusted imported bytes: it must never register a
# ledger slot or subscribe to the door (reach the supervisor), and must never
# read any peer's memory.
if allowed ./secpol_probe sup; then
    denied reprieve_repro_copy_t 1020 channel_connect:reprieved_t sup
fi
allowed ./secpol_probe memory "$target" "$address" &&
    denied reprieve_repro_copy_t 1020 xprocess_mem_read memory "$target" "$address"
# The radio's uid is the one a widened memory grant would most likely reach.
on -T user_root_t -u 1013:1013 ./secpol_probe hold > secpol-denials-radio.out 2>&1 &
RADIO_HOLD=$!
k=0
while ! grep -q '^HOLD ' secpol-denials-radio.out && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
target_radio=$(sed -n 's/^HOLD pid=\([0-9][0-9]*\) address=.*/\1/p' secpol-denials-radio.out)
address_radio=$(sed -n 's/^HOLD pid=[0-9][0-9]* address=\(.*\)$/\1/p' secpol-denials-radio.out)
[ -n "$target_radio" ] && [ -n "$address_radio" ] || { echo 'FAIL: radio memory fixture unavailable'; exit 1; }
grep -q "^TYPE pid=$target_radio type=[0-9][0-9]* uid=1013\$" secpol-denials-radio.out ||
    { echo 'FAIL: radio memory fixture uid is not 1013'; exit 1; }
allowed ./secpol_probe memory "$target_radio" "$address_radio" &&
    denied reprieve_repro_copy_t 1020 xprocess_mem_read memory "$target_radio" "$address_radio"
# The re-proof engine itself holds no dumper grant and no peer-memory read.
denied reprieve_repro_t 1017 dumper dumper
allowed ./secpol_probe memory "$target_radio" "$address_radio" &&
    denied reprieve_repro_t 1017 xprocess_mem_read memory "$target_radio" "$address_radio"
# signal scope, both sides. The engine (reprieve_repro_t) is granted signal 9
# to kill a surviving copy, and QNX scopes that ability by signal number only,
# so it can kill any process — pin that actual scope. The copy type has no
# signal ability, so it cannot signal a different uid: the copy probe sends
# SIGSEGV (the forging signal a stale copy would use) and is denied and audited.
# A same-uid signal is still DAC-permitted, which is why the supervisor refuses
# to start a re-proof while any re-proof uid lives. Engine and copy are probed
# on the same live 1013 holder.
denied reprieve_repro_copy_t 1020 signal signal "$target_radio" 11
sigout=$(on -T reprieve_repro_t -u 1017:1010 ./secpol_probe signal "$target_radio" 9 2>&1)
if echo "$sigout" | grep -q '^ALLOWED signal'; then
    echo "PASS: reprieve_repro_t 1017 signal:9 reaches a 1013 holder (the grant's actual scope, pinned)"
    passes=$((passes+1))
else
    echo "$sigout"
    fail "reprieve_repro_t 1017 signal:9 to a 1013 holder was not allowed"
fi
# Untrusted case files are parsed, never executed: the case manager has always
# lacked fork and spawn, and must keep lacking both. The copy also parses the
# untrusted request, so it too must have neither.
if allowed on -T user_root_t -u 1011:1010 ./secpol_probe spawn; then
    denied reprieve_cases_t 1011 spawn spawn
fi
if allowed on -T user_root_t -u 1011:1010 ./secpol_probe fork; then
    denied reprieve_cases_t 1011 fork fork
fi
if allowed on -T user_root_t -u 1020:1010 ./secpol_probe spawn; then
    denied reprieve_repro_copy_t 1020 spawn spawn
fi
if allowed on -T user_root_t -u 1020:1010 ./secpol_probe fork; then
    denied reprieve_repro_copy_t 1020 fork fork
fi
echo "secpol denials: $passes passed, $fails failed"
[ "$passes" = 20 ] && [ "$fails" = 0 ]
