#!/bin/sh
# The stale-copy check, three parts.
#   1. Attacking variant: is a same-uid SIGSEGV from the copy type permitted? That
#      is the forged-arming premise, stated in include/reprieve.h and in
#      build/secpol_denials.sh, and probed here rather than assumed.
#   2. Refusal: a clean-start copy left alive at uid 1020 must hold the next
#      re-proof — the supervisor refuses to spawn while any process runs under
#      a re-proof uid, so an imported case stays UNPROVEN and unarmed, with a
#      logged reason, and no engine starts.
#   3. Release: once the stale copy is removed, the held case proceeds on a
#      death pulse or the 1 s hold timer to its real verdict, unarmed.
# Usage: sh secpol_stale_copy.sh <dir> <harmless-case-file>
DIR=$1
CASE=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
[ "$REPRIEVE_TYPED" = 1 ] || { echo 'stale-copy check needs the enforcing image'; exit 2; }
SPOOL=/var/reprieve/stale
fails=0
STALE=
SVC=
SUP=

cleanup() {
    [ -z "$SVC" ] || kill "$SVC" 2>/dev/null
    [ -z "$SUP" ] || kill "$SUP" 2>/dev/null
    [ -z "$STALE" ] || kill "$STALE" 2>/dev/null
    slay -f reprieved reprieve-cases reprieve-repro radio_rm secpol_probe dumper 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

check() {
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-58s | expected %6s | got %6s | %s\n' "$1" "$2" "$3" "$r"
}

echo "== stale copy: the attacking variant (same-uid SIGSEGV)"
on -T reprieve_repro_copy_t -u 1020:1010 ./secpol_probe hold > attack-victim.out 2>&1 &
AV=$!
k=0
while ! grep -q '^HOLD ' attack-victim.out 2>/dev/null && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
victim_pid=$(sed -n 's/^HOLD pid=\([0-9][0-9]*\) .*/\1/p' attack-victim.out)
if [ -n "$victim_pid" ]; then
    sigout=$(on -T reprieve_repro_copy_t -u 1020:1010 ./secpol_probe signal "$victim_pid" 11 2>&1)
    if echo "$sigout" | grep -q '^ALLOWED signal'; then landed=yes; else landed=no; fi
    echo "  signal result: $sigout"
else
    echo "  signal result: victim did not come up"
    landed=no
fi
kill "$AV" 2>/dev/null; wait "$AV" 2>/dev/null
check "the same-uid SIGSEGV is permitted (the forged-arming premise)" yes "$landed"

echo "== stale copy: the refusal"
slay -f reprieved reprieve-cases reprieve-repro radio_rm secpol_probe dumper 2>/dev/null
k=0
while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
rm -rf "$SPOOL"
mkdir -p "$SPOOL" || exit 1
chown 1010:1010 "$SPOOL" || exit 1
chmod 750 "$SPOOL" || exit 1

# A stale clean-start copy: a process that holds a reserved copy uid and never
# exits. secpol_probe's hold mode is just such a loop. It occupies 1020, the
# uid an engine's first copy would draw next.
on -T reprieve_repro_copy_t -u 1020:1010 ./secpol_probe hold > stale-copy.out 2>&1 &
STALE=$!
k=0
while ! grep -q '^HOLD ' stale-copy.out 2>/dev/null && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
grep -q '^HOLD ' stale-copy.out || { echo 'FAIL: stale copy did not start'; cat stale-copy.out; exit 1; }
stale_uid=$(sed -n 's/^TYPE pid=[0-9][0-9]* type=[0-9][0-9]* uid=\([0-9][0-9]*\)$/\1/p' stale-copy.out)
check "stale copy holds a reserved copy uid" 1020 "$stale_uid"

$R_SUP ./reprieved $R_CASES "$SPOOL" > stale-supervisor.out 2>&1 &
SUP=$!
k=0
while { ! grep -q READY stale-supervisor.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
    sleep 0.05; k=$((k+1))
done
if ! grep -q READY stale-supervisor.out || [ ! -e /dev/reprieve/import ]; then
    cat stale-supervisor.out
    echo 'FAIL: stale-copy supervisor not ready'
    exit 1
fi

# Register the victim's binary so its hash is known, then import the harmless
# case. It must be stored UNPROVEN, never armed, and no re-proof may start.
$R_RADIO ./radio_rm ledger > stale-radio.out 2>&1 &
SVC=$!
k=0
while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
[ -e /dev/radio ] || { echo 'FAIL: radio service did not start'; exit 1; }

out=$(cat "$CASE" 2>&1 > /dev/reprieve/import)
check "harmless case imported" ok "$( [ -z "$out" ] && echo ok || echo "$out" )"

# Give any (wrongly started) re-proof a moment, then assert none ran.
sleep 1
check "no verdict while the stale copy is held" "" \
    "$(grep '^verdict:' "$SPOOL/case-0.meta" 2>/dev/null)"
check "import stays UNPROVEN while held" 'status: IMPORTED, UNPROVEN' \
    "$(grep '^status:' /dev/reprieve/cases/0 2>/dev/null)"
check "import stays unarmed while held" 'armed: no' \
    "$(grep '^armed:' /dev/reprieve/cases/0 2>/dev/null)"
check "no engine was started while held" 0 \
    "$(grep -c 're-proof in flight' "$SPOOL/reprieved.log")"
check "no reprieve-repro is live while held" 0 \
    "$(pidin -p reprieve-repro -f a | grep -c '[0-9]')"
refusals=$(grep -c 're-proof held: a re-proof uid' "$SPOOL/reprieved.log")
check "the refusal is logged with its reason" yes "$([ "$refusals" -ge 1 ] && echo yes)"

echo "== stale copy: the release"
kill "$STALE" 2>/dev/null
wait "$STALE" 2>/dev/null
STALE=
# A retry (the holder's death pulse or the hold timer) must free the queued
# case; give the re-proof a generous fixed wait rather than a polling loop.
sleep 25
check "the held case's re-proof started after the release" yes \
    "$([ "$(grep -c 're-proof in flight' "$SPOOL/reprieved.log")" -ge 1 ] && echo yes)"
check "after the stale copy dies, the case re-proves" 'verdict: NOT REPRODUCED' \
    "$(grep '^verdict:' "$SPOOL/case-0.meta" 2>/dev/null)"
check "  and stays unarmed" 'armed: no' \
    "$(grep '^armed:' /dev/reprieve/cases/0 2>/dev/null)"

kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; SVC=
kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; SUP=
echo "== secpol stale copy: $fails failed"
[ "$fails" -eq 0 ]
