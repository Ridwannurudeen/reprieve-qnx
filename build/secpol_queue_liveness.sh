#!/bin/sh
# Queue liveness: two imports back to back. The second queues behind the first
# in-flight re-proof; after the first arms and its engine exits, the second
# must proceed to its own verdict without any other process death to retry on.
# The script waits with one fixed sleep, never a polling loop.
# Usage: sh secpol_queue_liveness.sh <dir> <case1> <case2>
DIR=$1
CASE1=$2
CASE2=$3
cd "$DIR" || exit 1
. ./runtime_types.sh
[ "$REPRIEVE_TYPED" = 1 ] || { echo 'queue-liveness check needs the enforcing image'; exit 2; }
SPOOL=/var/reprieve/queue
fails=0
SVC=
SUP=

cleanup() {
    [ -z "$SVC" ] || kill "$SVC" 2>/dev/null
    [ -z "$SUP" ] || kill "$SUP" 2>/dev/null
    slay -f reprieved reprieve-cases reprieve-repro radio_rm secpol_probe dumper 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

check() {
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-58s | expected %6s | got %6s | %s\n' "$1" "$2" "$3" "$r"
}

slay -f reprieved reprieve-cases reprieve-repro radio_rm secpol_probe dumper 2>/dev/null
k=0
while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
rm -rf "$SPOOL"
mkdir -p "$SPOOL" || exit 1
chown 1010:1010 "$SPOOL" || exit 1
chmod 750 "$SPOOL" || exit 1

$R_SUP ./reprieved $R_CASES "$SPOOL" > queue-supervisor.out 2>&1 &
SUP=$!
k=0
while { ! grep -q READY queue-supervisor.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
    sleep 0.05; k=$((k+1))
done
if ! grep -q READY queue-supervisor.out || [ ! -e /dev/reprieve/import ]; then
    cat queue-supervisor.out
    echo 'FAIL: queue-liveness supervisor not ready'
    exit 1
fi

$R_RADIO ./radio_rm ledger > queue-radio.out 2>&1 &
SVC=$!
k=0
while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
[ -e /dev/radio ] || { echo 'FAIL: radio service did not start'; exit 1; }

# Two imports back to back: the second queues behind the first's re-proof.
out1=$(cat "$CASE1" 2>&1 > /dev/reprieve/import)
check "first import accepted" ok "$( [ -z "$out1" ] && echo ok || echo "$out1" )"
out2=$(cat "$CASE2" 2>&1 > /dev/reprieve/import)
check "second import accepted (queued)" ok "$( [ -z "$out2" ] && echo ok || echo "$out2" )"

# One fixed wait, no polling: both re-proofs must finish on their own.
sleep 180
check "first case re-proved" 'verdict: FATAL ALONE' \
    "$(grep '^verdict:' "$SPOOL/case-0.meta" 2>/dev/null)"
check "first case armed" 'armed: yes' \
    "$(grep '^armed:' "$SPOOL/case-0.meta" 2>/dev/null)"
check "the second import was queued behind the first" yes \
    "$([ "$(grep -c 're-proof queued behind case-0' "$SPOOL/reprieved.log")" -ge 1 ] && echo yes)"
check "second (queued) case re-proved" 'verdict: FATAL ALONE' \
    "$(grep '^verdict:' "$SPOOL/case-1.meta" 2>/dev/null)"
check "second (queued) case armed" 'armed: yes' \
    "$(grep '^armed:' "$SPOOL/case-1.meta" 2>/dev/null)"

echo "== reprieved.log, case-1 lines"
grep 'case-1' "$SPOOL/reprieved.log" 2>/dev/null | sed 's/^/  /'

kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; SVC=
kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; SUP=
echo "== secpol queue liveness: $fails failed"
[ "$fails" -eq 0 ]
