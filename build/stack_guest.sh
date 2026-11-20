#!/bin/sh
# Reprieve demo stack, run inside the QNX guest from the directory that
# build/build_stack.sh copied it to. Counts only.
#
#   tower --UDP multicast--> tuner (uid TUNER_UID, own secpol type) --write()--> /dev/radio
#   head unit --devctl(RADIO_DCMD_STATUS)--> /dev/radio          reprieved holds the dumper slot
#
# The tower plays GOOD_BEFORE good tags, then the poison tag, then good tags up to
# GOOD_TOTAL. The poison kills radio_rm; reprieved writes the case and arms the
# door; a plain relaunch loop restarts the service; the head unit and the tuner
# reconnect. After REBROADCAST_AT good tags the tower sends the same poison again:
# the restarted service refuses it at the door and stays up.
cd "$(dirname "$0")" || exit 1
. ./runtime_types.sh
SPOOL=${REPRIEVE_SPOOL_ROOT:-$PWD}/stack-spool
TUNER_UID=1009
TUNER_TYPE=radio_tuner_t
GOOD_BEFORE=4
REBROADCAST_AT=7
GOOD_TOTAL=10
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %4s | got %4s | %s\n' "$1" "$2" "$3" "$r"
}

field() { echo "$1" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }

# Leftovers from an earlier run, then the stock dumper, which holds the slot.
for p in tower tuner headunit radio_rm reprieved dumper; do
  slay -f "$p" 2>/dev/null
done
rm -rf "$SPOOL" stop radio_exits.log reprieved.out radio_rm.out headunit.log tuner.log tower.log

$R_SUP ./reprieved $R_CASES "$SPOOL" > reprieved.out 2>&1 &
SUP=$!
k=0
while ! grep -q READY reprieved.out 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
if ! grep -q READY reprieved.out; then
  echo "reprieved did not start:"; cat reprieved.out; exit 1
fi

# A plain relaunch loop, standing in for any supervisor that restarts a dead
# service. It is not part of Reprieve. Each exit status is recorded
# (139 = SIGSEGV), an independent crash count to set against reprieved's cases.
( while [ ! -e stop ]; do $R_RADIO ./radio_rm ledger; echo $? >> radio_exits.log; done ) > radio_rm.out 2>&1 &
LOOP=$!
k=0
while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done

$R_HEAD ./headunit > headunit.log 2>&1 &
HU=$!

# The tuner is the untrusted sender: a dedicated non-root uid, and on a secpol
# image its own type. Typed suites must never fall back to the harness type.
if [ "$REPRIEVE_TYPED" = 1 ]; then
  TYPEOPT="-T $TUNER_TYPE"
  tuner_type_id=$(secpol -t "$TUNER_TYPE") || { echo "cannot resolve tuner security type" >&2; exit 1; }
else
  TYPEOPT=""
  tuner_type_id=0
  echo "note: no secpol type on this image; the tuner runs under its uid only"
fi
on $TYPEOPT -u $TUNER_UID:$TUNER_UID ./tuner > tuner.log 2>&1 &
TU=$!
k=0
while ! grep -q "/dev/radio open" tuner.log 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
echo "== the untrusted tuner"
pidin -p tuner -F "%a %n %_ %U %V"

$R_TOWER ./tower -n $GOOD_TOTAL -x poison.id3 -a $GOOD_BEFORE > tower.log 2>&1 &
TW=$!
k=0
while ! grep -q "^tower: good tag $REBROADCAST_AT:" tower.log 2>/dev/null && [ $k -lt 200 ]; do sleep 0.05; k=$((k+1)); done
kill -USR1 $TW
check "tower accepted poison rebroadcast signal" 0 "$?"
wait $TW
check "tower completed" 0 "$?"
sent=$(sed -n 's/^TOWER good=\([0-9]*\) poison=\([0-9]*\)$/\1 \2/p' tower.log)
total=$(echo $sent | awk '{print $1 + $2}')
k=0
while [ "$(grep -c '^tuner: tag ' tuner.log)" -lt "$total" ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
sleep 0.5

slay -s SIGTERM -f tuner
wait $TU
check "tuner stopped cleanly" 0 "$?"
kill -TERM $HU
wait $HU
check "head unit stopped cleanly" 0 "$?"
touch stop
slay -f radio_rm
wait $LOOP
kill $SUP
wait $SUP 2>/dev/null

LOG="$SPOOL/reprieved.log"
echo "== tower"
cat tower.log
echo "== the crash, as reprieved logged it"
cat "$LOG"
echo "== the case files against the poison the tower sent"
same=0
for f in "$SPOOL"/case-*.bin; do
  [ -f "$f" ] || continue
  if cmp -s "$f" poison.id3; then
    same=$((same+1)); echo "cmp $(basename "$f") poison.id3: byte-identical"
  else
    echo "cmp $(basename "$f") poison.id3: DIFFERENT"
  fi
done
echo "== the tuner"
grep -e "error" -e "reopened" -e "REFUSED" -e "^TUNER" tuner.log
echo "== the head unit: every screen it drew"
cat headunit.log

exits=$(wc -l < radio_exits.log | tr -d ' ')
segv=$(grep -c '^139$' radio_exits.log)
cases=$(grep -c "^case" "$LOG")
rec=$(grep -c "RECOVERED via" "$LOG")
cl=$(grep -c "RECOVERED via client" "$LOG")
lg=$(grep -c "RECOVERED via ledger" "$LOG")
lost=$(grep -c "LOST" "$LOG")
echo "== counts"
printf 'tower: good %s, poison %s\n' $sent
printf 'service: runs %s (the last one stopped by the demo), SIGSEGV %s\n' "$exits" "$segv"
printf 'reprieved: cases %s, recovered %s (client route %s, ledger route %s), lost %s, byte-identical %s\n' \
  "$cases" "$rec" "$cl" "$lg" "$lost" "$same"
grep "^TUNER received" tuner.log
grep "^HEADUNIT" headunit.log

check "tower sent every good tag and both poison broadcasts" "$GOOD_TOTAL 2" "$sent"
check "service runs (one crash, one final stop)" 2 "$exits"
check "service SIGSEGV" 1 "$segv"
check "one case recorded" 1 "$cases"
check "one request recovered" 1 "$rec"
check "no request lost" 0 "$lost"
check "recovered poison byte-identical" 1 "$same"
check "case sender uid is the untrusted tuner" "$TUNER_UID" "$(sed -n 's/^sender-uid: //p' "$SPOOL/case-0.meta")"
check "case sender type is the untrusted tuner" "$tuner_type_id" "$(sed -n 's/^sender-type: //p' "$SPOOL/case-0.meta")"
TUNER=$(grep '^TUNER received' tuner.log)
HEADUNIT=$(grep '^HEADUNIT' headunit.log)
check "tuner received every broadcast" "$((GOOD_TOTAL+2))" "$(field "$TUNER" received)"
check "tuner good tags admitted" "$GOOD_TOTAL" "$(field "$TUNER" ok)"
check "tuner repeat poison refused" 1 "$(field "$TUNER" refused)"
check "tuner first poison lost to crash" 1 "$(field "$TUNER" errors)"
check "tuner reconnected after crash" 1 "$(field "$TUNER" reconnects)"
check "head unit observed one restart" 1 "$(field "$HEADUNIT" restarts)"
check "head unit reconnected once" 1 "$(field "$HEADUNIT" reconnects)"
check "head unit sees live service" 1 "$(field "$HEADUNIT" up)"
check "head unit sees refused poison" 1 "$(field "$HEADUNIT" refused)"
echo "== stack: $fails failed"
[ "$fails" -eq 0 ]
