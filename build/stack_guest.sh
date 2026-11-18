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
cd "$(dirname "$0")"
SPOOL=$PWD/stack-spool
TUNER_UID=1009
TUNER_TYPE=radio_tuner_t
GOOD_BEFORE=4
REBROADCAST_AT=7
GOOD_TOTAL=10

# Leftovers from an earlier run, then the stock dumper, which holds the slot.
for p in tower tuner headunit radio_rm reprieved dumper; do
  slay -f "$p" 2>/dev/null
done
rm -rf "$SPOOL" stop radio_exits.log reprieved.out radio_rm.out headunit.log tuner.log tower.log

./reprieved "$SPOOL" > reprieved.out 2>&1 &
SUP=$!
k=0
while ! grep -q READY reprieved.out 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
if ! grep -q READY reprieved.out; then
  echo "reprieved did not start:"; cat reprieved.out; exit 1
fi

# A plain relaunch loop, standing in for any supervisor that restarts a dead
# service. It is not part of Reprieve. Each exit status is recorded
# (139 = SIGSEGV), an independent crash count to set against reprieved's cases.
( while [ ! -e stop ]; do ./radio_rm ledger; echo $? >> radio_exits.log; done ) > radio_rm.out 2>&1 &
LOOP=$!
k=0
while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done

./headunit > headunit.log 2>&1 &
HU=$!

# The tuner is the untrusted sender: a dedicated non-root uid, and on a secpol
# image its own type (develop mode creates the type on first use).
if on -T $TUNER_TYPE true 2>/dev/null; then
  TYPEOPT="-T $TUNER_TYPE"
else
  TYPEOPT=""
  echo "note: no secpol type on this image; the tuner runs under its uid only"
fi
on $TYPEOPT -u $TUNER_UID:$TUNER_UID ./tuner > tuner.log 2>&1 &
TU=$!
k=0
while ! grep -q "/dev/radio open" tuner.log 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
echo "== the untrusted tuner"
pidin -p tuner -F "%a %n %_ %U %V"

./tower -n $GOOD_TOTAL -x poison.id3 -a $GOOD_BEFORE > tower.log 2>&1 &
TW=$!
k=0
while ! grep -q "^tower: good tag $REBROADCAST_AT:" tower.log 2>/dev/null && [ $k -lt 200 ]; do sleep 0.05; k=$((k+1)); done
kill -USR1 $TW
wait $TW
sent=$(sed -n 's/^TOWER good=\([0-9]*\) poison=\([0-9]*\)$/\1 \2/p' tower.log)
total=$(echo $sent | awk '{print $1 + $2}')
k=0
while [ "$(grep -c '^tuner: tag ' tuner.log)" -lt "$total" ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
sleep 0.5

slay -s SIGTERM -f tuner
wait $TU
kill -TERM $HU
wait $HU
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
