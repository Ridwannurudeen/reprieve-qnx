#!/bin/sh
# Reprieve end-to-end recovery trials, run inside the QNX guest. Counts only.
# Usage: sh trials.sh [dir]   (dir: where build.sh copied the binaries; default /tmp)
#
# Each trial loops a fresh victim and one client. The victim's exit status gives
# an INDEPENDENT crash count (139 = SIGSEGV), which is compared against the dumper
# cases the supervisor logged: equal counts mean every crash raised exactly one
# case. Byte-identical is the number of recovered case files that match a tag
# that was sent, compared with cmp. Each iteration sends a different variant of
# the poison (poison-NN.id3), because the door refuses a request it has already
# seen kill the service; refused counts clients that got EBADMSG, and must be 0.
DIR=${1:-/tmp}
cd "$DIR" || exit 1
. ./runtime_types.sh
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-trials
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %4s | got %4s | %s\n' "$1" "$2" "$3" "$r"
}

start_sup() {
  slay -f reprieved 2>/dev/null
  slay -f dumper 2>/dev/null
  rm -rf "$SPOOL"
  $R_SUP ./reprieved $R_CASES "$SPOOL" > reprieved.out 2>&1 &
  SUP=$!
  k=0
  while ! grep -q READY reprieved.out 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  check "supervisor ready" yes "$(grep -q READY reprieved.out && echo yes)"
}

stop_sup() {
  sleep 0.5
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
}

trial() { # $1 label, $2 mode(""/ledger/"ledger ackfirst"), $3 tag stem, $4 delay_us, $5 ""/devctl, $6 count
  start_sup
  crashed=0
  refused=0
  : > senders.pid
  i=0
  while [ $i -lt $6 ]; do
    tagfile=$3-$(printf '%02d' $i).id3
    $R_RADIO ./radio_rm $2 2>/dev/null & v=$!
    k=0; while [ ! -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
    $R_SEND ./radio_rm_write $tagfile $4 $5 > send.out 2>&1 & s=$!
    echo "$s" >> senders.pid
    wait $s 2>/dev/null
    grep -q "Bad message" send.out && refused=$((refused+1))
    k=0; while kill -0 $v 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
    if kill -0 $v 2>/dev/null; then
      kill $v 2>/dev/null; wait $v 2>/dev/null
    else
      wait $v 2>/dev/null; [ $? -eq 139 ] && crashed=$((crashed+1))
    fi
    k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
    i=$((i+1))
  done
  stop_sup
  LOG="$SPOOL/reprieved.log"
  cases=$(grep -c "^case" "$LOG" 2>/dev/null)
  cl=$(grep -c "RECOVERED via client" "$LOG" 2>/dev/null)
  lg=$(grep -c "RECOVERED via ledger" "$LOG" 2>/dev/null)
  lost=$(grep -c "LOST" "$LOG" 2>/dev/null)
  same=0
  for f in "$SPOOL"/case-*.bin; do
    [ -f "$f" ] || continue
    for t in $3-*.id3; do
      if cmp -s "$f" "$t"; then same=$((same+1)); break; fi
    done
  done
  # Classify each case by what the supervisor saw: a client route read the
  # request from a still-alive sender and names it; a ledger route means the
  # sender was gone and names no one. Count the cases where they contradict.
  badclass=0
  for m in "$SPOOL"/case-*.meta; do
    [ -f "$m" ] || continue
    rt=$(sed -n 's/^route: //p' "$m")
    su=$(sed -n 's/^sender-uid: //p' "$m")
    sp=$(sed -n 's/^sender-pid: //p' "$m")
    route_matches_sender "$rt" "$su" || badclass=$((badclass+1))
    # A client-route case read its request from the trial's own sender, so its
    # sender-pid must name that process (a uid check is weak on the plain image,
    # where every sender is root).
    if [ "$rt" = client ]; then
      idx=$(echo "$m" | sed 's/.*case-\([0-9]*\)\.meta/\1/')
      ep=$(sed -n "$((idx + 1))p" senders.pid 2>/dev/null)
      [ "$sp" = "$ep" ] || badclass=$((badclass+1))
    fi
  done
  printf '%s | trials %2s | SIGSEGV %2s | cases %2s | client %2s | ledger %2s | lost %2s | byte-identical %2s | refused %2s\n' \
    "$1" "$6" "$crashed" "${cases:-0}" "${cl:-0}" "${lg:-0}" "${lost:-0}" "$same" "$refused"
  check "  independent SIGSEGV count" "$6" "$crashed"
  check "  one case per crash" "$6" "$cases"
  case "$2" in
  "ledger ackfirst")
    # ackfirst answers the poison before the parse, so no client is
    # REPLY-blocked when the service faults: every request must be read back
    # from the ledger slot, and none through a still-readable client.
    check "  recovered via ledger" "$6" "$lg"
    check "  no client-route recovery" 0 "$cl"
    ;;
  ledger)
    # A hit-and-run sender exits 100us after it sends; on the TCG guest it is
    # usually gone when the supervisor walks the clients, but sometimes it is
    # still REPLY-blocked and readable. Then client is the honest route and the
    # sender is named; either way the request is recovered byte-identically, so
    # assert client + ledger and internal consistency, not one specific route.
    check "  every request recovered (client or ledger)" "$6" "$((cl + lg))"
    check "  route matches the sender that was readable" 0 "$badclass"
    ;;
  *)
    check "  recovered via client" "$6" "$cl"
    check "  no ledger-route recovery" 0 "$lg"
    check "  every client case names the trial sender" 0 "$badclass"
    ;;
  esac
  check "  no lost requests" 0 "$lost"
  check "  recovered bytes match sent tags" "$6" "$same"
  check "  no previously unseen poison refused" 0 "$refused"
  # A case that is not armed (or bound to an unknown executable) means the door
  # never saw the service subscribe: the door is dead. Count only the cases that
  # are armed and bound to a real digest, and require one per crash.
  armed=0
  for m in "$SPOOL"/case-*.meta; do
    [ -f "$m" ] || continue
    a=$(sed -n 's/^armed: //p' "$m")
    b=$(sed -n 's/^binary-sha256: //p' "$m")
    [ "$a" = yes ] && [ -n "$b" ] && [ "$b" != unknown ] && armed=$((armed+1))
  done
  check "  every case armed, bound to a known executable" "$6" "$armed"
}

echo "== sanity: a good tag through /dev/radio, write then devctl, service stays up"
$R_RADIO ./radio_rm & v=$!; sleep 0.3
out=$($R_SEND ./radio_rm_write good.id3 -1 2>&1); echo "$out"
check "good tag write admitted" yes "$(echo "$out" | grep -q 'wrote' && echo yes)"
out=$($R_SEND ./radio_rm_write good.id3 -1 devctl 2>&1); echo "$out"
check "good tag devctl admitted" yes "$(echo "$out" | grep -q 'devctl ok' && echo yes)"
check "service stays up after good tags" yes "$(kill -0 $v 2>/dev/null && echo yes)"
kill $v 2>/dev/null; wait $v 2>/dev/null
echo "== recovery trials"
trial "normal write,   small poison, client route" ""     poison     -1   ""     10
trial "normal devctl,  small poison, client route" ""     poison     -1   devctl 10
trial "hit-and-run 100us, small poison, ledger   " ledger poison     100  ""     20
trial "6KB normal write, plain, client route     " ""     big_poison -1   ""     10
trial "6KB hit-and-run 100us, ledger             " ledger big_poison 100  ""     20
trial "6KB hit-and-run 1000us, ledger            " ledger big_poison 1000 ""     20
trial "ackfirst write, small poison, ledger     " "ledger ackfirst" poison     -1 "" 20
trial "6KB ackfirst write, ledger               " "ledger ackfirst" big_poison -1 "" 20

echo "== regression: $fails failed"
[ "$fails" -eq 0 ]
