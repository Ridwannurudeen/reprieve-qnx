#!/bin/sh
# Reprieve end-to-end recovery trials, run inside the QNX guest. Counts only.
#
# Each trial loops a fresh victim and one client. The victim's exit status gives
# an INDEPENDENT crash count (139 = SIGSEGV), which is compared against the dumper
# cases the supervisor logged: equal counts mean every crash raised exactly one
# case. Byte-identical is the number of recovered case files that match the tag
# that was sent, compared with cmp.
cd /tmp
SPOOL=/tmp/reprieve-trials

start_sup() {
  slay -f reprieved 2>/dev/null
  slay -f dumper 2>/dev/null
  rm -rf "$SPOOL"
  ./reprieved "$SPOOL" > reprieved.out 2>&1 &
  SUP=$!
  k=0
  while ! grep -q READY reprieved.out 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

stop_sup() {
  sleep 0.5
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
}

trial() { # $1 label, $2 mode(""/ledger), $3 tag, $4 delay_us, $5 ""/devctl, $6 count
  start_sup
  crashed=0
  i=0
  while [ $i -lt $6 ]; do
    ./radio_rm $2 2>/dev/null & v=$!
    k=0; while [ ! -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
    ./radio_rm_write $3 $4 $5 >/dev/null 2>&1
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
    [ -f "$f" ] && cmp -s "$f" "$3" && same=$((same+1))
  done
  printf '%s | trials %2s | SIGSEGV %2s | cases %2s | client %2s | ledger %2s | lost %2s | byte-identical %2s\n' \
    "$1" "$6" "$crashed" "${cases:-0}" "${cl:-0}" "${lg:-0}" "${lost:-0}" "$same"
}

echo "== sanity: a good tag through /dev/radio, write then devctl, service stays up"
./radio_rm & v=$!; sleep 0.3
./radio_rm_write good.id3 -1
./radio_rm_write good.id3 -1 devctl
kill $v 2>/dev/null; wait $v 2>/dev/null
echo "== recovery trials"
trial "normal write,   small poison, client route" ""     poison.id3     -1   ""     10
trial "normal devctl,  small poison, client route" ""     poison.id3     -1   devctl 10
trial "hit-and-run 100us, small poison, ledger   " ledger poison.id3     100  ""     20
trial "6KB normal write, plain, client route     " ""     big_poison.id3 -1   ""     10
trial "6KB hit-and-run 100us, ledger             " ledger big_poison.id3 100  ""     20
trial "6KB hit-and-run 1000us, ledger            " ledger big_poison.id3 1000 ""     20
