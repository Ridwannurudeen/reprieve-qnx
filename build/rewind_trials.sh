#!/bin/sh
# Reprieve rewind trials (stretch: same-process survival), run inside the QNX
# guest. Counts only. Each check prints "label | expected | got" and PASS or FAIL.
# Usage: sh rewind_trials.sh <dir> [ucontext]
#   ucontext: the service leaves the fault handler by rewriting its saved
#   context instead of siglongjmp.
#
# A head unit (headunit) stands in for a client that holds one connection to
# /dev/radio throughout: its summary line says whether it ever had to reconnect
# and which service pid it saw. A short-lived head unit reads the service's
# status. Only the make_tags.py fixtures are sent.
DIR=$1
UC=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ] && [ "$REPRIEVE_TEST_POLICY" != 1 ]; then
  echo 'rewind trials require the test-secure image: /dev/rprobe is test-only' >&2
  exit 2
fi
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-rewind
LOG=$SPOOL/reprieved.log
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-62s | expected %6s | got %6s | %s\n' "$1" "$2" "$3" "$r"
}

start_sup() { # $1 "fresh" empties the spool first
  slay -f reprieved 2>/dev/null
  slay -f dumper 2>/dev/null
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
  [ "$1" = fresh ] && rm -rf "$SPOOL"
  $R_SUP ./reprieved $R_CASES "$SPOOL" > reprieved.out 2>&1 &
  SUP=$!
  k=0
  while { ! grep -q READY reprieved.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do
    sleep 0.05; k=$((k+1))
  done
}

stop_sup() {
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
}

start_svc() { # radio_rm arguments
  $R_RADIO ./radio_rm "$@" > radio_rm.out 2>&1 & SVC=$!
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

stop_svc() {
  kill $SVC 2>/dev/null; wait $SVC 2>/dev/null
  k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

alive() { kill -0 $1 2>/dev/null && echo yes || echo no; }

start_holder() {
  $R_HEAD ./headunit 50 > holder.log 2>&1 & HU=$!
  sleep 0.3
}

# Stop the holder; HOLD is its summary line.
stop_holder() {
  kill -TERM $HU; wait $HU
  HOLD=$(grep '^HEADUNIT' holder.log | tail -1)
}

# The service's status, read by a short-lived second client; ST is its summary.
status() {
  $R_HEAD ./headunit 50 > status.log 2>&1 & h=$!
  sleep 0.3
  kill -TERM $h; wait $h
  ST=$(grep '^HEADUNIT' status.log | tail -1)
}

field() { echo "$1" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }

# The load base of the radio_rm executable in process $1.
base_of() { pidin -p $1 mem | grep '@' | grep -m1 ' radio_rm ' | sed 's/.*@\([0-9a-f]*\).*/\1/'; }

# Send one tag; prints ok, refused (EBADMSG) or lost (the service died under it).
send() { # $1 tag, $2 delay_us, $3 ""/devctl
  out=$($R_SEND ./radio_rm_write $1 $2 $3 2>&1)
  case "$out" in
    *"Bad message"*) echo refused ;;
    *"wrote"*|*"devctl ok"*) echo ok ;;
    *) echo lost ;;
  esac
}

send_n() { # $1 n, $2 tag, $3 delay_us, $4 ""/devctl
  ok=0; refused=0; lost=0; i=0
  while [ $i -lt $1 ]; do
    case $(send $2 $3 "$4") in ok) ok=$((ok+1)) ;; refused) refused=$((refused+1)) ;; *) lost=$((lost+1)) ;; esac
    i=$((i+1))
  done
}

# Wait for the service to exit; sets STATUS to its exit status (139 = SIGSEGV).
died() {
  k=0; while kill -0 $SVC 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
  if kill -0 $SVC 2>/dev/null; then STATUS=alive; else wait $SVC 2>/dev/null; STATUS=$?; fi
  k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

cases() { grep -c "^case" "$LOG" 2>/dev/null; }
key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }
same() { cmp -s "$SPOOL/case-$1.bin" $2 && echo same || echo differs; }

echo "== rewind trials, exit by ${UC:-siglongjmp}"

echo "== a poison on a rewind-enabled service"
start_sup fresh
start_svc ledger rewind $UC; first=$SVC; base1=$(base_of $SVC)
start_holder
send_n 5 good.id3 -1; check "good tags before: admitted" 5 $ok
check "poison by write: the sender gets EBADMSG" refused $(send poison.id3 -1)
check "  same service process still up" yes $(alive $first)
check "  case 0 outcome" rewound "$(key 0 outcome)"
check "  case 0 route" rewind "$(key 0 route)"
check "  case 0 io" write "$(key 0 io)"
check "  case 0 sender uid (trial sender)" "$R_SEND_UID" "$(key 0 sender-uid)"
check "  case 0 fault object" radio_rm "$(key 0 fault-object)"
check "  case 0 armed" yes "$(key 0 armed)"
check "  case 0 byte-identical to poison.id3" same $(same 0 poison.id3)
send_n 10 poison.id3 -1; check "same poison again: refused at the door" 10 $refused
check "  no fault: cases still" 1 $(cases)
send_n 5 good.id3 -1; check "good tags after: admitted" 5 $ok
check "poison-01 by devctl: EBADMSG" refused $(send poison-01.id3 -1 devctl)
check "  case 1 outcome" rewound "$(key 1 outcome)"
check "  case 1 io" devctl "$(key 1 io)"
check "  case 1 byte-identical" same $(same 1 poison-01.id3)
# A sender that exits 100 us after sending sometimes exits before the message
# is delivered, and then there is nothing to rewind: send until it lands.
tries=0
while [ $(cases) -lt 3 ] && [ $tries -lt 10 ]; do
  $R_SEND ./radio_rm_write poison-02.id3 100 >/dev/null 2>&1; sleep 0.2; tries=$((tries+1))
done
echo "  (hit-and-run sends until delivered: $tries; case 2 sender-uid: $(key 2 sender-uid))"
check "hit-and-run poison-02: delivered and rewound" rewound "$(key 2 outcome)"
check "  same service process still up" yes $(alive $first)
check "  case 2 armed" yes "$(key 2 armed)"
check "  case 2 byte-identical" same $(same 2 poison-02.id3)
check "cases" 3 $(cases)
status
check "status: service pid" $first "$(field "$ST" pid)"
check "status: rewound" 3 "$(field "$ST" rewound)"
check "status: refused at the door" 10 "$(field "$ST" refused)"
check "status: good tags parsed" 10 "$(field "$ST" parsed)"
check "status: last title" '"Night' "$(field "$ST" title)"
stop_holder
check "holder: same service pid throughout" $first "$(field "$HOLD" pid)"
check "holder: restarts seen" 0 "$(field "$HOLD" restarts)"
check "holder: reconnects" 0 "$(field "$HOLD" reconnects)"
died
check "holder gone (idle): the service exits cleanly" 0 $STATUS
check "  and says why" 1 $(grep -c "clean restart (idle) after 3 rewind" radio_rm.out)

echo "== the restart: a new process, a new layout, the door still armed"
start_svc ledger rewind $UC; base2=$(base_of $SVC)
check "restarted service is a new process" yes $([ $SVC != $first ] && echo yes)
check "  executable load base differs (fresh ASLR)" yes $([ -n "$base1" ] && [ "$base1" != "$base2" ] && echo yes)
send_n 5 poison.id3 -1; check "case 0 poison: refused, no fault" 5 $refused
send_n 3 poison-02.id3 -1; check "case 2 poison (hit-and-run): refused" 3 $refused
check "  cases still" 3 $(cases)
send_n 3 good.id3 -1; check "good tags: admitted" 3 $ok
stop_svc

echo "== budget exhaustion"
start_svc ledger rewind=1 $UC; start_holder
check "budget 1: poison-03 rewound (EBADMSG)" refused $(send poison-03.id3 -1)
check "  case 3 outcome" rewound "$(key 3 outcome)"
check "  case 3 budget left" 0 "$(key 3 budget-left)"
check "budget spent: poison-04 is not rewound" lost $(send poison-04.id3 -1)
died; check "  exit status (SIGSEGV)" 139 $STATUS
check "  case 4 outcome" crashed "$(key 4 outcome)"
check "  case 4 armed" yes "$(key 4 armed)"
check "  case 4 byte-identical" same $(same 4 poison-04.id3)
stop_holder
start_svc ledger rewind=1 $UC
send_n 3 poison-04.id3 -1; check "restarted: poison-04 refused, no fault" 3 $refused
check "  cases" 5 $(cases)
stop_svc

echo "== a fault outside the window (the reply went out before the parse)"
start_svc ledger rewind ackfirst $UC; start_holder
check "ackfirst: poison-05 acknowledged before the parse" ok $(send poison-05.id3 -1)
died; check "  the service crashes (SIGSEGV)" 139 $STATUS
check "  case 5 outcome" crashed "$(key 5 outcome)"
check "  case 5 route (sender already answered)" ledger "$(key 5 route)"
check "  case 5 armed" yes "$(key 5 armed)"
check "  case 5 byte-identical" same $(same 5 poison-05.id3)
stop_holder
start_svc ledger rewind ackfirst $UC
send_n 3 poison-05.id3 -1; check "restarted: poison-05 refused, no fault" 3 $refused
check "  cases" 6 $(cases)
stop_svc

echo "== supervisor unreachable: the case cannot be recorded"
start_svc ledger rewind $UC; start_holder
stop_sup
check "poison-06 with no supervisor: still EBADMSG" refused $(send poison-06.id3 -1)
died; check "  the service restarts at once, cleanly" 0 $STATUS
check "  and says why" 1 $(grep -c "clean restart (now) after 1 rewind.*unrecorded 1" radio_rm.out)
stop_holder
check "  no case recorded" 6 $(cases)

echo "== soak: 40 different poisons through one process, a good tag after each"
start_sup fresh
start_svc ledger rewind=40 $UC; first=$SVC; start_holder
pr=0; gd=0
for t in poison-0 poison-1 big_poison-0 big_poison-1; do
  for d in 0 1 2 3 4 5 6 7 8 9; do
    [ "$(send $t$d.id3 -1)" = refused ] && pr=$((pr+1))
    [ "$(send good.id3 -1)" = ok ] && gd=$((gd+1))
  done
done
check "poisons answered EBADMSG" 40 $pr
check "good tags admitted" 40 $gd
check "same service process still up" yes $(alive $first)
check "cases, all rewound" 40 $(grep -c "^outcome: rewound" $SPOOL/case-*.meta | awk -F: '{s+=$2} END {print s}')
ident=0
for f in $SPOOL/case-*.bin; do
  for t in poison-*.id3 big_poison-*.id3; do
    if cmp -s "$f" "$t"; then ident=$((ident+1)); break; fi
  done
done
check "cases byte-identical to the tag sent" 40 $ident
status
check "status: rewound" 40 "$(field "$ST" rewound)"
check "status: good tags parsed" 40 "$(field "$ST" parsed)"
check "status: last title" '"Night' "$(field "$ST" title)"
stop_holder
check "holder: same service pid throughout" $first "$(field "$HOLD" pid)"
check "holder: reconnects" 0 "$(field "$HOLD" reconnects)"
died
check "holder gone: the service exits cleanly" 0 $STATUS
grep "clean restart" radio_rm.out
stop_sup

echo "== the restore itself: a faulting request's writes are undone"
# The victim's trigger only reads through NULL, so its trials would pass even if
# nothing were restored. This probe writes to its data, bss and heap, then
# faults; the status line must show what the previous request left.
start_sup fresh
printf 'd1\n' > d1.req
printf 'c1\n' > c1.req
printf 'e1\n' > e1.req
$R_PROBE ./rewind_probe 8 > probe.out 2>&1 & PROBE=$!
k=0; while [ ! -e /dev/rprobe ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
probe() { # $1 payload line, e.g. d1; prints refused or ok
  # stderr is captured before stdout goes to the device: the write error is
  # what says the service answered EBADMSG.
  out=$(printf '%s\n' "$1" 2>&1 > /dev/rprobe)
  case "$out" in *"Bad message"*) echo refused ;; *) echo ok ;; esac
}
pfield() { echo "$P" | sed -n "s/.* $1=\\([^ ]*\\).*/\\1/p"; }
pshow() { P=$(cat /dev/rprobe 2>&1); }
pshow
check "probe starts with its own value" 0badf00d "$(pfield stable)"
check "a good request is admitted" ok $(probe c1)
pshow
check "  it left stable at 7" 00000007 "$(pfield stable)"
check "a poison write: the sender gets EBADMSG" refused $(probe d1)
pshow
check "  same process still up" $PROBE "$(pfield pid)"
check "  the faulting request's write to data was undone" 00000007 "$(pfield stable)"
check "  its write to heap[0] was undone" 00 "$(pfield heap0)"
check "  its write to heap[1] was undone" 00 "$(pfield heap1)"
check "  rewound" 1 "$(pfield rewound)"
check "  case 0 outcome" rewound "$(key 0 outcome)"
check "  case 0 route" rewind "$(key 0 route)"
check "  case 0 byte-identical to the request" same $(same 0 d1.req)
check "the same request again: refused at the door" refused $(probe d1)
pshow
check "  no second fault: rewound still" 1 "$(pfield rewound)"
check "  and nothing more was restored over it" 00000007 "$(pfield stable)"
check "a different poison: rewound too" refused $(probe e1)
pshow
check "  its write to heap[2] was undone" 00 "$(pfield heap2)"
check "  rewound" 2 "$(pfield rewound)"
check "cases for the probe" 2 $(cases)
kill $PROBE 2>/dev/null; wait $PROBE 2>/dev/null
stop_sup

echo "== rewind ${UC:-siglongjmp}: $fails failed"
[ "$fails" -eq 0 ]
