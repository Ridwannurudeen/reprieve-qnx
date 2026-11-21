#!/bin/sh
# Which requests in flight become cases, on a thread-pool resource manager
# (examples/pool_rm.c, four builds), run inside the QNX guest. Counts only. Each
# check prints expected, got and PASS or FAIL; the suite exits non-zero when one
# fails.
# Usage: sh pool_trials.sh <dir>
#
# The fixture's requests can park on a worker until released, so a trial holds
# exactly the requests it wants in flight: each parked client REPLY-blocked on
# its own worker and, once every worker is busy, one more client SEND-blocked in
# the channel's queue. The poison holds until the trial creates pool-go, then
# faults its worker. The service runs under a plain relaunch loop, a stand-in for
# any restarter; its exit statuses are an independent count of deaths.
DIR=$1
cd "$DIR" || exit 1
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ]; then
  echo 'pool trials run on the image without a security policy: the fixture has no type of its own' >&2
  exit 2
fi
SPOOL=$DIR/reprieve-pool
LOG=$SPOOL/reprieved.log
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-62s | expected %7s | got %7s | %s\n' "$1" "$2" "$3" "$r"
}

start_sup() {
  slay -f reprieved 2>/dev/null
  slay -f dumper 2>/dev/null
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
  rm -rf "$SPOOL"
  ./reprieved "$SPOOL" > reprieved.out 2>&1 &
  SUP=$!
  k=0
  while ! grep -q READY reprieved.out 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  check "supervisor ready" yes "$(grep -q READY reprieved.out && echo yes)"
}

stop_sup() {
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
}

# Wait until pool.err holds at least $2 lines matching $1 (10 s at most).
wait_count() {
  k=0
  while [ "$(grep -c "$1" pool.err 2>/dev/null)" -lt "$2" ] && [ $k -lt 200 ]; do sleep 0.05; k=$((k+1)); done
}
count() { grep -c "$1" pool.err 2>/dev/null; }

start_svc() { # $1 binary
  SVC=$1
  rm -f pool-stop pool_exits.log pool.err
  ( while [ ! -e pool-stop ]; do ./$SVC 2>> pool.err; echo $? >> pool_exits.log; done ) &
  LOOP=$!
  wait_count "pool_rm: ready" 1
  k=0; while [ ! -e /dev/pool ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

stop_svc() {
  touch pool-stop
  slay -f "$SVC" 2>/dev/null
  wait "$LOOP" 2>/dev/null
  k=0; while [ -e /dev/pool ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

deaths() { grep -c '^139$' pool_exits.log 2>/dev/null; }
restarts() { count "pool_rm: ready"; }
cases() { grep -c "^case" "$LOG" 2>/dev/null; }
logged() { grep -c "$1" "$LOG" 2>/dev/null; }
bins() { ls "$SPOOL" | grep -c '^case-[0-9]*\.bin$'; }
key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }
holds() { cmp -s "$SPOOL/case-$1.bin" "$2" && echo yes || echo no; }

# One request in the foreground: ok, refused (EBADMSG) or lost.
outcome() {
  case "$1" in
    "ok "*) echo ok ;;
    *"Bad message"*) echo refused ;;
    *) echo lost ;;
  esac
}
send() { outcome "$(./rm_send /dev/pool "$1")"; }
result() { outcome "$(cat "$1")"; } # a background request's answer, from its output file

# Each client thread's state, counted over the given pids.
state_count() { # $1 state, the pids follow
  st=$1; shift; c=0
  for p in "$@"; do c=$((c + $(pidin -p "$p" -f J 2>/dev/null | grep -c "$st"))); done
  echo $c
}

# Send one parking request: refused at the door at once, or parked and then
# released by the trial. Prints refused, ok (it parked, so it was admitted) or lost.
park_outcome() { # $1 name
  base=$(count "pool_rm: parked")
  ./rm_send /dev/pool pool-$1.req > $1.out & x=$!
  k=0
  while kill -0 $x 2>/dev/null && [ "$(count "pool_rm: parked")" -le "$base" ] && [ $k -lt 200 ]; do
    sleep 0.05; k=$((k+1))
  done
  kill -0 $x 2>/dev/null && send pool-release.req > /dev/null
  wait $x
  result $1.out
}

printf 'park=a\n' > pool-a.req
printf 'park=b\n' > pool-b.req
printf 'park=c\n' > pool-c.req
printf 'park=q\n' > pool-q.req
printf 'release=all\n' > pool-release.req
printf 'go=pool-go\nboom\n' > pool-poison.req
printf 'ack=1\ngo=pool-go\nboom\n' > pool-ackpoison.req

# Wait for the clients after the trigger. When the service did not die as
# predicted, release whatever is parked so a wrong prediction fails its checks
# instead of hanging the suite.
reap() { # pids
  k=0
  while [ $k -lt 200 ]; do
    alive=0; for p in "$@"; do kill -0 $p 2>/dev/null && alive=1; done
    [ $alive = 0 ] && break
    sleep 0.05; k=$((k+1))
  done
  [ $alive = 1 ] && send pool-release.req > /dev/null
  wait "$@"
}

# Park a, b and c on three workers, hold the poison on the fourth, and queue q
# behind them; then let the poison fault. Sets A B C P Q.
four_in_flight() {
  rm -f pool-go
  base=$(count "pool_rm: parked")
  ./rm_send /dev/pool pool-a.req > a.out & A=$!
  ./rm_send /dev/pool pool-b.req > b.out & B=$!
  ./rm_send /dev/pool pool-c.req > c.out & C=$!
  wait_count "pool_rm: parked" $((base + 3))
  held=$(count "pool_rm: holding")
  ./rm_send /dev/pool pool-poison.req > p.out & P=$!
  wait_count "pool_rm: holding" $((held + 1))
  ./rm_send /dev/pool pool-q.req > q.out & Q=$!
  k=0; while [ "$(state_count SEND $Q)" != 1 ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  check "  in flight: parked clients and the poison, REPLY-blocked" 4 "$(state_count REPLY $A $B $C $P)"
  check "  queued behind four busy workers: SEND-blocked" 1 "$(state_count SEND $Q)"
  before=$(restarts)
  touch pool-go
  reap $A $B $C $P $Q
  wait_count "pool_rm: ready" $((before + 1))
  lost=0
  for f in a b c p q; do [ "$(result $f.out)" = lost ] && lost=$((lost+1)); done
  check "  clients whose request died with the service" 5 $lost
}

# Park the given names, release them, and count the ones admitted.
park_and_release() {
  base=$(count "pool_rm: parked"); pids=""; n=0
  for name in "$@"; do
    ./rm_send /dev/pool pool-$name.req > $name.out & pids="$pids $!"; n=$((n+1))
  done
  wait_count "pool_rm: parked" $((base + n))
  rel=$(send pool-release.req)
  wait $pids
  admitted=0
  for name in "$@"; do [ "$(result $name.out)" = ok ] && admitted=$((admitted+1)); done
  echo "$rel $admitted"
}

echo "== 1. capture only: pool_rm without libreprieve, one request in flight"
start_sup; start_svc pool_rm; touch pool-go
check "a good request is admitted" ok "$(send pool-release.req)"
check "the poison: its sender loses the request" lost "$(send pool-poison.req)"
wait_count "pool_rm: ready" 2
check "  the service died by SIGSEGV" 1 "$(deaths)"
check "  one case" 1 "$(cases)"
check "  route" client "$(key 0 route)"
check "  case-0.bin is the poison, byte for byte" yes "$(holds 0 pool-poison.req)"
check "  not armed" no "$(key 0 armed)"
check "  because the service never subscribed to the door" 1 "$(key 0 arming | grep -c 'never subscribed')"
check "the same poison again: the service dies again" lost "$(send pool-poison.req)"
wait_count "pool_rm: ready" 3
check "  deaths" 2 "$(deaths)"
check "  cases" 2 "$(cases)"
stop_svc; stop_sup

echo "== 2. relink and one call: pool_rm_door, one request in flight"
start_sup; start_svc pool_rm_door; touch pool-go
check "a good request is admitted" ok "$(send pool-release.req)"
check "the poison: its sender loses the request" lost "$(send pool-poison.req)"
wait_count "pool_rm: ready" 2
check "  the service died by SIGSEGV" 1 "$(deaths)"
check "  one case" 1 "$(cases)"
check "  route" client "$(key 0 route)"
check "  case-0.bin is the poison, byte for byte" yes "$(holds 0 pool-poison.req)"
check "  armed" yes "$(key 0 armed)"
check "the same poison again: refused at the door" refused "$(send pool-poison.req)"
check "  and again" refused "$(send pool-poison.req)"
check "  no restart since the case" 2 "$(restarts)"
check "  still one death, one case" "1 1" "$(deaths) $(cases)"
check "two good requests parked and released: release, then admitted" "ok 2" "$(park_and_release a b)"
stop_svc; stop_sup

echo "== 3. one call, no ledger: four requests in flight and one queued"
start_sup; start_svc pool_rm_door
four_in_flight
check "  deaths" 1 "$(deaths)"
check "  the client route refuses: four clients REPLY-blocked" 1 "$(logged 'client route ambiguous: 4 clients REPLY-blocked')"
check "  the request is lost" 1 "$(logged 'LOST: request not recovered')"
check "  one case, route" "1 none" "$(cases) $(key 0 route)"
check "  no request file" 0 "$(bins)"
check "  not armed" no "$(key 0 armed)"
check "the same poison again, now alone: the service dies again" lost "$(send pool-poison.req)"
wait_count "pool_rm: ready" 3
check "  deaths" 2 "$(deaths)"
check "  case 1 by the client route, armed" "client yes" "$(key 1 route) $(key 1 armed)"
check "  case-1.bin is the poison" yes "$(holds 1 pool-poison.req)"
check "then refused" refused "$(send pool-poison.req)"
stop_svc; stop_sup

echo "== 4. one call and the ledger: four requests in flight and one queued"
start_sup; start_svc pool_rm_ledger
four_in_flight
check "  deaths" 1 "$(deaths)"
check "  the client route refuses: four clients REPLY-blocked" 1 "$(logged 'client route ambiguous: 4 clients REPLY-blocked')"
check "  the faulting worker's slot: recovered via the ledger" 1 "$(logged 'RECOVERED via ledger')"
check "  one case, one request file" "1 1" "$(cases) $(bins)"
check "  case-0.bin is the poison, byte for byte" yes "$(holds 0 pool-poison.req)"
check "  armed" yes "$(key 0 armed)"
check "  sender unknown: the client route was not used" unknown "$(key 0 sender-pid)"
check "the same poison again: refused at the door" refused "$(send pool-poison.req)"
check "the three parked requests again, same bytes: release, admitted" "ok 3" "$(park_and_release a b c)"
check "the queued request again: release, admitted" "ok 1" "$(park_and_release q)"
check "  no restart since the case, still one case" "2 1" "$(restarts) $(cases)"
stop_svc; stop_sup

echo "== 5. the ledger, a hit-and-run poison and one parked request"
start_sup; start_svc pool_rm_ledger
rm -f pool-go
./rm_send -x 300 /dev/pool pool-poison.req > p.out & P=$!
wait_count "pool_rm: holding" 1
k=0; while [ "$(state_count NANOSLEEP $P)" != 0 ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "  the sender has exited; its request thread is still REPLY-blocked" "0 1" "$(state_count NANOSLEEP $P) $(state_count REPLY $P)"
./rm_send /dev/pool pool-a.req > a.out & A=$!
wait_count "pool_rm: parked" 1
touch pool-go
reap $A $P
wait_count "pool_rm: ready" 2
check "  deaths" 1 "$(deaths)"
check "  the client route refuses: two clients REPLY-blocked" 1 "$(logged 'client route ambiguous: 2 clients REPLY-blocked')"
check "  recovered via the ledger" 1 "$(logged 'RECOVERED via ledger')"
check "  case-0.bin is the poison, byte for byte" yes "$(holds 0 pool-poison.req)"
check "the poison is refused from then on" refused "$(send pool-poison.req)"
check "the parked request again: release, admitted" "ok 1" "$(park_and_release a)"
stop_svc; stop_sup

echo "== 6. the ledger, a poison acknowledged before its parse, and one parked request"
start_sup; start_svc pool_rm_ledger
rm -f pool-go
check "the poison is answered before the parse: its sender leaves" ok "$(send pool-ackpoison.req)"
wait_count "pool_rm: holding" 1
./rm_send /dev/pool pool-a.req > a.out & A=$!
wait_count "pool_rm: parked" 1
check "  one client REPLY-blocked: the parked one" 1 "$(state_count REPLY $A)"
touch pool-go
reap $A
wait_count "pool_rm: ready" 2
check "  deaths" 1 "$(deaths)"
check "  exactly one client REPLY-blocked: the client route is taken" 1 "$(logged 'RECOVERED via client')"
check "  LIMIT: case-0.bin is the parked request, not the poison" "yes no" "$(holds 0 pool-a.req) $(holds 0 pool-ackpoison.req)"
check "  and it is armed" yes "$(key 0 armed)"
check "LIMIT: the parked request is refused from then on" refused "$(park_outcome a)"
check "the poison is not refused: answered, then the service dies" ok "$(send pool-ackpoison.req)"
wait_count "pool_rm: ready" 3
check "  deaths" 2 "$(deaths)"
check "  no client in flight: case 1 by the ledger, armed" "ledger yes" "$(key 1 route) $(key 1 armed)"
check "  case-1.bin is the poison" yes "$(holds 1 pool-ackpoison.req)"
check "then the poison is refused" refused "$(send pool-ackpoison.req)"
stop_svc; stop_sup

echo "== 7. the ledger, a poison acknowledged before its parse, and two parked requests"
start_sup; start_svc pool_rm_ledger
rm -f pool-go
check "the poison is answered before the parse: its sender leaves" ok "$(send pool-ackpoison.req)"
wait_count "pool_rm: holding" 1
./rm_send /dev/pool pool-a.req > a.out & A=$!
./rm_send /dev/pool pool-b.req > b.out & B=$!
wait_count "pool_rm: parked" 2
check "  two clients REPLY-blocked: the parked ones" 2 "$(state_count REPLY $A $B)"
touch pool-go
reap $A $B
wait_count "pool_rm: ready" 2
check "  deaths" 1 "$(deaths)"
check "  the client route refuses: two clients REPLY-blocked" 1 "$(logged 'client route ambiguous: 2 clients REPLY-blocked')"
check "  recovered via the ledger" 1 "$(logged 'RECOVERED via ledger')"
check "  case-0.bin is the poison, byte for byte" yes "$(holds 0 pool-ackpoison.req)"
check "the poison is refused from then on" refused "$(send pool-ackpoison.req)"
check "the parked requests again: release, admitted" "ok 2" "$(park_and_release a b)"
stop_svc; stop_sup

echo "== 8. the ledger, a worker that faults after its request is answered"
start_sup; start_svc pool_rm_ledger
# three requests park on three workers and the release runs on the fourth, so
# every worker has received a request into its own slot and answered it
base=$(count "pool_rm: parked")
./rm_send /dev/pool pool-a.req > a.out & A=$!
./rm_send /dev/pool pool-b.req > b.out & B=$!
./rm_send /dev/pool pool-c.req > c.out & C=$!
wait_count "pool_rm: parked" $((base + 3))
check "  three parked, then released by a fourth request" ok "$(send pool-release.req)"
reap $A $B $C
admitted=0; for f in a b c; do [ "$(result $f.out)" = ok ] && admitted=$((admitted+1)); done
check "  all three answered: every worker has handled a request" 3 $admitted
check "the deferred tidy-up: answered, then its worker faults" ok \
  "$(outcome "$(./rm_send -d 0x550 /dev/pool pool-release.req)")"
wait_count "pool_rm: ready" 2
check "  deaths" 1 "$(deaths)"
check "  no client in flight: the ledger is read" 1 "$(logged 'ledger: slot [0-9]*, read 0 bytes')"
check "  the answered request is not offered: lost" 1 "$(logged 'LOST: request not recovered')"
check "  one case, route, armed" "1 none no" "$(cases) $(key 0 route) $(key 0 armed)"
check "  no request file" 0 "$(bins)"
check "the parked request again: release, admitted" "ok 1" "$(park_and_release a)"
check "the release again: admitted" ok "$(send pool-release.req)"
stop_svc; stop_sup

echo "== 9. one door check, no ledger: a hit-and-run poison and one parked request"
start_sup; start_svc pool_rm_door
rm -f pool-go
./rm_send -x 300 /dev/pool pool-poison.req > p.out & P=$!
wait_count "pool_rm: holding" 1
k=0; while [ "$(state_count NANOSLEEP $P)" != 0 ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
./rm_send /dev/pool pool-a.req > a.out & A=$!
wait_count "pool_rm: parked" 1
touch pool-go
reap $A $P
wait_count "pool_rm: ready" 2
check "  deaths" 1 "$(deaths)"
check "  the client route refuses: two clients REPLY-blocked" 1 "$(logged 'client route ambiguous: 2 clients REPLY-blocked')"
check "  no ledger: the request is lost" 1 "$(logged 'LOST: request not recovered')"
check "  one case, route; no request file" "1 none 0" "$(cases) $(key 0 route) $(bins)"
check "the parked request again: release, admitted" "ok 1" "$(park_and_release a)"
stop_svc; stop_sup

echo "== 10. one door check, no ledger: a poison acknowledged before its parse, one parked"
start_sup; start_svc pool_rm_door
rm -f pool-go
check "the poison is answered before the parse: its sender leaves" ok "$(send pool-ackpoison.req)"
wait_count "pool_rm: holding" 1
./rm_send /dev/pool pool-a.req > a.out & A=$!
wait_count "pool_rm: parked" 1
touch pool-go
reap $A
wait_count "pool_rm: ready" 2
check "  deaths" 1 "$(deaths)"
check "  exactly one client REPLY-blocked: the client route is taken" 1 "$(logged 'RECOVERED via client')"
check "  LIMIT: case-0.bin is the parked request, armed" "yes yes" "$(holds 0 pool-a.req) $(key 0 armed)"
check "LIMIT: the parked request is refused from then on" refused "$(park_outcome a)"
check "the poison: answered, then the service dies again" ok "$(send pool-ackpoison.req)"
wait_count "pool_rm: ready" 3
check "  deaths" 2 "$(deaths)"
check "  no client in flight and no ledger: case 1 has no request" "none 1" "$(key 1 route) $(bins)"
stop_svc; stop_sup

echo "== 11. one door check, no ledger: a poison acknowledged before its parse, two parked"
start_sup; start_svc pool_rm_door
rm -f pool-go
check "the poison is answered before the parse: its sender leaves" ok "$(send pool-ackpoison.req)"
wait_count "pool_rm: holding" 1
./rm_send /dev/pool pool-a.req > a.out & A=$!
./rm_send /dev/pool pool-b.req > b.out & B=$!
wait_count "pool_rm: parked" 2
touch pool-go
reap $A $B
wait_count "pool_rm: ready" 2
check "  deaths" 1 "$(deaths)"
check "  the client route refuses: two clients REPLY-blocked" 1 "$(logged 'client route ambiguous: 2 clients REPLY-blocked')"
check "  no ledger: one case, route; no request file" "1 none 0" "$(cases) $(key 0 route) $(bins)"
check "the parked requests again: release, admitted" "ok 2" "$(park_and_release a b)"
stop_svc; stop_sup

rm -f pool-go pool-stop
echo "== pool: $fails failed"
[ "$fails" -eq 0 ]
