#!/bin/sh
# The opt-in per-request deadline, run inside the QNX guest. Counts only.
# Usage: sh deadline_trials.sh <dir>
#
# examples/pool_rm.c's "spin" request (with deadline=<ms>) loops until a
# per-thread CLOCK_MONOTONIC timer raises SIGABRT on the worker. reprieved
# captures the request — the worker's ledger slot names it, and its single
# sender is attributed by the client route — and arms the door, so the spin is
# refused from then on while ordinary requests are still admitted. The
# "bounded" request arms the deadline, does short work, then calls
# reprieve_deadline_end() before the reply, so no SIGABRT fires and no case is
# made even after the budget would have passed.
DIR=$1
cd "$DIR"
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ]; then
  echo 'deadline trials run on the image without a security policy' >&2
  exit 2
fi
SPOOL=$DIR/reprieve-deadline
LOG=$SPOOL/reprieved.log
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %8s | got %8s | %s\n' "$1" "$2" "$3" "$r"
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

wait_count() {
  k=0
  while [ "$(grep -c "$1" pool.err 2>/dev/null)" -lt "$2" ] && [ $k -lt 200 ]; do sleep 0.05; k=$((k+1)); done
}
count() { grep -c "$1" pool.err 2>/dev/null; }

start_svc() { # $1 binary, then its arguments
  SVC=$1; shift
  rm -f pool-stop pool_exits.log pool.err
  ( while [ ! -e pool-stop ]; do ./$SVC "$@" 2>> pool.err; echo $? >> pool_exits.log; done ) &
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

deaths() { cat pool_exits.log 2>/dev/null | grep -c '^134$'; } # SIGABRT = 128 + 6
restarts() { count "pool_rm: ready"; }
cases() { grep -c "^case" "$LOG" 2>/dev/null; }
key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }
holds() { cmp -s "$SPOOL/case-$1.bin" "$2" && echo yes || echo no; }
outcome() {
  case "$1" in
    "ok "*) echo ok ;;
    *"Bad message"*) echo refused ;;
    *) echo lost ;;
  esac
}
send() { outcome "$(./rm_send /dev/pool "$1")"; }

printf 'spin=1\n' > spin.req
printf 'park=a\n' > park.req
printf 'release=all\n' > release.req

echo "== the deadline: a spin overrun is captured, armed, and refused"
start_sup; start_svc pool_rm_ledger deadline=300
check "a good request is admitted first" ok "$(send release.req)"
check "the spin overruns its deadline and dies" lost "$(send spin.req)"
wait_count "pool_rm: ready" 2
check "  the service died by SIGABRT" 1 "$(deaths)"
check "  one case" 1 "$(cases)"
check "  route names the sender" client "$(key 0 route)"
check "  case-0.bin is the spin request" yes "$(holds 0 spin.req)"
check "  armed" yes "$(key 0 armed)"
check "the spin request is refused from then on" refused "$(send spin.req)"
check "  and again, without a second death" "refused 1" "$(send spin.req) $(deaths)"
check "an ordinary request is still admitted" ok "$(send release.req)"
check "  one death total" 1 "$(deaths)"
stop_svc; stop_sup

echo "== a bounded request ends its deadline before it fires"
printf 'bounded=1\n' > bounded.req
start_sup; start_svc pool_rm_ledger deadline=300
check "the bounded request is admitted" ok "$(send bounded.req)"
sleep 0.5
check "  no death after the deadline would have passed" 0 "$(deaths)"
check "  no case after the deadline would have passed" 0 "$(cases)"
check "  the service never restarted" 1 "$(restarts)"
stop_svc; stop_sup

rm -f spin.req park.req release.req bounded.req pool-stop
echo "== deadline: $fails failed"
[ "$fails" -eq 0 ]
