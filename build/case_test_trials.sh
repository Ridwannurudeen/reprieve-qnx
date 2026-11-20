#!/bin/sh
# Case-to-test trials (tools/case_to_test.py), run inside the QNX guest in two
# phases around the host's generation step. Counts only. Each check prints
# expected, got and PASS or FAIL; each phase exits non-zero when one fails.
# Usage: sh case_test_trials.sh <dir> make|run
#   make  one real case per service: /dev/radio (radio_rm, by write) and
#         /dev/pool (pool_rm_door), exported to casetest-radio.case and
#         casetest-pool.case for the host to turn into tests
#   run   each generated test against the vulnerable and the fixed build, with
#         no supervisor; then once with the supervisor up, which must give no verdict
DIR=$1
PHASE=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ]; then
  echo 'case-to-test trials run on the image without a security policy' >&2
  exit 2
fi
SPOOL=$DIR/reprieve-casetest
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-62s | expected %4s | got %4s | %s\n' "$1" "$2" "$3" "$r"
}

start_sup() { # $1 "fresh" empties the spool first
  slay -f reprieved 2>/dev/null
  slay -f dumper 2>/dev/null
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
  [ "$1" = fresh ] && rm -rf "$SPOOL"
  ./reprieved "$SPOOL" > reprieved.out 2>&1 &
  SUP=$!
  k=0
  while { ! grep -q READY reprieved.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do
    sleep 0.05; k=$((k+1))
  done
  k=0; while [ ! -e /dev/name/local/reprieve_sup ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

stop_sup() {
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
  k=0; while [ -e /dev/name/local/reprieve_sup ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

# Start $1 (attaching $2), send it $3 with $4, and wait for it to die.
kill_once() { # $1 binary, $2 path, $3 file, $4 sender command
  ./$1 2>/dev/null & S=$!
  k=0; while [ ! -e "$2" ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  $4 "$3" > /dev/null 2>&1
  k=0; while kill -0 $S 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  if kill -0 $S 2>/dev/null; then kill $S; wait $S; STATUS=alive; else wait $S; STATUS=$?; fi
  k=0; while [ -e "$2" ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}
radio_send() { ./radio_rm_write "$1" -1; }
pool_send() { ./rm_send /dev/pool "$1"; }
key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }

if [ "$PHASE" = make ]; then
  echo "== make: one case per service"
  rm -f casetest-radio.case casetest-pool.case
  printf 'release=x\nboom\n' > casetest-pool.req
  start_sup fresh
  kill_once radio_rm /dev/radio poison.id3 radio_send
  check "radio_rm dies on the poison" 139 "$STATUS"
  check "  case 0 by the client route, io write" "client write" "$(key 0 route) $(key 0 io)"
  kill_once pool_rm_door /dev/pool casetest-pool.req pool_send
  check "pool_rm_door dies on its poison" 139 "$STATUS"
  check "  case 1 by the client route, io write" "client write" "$(key 1 route) $(key 1 io)"
  cat /dev/reprieve/cases/0 > casetest-radio.case
  cat /dev/reprieve/cases/1 > casetest-pool.case
  check "both exported" "yes yes" "$([ -s casetest-radio.case ] && echo yes) $([ -s casetest-pool.case ] && echo yes)"
  stop_sup
  echo "== make: $fails failed"
  [ "$fails" -eq 0 ]
  exit
fi

[ "$PHASE" = run ] || { echo 'usage: case_test_trials.sh <dir> make|run' >&2; exit 2; }
verdict() { # the generated test's exit status, its output line shown
  sh "$@" > casetest.out 2>&1
  v=$?
  sed 's/^/    /' casetest.out >&2
  echo $v
}
echo "== run: the generated tests, no supervisor"
slay -f reprieved 2>/dev/null
k=0; while [ -e /dev/name/local/reprieve_sup ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "radio test, vulnerable build (radio_rm): FAIL" 1 "$(verdict casetest-radio.sh ./radio_rm)"
check "radio test, patched libid3tag (radio_rm_fixed): PASS" 0 "$(verdict casetest-radio.sh ./radio_rm_fixed)"
check "radio test, vulnerable rebuilt -O2 (radio_rm_rebuilt): FAIL" 1 "$(verdict casetest-radio.sh ./radio_rm_rebuilt)"
check "pool test, the build that died (pool_rm_door): FAIL" 1 "$(verdict casetest-pool.sh ./pool_rm_door)"
check "pool test, no Reprieve (pool_rm): FAIL" 1 "$(verdict casetest-pool.sh ./pool_rm)"
check "pool test, parser fixed (pool_rm_fixed): PASS" 0 "$(verdict casetest-pool.sh ./pool_rm_fixed)"
echo "== run: with the supervisor up, holding both cases armed"
start_sup
check "the supervisor's name is at /dev/name/local/reprieve_sup" yes "$([ -e /dev/name/local/reprieve_sup ] && echo yes)"
check "radio test, vulnerable build: no verdict" 2 "$(verdict casetest-radio.sh ./radio_rm)"
check "pool test, vulnerable build: no verdict" 2 "$(verdict casetest-pool.sh ./pool_rm_door)"
stop_sup
echo "== run: $fails failed"
[ "$fails" -eq 0 ]
