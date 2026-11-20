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
verdict() { # the generated test's exit status, its output shown
  sh "$@" > casetest.out 2>&1
  v=$?
  sed 's/^/    /' casetest.out >&2
  echo $v
}
# The test's exit status and whether its output holds exactly the line $1.
said() { # $1 the line, rest the test
  line=$1; shift
  v=$(verdict "$@")
  if grep -qxF "$line" casetest.out; then echo "$v yes"; else echo "$v no"; fi
}
gone() { k=0; while [ -e "$1" ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done; }
echo "== run: the generated tests, no supervisor"
slay -f reprieved 2>/dev/null
k=0; while [ -e /dev/name/local/reprieve_sup ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "radio test, vulnerable build (radio_rm): FAIL" 1 "$(verdict casetest-radio.sh ./radio_rm)"
check "radio test, patched libid3tag (radio_rm_fixed): PASS" 0 "$(verdict casetest-radio.sh ./radio_rm_fixed)"
check "radio test, vulnerable rebuilt -O2 (radio_rm_rebuilt): FAIL" 1 "$(verdict casetest-radio.sh ./radio_rm_rebuilt)"
check "pool test, the build that died (pool_rm_door): FAIL" 1 "$(verdict casetest-pool.sh ./pool_rm_door)"
check "pool test, no Reprieve (pool_rm): FAIL" 1 "$(verdict casetest-pool.sh ./pool_rm)"
check "pool test, parser fixed (pool_rm_fixed): PASS" 0 "$(verdict casetest-pool.sh ./pool_rm_fixed)"

echo "== run: what is not a verdict"
check "a request the service holds: no verdict within 5 s" "2 yes" \
  "$(said "NO VERDICT: no answer to case 1's request within 5 s" casetest-hold.sh ./pool_rm_fixed)"
gone /dev/pool
check "  the held service was stopped, its path gone" no "$([ -e /dev/pool ] && echo yes || echo no)"
check "the same, the service ignoring SIGTERM: no verdict" "2 yes" \
  "$(said "NO VERDICT: no answer to case 1's request within 5 s" casetest-hold.sh ./pool_rm_fixed -i)"
gone /dev/pool
check "  stopped by SIGKILL: its path gone, no client left" "no 0" \
  "$([ -e /dev/pool ] && echo yes || echo no) $(pidin -f A 2>/dev/null | grep -c '[r]m_send /dev/pool')"
# a stand-in for a server that daemonizes: its first process exits 0 and the service runs on
check "a service that forks and leaves a child serving: no verdict" "2 yes" \
  "$(said "NO VERDICT: a process this test did not start still serves /dev/pool: the service must not fork. Stop it." \
    casetest-pool.sh sh -c './pool_rm_fixed 2>/dev/null & sleep 0.5; exit 0')"
slay -f pool_rm_fixed 2>/dev/null; gone /dev/pool
check "a service that refuses the open: no verdict, not sent" "2 yes" \
  "$(said "NO VERDICT: the request was not sent: noopen Permission denied" casetest-pool.sh ./pool_rm_fixed -n)"
check "a service that answers, then faults when stopped: FAIL" "1 yes" \
  "$(said "FAIL: the service answered, then died (exit status 139; answer: error Invalid argument)" casetest-pool.sh ./pool_rm_fixed -t)"
printf '#!/bin/sh\necho "error Bad message"\nexit 1\n' > casetest-send-badmsg
printf '#!/bin/sh\necho "error No such process"\nexit 1\n' > casetest-send-gone
chmod +x casetest-send-badmsg casetest-send-gone
check "a build that rejects the request with EBADMSG: PASS" "0 yes" \
  "$(RM_SEND=./casetest-send-badmsg said "PASS: the service answered case 1's request and is still running: error Bad message" casetest-pool.sh ./pool_rm_fixed)"
check "the client lost the server, the service still up: no verdict" "2 yes" \
  "$(RM_SEND=./casetest-send-gone said "NO VERDICT: the client lost the server: error No such process" casetest-pool.sh ./pool_rm_fixed)"
rm -f casetest-send-badmsg casetest-send-gone

echo "== run: rm_send takes only whole numbers in range"
printf 'release=x\n' > casetest-arg.req
for a in "-x abc" "-x 600001" "-x -1" "-x 5ms" "-d 0x1zz" "-d 0x100000000" "-d -1" "-d ''"; do
  eval ./rm_send $a /dev/null casetest-arg.req > /dev/null 2>&1
  check "  rm_send $a: usage error" 2 $?
done
rm -f casetest-arg.req

echo "== run: with the supervisor up, holding both cases armed"
start_sup
check "the supervisor's name is at /dev/name/local/reprieve_sup" yes "$([ -e /dev/name/local/reprieve_sup ] && echo yes)"
SUPLINE="NO VERDICT: a Reprieve supervisor is running; its door could refuse the request. Stop it first."
check "radio test, vulnerable build: no verdict, supervisor running" "2 yes" "$(said "$SUPLINE" casetest-radio.sh ./radio_rm)"
check "pool test, vulnerable build: no verdict, supervisor running" "2 yes" "$(said "$SUPLINE" casetest-pool.sh ./pool_rm_door)"
stop_sup
echo "== run: $fails failed"
[ "$fails" -eq 0 ]
