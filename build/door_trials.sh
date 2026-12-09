#!/bin/sh
# Reprieve door and case-file trials, run inside the QNX guest.
# Counts only. Each check prints "label | expected | got" and PASS or FAIL.
# Usage: sh door_trials.sh <dir> <phase>
#   door     the door end to end, then export case 0 to <dir>/export-0.case
#   reject   import the forged and malformed case files in <dir>/forged/
#   import   on a fresh boot: import <dir>/export-0.case into an empty spool
DIR=$1
PHASE=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ] && [ "$REPRIEVE_TEST_POLICY" != 1 ] && [ "$PHASE" != import ]; then
  echo 'door/rejection trials require the test-secure image: alternate sender UID is test-only' >&2
  exit 2
fi
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-door
LOG=$SPOOL/reprieved.log
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %4s | got %4s | %s\n' "$1" "$2" "$3" "$r"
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

start_svc() { # $1 binary; the service runs in ledger mode, as in the stack
  $R_RADIO ./$1 ledger 2>/dev/null & SVC=$!
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

stop_svc() {
  kill $SVC 2>/dev/null; wait $SVC 2>/dev/null
  k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

# Send one tag; prints ok, refused or lost (the service died under it).
send() { # $1 tag, $2 delay_us, $3 ""/devctl, $4 optional uid:gid
  if [ -n "$4" ]; then out=$(on -u $4 ./radio_rm_write $1 $2 $3 2>&1); else out=$($R_SEND ./radio_rm_write $1 $2 $3 2>&1); fi
  case "$out" in
    *"Bad message"*) echo refused ;;
    *"wrote"*|*"devctl ok"*) echo ok ;;
    *) echo lost ;;
  esac
}

# Send a tag n times; counts the outcomes into ok/refused/lost.
send_n() { # $1 n, $2 tag, $3 delay_us, $4 ""/devctl
  ok=0; refused=0; lost=0; i=0
  while [ $i -lt $1 ]; do
    case $(send $2 $3 "$4") in ok) ok=$((ok+1)) ;; refused) refused=$((refused+1)) ;; *) lost=$((lost+1)) ;; esac
    i=$((i+1))
  done
}

# Hit-and-run senders exit before the reply, so the service's survival is what
# shows the refusal: count the sends after which the same service pid is alive.
hitrun_n() { # $1 n, $2 tag
  alive=0; i=0
  while [ $i -lt $1 ]; do
    $R_SEND ./radio_rm_write $2 100 >/dev/null 2>&1
    sleep 0.1
    kill -0 $SVC 2>/dev/null && alive=$((alive+1))
    i=$((i+1))
  done
}

# Wait for the service to die; sets STATUS to its exit status (139 = SIGSEGV).
# Not called in a subshell: only this shell can wait for the service.
died() {
  k=0; while kill -0 $SVC 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
  if kill -0 $SVC 2>/dev/null; then STATUS=alive; else wait $SVC 2>/dev/null; STATUS=$?; fi
  k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

cases() { grep -c "^case" "$LOG" 2>/dev/null; }
metas() { ls "$SPOOL" | grep -c '^case-[0-9]*\.meta$'; }
key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }

# Import one file; prints the error text after "xwrite: ", or ok.
import() {
  out=$(cat "$1" 2>&1 > /dev/reprieve/import)
  [ -z "$out" ] && echo ok || echo "$out" | sed 's/.*xwrite: //'
}

if [ "$PHASE" = door ]; then
  echo "== door: the door end to end"
  start_sup fresh
  start_svc radio_rm
  send_n 5 good.id3 -1; check "good tag, write, before any case: admitted" 5 $ok
  send_n 5 good.id3 -1 devctl; check "good tag, devctl, before any case: admitted" 5 $ok
  check "normal sender, poison: service dies on the first send" lost $(send poison.id3 -1)
  died; check "  exit status" 139 $STATUS
  check "  case 0 recorded, armed" yes "$(key 0 armed)"
  check "  case 0 route" client "$(key 0 route)"
  check "  case 0 sender uid (trial sender)" "$R_SEND_UID" "$(key 0 sender-uid)"
  start_svc radio_rm; first=$SVC
  send_n 10 poison.id3 -1; check "restarted service, same poison by write: refused" 10 $refused
  send_n 10 poison.id3 -1 devctl; check "same poison by devctl: refused" 10 $refused
  hitrun_n 10 poison.id3; check "same poison, hit-and-run sender: service alive after" 10 $alive
  send_n 5 good.id3 -1; check "good tag after refusals: admitted" 5 $ok
  check "the service that refused is the one restarted after case 0" yes "$(kill -0 $first 2>/dev/null && echo yes)"
  check "cases after the refusals" 1 $(cases)

  check "hit-and-run sender, new poison: service dies" lost $(send poison-05.id3 100)
  died; check "  exit status" 139 $STATUS
  # The hit-and-run sender exits 100us after it sends; on the TCG guest it is
  # sometimes still REPLY-blocked and readable when the supervisor walks the
  # clients. Then client is the honest route and the sender it read is named
  # (the trial sender); otherwise the sender is gone and ledger names no one.
  # The route and the sender must agree either way.
  case1_route=$(key 1 route); case1_sender=$(key 1 sender-uid)
  case1_ok=no
  if route_matches_sender "$case1_route" "$case1_sender"; then
    case1_ok=yes
    # A client-routed hit-and-run names the trial sender, and no one else.
    [ "$case1_route" != client ] || [ "$case1_sender" = "$R_SEND_UID" ] || case1_ok=no
  fi
  echo "  case 1 route $case1_route, sender-uid $case1_sender"
  check "  case 1 route matches the sender it names" yes "$case1_ok"
  check "  case 1 armed" yes "$(key 1 armed)"
  start_svc radio_rm
  hitrun_n 5 poison-05.id3; check "same poison, hit-and-run again: service alive after" 5 $alive
  send_n 5 poison-05.id3 -1; check "same poison, normal sender: refused" 5 $refused

  check "non-root sender (uid 1001), new poison: service dies" lost $(send poison-06.id3 -1 "" 1001:1001)
  died; check "  exit status" 139 $STATUS
  check "  case 2 sender uid" 1001 "$(key 2 sender-uid)"
  # radio_rm_write inherits the harness type; changing its uid does not choose
  # a security type. Resolve the kernel-reported name instead of assuming id 0.
  if [ "$REPRIEVE_TYPED" = 0 ]; then
    sender_type_id=0
  else
    sender_type=$(pidin -p $$ -f _ | tail -1 | tr -d ' ')
    sender_type_id=$(secpol -t "$sender_type") || { echo "cannot resolve sender security type" >&2; exit 1; }
  fi
  check "  launching security type resolved" yes "$([ -n "$sender_type_id" ] && echo yes)"
  check "  case 2 sender type matches launching type" "$sender_type_id" "$(key 2 sender-type)"
  start_svc radio_rm
  send_n 5 poison-06.id3 -1; check "same poison from the first sender: refused (bytes, not sender)" 5 $refused

  check "6KB poison: service dies" lost $(send big_poison.id3 -1)
  died; check "  exit status" 139 $STATUS
  start_svc radio_rm
  send_n 5 big_poison.id3 -1; check "same 6KB poison: refused" 5 $refused
  check "a poison never seen: not refused (service dies)" lost $(send poison-07.id3 -1)
  died; check "  exit status" 139 $STATUS
  check "cases so far" 5 $(cases)

  echo "== door: binding to the executable hash"
  start_svc radio_rm_fixed
  send_n 5 poison.id3 -1; check "fixed build (patched libid3tag): case 0 poison admitted" 5 $ok
  check "  fixed build still alive" yes $(kill -0 $SVC 2>/dev/null && echo yes)
  stop_svc
  start_svc radio_rm_rebuilt
  check "vulnerable rebuild (other hash): case 0 poison not refused" lost $(send poison.id3 -1)
  died; check "  exit status" 139 $STATUS
  check "  new case bound to the rebuild's hash" yes \
    "$([ -n "$(key 5 binary-sha256)" ] && [ "$(key 5 binary-sha256)" != "$(key 0 binary-sha256)" ] && echo yes)"
  start_svc radio_rm_rebuilt
  send_n 5 poison.id3 -1; check "rebuild restarted: the same poison now refused" 5 $refused
  stop_svc
  start_svc radio_rm
  send_n 5 poison.id3 -1; check "original build: still refused under case 0" 5 $refused
  stop_svc

  echo "== door: refusals survive a supervisor restart"
  start_sup
  check "cases re-armed from the spool" 6 "$(grep "spool:" $LOG | tail -1 | sed 's/.*spool: \([0-9]*\) case.*/\1/')"
  start_svc radio_rm
  send_n 5 poison.id3 -1; check "poison refused after the restart" 5 $refused
  stop_svc

  echo "== case files: the case-file resource manager"
  check "ls /dev/reprieve/cases lists every record" $(metas) $(ls /dev/reprieve/cases | wc -l | tr -d ' ')
  cat /dev/reprieve/cases/0 > export-0.case
  check "export: format line" "REPRIEVE-CASE 1" "$(head -1 export-0.case)"
  check "export: status line" "status: LOCAL, UNPROVEN" "$(grep '^status:' export-0.case)"
  check "export: last line" end "$(tail -1 export-0.case)"
  echo "export request-sha256: $(grep '^request-sha256:' export-0.case | sed 's/.*: //')"
  check "export reads back identically" same "$(cat /dev/reprieve/cases/0 | cmp -s - export-0.case && echo same)"
  check "write to a case file: refused" "Read-only file system" \
    "$(sh -c 'echo x > /dev/reprieve/cases/0' 2>&1 | sed 's/.*: //')"
  check "duplicate import of case 0" "File exists" "$(import export-0.case)"
  cat /dev/reprieve/cases/3 > export-3.case
  check "6KB case 3: export request-bytes" 6036 "$(grep "^request-bytes:" export-3.case | sed "s/.*: //")"
  check "6KB case 3: re-import passes every check up to EEXIST" "File exists" "$(import export-3.case)"
  before=$(cases)
  pid=$(pidin -p reprieve-cases -f a | tail -1 | tr -d ' ')
  kill -SEGV $pid; sleep 0.5
  check "reprieve-cases faulted: no case for it" $before $(cases)
  check "  supervisor logged and restarted it" 1 $(grep -c "reprieve-cases pid $pid faulted" $LOG)
  check "  /dev/reprieve/import back" yes $([ -e /dev/reprieve/import ] && echo yes)
  stop_sup
fi

if [ "$PHASE" = reject ]; then
  echo "== case files: forged and malformed case files"
  start_sup
  start_svc radio_rm
  logged=$(grep -c "import rejected" $LOG)
  for f in forged/reject-*.case; do
    name=$(basename $f .case)
    before=$(metas)
    # A file that never delivers a final end line cannot be judged until close:
    # its writes succeed, nothing is stored, and the rejection is only logged.
    case $name in
      reject-EINVAL-*) want="Invalid argument" ;;
      reject-EBADMSG-*) want="Bad message" ;;
      reject-ENOENT-*) want="No such file or directory" ;;
      reject-EFBIG-*) want="File too large" ;;
      reject-ATCLOSE-*) want=ok ;;
    esac
    got=$(import $f)
    [ "$got" = "$want" ] && [ $(metas) -eq $before ] && got=rejected || got="$got/stored $(( $(metas) - before ))"
    check "$name" rejected "$got"
  done
  check "rejections logged" $(ls forged/reject-*.case | wc -l | tr -d ' ') \
    $(( $(grep -c "import rejected" $LOG) - logged ))
  n=$(ls /dev/reprieve/cases | sort -n | tail -1); n=$((n+1))
  check "forged armed case (good tag): stored" ok "$(import forged/accept-unarmed-forged-good-tag.case)"
  check "  not armed while the re-proof runs" no "$(key $n armed)"
  k=0; while [ "$(key $n verdict 2>/dev/null)" = "" ] && [ $k -lt 150 ]; do sleep 0.2; k=$((k+1)); done
  check "  re-proof verdict (a good tag does not crash)" "NOT REPRODUCED" "$(key $n verdict)"
  check "  re-proof crashes" "0/3" "$(key $n crashes)"
  check "  no clean start was undriven" "0" "$(key $n undriven)"
  check "  status" "IMPORTED, NOT REPRODUCED" "$(key $n status)"
  check "  not armed" no "$(key $n armed)"
  check "  case file shows it" "armed: no" "$(grep '^armed:' /dev/reprieve/cases/$n)"
  send_n 5 good.id3 -1; check "  the good tag is still admitted" 5 $ok
  stop_svc
  stop_sup
fi

if [ "$PHASE" = import ]; then
  echo "== case import + re-proof: import, re-proof, and arm on the minimised bytes"
  start_sup fresh
  check "spool empty at start" 0 $(metas)
  check "import before the service ever ran: binary unknown" "No such file or directory" "$(import export-0.case)"
  start_svc radio_rm
  check "import after the service subscribed" ok "$(import export-0.case)"
  check "  stored as case 0, origin" import "$(key 0 origin)"
  check "  request digest as exported" "$(grep '^request-sha256:' export-0.case)" \
    "$(grep '^request-sha256:' /dev/reprieve/cases/0)"
  check "  log says it was stored unproven" 1 $(grep -c "import: stored as case-0, IMPORTED, UNPROVEN, not armed" $LOG)

  echo "-- the re-proof finishes and arms the case"
  # Byte ddmin on a non-shrinking request (the 47-byte poison is already
  # minimal) still runs every chunk deletion as a clean-start predicate, which
  # takes tens of seconds; wait for the report with a generous budget.
  k=0; while [ "$(key 0 verdict 2>/dev/null)" = "" ] && [ $k -lt 450 ]; do sleep 0.2; k=$((k+1)); done
  check "re-proof verdict" "FATAL ALONE" "$(key 0 verdict)"
  check "re-proof crashes" "3/3" "$(key 0 crashes)"
  check "armed after the re-proof" yes "$(key 0 armed)"
  check "status" "IMPORTED, PROVEN" "$(key 0 status)"
  check "minimised bytes recorded" yes "$([ -n "$(key 0 minimised-bytes)" ] && echo yes)"
  check "minimised file written" yes "$([ -f "$SPOOL/case-0.bin.min" ] && echo yes)"

  echo "-- the re-proved import refuses the poison with no local crash"
  send_n 5 poison.id3 -1; check "poison refused" 5 $refused
  check "  service survived (no local case)" yes "$(kill -0 $SVC 2>/dev/null && echo yes)"
  check "  exactly one case in the spool" 1 $(metas)

  echo "-- the minimised bytes are refused too"
  # The spool is the supervisor's (0640); the sender reads its own copy.
  cp "$SPOOL/case-0.bin.min" import-min.id3 && chmod 644 import-min.id3
  send_n 5 import-min.id3 -1; check "minimised bytes refused" 5 $refused
  check "  service survived" yes "$(kill -0 $SVC 2>/dev/null && echo yes)"

  echo "-- a good tag is still admitted"
  send_n 5 good.id3 -1; check "good tag admitted" 5 $ok

  echo "-- refusals survive a supervisor restart (re-armed from the spool)"
  # Entries armed before the restart: the full request, plus the minimised form
  # only when it differs from the request (an unshrunk import arms one entry).
  if [ "$(key 0 request-sha256)" = "$(key 0 minimised-sha256)" ]; then entries=1; else entries=2; fi
  stop_svc
  start_sup
  check "  door entries re-armed (same as before the restart)" $entries "$(grep 'spool:' $LOG | tail -1 | sed 's/.*spool: \([0-9]*\) case.*/\1/')"
  start_svc radio_rm
  send_n 5 poison.id3 -1; check "  poison refused after restart" 5 $refused
  send_n 5 import-min.id3 -1; check "  minimised bytes refused after restart" 5 $refused
  rm -f import-min.id3
  stop_svc
  stop_sup

  echo "-- a file replaced at the service's path: the copies are not its binary, so the case stays unproven"
  rm -rf swap; mkdir swap && cp radio_rm swap/radio_rm && cp radio_rm_rebuilt swap/rebuilt || exit 1
  start_sup fresh
  start_svc swap/radio_rm
  rm -f swap/radio_rm
  cp swap/rebuilt swap/radio_rm
  check "  the file at that path is now a different program" differs "$(cmp -s swap/radio_rm radio_rm || echo differs)"
  check "  import after the service subscribed" ok "$(import export-0.case)"
  k=0; while [ "$(key 0 verdict 2>/dev/null)" = "" ] && [ $k -lt 450 ]; do sleep 0.2; k=$((k+1)); done
  check "  re-proof verdict: unproven, never a verdict on the other program" UNPROVEN "$(key 0 verdict)"
  check "  not armed" no "$(key 0 armed)"
  check "  the supervisor logged the copy refused" yes "$([ "$(grep -c 're-proof copy pid [0-9]*: ' $LOG)" -ge 1 ] && echo yes)"
  stop_svc
  stop_sup
  rm -rf swap
fi

echo "== $PHASE: $fails failed"
[ "$fails" -eq 0 ]
