#!/bin/sh
# Reprieve supervisor and door hardening trials, run inside the QNX guest.
# Counts only. Each check prints "label | expected | got" and PASS or FAIL;
# the suite exits non-zero when any check fails.
# Usage: sh hardening_trials.sh <dir>
#
# One section per limit:
#   the executable digest   the door binds to the bytes the process runs, not to
#                           the file at its path: the file is replaced under a
#                           running service, and the same path's new bytes are
#                           a different program to the door
#   before the supervisor   a service that starts first begins to refuse when
#                           the supervisor comes up, without restarting
#   a refresh in a window   a door check inside a rewind window that finds a
#                           refresh due must not stop the door asking later
#   a refresh costs nothing ten seconds of steady traffic: one subscription, one
#                           registration, one table mapping, still refusing
#   a restarted supervisor  a running service follows the new table: a case armed
#                           only after the restart refuses its request
#   service slots           more than 64 kill-and-restart cycles leave the table
#                           small, and a crash after them still recovers
#   the service key         build/slot_probe: same pid with another start time is
#                           another service; a dead service's slot is freed
#   the request bound       a 65,535-byte request recovers and is refused
#                           byte-identical; 65,537 bytes is refused whole
DIR=$1
cd "$DIR" || exit 1
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ] && [ "$REPRIEVE_TEST_POLICY" != 1 ]; then
  echo 'hardening trials require the test-secure image: probes are test-only' >&2
  exit 2
fi
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-hardening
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
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

start_svc() { # $1 binary, then its arguments
  bin=$1; shift
  $R_RADIO ./$bin "$@" > radio_rm.out 2>&1 & SVC=$!
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done
}

stop_svc() {
  kill $SVC 2>/dev/null; wait $SVC 2>/dev/null
  k=0; while [ -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done
}

alive() { kill -0 $1 2>/dev/null && echo yes || echo no; }

# The service's status line, read by a short-lived client; sets ST.
status() {
  $R_HEAD ./headunit 1000 > status.log 2>&1 & h=$!
  # The screen is flushed after the poll. Stop during the long sleep after it,
  # not during a later devctl, where SIGTERM could manufacture an "up=0".
  k=0; while ! grep -q 'head unit reconnects:' status.log && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done
  kill -TERM $h 2>/dev/null; wait $h 2>/dev/null
  ST=$(grep '^HEADUNIT' status.log | tail -1)
}
field() { echo "$1" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }

# A client that holds one connection open, so a rewind-enabled service does not
# take its restart-at-idle exit in the middle of a check.
start_holder() { $R_HEAD ./headunit 50 > holder.log 2>&1 & HU=$!; sleep 0.3; }
stop_holder() { kill -TERM $HU 2>/dev/null; wait $HU 2>/dev/null; }

# Send one tag; prints ok, refused (EBADMSG), too-large (the service refused the
# request whole) or lost (the service died under it).
send() { # $1 tag, $2 delay_us, $3 "":/devctl
  out=$($R_SEND ./radio_rm_write $1 $2 $3 2>&1)
  case "$out" in
    *"Bad message"*) echo refused ;;
    *"Message too l"*) echo too-large ;;
    *"wrote"*|*"devctl ok"*) echo ok ;;
    *) echo lost ;;
  esac
}

send_n() { # $1 n, $2 tag, $3 delay_us, $4 "":/devctl
  ok=0; refused=0; lost=0; i=0
  while [ $i -lt $1 ]; do
    case $(send $2 $3 "$4") in ok) ok=$((ok+1)) ;; refused) refused=$((refused+1)) ;; *) lost=$((lost+1)) ;; esac
    i=$((i+1))
  done
}

# Wait for the service to die; sets STATUS to its exit status (139 = SIGSEGV).
died() {
  k=0; while kill -0 $SVC 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
  if kill -0 $SVC 2>/dev/null; then STATUS=alive; else wait $SVC 2>/dev/null; STATUS=$?; fi
  k=0; while [ -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done
}

cases() { grep -c "^case" "$LOG" 2>/dev/null; }
metas() { ls "$SPOOL" | grep -c '^case-[0-9]*\.meta$'; }
key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }
same() { cmp -s "$SPOOL/case-$1.bin" $2 && echo same || echo differs; }
# The digest the supervisor logged for the door subscription of pid $1.
digest() { grep "door: pid $1 subscribed" "$LOG" | tail -1 | sed -n 's/.*sha256 \([0-9a-f]*\).*/\1/p'; }
# The last "N of 64 slots used" the supervisor logged.
used() { grep -o '[0-9]* of 64 slots used' "$LOG" | tail -1 | sed 's/ of .*//'; }
# Door subscriptions, ledger registrations and mappings of one process.
subs() { c=$(grep -c "door: pid $1 subscribed" "$LOG" 2>/dev/null); echo "${c:-0}"; }
regs() { c=$(grep -c "service: pid $1 registered" "$LOG" 2>/dev/null); echo "${c:-0}"; }
maps() { c=$(grep -c '' /proc/$1/pmap 2>/dev/null); echo "${c:-0}"; }
# A digest the checks compare: the value, or for a missing one a marker that
# names it (and the message on stderr), so two missing values never match.
need() { # $1 what, $2 value
  if [ -n "$2" ] && [ "$2" != unknown ]; then echo "$2"; else echo "hardening: missing $1" >&2; echo "missing:$1"; fi
}
# Both service digests of the executable-digest section are known.
digests_known() { case "$running $replaced" in *missing:*) return 1 ;; esac; }

# Plain mode on purpose: its door subscription happens on the first request, so
# the file is already replaced when the supervisor would read the path - the
# exact window this limit is about. The case must still be bound to the bytes the
# process ran.
echo "== the executable digest, not the file at the path"
rm -rf swap
mkdir -p swap
cp radio_rm swap/radio_rm
cp radio_rm_rebuilt swap/rebuilt
start_sup fresh
start_svc swap/radio_rm
rm -f swap/radio_rm
cp swap/rebuilt swap/radio_rm
check "the file at that path is now a different program" differs "$(cmp -s swap/radio_rm radio_rm || echo differs)"
check "the first request, with the file already replaced: the service dies" lost "$(send poison-11.id3 -1)"
died
check "  case 0 armed" yes "$(key 0 armed)"
stop_svc
start_svc radio_rm
send good.id3 -1 > /dev/null
check "the running service subscribed to the door once" 1 "$(subs $SVC)"
running=$(need "the running service's door digest" "$(digest $SVC)")
stop_svc
start_svc swap/radio_rm
send good.id3 -1 > /dev/null
check "the replaced service subscribed to the door once" 1 "$(subs $SVC)"
replaced=$(need "the replaced service's door digest" "$(digest $SVC)")
stop_svc
check "the door recorded a digest for each plain service" yes \
  "$(digests_known && echo yes || echo no)"
check "a service running those same bytes digests the same way" "$running" "$(need "case 0's binary-sha256" "$(key 0 binary-sha256)")"
check "  and the replaced file is a different program" differs \
  "$(if digests_known; then [ "$replaced" != "$running" ] && echo differs || echo same; else echo missing; fi)"
start_svc swap/radio_rm
check "the poison under the replaced bytes: not refused (a different program)" lost "$(send poison-11.id3 -1)"
died
check "  its own case is bound to those bytes" "$replaced" "$(need "case 1's binary-sha256" "$(key 1 binary-sha256)")"
start_svc swap/radio_rm
send_n 3 poison-11.id3 -1
check "restarted on the replaced bytes: refused" 3 $refused
stop_svc

echo "== a service that starts before the supervisor"
start_sup fresh
start_svc radio_rm ledger
check "a poison kills the first service and arms a case" lost "$(send poison-12.id3 -1)"
died
check "  case 0 armed" yes "$(key 0 armed)"
stop_svc
stop_sup
start_svc radio_rm ledger
early=$SVC
check "with no supervisor running, the service starts" yes "$(alive $early)"
check "  and serves: a good tag is admitted" ok "$(send good.id3 -1)"
start_sup
check "the supervisor is back and re-armed the case" 1 \
  "$(grep 'spool:' $LOG | tail -1 | sed 's/.*spool: \([0-9]*\) case.*/\1/')"
sleep 0.5
check "the poison: refused by the service that started first" refused "$(send poison-12.id3 -1)"
check "  and it is still the same process" yes "$(alive $early)"
stop_svc
# The same with rewind on: its door checks run inside a rewind window, where the
# door must not ask the supervisor, and that must not stop it asking later.
stop_sup
start_svc radio_rm ledger rewind=5
early=$SVC
start_holder
check "rewind on, no supervisor: a good tag is admitted" ok "$(send good.id3 -1)"
check "  and another, after the retry interval" ok "$(sleep 0.3; send good.id3 -1)"
start_sup
# The running service asks for the new table at its next dispatch. Wait for that
# subscription, so the poison meets a table: without it the poison would be
# rewound instead of refused, and the two must not be confused below.
k=0; while [ "$(subs $early)" -lt 1 ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "the rewind service that started first subscribed to the new supervisor" 1 "$(subs $early)"
check "  and it is still the same process" yes "$(alive $early)"
status
refused_before=$(field "$ST" refused)
rewound_before=$(field "$ST" rewound)
check "  the status poll reached that same process" "$early" "$(field "$ST" pid)"
check "  no request has been rewound" 0 "$rewound_before"
check "the poison: refused by the rewind service that started first" refused "$(send poison-12.id3 -1)"
status
check "  the service answers the status poll" 1 "$(field "$ST" up)"
check "  it was refused at the door, once" 1 "$(( $(field "$ST" refused) - refused_before ))"
check "  and not rewound at all" "$rewound_before" "$(field "$ST" rewound)"
check "  and it is still the same process" yes "$(alive $early)"
if [ "$(alive $early)" != yes ]; then
  echo "-- early rewind service output"; cat radio_rm.out
  echo "-- early rewind supervisor log"; cat "$LOG"
  echo "-- early rewind holder output"; cat holder.log
fi
stop_holder
stop_svc

echo "== an already-subscribed service keeps refusing while the supervisor is down"
start_sup fresh
start_svc radio_rm ledger
check "a poison kills the service and arms a case" lost "$(send poison-13.id3 -1)"
died
check "  case 0 armed" yes "$(key 0 armed)"
stop_svc
start_svc radio_rm ledger
svc=$SVC
check "the restarted service refuses the armed poison" refused "$(send poison-13.id3 -1)"
check "  and it subscribed to the door once" 1 "$(subs $svc)"
stop_sup
check "with the supervisor down, the subscribed service still refuses" refused "$(send poison-13.id3 -1)"
check "  a good request is still admitted" ok "$(send good.id3 -1)"
check "  and the service is still up" yes "$(alive $svc)"
start_sup
check "the supervisor is back and re-armed the case" 1 \
  "$(grep 'spool:' $LOG | tail -1 | sed 's/.*spool: \([0-9]*\) case.*/\1/')"
sleep 0.5
check "  the running service still refuses after the restart" refused "$(send poison-13.id3 -1)"
check "  and it re-subscribed to the restarted supervisor" 2 "$(subs $svc)"
stop_svc
stop_sup

echo "== a door check inside a rewind window that finds a refresh due"
# The door must not ask inside a window (a message would close it), so that check
# returns without asking. It must also return without keeping the door's
# one-at-a-time flag: otherwise no later check ever asks again, and the service
# admits everything for the rest of its life. rewind_probe's "s" request sleeps
# 150 ms inside the window, longer than the 100 ms retry interval, so the check
# after it is always due.
stop_sup
$R_PROBE ./rewind_probe 8 > probe.out 2>&1 &
P=$!
k=0; while [ ! -e /dev/rprobe ] && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done
check "with no supervisor: a slow request inside a window is admitted" ok \
  "$(if printf s > /dev/rprobe 2>/dev/null; then echo ok; else echo lost; fi)"
check "  no table yet, so nothing subscribed" 0 "$(subs $P)"
check "  the probe is still up" yes "$(alive $P)"
start_sup fresh
# A read is a dispatch, so the probe's next door tick is at its top, outside the
# window: the ask that the slow request could not make.
cat /dev/rprobe > /dev/null 2>&1
k=0; while [ "$(subs $P)" -lt 1 ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "after it, the supervisor's table still reaches the service" 1 "$(subs $P)"
check "  and the probe is still up" yes "$(alive $P)"
kill $P 2>/dev/null
wait $P 2>/dev/null
k=0; while [ -e /dev/rprobe ] && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done

echo "== a refresh against the same supervisor costs nothing"
# A refresh that mapped the table again on every ask (a new handle each time)
# would grow the service's mappings by one 20 KiB table per 250 ms and fill the
# supervisor's log; the door would still refuse, so only the counts show it.
start_sup fresh
start_svc radio_rm ledger
check "a poison kills the service and arms a case" lost "$(send poison-18.id3 -1)"
died
check "  case 0 armed" yes "$(key 0 armed)"
stop_svc
start_svc radio_rm ledger
svc=$SVC
check "the restarted service refuses it at the door" refused "$(send poison-18.id3 -1)"
before=$(maps $svc)
check "  the mapping count can be read" yes "$([ "$before" -gt 0 ] && echo yes || echo no)"
i=0
admitted=0
while [ $i -lt 100 ]; do
  [ "$(send good.id3 -1)" = ok ] && admitted=$((admitted+1))
  sleep 0.1
  i=$((i+1))
done
check "  every good request was admitted" 100 "$admitted"
check "10 s of steady traffic: one subscription" 1 "$(subs $svc)"
check "  one ledger registration" 1 "$(regs $svc)"
check "  the mapping count did not grow" "$before" "$(maps $svc)"
check "  the door still refuses the poison" refused "$(send poison-18.id3 -1)"
check "  the service is still up" yes "$(alive $svc)"
stop_svc

echo "== a subscriber keeps an unopened handle across resource exhaustion"
start_sup fresh
$R_PROBE ./door_handle_probe > handle.out 2>&1
check "sixty failed opens, then the original handle opens" 0 "$?"
cat handle.out
hp=$(sed -n 's/HANDLE pid=\([0-9]*\).*/\1/p' handle.out)
check "  one subscription despite the failed opens" 1 "$(subs $hp)"
check "  one ledger registration" 1 "$(regs $hp)"

echo "== a restarted supervisor's table reaches a running service"
start_sup fresh
start_svc radio_rm ledger rewind=5
svc=$SVC
start_holder
check "poison-15 rewound in place" refused "$(send poison-15.id3 -1)"
check "  case 0 armed" yes "$(key 0 armed)"
check "  cases so far" 1 $(cases)
before=$(maps $svc)
stop_sup
start_sup
check "the new supervisor re-armed the spool" 1 \
  "$(grep 'spool:' $LOG | tail -1 | sed 's/.*spool: \([0-9]*\) case.*/\1/')"
sleep 0.5
check "poison-15 (re-armed) still refused by the running service" refused "$(send poison-15.id3 -1)"
check "poison-16 (new) rewound: a case the old table never had" refused "$(send poison-16.id3 -1)"
check "  case 1 recorded after the restart" 2 $(cases)
sleep 0.5
check "poison-16 again: refused at the door, no second fault" refused "$(send poison-16.id3 -1)"
check "  the service still up" yes "$(alive $svc)"
status
check "  rewound twice, not three times" 2 "$(field "$ST" rewound)"
check "  cases, still" 2 $(cases)
check "  the old table mapping was released" "$before" "$(maps $svc)"
stop_holder
stop_svc

echo "== the ledger registration after a supervisor restart"
start_sup fresh
start_svc radio_rm ledger ackfirst
svc=$SVC
send good.id3 -1 > /dev/null
stop_sup
start_sup
sleep 0.5
# ackfirst answers the poison before the parse, so no client is REPLY-blocked
# on the service when it faults: the supervisor must read the ledger slot.
check "a poison after the restart, answered then fatal" ok "$(send poison-14.id3 -1)"
died
check "  the new supervisor has the ledger registration" 2 "$(grep -c "service: pid $svc registered" $LOG)"
check "  recovered via the ledger, so it can read the slots" ledger "$(key 0 route)"
check "  byte-identical" same "$(same 0 poison-14.id3)"
check "  names no sender" unknown "$(key 0 sender-uid)"
stop_svc

echo "== service slots are freed on every death"
start_sup fresh
start_svc radio_rm ledger
sleep 0.2
kill -9 $SVC 2>/dev/null
wait $SVC 2>/dev/null
k=0; while [ -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done
sleep 0.2
check "a SIGKILL: the supervisor saw the death" 1 "$(grep -c 'died; slot freed' $LOG)"
check "  its slot is free again" 0 "$(used)"
i=0
while [ $i -lt 70 ]; do
  start_svc radio_rm ledger
  kill -9 $SVC 2>/dev/null
  wait $SVC 2>/dev/null
  k=0; while [ -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.02; k=$((k+1)); done
  i=$((i+1))
done
sleep 0.3
check "70 kill-and-restart cycles: the table stays small" 0 \
  "$([ "$(used)" -le 2 ] && echo 0 || echo "$(used)")"
check "  every one of the 71 deaths freed a slot" 71 "$(grep -c 'died; slot freed' $LOG)"
start_svc radio_rm ledger ackfirst
check "a service still registers" yes "$(alive $SVC)"
# ackfirst answers the poison before the parse, so no client is REPLY-blocked
# on the service when it faults: the crash still recovers through the ledger slot.
check "a crash after them still recovers via the ledger" ok "$(send poison-17.id3 -1)"
died
check "  its case says ledger" ledger "$(key 0 route)"
check "  byte-identical" same "$(same 0 poison-17.id3)"
check "  names no sender" unknown "$(key 0 sender-uid)"
check "  and is armed" yes "$(key 0 armed)"
stop_svc

echo "== the service key (pid plus start time)"
./slot_probe > slot.out 2>&1
cat slot.out
check "slot_probe rows failed" 0 "$(grep -c FAIL slot.out)"

echo "== the request bound"
start_sup fresh
start_svc radio_rm ledger
check "a 65,535-byte request kills the service" lost "$(send max_poison.id3 -1)"
died
check "  case 0 request-bytes" 65535 "$(key 0 request-bytes)"
check "  case 0 not truncated" no "$(key 0 truncated)"
check "  case 0 armed" yes "$(key 0 armed)"
check "  case 0 byte-identical to the request sent" same "$(same 0 max_poison.id3)"
start_svc radio_rm ledger
send_n 3 max_poison.id3 -1
check "the restarted service refuses the same 65,535 bytes" 3 $refused
send_n 3 max_poison.id3 -1 devctl
check "  and refuses it by devctl too" 3 $refused
check "one byte over the bound: the service refuses the request whole" too-large "$(send over_poison.id3 -1)"
check "  the service is still up" yes "$(alive $SVC)"
check "  no case for it" 1 $(cases)
check "  and good tags still pass" ok "$(send good.id3 -1)"
stop_svc
stop_sup

echo "== hardening: $fails failed"
[ "$fails" -eq 0 ]
