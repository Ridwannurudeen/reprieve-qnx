#!/bin/sh
# Reprieve pre-admission check trials (reprieved -A), run inside the QNX guest.
# Counts only. Each check prints "label | expected | got" and PASS or FAIL; the
# suite exits non-zero when any check fails.
# Usage: sh precheck_trials.sh <dir>
#
# poison-00.id3 .. poison-09.id3 carry the same trigger behind titles that
# differ in one byte (the last digit), so each is a one-byte-different copy of
# poison-00. Sections:
#   control     the option off: every copy that reaches the bug kills the live
#               service again
#   check on    poison-00 kills the live service once; then a stream of the
#               original, its one-byte copies and good tags, interleaved: no
#               further live fault, every copy declined and recorded as its own
#               case, every good tag answered, nothing admitted unchecked
#   repeats     the declined copies are refused by the door, with no new trial
#               and no new case
#   restart     the declined cases are re-armed from the spool
#   hang        a trial copy that stops answering, twice (a second copy is
#               tried before declining): the request is declined and recorded
#               as hung, and the live service never sees it
#   engine lost the trial engine killed during a check: that request is admitted
#               unchecked, and the next check starts a new engine
# Only the real sender uid is used, so it runs on the plain and the enforcing
# images.
DIR=$1
cd "$DIR" || exit 1
. ./runtime_types.sh
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-precheck
LOG=$SPOOL/reprieved.log
ENGINE_LOG=$SPOOL/precheck.log
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-62s | expected %22s | got %22s | %s\n' "$1" "$2" "$3" "$r"
}

start_sup() { # $1 "fresh" empties the spool first, $2 supervisor options
  slay -f reprieved 2>/dev/null
  slay -f dumper 2>/dev/null
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
  [ "$1" = fresh ] && rm -rf "$SPOOL"
  $R_SUP ./reprieved $R_CASES $2 "$SPOOL" > reprieved.out 2>&1 &
  SUP=$!
  k=0
  while { ! grep -q READY reprieved.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do
    sleep 0.05; k=$((k+1))
  done
}

# The trial engine ends when its supervisor goes (its next ask fails); wait for
# it, so no engine outlives its suite section.
stop_sup() {
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
  k=0; while [ -n "$(engines)" ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

start_svc() { # $1 binary, $2 arguments
  $R_RADIO ./$1 $2 2>/dev/null & SVC=$!
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

stop_svc() {
  kill $SVC 2>/dev/null; wait $SVC 2>/dev/null
  k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

# Wait for the service to die; sets STATUS to its exit status (139 = SIGSEGV).
died() {
  k=0; while kill -0 $SVC 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
  if kill -0 $SVC 2>/dev/null; then STATUS=alive; else wait $SVC 2>/dev/null; STATUS=$?; fi
  k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

# Send one request; prints ok, refused or lost (the service died under it).
send() {
  out=$($R_SEND ./radio_rm_write $1 -1 2>&1)
  case "$out" in
    *"Bad message"*) echo refused ;;
    *"wrote"*) echo ok ;;
    *) echo lost ;;
  esac
}

count() { if [ -f "$2" ]; then grep -c "$1" "$2"; else echo 0; fi; }
live_faults() { count ') faulted$' "$LOG"; }
declined() { count 'request declined: a trial copy faulted' "$LOG"; }
answered() { count 'trial copy answered; admitted$' "$LOG"; }
unchecked() { count 'admitted unchecked' "$LOG"; }
jobs() { count '^job ' "$ENGINE_LOG"; }
copy_faults() { count ': faulted$' "$ENGINE_LOG"; }
metas() { ls "$SPOOL" 2>/dev/null | grep -c '^case-[0-9]*\.meta$'; }
key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }
engines() { pidin -p reprieve-repro -f a 2>/dev/null | awk '$1 ~ /^[0-9]+$/ {print $1}'; }

echo "== control: the option off, the door only"
start_sup fresh ""
start_svc radio_rm ledger
check "poison-00: the live service dies" lost "$(send poison-00.id3)"
died; check "  exit status" 139 "$STATUS"
lost_n=0; i=1
while [ $i -le 5 ]; do
  start_svc radio_rm ledger
  [ "$(send poison-0$i.id3)" = lost ] && lost_n=$((lost_n+1))
  died
  i=$((i+1))
done
check "one-byte copies 01-05: each kills the live service" 5 "$lost_n"
check "live-service faults, option off" 6 "$(live_faults)"
check "no check was asked for" 0 "$(count '  precheck: ' "$LOG")"
stop_sup

echo "== check on: one live fault, then the stream"
start_sup fresh -A
check "the supervisor says the check is on" 1 "$(count 'pre-admission check on' "$LOG")"
start_svc radio_rm ledger
ok_n=0; i=0
while [ $i -lt 3 ]; do [ "$(send good.id3)" = ok ] && ok_n=$((ok_n+1)); i=$((i+1)); done
check "good tags before any case: answered" 3 "$ok_n"
check "  no check before any case (not cautious)" 0 "$(jobs)"
check "poison-00: the live service dies" lost "$(send poison-00.id3)"
died; check "  exit status" 139 "$STATUS"
check "  case 0 armed" yes "$(key 0 armed)"
start_svc radio_rm ledger; first=$SVC
ok_n=0; refused_n=0; orig_n=0; i=1
while [ $i -le 9 ]; do
  [ "$(send good.id3)" = ok ] && ok_n=$((ok_n+1))
  [ "$(send poison-0$i.id3)" = refused ] && refused_n=$((refused_n+1))
  if [ $((i % 3)) = 1 ]; then [ "$(send poison-00.id3)" = refused ] && orig_n=$((orig_n+1)); fi
  i=$((i+1))
done
[ "$(send good.id3)" = ok ] && ok_n=$((ok_n+1))
check "good tags in the stream: answered" 10 "$ok_n"
check "one-byte copies 01-09: declined" 9 "$refused_n"
check "the original poison-00: refused" 3 "$orig_n"
check "  by the door itself, not asked of the supervisor" 0 "$(count 'with no trial' "$LOG")"
check "the same live service throughout" yes "$(kill -0 $first 2>/dev/null && echo yes)"
check "live-service faults, option on" 1 "$(live_faults)"
check "declined copies recorded as cases" 9 "$(declined)"
check "trial copies that faulted (engine log)" 9 "$(copy_faults)"
check "good tags answered by their trial copy" 10 "$(answered)"
check "requests admitted unchecked" 0 "$(unchecked)"
check "cases in the spool" 10 "$(metas)"
good_meta=0; same=0; c=1
while [ $c -le 9 ]; do
  [ "$(key $c origin)" = local ] && [ "$(key $c outcome)" = declined ] &&
    [ "$(key $c status)" = "LOCAL, TRIAL FAULTED" ] && [ "$(key $c armed)" = yes ] &&
    [ "$(key $c route)" = precheck ] && [ "$(key $c signal)" = 11 ] &&
    [ "$(key $c binary-sha256)" = "$(key 0 binary-sha256)" ] && good_meta=$((good_meta+1))
  cmp -s "$SPOOL/case-$c.bin" "poison-0$c.id3" && same=$((same+1))
  c=$((c+1))
done
check "declined cases: local, declined, armed, bound to the build" 9 "$good_meta"
check "declined cases: the bytes sent, in order" 9 "$same"

echo "== repeats: refused by the door, no new trial, no new case"
jobs_before=$(jobs); refused_n=0; i=1
while [ $i -le 9 ]; do [ "$(send poison-0$i.id3)" = refused ] && refused_n=$((refused_n+1)); i=$((i+1)); done
check "one-byte copies 01-09 again: refused" 9 "$refused_n"
check "  no new trial" "$jobs_before" "$(jobs)"
check "  no new case" 10 "$(metas)"
check "  the same live service" yes "$(kill -0 $first 2>/dev/null && echo yes)"
stop_svc

echo "== restart: the declined cases are re-armed from the spool"
stop_sup
start_sup "" -A
check "cases re-armed" 10 "$(grep 'spool:' "$LOG" | tail -1 | sed 's/.*spool: \([0-9]*\) case.*/\1/')"
start_svc radio_rm ledger
jobs_before=$(jobs)
check "poison-05 after the restart: refused" refused "$(send poison-05.id3)"
check "  by its re-armed case: no new trial" "$jobs_before" "$(jobs)"
check "  and no new case" 10 "$(metas)"
check "a good tag after the restart: answered" ok "$(send good.id3)"
check "live-service faults after the restart" 1 "$(live_faults)"
stop_svc
stop_sup

echo "== hang: a trial copy that stops answering"
printf 'HELLO' > pc-hello.req
printf 'FAULT-1' > pc-fault.req
printf 'HANG-1' > pc-hang.req
printf 'SLOW-1' > pc-slow.req
chmod 644 pc-*.req
start_sup fresh -A
start_svc precheck_stub
check "a plain request before any case: answered" ok "$(send pc-hello.req)"
check "FAULT: the live service dies" lost "$(send pc-fault.req)"
died; check "  exit status" 139 "$STATUS"
check "  case 0 armed (recovered by the client route)" yes "$(key 0 armed)"
start_svc precheck_stub; first=$SVC
check "HANG: declined" refused "$(send pc-hang.req)"
check "  recorded as hung" "LOCAL, TRIAL HUNG" "$(key 1 status)"
check "  armed" yes "$(key 1 armed)"
check "  the engine says hung, for two copies" 2 "$(count ': hung$' "$ENGINE_LOG")"
check "  the second copy was asked for" 1 "$(count 'trying a second copy' "$LOG")"
check "  the same live service, still answering" ok "$(send pc-hello.req)"
check "HANG again: refused by the door, no new trial" refused "$(send pc-hang.req)"
check "  still two hung trials" 2 "$(count ': hung$' "$ENGINE_LOG")"

echo "== engine lost: the trial engine killed during a check"
$R_SEND ./radio_rm_write pc-slow.req -1 > slow.out 2>&1 &
s=$!
sleep 0.5
for e in $(engines); do kill -9 "$e"; done
wait $s
check "SLOW: answered (admitted unchecked)" yes "$(grep -q wrote slow.out && echo yes)"
check "  logged: the engine ended during the check" 1 "$(count 'admitted unchecked: the trial engine ended during the check' "$LOG")"
# The killed engine's copy outlives it; an operator removes it, as for a
# re-proof copy (on the enforcing image it would hold the trial uids).
stubs() { pidin -p precheck_stub -f a | awk -v keep="$first" '$1 ~ /^[0-9]+$/ && $1 != keep {print $1}'; }
for p in $(stubs); do kill -9 "$p"; done
# wait until it is gone, so the next check does not meet its uid still alive
k=0; while [ -n "$(stubs)" ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "  the orphan copy is gone" "" "$(stubs)"
check "the next check starts a new engine and answers" ok "$(send pc-hello.req)"
check "  engines started" 2 "$(count 'trial engine started' "$LOG")"
check "  admitted unchecked in all, this one included" 1 "$(unchecked)"
check "live-service faults in this section" 1 "$(live_faults)"
check "the same live service" yes "$(kill -0 $first 2>/dev/null && echo yes)"
stop_svc
stop_sup
rm -f pc-*.req slow.out

echo "== precheck: $fails failed"
[ "$fails" -eq 0 ]
