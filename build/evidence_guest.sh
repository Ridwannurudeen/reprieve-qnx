#!/bin/sh
# One demonstration run, collected as an evidence pack, inside the QNX guest.
# Usage: sh evidence_guest.sh <dir> <new output directory>
#
# unit-a: reprieved and /dev/radio in ledger mode under a plain relaunch loop.
#   A good tag passes, the poison kills the service once, the restarted service
#   refuses the same bytes at the door, and the case is exported.
# unit-b: a second supervisor on an empty spool on this same guest, standing
#   for a second unit. It runs the same /dev/radio binary once, so it knows the
#   executable, and serves the Herd on loopback; unit-a sends it the case
#   through herd_proxy, which keeps both byte streams. unit-b stores it, then
#   re-proves it FATAL ALONE on its own copy and arms it (item 3), on the
#   request and on its minimised form, which the pack carries.
# unit-a seals the pack with its Herd key (evidence_sign). Output:
#   <out>/pack/    demo.txt case.meta request.bin export.case reprieved.log
#                  herd.up herd.down received.meta minimised.bin MANIFEST MANIFEST.sig
#   <out>/roster   both units' public keys: hand it over separately
#   <out>/keys/    the two private keys: never copy them off the guest
# Each check prints expected, got and PASS or FAIL; exits non-zero on a failure.
DIR=$1
OUT=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ]; then
  echo 'the evidence run uses the image without a security policy' >&2
  exit 2
fi
[ -n "$OUT" ] && [ ! -e "$OUT" ] || { echo 'usage: evidence_guest.sh <dir> <new output directory>' >&2; exit 2; }
PACK=$OUT/pack
KEYS=$OUT/keys
SPOOL_A=$DIR/evidence-unit-a
SPOOL_B=$DIR/evidence-unit-b
mkdir -p "$PACK" "$KEYS" && chmod 700 "$KEYS" || exit 1
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %4s | got %4s | %s\n' "$1" "$2" "$3" "$r"
}

note() { echo "$*" >> "$PACK/demo.txt"; }

for p in reprieve-herd herd_proxy radio_rm reprieved dumper; do slay -f "$p" 2>/dev/null; done
k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
rm -rf "$SPOOL_A" "$SPOOL_B" evidence-stop evidence_exits.log

start_sup() { # $1 spool
  ./reprieved "$1" > evidence-sup.out 2>&1 &
  SUP=$!
  k=0
  while { ! grep -q READY evidence-sup.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do
    sleep 0.05; k=$((k+1))
  done
  check "supervisor ready on $(basename "$1")" yes "$(grep -q READY evidence-sup.out && echo yes)"
}

stop_sup() {
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

start_radio() {
  rm -f evidence-stop
  ( while [ ! -e evidence-stop ]; do ./radio_rm ledger; echo $? >> evidence_exits.log; done ) > /dev/null 2>&1 &
  LOOP=$!
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

stop_radio() {
  touch evidence-stop
  slay -f radio_rm 2>/dev/null
  wait "$LOOP" 2>/dev/null
  k=0; while [ -e /dev/radio ] && [ $k -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

send() { # $1 tag file; the writer's own line goes into demo.txt
  out=$(./radio_rm_write "$1" -1 2>&1)
  note "send $1: $out"
  case "$out" in
    *"Bad message"*) echo refused ;;
    *wrote*) echo ok ;;
    *) echo lost ;;
  esac
}

echo "== unit-a: one death, then the door"
note "unit-a: reprieved, /dev/radio (radio_rm ledger) under a plain relaunch loop"
start_sup "$SPOOL_A"
start_radio
check "a good tag is admitted" ok "$(send good.id3)"
check "the poison: the service dies under it" lost "$(send poison.id3)"
k=0; while [ "$(grep -c . evidence_exits.log 2>/dev/null)" -lt 1 ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
k=0; while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "  it died by SIGSEGV" 139 "$(head -1 evidence_exits.log)"
note "the service exited with status $(head -1 evidence_exits.log) and was restarted"
check "the same poison, to the restarted service: refused" refused "$(send poison.id3)"
check "a good tag is still admitted" ok "$(send good.id3)"
check "one case" 1 "$(grep -c '^case' "$SPOOL_A/reprieved.log")"
check "  and one death" 1 "$(grep -c '^139$' evidence_exits.log)"
cp "$SPOOL_A/case-0.meta" "$PACK/case.meta"
cp "$SPOOL_A/case-0.bin" "$PACK/request.bin"
cat /dev/reprieve/cases/0 > "$PACK/export.case"
cp "$SPOOL_A/reprieved.log" "$PACK/reprieved.log"
check "the case's request is the poison, byte for byte" yes "$(cmp -s "$PACK/request.bin" poison.id3 && echo yes)"
stop_radio
stop_sup

echo "== unit-b: the case arrives by the Herd"
note "unit-b: a second supervisor on an empty spool on the same guest, standing for a second unit"
start_sup "$SPOOL_B"
start_radio
# /dev/radio appears before the service subscribes; the subscription is what
# tells unit-b the executable's digest, without which it refuses the import
k=0; while ! grep -q 'subscribed; executable sha256' "$SPOOL_B/reprieved.log" 2>/dev/null && [ $k -lt 100 ]; do
  sleep 0.05; k=$((k+1))
done
check "unit-b has seen the executable run" 1 "$(grep -c 'subscribed; executable sha256' "$SPOOL_B/reprieved.log")"
stop_radio
./reprieve-herd keygen "$KEYS/unit-a.key" > "$KEYS/unit-a.pub"
./reprieve-herd keygen "$KEYS/unit-b.key" > "$KEYS/unit-b.pub"
printf 'unit-a %s active\nunit-b %s active\n' "$(cat "$KEYS/unit-a.pub")" "$(cat "$KEYS/unit-b.pub")" > "$OUT/roster"
./reprieve-herd serve -n unit-b -k "$KEYS/unit-b.key" -r "$OUT/roster" -l 127.0.0.1:5011 \
  > evidence-serve.out 2>&1 < /dev/null &
SERVE=$!
k=0; while ! grep -q listening evidence-serve.out 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
./herd_proxy relay 127.0.0.1:5012 127.0.0.1:5011 "$PACK/herd" > evidence-proxy.out 2>&1 < /dev/null &
PROXY=$!
k=0
while ! netstat -an -f inet 2>/dev/null | grep -q '127\.0\.0\.1\.5012 .*LISTEN' && kill -0 $PROXY 2>/dev/null &&
  [ $k -lt 100 ]; do
  sleep 0.05; k=$((k+1))
done
check "the relay is listening" yes "$(netstat -an -f inet 2>/dev/null | grep -q '127\.0\.0\.1\.5012 .*LISTEN' && echo yes)"
answer=$(./reprieve-herd send -n unit-a -k "$KEYS/unit-a.key" -r "$OUT/roster" unit-b@127.0.0.1:5012 "$PACK/export.case")
note "unit-a sends case 0 to unit-b through a relay that keeps both byte streams: $answer"
check "the answer on the wire" RECEIVED "$answer"
# the relay stops once both sides are quiet; past 10 s it is stopped, and the run fails
k=0; while kill -0 $PROXY 2>/dev/null && [ $k -lt 200 ]; do sleep 0.05; k=$((k+1)); done
check "the relay finished on its own" yes "$(kill -0 $PROXY 2>/dev/null && echo no || echo yes)"
kill "$PROXY" 2>/dev/null
wait "$PROXY"
k=0; while ! grep -q 'herd: from' evidence-serve.out && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
kill "$SERVE" 2>/dev/null; wait "$SERVE" 2>/dev/null
check "unit-b's own log: stored" 1 "$(grep -c 'as unit-a: STORED' evidence-serve.out)"
note "unit-b's log: $(grep 'herd: from' evidence-serve.out)"
check "the supervisor logged the import before its re-proof" 1 \
    "$(grep -c 'import: stored as case-0, IMPORTED, UNPROVEN, not armed' "$SPOOL_B/reprieved.log")"
# Item 3: unit-b re-proves the received case on its own copy. The verdict comes
# back by message, then the record turns to IMPORTED, PROVEN and arms on the
# FATAL ALONE result. The minimiser's clean starts take tens of seconds; the
# budget mirrors build/door_trials.sh.
k=0; while [ -z "$(grep '^verdict: ' "$SPOOL_B/case-0.meta" 2>/dev/null)" ] && [ $k -lt 450 ]; do
  sleep 0.2; k=$((k+1))
done
cp "$SPOOL_B/case-0.meta" "$PACK/received.meta"
cp "$SPOOL_B/case-0.bin.min" "$PACK/minimised.bin" 2>/dev/null
check "  re-proof verdict" "FATAL ALONE" "$(grep '^verdict: ' "$PACK/received.meta" | sed 's/^verdict: //')"
check "  as IMPORTED, PROVEN" "IMPORTED, PROVEN" "$(grep '^status: ' "$PACK/received.meta" | sed 's/^status: //')"
check "  armed" yes "$(grep '^armed: ' "$PACK/received.meta" | sed 's/^armed: //')"
# item 3 arms on the minimised bytes: the received record must bind their
# length and digest, the pack carries them, and the shorter form is never
# longer than the request. evidence/verify.py checks the digest.
min_bytes=$(grep '^minimised-bytes: ' "$PACK/received.meta" | sed 's/^minimised-bytes: //')
min_sha=$(grep '^minimised-sha256: ' "$PACK/received.meta" | sed 's/^minimised-sha256: //')
req_bytes=$(grep '^request-bytes: ' "$PACK/received.meta" | sed 's/^request-bytes: //')
check "  minimised length bound in the received record" yes "$([ -n "$min_bytes" ] && echo yes || echo no)"
check "  minimised digest bound in the received record" yes "$([ -n "$min_sha" ] && echo yes || echo no)"
check "  the minimised form is not longer than the request" yes \
    "$([ -n "$min_bytes" ] && [ -n "$req_bytes" ] && [ "$min_bytes" -le "$req_bytes" ] && echo yes || echo no)"
check "  the minimised bytes are in the pack, at the bound length" "$min_bytes" \
    "$([ -f "$PACK/minimised.bin" ] && wc -c < "$PACK/minimised.bin" | tr -d ' ' || echo missing)"
note "unit-b stored it, re-proved and armed it: $(grep '^status: ' "$PACK/received.meta"), $(grep '^armed: ' "$PACK/received.meta"), $(grep '^verdict: ' "$PACK/received.meta"); bound to a $min_bytes-byte minimised form (sha256 $min_sha)"
stop_sup
rm -f evidence-stop

./evidence_sign -n unit-a -k "$KEYS/unit-a.key" "$PACK" demo.txt case.meta request.bin export.case reprieved.log \
  herd.up herd.down received.meta minimised.bin
check "the pack is sealed by unit-a" yes "$([ -s "$PACK/MANIFEST.sig" ] && echo yes)"

echo "== evidence_sign refuses what it cannot seal whole"
T=$OUT/sign-trials
mkdir "$T" && cp "$PACK/demo.txt" "$T/" || exit 1
touch "$T/MANIFEST.sig"
./evidence_sign -n unit-a -k "$KEYS/unit-a.key" "$T" demo.txt > /dev/null 2>&1
check "a signature already there: refused" 1 $?
check "  and no manifest left behind" no "$([ -e "$T/MANIFEST" ] && echo yes || echo no)"
long=$T; while [ ${#long} -lt 1100 ]; do long=$long/xxxxxxxxxxxxxxxx; done
./evidence_sign -n unit-a -k "$KEYS/unit-a.key" "$long" demo.txt > /dev/null 2>&1
check "a path too long to name: refused" 1 $?
rm -rf "$T"
echo "== evidence: $fails failed"
[ "$fails" -eq 0 ]
