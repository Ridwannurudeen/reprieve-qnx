#!/bin/sh
# The antidote demo's steps on one guest, beside build/fleet_guest.sh's stack
# steps, run from the directory build/antidote_demo.sh copied them to.
#   sh antidote_unit.sh <step> [args]
#
#   reset                       stop the receiver, forget its keys, state and log
#   key                         the operator's key (made once); prints its public key
#   pin <name> <public key>     the operators file this unit's receiver trusts
#   rx <seg_ip>                 the receiver, joined on the segment address
#   rx-stop                     stop it; prints its tally
#   sign <seq> <case> <out>     the operator signs a case for the executable it names
#   forge <args>                antidote_forge, e.g. a forged variant or a padded case
#   send <seg_ip> <file>...     the operator transmits on its group via seg_ip
#   waitrx <n>                  wait until the receiver has logged n antidotes (10 s at most)
#   verdicts                    each antidote the receiver logged, in order
#   hash                        SHA-256 of the binaries every unit must share
#   bytes <file>                its size
cd "$(dirname "$0")"
OPS=$PWD/antidote-op
RX=$PWD/antidote-unit
STEP=$1
shift

case "$STEP" in
reset)
  slay -f reprieve-antidote 2>/dev/null
  k=0; while pidin -p reprieve-antidote -f a | grep -q '[0-9]' && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  rm -rf "$OPS" "$RX" antidote-rx.log
  ;;
key)
  mkdir -p "$OPS" && chmod 700 "$OPS"
  [ -f "$OPS/ops.key" ] || ./reprieve-antidote keygen "$OPS/ops.key" > /dev/null || exit 1
  ./reprieve-antidote pubkey "$OPS/ops.key"
  ;;
pin)
  mkdir -p "$RX" && chmod 700 "$RX"
  printf '%s %s active\n' "$1" "$2" > "$RX/operators"
  ;;
rx)
  ./reprieve-antidote receive -o "$RX/operators" -s "$RX/state" -I "$1" > antidote-rx.log 2>&1 < /dev/null &
  k=0; while ! grep -q '^  receiving antidotes: ' antidote-rx.log 2>/dev/null && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  grep -q '^  receiving antidotes: ' antidote-rx.log || { cat antidote-rx.log; exit 1; }
  ;;
rx-stop)
  slay -s SIGTERM -f reprieve-antidote 2>/dev/null
  k=0; while ! grep -q '^  ANTIDOTE ' antidote-rx.log && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  grep '^  ANTIDOTE ' antidote-rx.log
  ;;
sign)
  target=$(sed -n 's/^binary-sha256: //p' "$2")
  ./reprieve-antidote sign -k "$OPS/ops.key" -n ops -q "$1" -t "$target" "$2" "$3"
  ;;
forge)
  ./antidote_forge "$@"
  ;;
send)
  ifa=$1
  shift
  ./reprieve-antidote send -I "$ifa" "$@"
  ;;
waitrx)
  k=0
  while [ "$(grep -c '^  antidote ' antidote-rx.log 2>/dev/null)" -lt "$1" ]; do
    k=$((k+1)); [ $k -ge 200 ] && { echo "$(hostname): timed out waiting for $1 antidotes"; exit 1; }
    sleep 0.05
  done
  ;;
verdicts)
  grep '^  antidote ' antidote-rx.log | sed 's/^  antidote //'
  ;;
bytes)
  wc -c < "$1" | tr -d ' '
  ;;
hash)
  openssl dgst -sha256 radio_rm reprieved reprieve-cases reprieve-antidote | sed 's/^SHA2-256(\(.*\))= /\1 /'
  ;;
*)
  echo "unknown step $STEP"; exit 2
  ;;
esac
