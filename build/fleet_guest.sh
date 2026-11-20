#!/bin/sh
# The fleet demo's steps on one vehicle, run inside the QNX guest from the
# directory build/build_fleet.sh copied it to; build/fleet_demo.sh drives both
# vehicles through them. Counts only.
#   sh fleet_guest.sh <step> [args]
#
#   reset                     stop everything this demo started, empty the
#                             spool and logs, and give the stock dumper back
#   plain <seg_ip>            the stack with NO Reprieve: /dev/radio under a plain
#                             relaunch loop, the head unit, the tuner on the segment
#   reprieve <seg_ip>         the same stack, with reprieved holding the dumper slot
#                             and /dev/radio in ledger mode
#   join <seg_ip>             a plain vehicle starts Reprieve: the stack is
#                             restarted the reprieve way, on a fresh spool
#   tower <seg_ip>            the tower: good tags until stopped, the poison on SIGUSR1
#   tower-stop
#   poison <n>                rebroadcast the poison; wait until the tower has sent n
#   waitfor <file> <regex> <n>   wait until n lines of file match (10 s at most)
#   count <file> <regex>      how many lines of file match
#   hash                      SHA-256 of the binaries the vehicles must share
#   snapshot                  the tuner's tallies and the head unit's last screen
#   keys <name>               a herd key (made once); prints its public key
#   herd <name> <seg_ip> <peer>@<ip> [keyname]   reprieve-herd serve on seg_ip and
#                             share to peer (keyname defaults to <name>)
#   send <name> <keyname> <peer>@<ip> <file>  one transfer; prints the answer
#   roster                    this vehicle's pinned keys, with status
#   reasons <n>               the last n import/refusal reasons in the serve log
#   reasoncount               how many transfers this vehicle's serve has logged
#   forge <peer>@<ip>         every wire attack, one at a time; prints what each
#                             sender saw (always the same answer)
#   slow <peer>@<ip> <secs> <tag>   hold a channel open, saying nothing
#   proxy <relay|tamper> <listen> <target> <prefix>   an on-path attacker
#   impostor <listen> <greet-as> <keyname>   answer a sender's handshake as another vehicle
#   capture <prefix>          what the proxy carried: bytes, and case plaintext found
#   case <n> <key>            one field of /dev/reprieve/cases/<n>
#   counts <label>            stop everything and print this vehicle's counts
cd "$(dirname "$0")"
DIR=$PWD
SPOOL=$DIR/spool
HERD=$DIR/herd
TUNER_UID=1009
BURST=3       # good tags the tower sends after each poison, then it waits
STEP=$1
shift

# Wait until $1 lines of file $2 match regex $3; 10 s at most. Returns 1 on timeout.
waitfor() {
  k=0
  while [ "$(grep -c -E "$3" "$2" 2>/dev/null)" -lt "$1" ]; do
    k=$((k+1)); [ $k -ge 200 ] && return 1
    sleep 0.05
  done
  return 0
}

# The stack: /dev/radio under a relaunch loop (each exit status recorded, 139 =
# SIGSEGV), the head unit, and the tuner as the untrusted sender on the segment.
# $1 is "" for a plain radio_rm or "ledger"; $2 the segment address. Everything
# started in the background is redirected away from the ssh session, and the loop
# runs under sh -c: a backgrounded ( ) subshell here keeps the session open.
start_stack() {
  rm -f stop
  sh -c 'while [ ! -e stop ]; do ./radio_rm $0; echo $? >> radio_exits.log; done' "$1" \
    > radio_rm.out 2>&1 < /dev/null &
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  ./headunit > headunit.log 2>&1 < /dev/null &
  on -u $TUNER_UID:$TUNER_UID ./tuner -I $2 > tuner.log 2>&1 < /dev/null &
  waitfor 1 tuner.log "/dev/radio open" || { echo "tuner did not start"; cat tuner.log; exit 1; }
}

# The head unit stops first, so its last screen still counts the tuner as a client.
stop_stack() {
  slay -s SIGTERM -f headunit 2>/dev/null
  k=0; while pidin -p headunit -f a | grep -q "[0-9]" && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  slay -s SIGTERM -f tuner 2>/dev/null
  touch stop
  slay -f radio_rm 2>/dev/null
  k=0; while [ -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  sleep 0.3
}

start_reprieved() {
  slay -f dumper 2>/dev/null
  ./reprieved "$SPOOL" > reprieved.out 2>&1 < /dev/null &
  k=0
  while { ! grep -q READY reprieved.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do
    sleep 0.05; k=$((k+1))
  done
  grep -q READY reprieved.out || { echo "reprieved did not start:"; cat reprieved.out; exit 1; }
}

case "$STEP" in
reset)
  for p in tower reprieve-herd herd_forge herd_proxy; do slay -f $p 2>/dev/null; done
  stop_stack
  slay -f reprieved 2>/dev/null
  k=0; while [ -e /dev/reprieve/import ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  rm -rf "$SPOOL" stop forged export.case *.log *.out cap.* tcap.*
  rm -f /data/var/dumper/*
  # A vehicle without Reprieve keeps the stock dumper, as the image ships it.
  pidin -p dumper -f a | grep -q '[0-9]' || dumper -U 30:30 -d /data/var/dumper -M 1000 -D cores
  echo "reset $(hostname)"
  ;;
plain)
  start_stack "" "$1"
  echo "$(hostname): /dev/radio up, NO Reprieve (the stock dumper holds the slot)"
  ;;
reprieve)
  start_reprieved
  start_stack ledger "$1"
  echo "$(hostname): /dev/radio up under reprieved"
  ;;
join)
  stop_stack
  for f in tuner headunit; do mv $f.log scene2-$f.log; done
  mv radio_exits.log scene2-radio_exits.log
  start_reprieved
  start_stack ledger "$1"
  echo "$(hostname): joined; /dev/radio restarted under reprieved"
  ;;
tower)
  ./tower -I "$1" -i 300 -m $BURST -x poison.id3 > tower.log 2>&1 < /dev/null &
  waitfor $BURST tower.log "^tower: good tag" || { echo "tower did not start"; cat tower.log; exit 1; }
  ;;
tower-stop)
  slay -s SIGTERM -f tower 2>/dev/null
  k=0; while pidin -p tower -f a | grep -q '[0-9]' && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  cat tower.log >> towers.log
  rm -f tower.log
  ;;
poison)
  slay -s SIGUSR1 -f tower
  waitfor "$1" tower.log "^tower: POISON" || { echo "the tower did not send poison $1"; exit 1; }
  ;;
waitfor)
  waitfor "$3" "$1" "$2" || { echo "$(hostname): timed out waiting for $3 x '$2' in $1"; exit 1; }
  ;;
keys)
  mkdir -p "$HERD"
  [ -f "$HERD/$1.key" ] || ./reprieve-herd keygen "$HERD/$1.key" > /dev/null || exit 1
  ./reprieve-herd pubkey "$HERD/$1.key"
  ;;
herd)
  key=$1
  [ -n "$4" ] && key=$4
  slay -f reprieve-herd 2>/dev/null
  k=0; while pidin -p reprieve-herd -f a | grep -q '[0-9]' && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  # keep the log of the process being replaced: the reasons in it are still
  # this vehicle's record of what it refused
  [ -f herd-serve.log ] && mv herd-serve.log herd-serves.prev.log
  ./reprieve-herd serve -n "$1" -k "$HERD/$key.key" -r "$HERD/roster" -l "$2" > herd-serve.log 2>&1 < /dev/null &
  ./reprieve-herd share -n "$1" -k "$HERD/$key.key" -r "$HERD/roster" "$3" > herd-share.log 2>&1 < /dev/null &
  waitfor 1 herd-serve.log "listening" || { echo "herd serve did not start"; cat herd-serve.log; exit 1; }
  ;;
send)
  ./reprieve-herd send -n "$1" -k "$HERD/$2.key" -r "$HERD/roster" "$3" "$4" 2>&1 | tail -1
  ;;
roster)
  ./reprieve-herd roster "$HERD/roster"
  ;;
reasons)
  cat herd-serves.prev.log herd-serve.log 2>/dev/null | grep "herd: from " | sed 's/^herd: from [^ ]* as [^:]*: //' | tail -n "$1"
  ;;
reasoncount)
  cat herd-serves.prev.log herd-serve.log 2>/dev/null | grep -c "herd: from " || true
  ;;
count)
  grep -c -E "$2" "$1" 2>/dev/null || true
  ;;
hash)
  openssl dgst -sha256 radio_rm reprieved reprieve-cases reprieve-herd herd_forge herd_proxy |
    sed 's/^SHA2-256(\(.*\))= /\1 /'
  ;;
snapshot)
  echo "  tuner: $(grep -c ': ok$' tuner.log) tags ok, $(grep -c REFUSED tuner.log) refused at the door, $(grep -c 'error' tuner.log) lost to a dead service, $(grep -c reopened tuner.log) reconnects"
  echo "  service SIGSEGV so far: $(grep -c '^139$' radio_exits.log)"
  # the head unit's last screen
  awk '/ head unit -/ {n = 0} {line[n++] = $0} END {for (i = 0; i < n; i++) print line[i]}' headunit.log |
    grep -e "radio service" -e "clients still" -e "refused at door" -e "service restarted" | sed 's/^ */  head unit: /'
  ;;
forge)
  fails=0
  check() { # $1 label, $2 expected, $3 got
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-52s | wire %s | %s\n' "$1" "$3" "$r"
  }
  me=$(hostname)
  PEER=$1
  peer_name=${PEER%@*}
  send() { ./reprieve-herd send -n "$1" -k "$HERD/$2.key" -r "$HERD/roster" "$PEER" "$3" 2>&1 | tail -1; }
  forge() { ./herd_forge "$1" "$me" "$HERD/$me.key" "$HERD/roster" "$PEER" "$2" $3 2>&1 | tail -1; }
  echo "-- every answer on the wire is the same line, whatever happened"
  check "a name in no roster" RECEIVED "$(send vehicle-z intruder export.case)"
  check "$me's name, another key" RECEIVED "$(send $me intruder export.case)"
  check "signed as the receiver itself" RECEIVED "$(send $peer_name intruder export.case)"
  check "one ciphertext byte changed" RECEIVED "$(forge flip export.case)"
  check "a captured transfer replayed" RECEIVED "$(forge replay export.case)"
  check "a transfer sealed for vehicle-c, relayed" RECEIVED "$(forge relay export.case vehicle-c)"
  check "one byte over the body limit declared" RECEIVED "$(forge oversize export.case)"
  check "half the body, then the connection closes" RECEIVED "$(forge truncate export.case)"
  echo "-- signed by $me, so each one reaches /dev/reprieve/import"
  check "the peer's own case sent back" RECEIVED "$(send $me $me export.case)"
  check "a forged good tag, well formed" RECEIVED "$(send $me $me forged/accept-unarmed-forged-good-tag.case)"
  for f in forged/reject-*.case; do
    name=$(basename $f .case)
    case $name in
      # over the case-file limit: the sender will not send it at all
      reject-EFBIG-*) check "$name" "NOT SENT $f is over 270336 bytes" "$(send $me $me $f)" ;;
      *) check "$name" RECEIVED "$(send $me $me $f)" ;;
    esac
  done
  echo "forge: $fails failed"
  ;;
slow)
  ./herd_forge slow "$(hostname)" "$HERD/$(hostname).key" "$HERD/roster" "$1" export.case "$2" > "slow-$3.log" 2>&1 < /dev/null &
  ;;
proxy)
  rm -f "proxy-$1.log"
  ./herd_proxy "$1" "$2" "$3" "$4" > "proxy-$1.log" 2>&1 < /dev/null &
  sleep 0.3
  ;;
slayforg)
  slay -f herd_forge 2>/dev/null || true
  ;;
serveonly)
  key=$1
  [ -n "$3" ] && key=$3
  slay -f reprieve-herd 2>/dev/null
  k=0; while pidin -p reprieve-herd -f a | grep -q '[0-9]' && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  # keep the log of the process being replaced: the reasons in it are still
  # this vehicle's record of what it refused
  [ -f herd-serve.log ] && mv herd-serve.log herd-serves.prev.log
  ./reprieve-herd serve -n "$1" -k "$HERD/$key.key" -r "$HERD/roster" -l "$2" > herd-serve.log 2>&1 < /dev/null &
  waitfor 1 herd-serve.log "listening" || { echo "herd serve did not start"; cat herd-serve.log; exit 1; }
  ;;
impostor)
  ./herd_proxy impostor "$1" "$2" "$HERD/$3.key" > impostor.log 2>&1 < /dev/null &
  sleep 0.2
  ;;
capture)
  plain=$(grep -c -e REPRIEVE-CASE -e "request: " "$1.up" "$1.down" 2>/dev/null | awk -F: '{s+=$2} END {print s+0}')
  echo "  proxy carried $(cat $1.up $1.down 2>/dev/null | wc -c | tr -d ' ') bytes; case plaintext found: $plain"
  ;;
case)
  grep "^$2: " /dev/reprieve/cases/$1 | sed "s/^$2: //"
  ;;
counts)
  slay -s SIGTERM -f reprieve-herd 2>/dev/null
  k=0; while pidin -p reprieve-herd -f a | grep -q '[0-9]' && [ $k -lt 200 ]; do sleep 0.05; k=$((k+1)); done
  stop_stack
  waitfor 1 tuner.log "^TUNER received"
  waitfor 1 headunit.log "^HEADUNIT"
  slay -f reprieved 2>/dev/null
  LOG=$SPOOL/reprieved.log
  segv() { cat "$@" 2>/dev/null | grep -c '^139$'; }
  echo "== $1"
  if [ -f scene2-tuner.log ]; then
    echo "scene 2 (no Reprieve): service SIGSEGV $(segv scene2-radio_exits.log)"
    grep "^TUNER received" scene2-tuner.log | sed 's/^/scene 2 /'
    grep "^HEADUNIT" scene2-headunit.log | sed 's/^/scene 2 /; s/ pid=[0-9]*//; s/ parsed=[0-9]*//; s/ title=.*//'
  fi
  echo "service SIGSEGV $(segv radio_exits.log)"
  if [ -f "$LOG" ]; then
    echo "reprieved: cases $(grep -c '^case' $LOG), recovered $(grep -c 'RECOVERED via' $LOG), lost $(grep -c LOST $LOG), imports stored $(grep -c 'import: stored' $LOG), imports rejected $(grep -c 'import rejected' $LOG)"
    for m in "$SPOOL"/case-*.meta; do
      [ -f "$m" ] || continue
      echo "  $(basename $m .meta): $(grep '^origin:' $m), $(grep '^status:' $m), $(grep '^armed:' $m)"
    done
    same=0
    for f in "$SPOOL"/case-*.bin; do [ -f "$f" ] && cmp -s "$f" poison.id3 && same=$((same+1)); done
    echo "  case files byte-identical to poison.id3: $same"
  fi
  grep "^TUNER received" tuner.log
  # the head unit's line without the fields that name a process or a moment
  grep "^HEADUNIT" headunit.log | sed 's/ pid=[0-9]*//; s/ parsed=[0-9]*//; s/ title=.*//'
  grep "^HERD-" herd-serves.prev.log herd-serve.log herd-share.log 2>/dev/null | sed 's/^[^:]*://'
  ;;
*)
  echo "unknown step $STEP"; exit 2
  ;;
esac
