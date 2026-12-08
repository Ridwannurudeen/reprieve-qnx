#!/bin/sh
# The stored-poison boot loop, run inside the QNX guest. Counts only.
# Usage: sh bootloop_trials.sh <dir>
#
# victim/radio_rm.c's opt-in store=<path> persists each admitted tag before the
# parse and re-reads it at start-up. A poison that kills the service is
# therefore re-read on every restart and loops the service 3/3 times without
# Reprieve. With reprieved, start 1 captures the poison (its worker's ledger
# slot names it, and the single sender is attributed by the client route) and
# arms it; start 2 refuses the stored poison at start-up and serves; and after
# a supervisor restart (a reboot simulation) it still refuses and serves.
DIR=$1
cd "$DIR"
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ]; then
  echo 'bootloop trials run on the image without a security policy: the victim has no filesystem write to persist its store' >&2
  exit 2
fi
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-bootloop
STORE=$DIR/bootloop.store
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %8s | got %8s | %s\n' "$1" "$2" "$3" "$r"
}

die() {
    echo "bootloop trials: $*" >&2
    exit 1
}

sup_start() { # $1 = fresh (optional): empty the spool first
    slay -f reprieved 2>/dev/null
    slay -f dumper 2>/dev/null
    k=0; while [ -e /dev/reprieve/import ] && [ "$k" -lt 50 ]; do sleep 0.02; k=$((k+1)); done
    [ "$1" = fresh ] && { rm -rf "$SPOOL"; mkdir -p "$SPOOL"; }
    mkdir -p "$SPOOL"
    $R_SUP ./reprieved $R_CASES "$SPOOL" > reprieved.out 2>&1 &
    SUP=$!
    k=0
    while { ! grep -q READY reprieved.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    grep -q READY reprieved.out && [ -e /dev/reprieve/import ] || { cat reprieved.out; die "supervisor did not start"; }
}

sup_stop() {
    kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; SUP=
    k=0; while [ -e /dev/reprieve/import ] && [ "$k" -lt 50 ]; do sleep 0.02; k=$((k+1)); done
}

# One unmanaged service instance with the given radio_rm arguments; sets SVC.
start_once() {
    $R_RADIO ./radio_rm "$@" > radio.out 2>&1 < /dev/null &
    SVC=$!
    k=0; while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ -e /dev/radio ] || { cat radio.out; die "radio service did not start"; }
}

# Launch only: for a service that re-reads a stored poison and dies at start-up
# before it can be observed serving. wait_death() then waits for the crash.
start_raw() {
    $R_RADIO ./radio_rm "$@" > radio.out 2>&1 < /dev/null &
    SVC=$!
}

stop_once() {
    kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; SVC=
    k=0; while [ -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

# Wait for SVC to die and /dev/radio to go; sets DSTATUS (139 = SIGSEGV).
wait_death() {
    k=0; while kill -0 "$SVC" 2>/dev/null && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    if kill -0 "$SVC" 2>/dev/null; then DSTATUS=alive; return; fi
    wait "$SVC" 2>/dev/null; DSTATUS=$?; SVC=
    k=0; while [ -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

send() { # $1 tag file
    out=$($R_SEND ./radio_rm_write "$1" -1 2>&1)
    case "$out" in
        *"Bad message"*) echo refused ;;
        *"wrote"*) echo ok ;;
        *) echo lost ;;
    esac
}

key() { grep "^$2: " "$SPOOL/case-$1.meta" | sed "s/^$2: //"; }
same() { cmp -s "$SPOOL/case-$1.bin" "$2" && echo same || echo differs; }
up() { kill -0 "$SVC" 2>/dev/null && echo yes || echo no; }
metas() { ls "$SPOOL" | grep -c '^case-[0-9]*\.meta$'; }

echo "== without Reprieve: a stored poison loops the service 3/3 times"
rm -rf "$SPOOL"; rm -f "$STORE" radio.out radio.err
slay -f radio_rm reprieved 2>/dev/null
k=0; while [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; do sleep 0.05; k=$((k+1)); [ "$k" -lt 100 ] || break; done

start_once ledger store="$STORE"
check "a poison is admitted (no supervisor), stored, and kills the service" lost "$(send poison.id3)"
wait_death
check "  the service died by a fault (start 1)" 139 "$DSTATUS"
check "  the poison is on disk" same "$(cmp -s "$STORE" poison.id3 && echo same)"

start_raw ledger store="$STORE"
wait_death
check "  the stored poison is re-read at start 2 and kills it again" 139 "$DSTATUS"

start_raw ledger store="$STORE"
wait_death
check "  and again at start 3: 3/3 deaths" 139 "$DSTATUS"
slay -f radio_rm 2>/dev/null
k=0; while [ -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done

echo "== with Reprieve: captured and armed on start 1, refused from start 2"
rm -rf "$SPOOL"; rm -f "$STORE"
mkdir -p "$SPOOL"
sup_start fresh
start_once ledger store="$STORE"
check "start 1: a poison is stored and kills the service" lost "$(send poison.id3)"
wait_death
check "  the service died by a fault" 139 "$DSTATUS"
check "  the case is recovered and armed, sender named" "client yes" "$(key 0 route) $(key 0 armed)"
check "  case-0.bin is the poison, byte for byte" same "$(same 0 poison.id3)"

start_once ledger store="$STORE"
sleep 0.3
check "start 2 refuses the stored poison and stays up" yes "$(up)"
check "  the door refused it at start-up: still one case" 1 "$(metas)"
check "  and serves a good tag" ok "$(send good.id3)"
stop_once

# Reboot simulation: the poison is still the stored payload (re-placed as it
# would sit on the medium), and the supervisor and service both restart.
cp poison.id3 "$STORE"
sup_stop
sup_start
start_once ledger store="$STORE"
sleep 0.3
check "after a supervisor restart it still refuses the stored poison" yes "$(up)"
check "  and still serves a good tag" ok "$(send good.id3)"
stop_once
sup_stop

rm -f bootloop.store radio.out radio.err reprieved.out
echo "== bootloop: $fails failed"
[ "$fails" -eq 0 ]
