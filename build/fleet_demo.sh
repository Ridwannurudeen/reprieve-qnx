#!/bin/bash
#
# The fleet demo: two vehicles, one tower, the Herd. Run inside WSL as arsandbox,
# with both guests booted (build/fleet_vm.sh boot a; build/fleet_vm.sh boot b):
#   bash build/fleet_demo.sh             # build once for both, then run
#   bash build/fleet_demo.sh --no-build  # run on the binaries already copied
# Counts only. The steps on each vehicle are build/fleet_guest.sh.
#
# The tower sends a burst of BURST good tags and then waits for SIGUSR1; each
# SIGUSR1 sends the poison followed by the next burst. Nothing else goes on the
# wire, so every tag count below is exact, the same run after run.
#
# Scene 2, two vehicles, one broadcast: vehicle-a runs the stack with a plain
# relaunch loop and NO Reprieve; vehicle-b runs it under reprieved. The tower (on
# vehicle-a's segment address) multicasts to both tuners. vehicle-a's service
# dies on every poison; vehicle-b's dies once, then refuses it at the door while
# the service and its clients stay up.
#
# Scene 3, the Herd: vehicle-b shares its case over the segment; vehicle-a, which
# then starts Reprieve, imports it as IMPORTED, UNPROVEN, not armed. Forged and
# tampered transfers are rejected across the wire. Then the poison comes once
# more: the unarmed import refuses nothing, so vehicle-a's service dies once,
# under its own reprieved this time, and refuses it from then on; its own case
# goes back to vehicle-b, which already has it. An imported case arms only after
# a re-proof on the importing vehicle (item 3), which is not built.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
export REPRIEVE_WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-fleet-build}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/fleet}
GDIR=$REPRIEVE_GUEST_DIR
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
A_IP=10.77.0.1
B_IP=10.77.0.2
POISONS=4
BURST=3   # must match BURST in build/fleet_guest.sh

a() { ssh $SSHOPT -p 2224 root@127.0.0.1 "sh $GDIR/fleet_guest.sh $*"; }
b() { ssh $SSHOPT -p 2225 root@127.0.0.1 "sh $GDIR/fleet_guest.sh $*"; }

if [ "$1" != --no-build ]; then
    bash "$SRC/build/build_fleet.sh"
fi

echo "== the fleet: one build on both vehicles"
a reset
b reset
if [ "$(a hash)" != "$(b hash)" ]; then
    echo "the vehicles run different binaries:"; a hash; b hash; exit 1
fi
a hash | sed 's/^/  same on both: /'

echo "== scene 2: two vehicles, one broadcast"
a plain $A_IP
b reprieve $B_IP
a tower $A_IP
a waitfor tuner.log "': ok$'" $BURST
b waitfor tuner.log "': ok$'" $BURST
for i in $(seq 1 $POISONS); do
    a poison $i
    # vehicle-a's service died under it and the tuner reconnected
    a waitfor tuner.log reopened $i
    if [ $i -eq 1 ]; then
        b waitfor tuner.log reopened 1
    else
        b waitfor tuner.log REFUSED $((i - 1))
    fi
    # both services carry on: the tower's burst of good tags parsed on each
    a waitfor tuner.log "': ok$'" $((BURST * (i + 1)))
    b waitfor tuner.log "': ok$'" $((BURST * (i + 1)))
    echo "  poison $i sent"
done
a tower-stop
echo "vehicle-a (no Reprieve):"
a snapshot
echo "vehicle-b (Reprieve):"
b snapshot

echo "== scene 3: the Herd"
# Each vehicle makes its own key; only public keys leave it. The roster pins them.
pub_a=$(a keys vehicle-a)
pub_b=$(b keys vehicle-b)
a keys intruder > /dev/null
printf 'vehicle-a %s\nvehicle-b %s\n' "$pub_a" "$pub_b" > "$REPRIEVE_WORK/roster"
scp $SSHOPT -P 2224 "$REPRIEVE_WORK/roster" root@127.0.0.1:"$GDIR"/herd/roster > /dev/null
scp $SSHOPT -P 2225 "$REPRIEVE_WORK/roster" root@127.0.0.1:"$GDIR"/herd/roster > /dev/null
echo "roster: vehicle-a and vehicle-b pinned on both; the intruder key is in no roster"

b herd vehicle-b $B_IP vehicle-a@$A_IP
b waitfor herd-share.log "'case 0 -> vehicle-a: no answer'" 1
echo "vehicle-b: case 0 waits for vehicle-a, which is not listening yet"
a join $A_IP
a herd vehicle-a $A_IP vehicle-b@$B_IP
b waitfor herd-share.log "'case 0 -> vehicle-a: STORED'" 1
echo "vehicle-b: case 0 -> vehicle-a: STORED"
echo "vehicle-a's case 0: origin $(a case 0 origin), status $(a case 0 status), armed $(a case 0 armed)"

echo "-- forged and tampered cases, vehicle-a -> vehicle-b"
ssh $SSHOPT -p 2225 root@127.0.0.1 "cat /dev/reprieve/cases/0" > "$REPRIEVE_WORK/fleet-export.case"
rm -rf "$REPRIEVE_WORK/fleet-forged"
mkdir -p "$REPRIEVE_WORK/fleet-forged"
python3 "$SRC/tools/make_case_files.py" "$REPRIEVE_WORK/fleet-export.case" "$REPRIEVE_WORK/good.id3" \
    "$REPRIEVE_WORK/fleet-forged" > /dev/null
ssh $SSHOPT -p 2224 root@127.0.0.1 "rm -rf $GDIR/forged; mkdir -p $GDIR/forged"
scp $SSHOPT -P 2224 "$REPRIEVE_WORK"/fleet-forged/*.case root@127.0.0.1:"$GDIR"/forged/ > /dev/null
scp $SSHOPT -P 2224 "$REPRIEVE_WORK/fleet-export.case" root@127.0.0.1:"$GDIR"/export.case > /dev/null
okb=$(b count tuner.log "': ok$'")
a tower $A_IP
a waitfor tuner.log "': ok$'" $BURST
b waitfor tuner.log "': ok$'" $((okb + BURST))
a forge vehicle-b@$B_IP
echo "vehicle-b's forged good tag: $(b case 1 origin), $(b case 1 status), armed $(b case 1 armed)"

echo "-- the poison again"
refb=$(b count tuner.log REFUSED)
a poison 1
a waitfor tuner.log reopened 1
b waitfor tuner.log REFUSED $((refb + 1))
echo "  vehicle-a: the unarmed import refused nothing; the service died; its own case is armed: $(a case 1 armed)"
a waitfor tuner.log "': ok$'" $((BURST * 2))
b waitfor tuner.log "': ok$'" $((okb + BURST * 2))
a waitfor herd-share.log "'case 1 -> vehicle-b'" 1
echo "  vehicle-a shared it: $(ssh $SSHOPT -p 2224 root@127.0.0.1 "grep -h 'case 1 -> vehicle-b' $GDIR/herd-share.log")"

a poison 2
a waitfor tuner.log REFUSED 1
b waitfor tuner.log REFUSED $((refb + 2))
a waitfor tuner.log "': ok$'" $((BURST * 3))
b waitfor tuner.log "': ok$'" $((okb + BURST * 3))
echo "  vehicle-a: refused at the door; both services still parse every good tag"
a tower-stop

echo "== counts"
a counts vehicle-a
b counts vehicle-b
