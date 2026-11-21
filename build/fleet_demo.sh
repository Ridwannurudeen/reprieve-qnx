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
# then starts Reprieve, imports it as IMPORTED, UNPROVEN, not armed. Every wire
# fault and both on-path attacks are tried against a channel that authenticates
# both vehicles and encrypts the case. Then the keys are rotated and revoked in
# the roster, with no restart on the receiving side. Then the poison comes once
# more: the unarmed import refuses nothing, so vehicle-a's service dies once,
# under its own reprieved this time, and refuses it from then on; its own case
# goes back to vehicle-b, which already has it. An imported case arms only after
# a re-proof on the importing vehicle (item 3), which is not built.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
export REPRIEVE_WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-fleet-build}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/fleet}
GDIR=$REPRIEVE_GUEST_DIR
export REPRIEVE_FLEET_PORT_A=${REPRIEVE_FLEET_PORT_A:-2224}
export REPRIEVE_FLEET_PORT_B=${REPRIEVE_FLEET_PORT_B:-2225}
PORT_A=$REPRIEVE_FLEET_PORT_A
PORT_B=$REPRIEVE_FLEET_PORT_B
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
A_IP=10.77.0.1
B_IP=10.77.0.2
POISONS=4
BURST=3   # must match BURST in build/fleet_guest.sh

a() { ssh $SSHOPT -p $PORT_A root@127.0.0.1 "sh $GDIR/fleet_guest.sh $*"; }
b() { ssh $SSHOPT -p $PORT_B root@127.0.0.1 "sh $GDIR/fleet_guest.sh $*"; }

if [ "$1" != --no-build ]; then
    # A binary that is still running cannot be overwritten on QNX, so stop
    # whatever an earlier run left, with the script already on the guests.
    a reset > /dev/null 2>&1 || true
    b reset > /dev/null 2>&1 || true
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
pub_m=$(b keys vehicle-m)
a keys intruder > /dev/null
roster() {
    printf "$1" > "$REPRIEVE_WORK/roster"
    scp $SSHOPT -P $PORT_A "$REPRIEVE_WORK/roster" root@127.0.0.1:"$GDIR"/herd/roster > /dev/null
    scp $SSHOPT -P $PORT_B "$REPRIEVE_WORK/roster" root@127.0.0.1:"$GDIR"/herd/roster > /dev/null
}
roster "vehicle-a $pub_a\nvehicle-b $pub_b\nvehicle-m $pub_m\n"
echo "roster: vehicle-a and vehicle-b pinned on both; the intruder key is in no roster"

b herd vehicle-b $B_IP vehicle-a@$A_IP
b waitfor herd-share.log "'case 0 -> vehicle-a: no answer'" 1
echo "vehicle-b: case 0 waits for vehicle-a, which is not listening yet"
a join $A_IP
a herd vehicle-a $A_IP vehicle-b@$B_IP
b waitfor herd-share.log "'case 0 -> vehicle-a: RECEIVED'" 1
echo "vehicle-b: case 0 -> vehicle-a: RECEIVED"
echo "vehicle-a's case 0: origin $(a case 0 origin), status $(a case 0 status), armed $(a case 0 armed)"

echo "-- forged and tampered cases, vehicle-a -> vehicle-b"
ssh $SSHOPT -p $PORT_B root@127.0.0.1 "cat /dev/reprieve/cases/0" > "$REPRIEVE_WORK/fleet-export.case"
rm -rf "$REPRIEVE_WORK/fleet-forged"
mkdir -p "$REPRIEVE_WORK/fleet-forged"
python3 "$SRC/tools/make_case_files.py" "$REPRIEVE_WORK/fleet-export.case" "$REPRIEVE_WORK/good.id3" \
    "$REPRIEVE_WORK/fleet-forged" > /dev/null
ssh $SSHOPT -p $PORT_A root@127.0.0.1 "rm -rf $GDIR/forged; mkdir -p $GDIR/forged"
scp $SSHOPT -P $PORT_A "$REPRIEVE_WORK"/fleet-forged/*.case root@127.0.0.1:"$GDIR"/forged/ > /dev/null
scp $SSHOPT -P $PORT_A "$REPRIEVE_WORK/fleet-export.case" root@127.0.0.1:"$GDIR"/export.case > /dev/null
okb=$(b count tuner.log "': ok$'")
a tower $A_IP
a waitfor tuner.log "': ok$'" $BURST
b waitfor tuner.log "': ok$'" $((okb + BURST))
before=$(b reasoncount)
a forge vehicle-b@$B_IP
after=$(b reasoncount)

# What vehicle-b logged for each of those transfers, in the order they arrived.
# Each line is the refusal or import result that stayed on vehicle-b; the
# sender saw the one answer above.
expected="REJECTED unknown signer
REJECTED bad signature
REJECTED signed as this vehicle
REJECTED the body does not decrypt
REJECTED File exists
REJECTED bad signature
REJECTED bad signature
REJECTED size 270337 outside 1 to 270336
REJECTED the peer closed
REJECTED File exists
STORED"
for f in "$REPRIEVE_WORK"/fleet-forged/reject-*.case; do
    case "$(basename "$f" .case)" in
    reject-EINVAL-*) expected="$expected
REJECTED Invalid argument" ;;
    reject-EBADMSG-*) expected="$expected
REJECTED Bad message" ;;
    reject-ENOENT-*) expected="$expected
REJECTED No such file or directory" ;;
    # over the case-file limit: the sender will not send it, so nothing reaches the receiver
    reject-EFBIG-*) ;;
    # no final end line: refused before the import sees it
    reject-ATCLOSE-*) expected="$expected
REJECTED no end line" ;;
    esac
done
got=$(b reasons $((after - before)))
if [ "$got" = "$expected" ]; then
    echo "vehicle-b's log, one reason per transfer, in order: $(($(echo "$expected" | wc -l))) lines, PASS"
else
    echo "vehicle-b's log does not match the design:"
    diff <(echo "$expected") <(echo "$got") || true
    exit 1
fi
echo "vehicle-b's forged good tag: $(b case 1 origin), $(b case 1 status), armed $(b case 1 armed)"

echo "-- revocation and rotation, with no restart on vehicle-a"
pub_b2=$(b keys vehicle-b-next)
roster "vehicle-a $pub_a\nvehicle-b $pub_b revoked\nvehicle-b $pub_b2 active\nvehicle-m $pub_m\n"
echo "roster now: $(a roster | tr '\n' ';')"
echo "vehicle-a, still running, sending to vehicle-b's revoked key: $(a send vehicle-a vehicle-a vehicle-b@$B_IP export.case)"
b serveonly vehicle-b $B_IP vehicle-b-next
echo "vehicle-b restarted under its new key; a transfer to it: $(a send vehicle-a vehicle-a vehicle-b@$B_IP export.case)"
before=$(a reasoncount)
echo "vehicle-b's old key, a valid signature over a valid channel: $(b send vehicle-b vehicle-b vehicle-a@$A_IP poison.id3)"
echo "  vehicle-a logged: $(a reasons $(( $(a reasoncount) - before )))"

echo "-- an on-path attacker"
a proxy relay 10.77.0.1:5012 $B_IP:5011 cap
echo "a transfer through a proxy that copies every byte: $(a send vehicle-a vehicle-a vehicle-b@10.77.0.1:5012 export.case)"
a capture cap
a proxy tamper 10.77.0.1:5012 $B_IP:5011 tcap
before=$(b reasoncount)
echo "a transfer through a proxy that changes one byte: $(a send vehicle-a vehicle-a vehicle-b@10.77.0.1:5012 export.case)"
echo "  vehicle-b logged: $(b reasons $(( $(b reasoncount) - before )))"
b impostor 10.77.0.2:5013 vehicle-b vehicle-m
echo "a roster member greeting as vehicle-b: $(a send vehicle-a vehicle-a vehicle-b@10.77.0.2:5013 export.case)"
echo "  $(b count impostor.log "'sent 0 byte'") of 1 impostor runs saw nothing after the hello"

echo "-- a slow peer cannot hold the fleet"
stalled=$(b count herd-serve.log "'the peer stalled'")
a slow vehicle-b@$B_IP 10 s1
a slow vehicle-b@$B_IP 10 s2
a slow vehicle-b@$B_IP 10 s3
sleep 0.5
echo "a transfer while three connections are stalled: $(a send vehicle-a vehicle-a vehicle-b@$B_IP export.case)"
echo "  stalled peers finished before it: $(a count slow-s1.log "'SLOW done'") $(a count slow-s2.log "'SLOW done'") $(a count slow-s3.log "'SLOW done'")"
sleep 9
echo "  after the deadline: $(a count slow-s1.log "'SLOW done'") $(a count slow-s2.log "'SLOW done'") $(a count slow-s3.log "'SLOW done'") done, vehicle-b dropped $(( $(b count herd-serve.log "'the peer stalled'") - stalled )) of 3 as stalled"
cap=$(b count herd-serve.log "'rejected at the cap'")
for i in 1 2 3 4 5 6 7 8; do a slow vehicle-b@$B_IP 30 c$i; done
sleep 1
echo "a ninth connection while eight are stalled: $(a send vehicle-a vehicle-a vehicle-b@$B_IP export.case)"
echo "  vehicle-b refused at its cap: $(( $(b count herd-serve.log "'rejected at the cap'") - cap )) of 1"
a slayforg
sleep 0.5
echo "after the stalled peers are gone: $(a send vehicle-a vehicle-a vehicle-b@$B_IP export.case)"

echo "-- the poison again"
refb=$(b count tuner.log REFUSED)
a poison 1
a waitfor tuner.log reopened 1
b waitfor tuner.log REFUSED $((refb + 1))
echo "  vehicle-a: the unarmed import refused nothing; the service died; its own case is armed: $(a case 1 armed)"
a waitfor tuner.log "': ok$'" $((BURST * 2))
b waitfor tuner.log "': ok$'" $((okb + BURST * 2))
a waitfor herd-share.log "'case 1 -> vehicle-b'" 1
echo "  vehicle-a shared it: $(ssh $SSHOPT -p $PORT_A root@127.0.0.1 "grep -h 'case 1 -> vehicle-b' $GDIR/herd-share.log")"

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
