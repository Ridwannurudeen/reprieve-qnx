#!/bin/bash
#
# The antidote across a real segment: one station, one operator, three units.
# Run inside WSL as arsandbox, with units 1 to 4 booted on the segment
# (bash build/antidote_vm.sh boot <n> segment):
#   bash build/antidote_demo.sh             # build once for all four, then run
#   bash build/antidote_demo.sh --no-build  # run on the binaries already copied
# Counts only; exits non-zero on any failed check. The stack steps on each
# guest are build/fleet_guest.sh's, the receiver's build/antidote_unit.sh's.
#
#   unit 1   the station's tower (someone else's broadcast) and the operator's
#            transmitter (its own group); nothing on it receives
#   unit 2,3 on the air from the start: the first poison reaches both at once,
#            and each dies exactly once, then refuses it
#   unit 4   off the air for the first poison; it comes on and takes the
#            antidote, which the operator signed from unit 2's case and sent one
#            way on its own group, while units 2 and 3 already hold that case.
#            Unarmed, as every import is until item 3 exists, the antidote does
#            not stop the next poison: unit 4 dies once, then refuses it.
# The case reaches the operator outside this segment (here: read from unit 2
# over ssh); nothing travels back from a unit.
set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)"
export REPRIEVE_WORK=${REPRIEVE_WORK:-/home/arsandbox/work/reprieve-antidote-demo}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/antidote-demo}
GDIR=$REPRIEVE_GUEST_DIR
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
BURST=3   # must match BURST in build/fleet_guest.sh
OP_IP=10.78.0.1
fails=0

port() { echo $((2239 + $1)); }
f() { n=$1; shift; ssh $SSHOPT -p "$(port $n)" root@127.0.0.1 "sh $GDIR/fleet_guest.sh $*"; }
u() { n=$1; shift; ssh $SSHOPT -p "$(port $n)" root@127.0.0.1 "sh $GDIR/antidote_unit.sh $*"; }

check() {
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-60s | expected %s | got %s | %s\n' "$1" "$2" "$3" "$r"
}

if [ "$1" != --no-build ]; then
    for n in 1 2 3 4; do
        u $n reset > /dev/null 2>&1 || true
        f $n reset > /dev/null 2>&1 || true
    done
    REPRIEVE_GUEST_PORT=$(port 1) bash "$SRC/build/build_antidote.sh"
    FILES="reprieved reprieve-cases radio_rm radio_rm_write tower tuner headunit poison.id3 good.id3 reprieve-antidote antidote_forge"
    for n in 1 2 3 4; do
        ssh $SSHOPT -p "$(port $n)" root@127.0.0.1 "mkdir -p $GDIR"
        if [ $n != 1 ]; then
            (cd "$REPRIEVE_WORK" && scp $SSHOPT -P "$(port $n)" $FILES root@127.0.0.1:"$GDIR"/ > /dev/null)
        fi
        scp $SSHOPT -P "$(port $n)" "$SRC/build/fleet_guest.sh" "$SRC/build/antidote_unit.sh" \
            root@127.0.0.1:"$GDIR"/ > /dev/null
    done
    echo "BUILT once; copied to units 1 to 4 $GDIR"
fi

echo "== four guests, one build"
for n in 1 2 3 4; do
    f $n reset > /dev/null
    u $n reset
done
for n in 2 3 4; do
    if [ "$(u 1 hash)" != "$(u $n hash)" ]; then
        echo "unit $n runs other binaries:"; u 1 hash; u $n hash; exit 1
    fi
done
u 1 hash | sed 's/^/  same on all four: /'
pub=$(u 1 key)
for n in 2 3 4; do u $n pin ops "$pub"; done
echo "the operator's key is pinned on units 2, 3 and 4"

echo "== the first poison: units 2 and 3 on the air, unit 4 off"
for n in 2 3; do
    f $n reprieve 10.78.0.$n > /dev/null
    u $n rx 10.78.0.$n
done
f 1 tower $OP_IP
for n in 2 3; do f $n waitfor tuner.log "': ok$'" $BURST; done
f 1 poison 1
for n in 2 3; do
    f $n waitfor tuner.log reopened 1
    f $n waitfor tuner.log "': ok$'" $((BURST * 2))
done
for n in 2 3; do
    check "unit $n: the poison killed its service once; its own case" "local yes" \
        "$(f $n case 0 origin) $(f $n case 0 armed)"
done

echo "== the operator signs unit 2's case and sends it one way"
ssh $SSHOPT -p "$(port 2)" root@127.0.0.1 "cat /dev/reprieve/cases/0" > "$REPRIEVE_WORK/demo-unit2.case"
scp $SSHOPT -P "$(port 1)" "$REPRIEVE_WORK/demo-unit2.case" root@127.0.0.1:"$GDIR"/unit2.case > /dev/null
u 1 sign 1 unit2.case antidote-1.ad
u 1 forge signature antidote-1.ad forged-1.ad > /dev/null
f 4 reprieve 10.78.0.4 > /dev/null
u 4 rx 10.78.0.4
echo "unit 4 comes on the air: its service runs, the antidote receiver listens"
u 1 send $OP_IP forged-1.ad antidote-1.ad antidote-1.ad
for n in 2 3 4; do u $n waitrx 3; done
target=$(sed -n 's/^binary-sha256: //p' "$REPRIEVE_WORK/demo-unit2.case" | cut -c1-16)
for n in 2 3; do
    check "unit $n: the forged antidote" "from $OP_IP: dropped: forged signature for operator ops" "$(u $n verdicts | sed -n 1p)"
    check "unit $n: the genuine one, for a case it already holds" \
        "from $OP_IP: dropped: operator ops sequence 1: refused by the import: File exists" "$(u $n verdicts | sed -n 2p)"
    check "unit $n: the same datagram again" \
        "from $OP_IP: dropped: operator ops sequence 1 is not after 1 (replayed or older)" "$(u $n verdicts | sed -n 3p)"
done
check "unit 4: the forged antidote" "from $OP_IP: dropped: forged signature for operator ops" "$(u 4 verdicts | sed -n 1p)"
check "unit 4: the genuine one" \
    "from $OP_IP: stored: operator ops sequence 1 target $target, IMPORTED, UNPROVEN, not armed" "$(u 4 verdicts | sed -n 2p)"
check "unit 4: the same datagram again" \
    "from $OP_IP: dropped: operator ops sequence 1 is not after 1 (replayed or older)" "$(u 4 verdicts | sed -n 3p)"
check "unit 4: its case 0" "import IMPORTED, UNPROVEN no" "$(f 4 case 0 origin) $(f 4 case 0 status) $(f 4 case 0 armed)"

# The largest antidote one datagram may carry crosses the segment in fragments:
# the same case padded to the limit, under a new sequence. Every unit already
# holds that case, so each one's import refuses it; what counts is that it
# arrived whole and verified.
want=$((8192 - $(u 1 bytes antidote-1.ad) + $(u 1 bytes unit2.case)))
for i in 1 2; do
    u 1 forge pad unit2.case $want unit2-cap.case > /dev/null
    u 1 sign 2 unit2-cap.case antidote-2.ad > /dev/null
    want=$((want - $(u 1 bytes antidote-2.ad) + 8192))
done
check "the antidote at the datagram limit" 8192 "$(u 1 bytes antidote-2.ad)"
u 1 send $OP_IP antidote-2.ad
for n in 2 3 4; do
    u $n waitrx 4
    check "unit $n: it arrived whole across the segment" \
        "from $OP_IP: dropped: operator ops sequence 2: refused by the import: File exists" "$(u $n verdicts | sed -n 4p)"
done

echo "== the poison again, and once more"
f 1 poison 2
for n in 2 3; do
    f $n waitfor tuner.log REFUSED 1
    f $n waitfor tuner.log "': ok$'" $((BURST * 3))
done
f 4 waitfor tuner.log reopened 1
f 4 waitfor tuner.log "': ok$'" $BURST
check "unit 4: the unarmed antidote refused nothing; its own case" "local yes" "$(f 4 case 1 origin) $(f 4 case 1 armed)"
f 1 poison 3
for n in 2 3; do f $n waitfor tuner.log REFUSED 2; done
f 4 waitfor tuner.log REFUSED 1
for n in 2 3 4; do f $n waitfor tuner.log "': ok$'" $(( n == 4 ? BURST * 2 : BURST * 4 )); done
f 1 tower-stop

echo "== counts"
for n in 2 3 4; do
    echo "-- unit $n"
    u $n rx-stop
    out=$(f $n counts unit-$n)
    echo "$out"
    check "unit $n: its service died exactly once" "service SIGSEGV 1" "$(echo "$out" | grep '^service SIGSEGV')"
done
echo "== antidote demo: $fails failed"
[ "$fails" -eq 0 ]
