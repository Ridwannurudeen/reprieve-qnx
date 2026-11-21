#!/bin/bash
#
# Units for the antidote trials: QNX guests made from one base image, each a
# qcow2 overlay, so the base is never written and the disk cost is per overlay.
# Run inside WSL as arsandbox:
#   bash build/antidote_vm.sh create <n>          # a fresh overlay for unit n (1 to 4)
#   bash build/antidote_vm.sh boot <n> segment    # unit n on the shared one-way segment
#   bash build/antidote_vm.sh boot <n> cable      # unit 1 or 2 as vehicle-a or vehicle-b
#                                                 # of build/fleet_demo.sh
#   bash build/antidote_vm.sh stop <n>            # by its own pidfile
#
# Unit n: overlay $REPRIEVE_UNIT_PREFIX0n/output/wall.qcow2 on the raw disk of
# $REPRIEVE_UNIT_BASE (a mkqnximage x86_64 image), ssh on 127.0.0.1:$((2239 + n)),
# $REPRIEVE_UNIT_MEM of memory (default 512M). Its second NIC is one of:
#   segment  a QEMU multicast socket on host UDP 230.0.77.20:47720 that every unit
#            joins: the operator's one-way group and the station's broadcast share
#            it, as they would share one medium. Unit n is 10.78.0.n.
#   cable    the fleet demo's point-to-point cable (host UDP 47721 and 47722),
#            10.77.0.1 (a) and 10.77.0.2 (b), with the fleet demo's hostnames.
# On the segment a guest also receives the frames it sends itself, so a
# transmitter on a unit must not be heard by a receiver on that same unit; the
# trials put the station and the operator on unit 1 and receivers on the others.
set -e

ACTION=$1
N=$2
case "$N" in
    1|2|3|4) ;;
    *) echo "usage: antidote_vm.sh create|boot|stop <1-4> [segment|cable]" >&2; exit 2 ;;
esac
BASE=${REPRIEVE_UNIT_BASE:-/home/arsandbox/vm-lane-b}
DIR=${REPRIEVE_UNIT_PREFIX:-/home/arsandbox/vm-wall-}0$N
MEM=${REPRIEVE_UNIT_MEM:-512M}
PORT=$((2239 + N))
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"

running() {
    [ -f "$DIR/output/qemu.pid" ] && kill -0 "$(cat "$DIR/output/qemu.pid")" 2>/dev/null
}

# Every overlay reads the base's disk as it is; a base booted on its own would
# change it under them. Refuse while it runs, and keep its disk read-only (make
# it writable again by hand only to rebuild or boot the base itself).
base_guard() {
    if { [ -f "$BASE/output/qemu.pid" ] && kill -0 "$(cat "$BASE/output/qemu.pid")" 2>/dev/null; } ||
       pgrep -f "file=$BASE/output/disk-qemu" > /dev/null; then
        echo "the base $BASE is running; stop it before using its units" >&2
        exit 1
    fi
    chmod a-w "$BASE/output/disk-qemu"
}

case "$ACTION" in
create)
    if running; then echo "unit $N is running; stop it first" >&2; exit 1; fi
    base_guard
    mkdir -p "$DIR/output"
    rm -f "$DIR/output/wall.qcow2"
    qemu-img create -q -f qcow2 -b "$BASE/output/disk-qemu" -F raw "$DIR/output/wall.qcow2"
    echo "unit $N: fresh overlay $DIR/output/wall.qcow2"
    ;;
boot)
    case "$3" in
    segment)
        NET="socket,id=net1,mcast=230.0.77.20:47720,localaddr=127.0.0.1"
        SEG_IP=10.78.0.$N; SEG_MAC=52:54:00:78:00:0$N; NAME=unit-$N ;;
    cable)
        case "$N" in
        1) NET="dgram,id=net1,local.type=inet,local.host=127.0.0.1,local.port=47721,remote.type=inet,remote.host=127.0.0.1,remote.port=47722"; NAME=vehicle-a ;;
        2) NET="dgram,id=net1,local.type=inet,local.host=127.0.0.1,local.port=47722,remote.type=inet,remote.host=127.0.0.1,remote.port=47721"; NAME=vehicle-b ;;
        *) echo "the cable joins units 1 and 2 only" >&2; exit 2 ;;
        esac
        SEG_IP=10.77.0.$N; SEG_MAC=52:54:00:77:00:0$N ;;
    *) echo "usage: antidote_vm.sh boot <1-4> segment|cable" >&2; exit 2 ;;
    esac
    if running; then
        echo "unit $N already running (pid $(cat "$DIR/output/qemu.pid"))"
    else
        base_guard
        test -s "$DIR/output/wall.qcow2"
        qemu-system-x86_64 -daemonize -pidfile "$DIR/output/qemu.pid" -display none \
          -serial "file:$DIR/output/serial.log" -smp 2 -enable-kvm -cpu host -m "$MEM" \
          -drive "file=$DIR/output/wall.qcow2,if=ide,format=qcow2" \
          -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=net0 \
          -netdev "$NET" -device "virtio-net-pci,netdev=net1,mac=$SEG_MAC" \
          -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
          -kernel "$BASE/output/ifs.bin" $(cat "$BASE/output/build/qemu_options")
    fi
    k=0
    until ssh $SSHOPT -p $PORT root@127.0.0.1 true 2>/dev/null; do
        k=$((k+1))
        if [ $k -ge 60 ]; then
            echo "unit $N: no ssh on 127.0.0.1:$PORT" >&2
            tail -20 "$DIR/output/serial.log" >&2
            exit 1
        fi
        sleep 2
    done
    # The image's start-up configures only vtnet0, and every overlay carries the
    # base's hostname; both are set here.
    ssh $SSHOPT -p $PORT root@127.0.0.1 "hostname $NAME && ifconfig vtnet1 $SEG_IP/24 up && hostname"
    echo "unit $N up: ssh 127.0.0.1:$PORT, $3 $SEG_IP"
    ;;
stop)
    if running; then
        kill "$(cat "$DIR/output/qemu.pid")"
        rm -f "$DIR/output/qemu.pid"
        echo "unit $N stopped"
    else
        echo "unit $N not running"
    fi
    ;;
*)
    echo "usage: antidote_vm.sh create|boot|stop <1-4> [segment|cable]" >&2
    exit 2
    ;;
esac
