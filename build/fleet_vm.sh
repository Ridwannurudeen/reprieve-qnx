#!/bin/bash
#
# The two fleet guests, vehicle-a and vehicle-b. Run inside WSL as arsandbox:
#   bash build/fleet_vm.sh create a|b   # build the image in ~/vm-fleet-<v> with mkqnximage
#   bash build/fleet_vm.sh boot a|b     # boot it and bring up the fleet segment
#   bash build/fleet_vm.sh stop a|b
#
# Each guest has two NICs:
#   vtnet0  QEMU user networking; ssh forwarded from 127.0.0.1:2224 (a) or :2225 (b)
#   vtnet1  the fleet segment: a virtual Ethernet cable between the two guests,
#           a QEMU dgram netdev on host UDP ports 47711 (a) and 47712 (b), each
#           guest sending its frames to the other's port. The guest addresses it
#           statically: 10.77.0.1 (a) and 10.77.0.2 (b).
# Why a cable and not a QEMU multicast netdev (-netdev socket,mcast=...): with
# mcast, a guest also receives every frame it sends itself, so a tower on one
# vehicle delivered each tag twice to that vehicle's tuner (once by local
# multicast loopback, once echoed back by QEMU). A real switch does not do that.
# The segment carries the tower's UDP multicast and the case sharing between
# vehicles; nothing on it is routed to the host or beyond.
set -e

ACTION=$1
V=$2
case "$V" in
    a) PORT=2224; SEG_IP=10.77.0.1; SEG_MAC=52:54:00:77:00:01; SEG_LOCAL=47711; SEG_PEER=47712 ;;
    b) PORT=2225; SEG_IP=10.77.0.2; SEG_MAC=52:54:00:77:00:02; SEG_LOCAL=47712; SEG_PEER=47711 ;;
    *) echo "usage: fleet_vm.sh create|boot|stop a|b" >&2; exit 2 ;;
esac
DIR=/home/arsandbox/vm-fleet-$V
SSHOPT="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"

case "$ACTION" in
create)
    source /home/arsandbox/qnx800/qnxsdp-env.sh >/dev/null
    mkdir -p "$DIR"
    cd "$DIR"
    mkqnximage --noprompt --type=qemu --arch=x86_64 --ssh-ident=/home/arsandbox/.ssh/id_ed25519.pub \
        --secure-procfs=no --cpu=4 --ram=2G --hostname=vehicle-$V
    ;;
boot)
    cd "$DIR"
    if [ -f output/qemu.pid ] && kill -0 "$(cat output/qemu.pid)" 2>/dev/null; then
        echo "vehicle-$V already running (pid $(cat output/qemu.pid))"
    else
        qemu-system-x86_64 -daemonize -pidfile output/qemu.pid -display none -serial file:output/serial.log \
          -smp 4 -enable-kvm -cpu host -m 2G \
          -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
          -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=net0 \
          -netdev dgram,id=net1,local.type=inet,local.host=127.0.0.1,local.port=$SEG_LOCAL,remote.type=inet,remote.host=127.0.0.1,remote.port=$SEG_PEER \
          -device virtio-net-pci,netdev=net1,mac=$SEG_MAC \
          -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
          -kernel output/ifs.bin $(cat output/build/qemu_options)
        echo "vehicle-$V started"
    fi
    k=0
    until ssh $SSHOPT -p $PORT root@127.0.0.1 true 2>/dev/null; do
        k=$((k+1))
        if [ $k -ge 60 ]; then
            echo "vehicle-$V: no ssh on 127.0.0.1:$PORT" >&2
            tail -20 output/serial.log >&2
            exit 1
        fi
        sleep 2
    done
    # The image's start-up only configures vtnet0; the segment address is set here.
    ssh $SSHOPT -p $PORT root@127.0.0.1 "ifconfig vtnet1 $SEG_IP/24 up && ifconfig vtnet1"
    echo "vehicle-$V up: ssh 127.0.0.1:$PORT, segment $SEG_IP"
    ;;
stop)
    cd "$DIR"
    if [ -f output/qemu.pid ] && kill -0 "$(cat output/qemu.pid)" 2>/dev/null; then
        kill "$(cat output/qemu.pid)"
        echo "vehicle-$V stopped"
    else
        echo "vehicle-$V not running"
    fi
    ;;
*)
    echo "usage: fleet_vm.sh create|boot|stop a|b" >&2
    exit 2
    ;;
esac
