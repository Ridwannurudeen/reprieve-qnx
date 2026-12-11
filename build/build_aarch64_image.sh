#!/bin/bash
# Build, boot and stop the plain aarch64le guest image from WSL.
# Usage: bash build/build_aarch64_image.sh build|boot|stop
# The image lives in ~/vm-reprieve-a64 (REPRIEVE_A64_VM moves it) and answers ssh
# on REPRIEVE_GUEST_PORT (default 2222), the port the trial runners read. It
# boots under QEMU TCG with qemu-system-aarch64 from PATH, or the binary named by
# REPRIEVE_QEMU_AARCH64. Build the binaries for it with REPRIEVE_ARCH=aarch64le
# (docs/BUILD.md, "aarch64le").
set -euo pipefail

ACTION=${1:-}
[ "$#" = 1 ] || { echo "usage: $0 build|boot|stop" >&2; exit 2; }
case "$ACTION" in build|boot|stop) ;; *) echo "unknown action: $ACTION" >&2; exit 2 ;; esac
VM=${REPRIEVE_A64_VM:-$HOME/vm-reprieve-a64}
PORT=${REPRIEVE_GUEST_PORT:-2222}
QEMU=${REPRIEVE_QEMU_AARCH64:-qemu-system-aarch64}
DISK=$VM/output/disk-qemu.vmdk
PIDFILE=$VM/output/qemu.pid
MODE=baseline-aarch64le
SSHOPT=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)

process_running() {
    local state
    kill -0 "$1" 2>/dev/null || return 1
    state=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null) || return 1
    [ "$state" != Z ]
}

# A stale or reused pid must never authorize stopping someone else's QEMU: the
# pid must be a qemu-system-aarch64 that holds this image's disk open.
PID=
if [ -f "$PIDFILE" ]; then
    read -r PID < "$PIDFILE"
    case "$PID" in ''|*[!0-9]*) echo "invalid QEMU pid file: $PIDFILE" >&2; exit 1 ;; esac
    if process_running "$PID"; then
        mapfile -d '' -t args < "/proc/$PID/cmdline"
        [ "$(basename "${args[0]}")" = qemu-system-aarch64 ] || { echo "pid $PID is not qemu-system-aarch64" >&2; exit 1; }
        owned=0
        for fd in /proc/"$PID"/fd/*; do
            if [ "$(readlink "$fd")" = "$(readlink -f "$DISK")" ]; then owned=1; break; fi
        done
        [ "$owned" -eq 1 ] || { echo "pid $PID does not own $DISK" >&2; exit 1; }
    else
        PID=
    fi
fi

if [ "$ACTION" = stop ]; then
    if [ -n "$PID" ]; then
        if ! kill "$PID" 2>/dev/null && kill -0 "$PID" 2>/dev/null; then
            echo "could not stop QEMU: $PID" >&2; exit 1
        fi
        for ((i=0; i<600; i++)); do
            process_running "$PID" || break
            sleep 0.1
        done
        if process_running "$PID"; then
            echo "QEMU did not stop: $PID" >&2; exit 1
        fi
    fi
    rm -f "$PIDFILE"
    exit 0
fi
if [ -n "$PID" ]; then
    echo "image is running; first use: $0 stop" >&2
    exit 1
fi

if [ "$ACTION" = build ]; then
    # The SDP environment does not promise compatibility with nounset.
    set +u
    source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
    set -u
    command -v mkqnximage >/dev/null
    test -s "$QNX_TARGET/aarch64le/lib/libintrospection.a"
    test -e "$QNX_TARGET/aarch64le/boot/sys/startup-qemu-virt"
    test -s "$HOME/.ssh/id_ed25519.pub"
    mkdir -p "$VM/local/snippets"
    cd "$VM"
    : > local/snippets/ifs_files.custom
    : > local/snippets/data_files.custom
    : > local/snippets/post_start.custom
    # The same material choices as build_secpol_image.sh baseline, for aarch64le.
    mkqnximage --type=qemu --arch=aarch64le --aarch64-version=8 --cpu=2 --ram=2G --hostname=reprieve-a64 \
        --graphics=no --secpol=no --policy=none \
        --ssh-ident="$HOME/.ssh/id_ed25519.pub" --sshd-pregen=yes \
        --secure-procfs=no --sys-size=32 --data-size=256 --build=all
    printf '%s\n' "$MODE" > output/reprieve-mode
    echo "built $MODE image: $VM"
    exit 0
fi

test -s "$DISK"
test -s "$VM/output/ifs.bin"
if [ "$(cat "$VM/output/reprieve-mode")" != "$MODE" ]; then
    echo "image is not the $MODE image; first: $0 build" >&2
    exit 1
fi
"$QEMU" --version >/dev/null || { echo "$QEMU does not start; set REPRIEVE_QEMU_AARCH64" >&2; exit 1; }
rm -f "$PIDFILE"
# Device order fixes the virtio-mmio slots the image's startup expects: disk,
# then net, then rng.
"$QEMU" -daemonize -pidfile "$PIDFILE" -display none \
    -serial "file:$VM/output/serial.log" \
    -machine virt-4.2 -accel tcg -cpu cortex-a57 -smp 2 -m 2G -kernel "$VM/output/ifs.bin" \
    -drive "file=$DISK,if=none,id=drv0" -device virtio-blk-device,drive=drv0 \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-device,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-device,rng=rng0
# TCG is slow to boot: wait up to 15 minutes for ssh.
for ((i=0; i<180; i++)); do
    if ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 true; then
        echo "booted $MODE image on 127.0.0.1:$PORT"
        exit 0
    fi
    sleep 5
done
echo "guest did not become ready; inspect $VM/output/serial.log" >&2
exit 1
