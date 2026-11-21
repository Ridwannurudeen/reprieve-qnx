#!/bin/bash
# Build and boot only this lane's images from WSL as arsandbox.
# Usage: bash build/build_secpol_image.sh build|boot|stop secure|test-secure|develop|baseline
# Policy images share ~/vm-secpol (:2223); baseline uses its own image (:2227).
# REPRIEVE_SECPOL_VM, REPRIEVE_SECPOL_PORT and REPRIEVE_SECPOL_MEM move the image,
# its ssh port and the guest memory for a lane that runs these on its own guest.
set -euo pipefail

ACTION=${1:-}
MODE=${2:-}
[ "$#" = 2 ] || { echo "usage: $0 build|boot|stop secure|test-secure|develop|baseline" >&2; exit 2; }
case "$ACTION" in build|boot|stop) ;; *) echo "unknown action: $ACTION" >&2; exit 2 ;; esac
case "$MODE" in
    secure|test-secure|develop) VM=$HOME/vm-secpol; PORT=2223 ;;
    baseline) VM=$HOME/vm-secpol-baseline; PORT=2227 ;;
    *) echo "unknown image mode: $MODE" >&2; exit 2 ;;
esac
VM=${REPRIEVE_SECPOL_VM:-$VM}
PORT=${REPRIEVE_SECPOL_PORT:-$PORT}
MEM=${REPRIEVE_SECPOL_MEM:-2G}
SRC=$(cd "$(dirname "$0")/.." && pwd)
DISK=$VM/output/disk-qemu.vmdk
PIDFILE=$VM/output/qemu.pid
SSHOPT=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=2)

process_running() {
    local state
    kill -0 "$1" 2>/dev/null || return 1
    if state=$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null); then
        [ "$state" != Z ]
    else
        # A failed /proc read means exited only if the process is now gone.
        kill -0 "$1" 2>/dev/null
    fi
}

# A stale or reused pid must never authorize stopping another lane's QEMU.
PID=
if [ -f "$PIDFILE" ]; then
    read -r PID < "$PIDFILE"
    case "$PID" in ''|*[!0-9]*) echo "invalid QEMU pid file: $PIDFILE" >&2; exit 1 ;; esac
    if process_running "$PID"; then
        mapfile -d '' -t args < "/proc/$PID/cmdline"
        [ "$(basename "${args[0]}")" = qemu-system-x86_64 ] || { echo "pid $PID is not QEMU" >&2; exit 1; }
        owned=0
        for ((i=1; i<${#args[@]}; i++)); do
            if [ "${args[i-1]}" = -drive ]; then
                drive=${args[i]%%,*}
                drive=${drive#file=}
                if [[ "$drive" != /* ]]; then drive=$(readlink -f "/proc/$PID/cwd")/$drive; fi
                if [ "$(readlink -f "$drive")" = "$(readlink -f "$DISK")" ]; then owned=1; fi
            fi
        done
        # Older boot scripts used relative -drive paths; QEMU daemonization
        # changes its cwd to /. Its open disk descriptor is authoritative.
        if [ "$owned" -eq 0 ]; then
            for fd in /proc/"$PID"/fd/*; do
                if [ "$(readlink "$fd")" = "$DISK" ]; then owned=1; break; fi
            done
        fi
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
        for ((i=0; i<100; i++)); do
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
    echo "image is running; first use: $0 stop $MODE" >&2
    exit 1
fi

if [ "$ACTION" = build ]; then
    # The SDP environment does not promise compatibility with nounset.
    set +u
    source "$HOME/qnx800/qnxsdp-env.sh" >/dev/null
    set -u
    for tool in mkqnximage mkqnx6fsimg secpolcompile; do command -v "$tool" >/dev/null; done
    for input in platform.policy reprieve.policy spool.build; do
        test -s "$SRC/build/secpol/$input"
    done
    # Introspection is supplied as a static archive and linked by build.sh;
    # there is no introspection runtime shared object to install into the IFS.
    test -s "$QNX_TARGET/x86_64/lib/libintrospection.a"
    mkdir -p "$VM/local/snippets" "$VM/local/misc_files"
    cd "$VM"
    cat "$SRC/build/secpol/platform.policy" "$SRC/build/secpol/reprieve.policy" > local/misc_files/reprieve.policy
    hostname=reprieve
    if [ "$MODE" = test-secure ]; then
        cat "$SRC/build/secpol/test.policy" >> local/misc_files/reprieve.policy
        hostname=reprieve-test
        echo 'TEST IMAGE: including trial-only grants; do not ship'
    fi
    # No -m: secure policies are immutable. Validate before changing the image.
    secpolcompile -o local/misc_files/secpol-check.bin local/misc_files/reprieve.policy
    : > local/snippets/ifs_files.custom
    : > local/snippets/data_files.custom
    : > local/snippets/post_start.custom
    policy=none
    security=no
    if [ "$MODE" != baseline ]; then
        policy=$VM/local/misc_files/reprieve.policy
        security=secure
        [ "$MODE" != develop ] || security=open
        mkqnx6fsimg "$SRC/build/secpol/spool.build" local/misc_files/reprieve-spool.img
        [ "$(stat -c %s local/misc_files/reprieve-spool.img)" -eq 33554432 ]
        cat > local/snippets/ifs_files.custom <<'EOF'
[-optional perms=555] bin/secpolgenerate
[-optional perms=555] lib/libtracelog.so.1
[-optional perms=555] lib/libsecpolev.so.1
[-optional perms=444] reprieve-policy = {
Reprieve component policy enabled.
}
EOF
        if [ "$MODE" = test-secure ]; then
            cat >> local/snippets/ifs_files.custom <<'EOF'
[-optional perms=444] reprieve-test-policy = {
TEST IMAGE ONLY - includes trial-only grants. DO NOT SHIP.
}
EOF
        fi
        cat > local/snippets/data_files.custom <<'EOF'
[uid=0 gid=0 perms=600] var/reprieve-spool.img=local/misc_files/reprieve-spool.img
EOF
        cat > local/snippets/post_start.custom <<'EOF'
# The root-owned raw backing file cannot bypass the dedicated filesystem type.
mkdir -p /var/reprieve
chmod 600 /data/var/reprieve-spool.img
chown 0:0 /data/var/reprieve-spool.img
on -T reprieve_spool_t devb-loopback loopback prefix=reprieve,fd=/data/var/reprieve-spool.img blk cache=1m,automount=reprieve0:/var/reprieve:qnx6 > /data/var/reprieve-spool.log 2>&1 < /dev/null
waitfor /dev/reprieve0 10 || exit 1
k=0
while ! mount | grep -q '^/dev/reprieve0 on /var/reprieve type qnx6[[:space:]]*$' && [ $k -lt 100 ]; do
    sleep 0.05; k=$((k+1))
done
mount | grep -q '^/dev/reprieve0 on /var/reprieve type qnx6[[:space:]]*$' || exit 1
chown 1010:1010 /var/reprieve
chmod 750 /var/reprieve
EOF
        if [ "$MODE" = secure ] || [ "$MODE" = test-secure ]; then
            cat >> local/snippets/post_start.custom <<'EOF'
# secpolpush ran in the IFS startup script. No -u/-t: observe, never extend.
on -T secpolgen_t -u 40:40 secpolgenerate -f 1 -L 1000 > /data/var/reprieve-audit.log 2>&1 < /dev/null
waitfor /dev/secpolgenerate/errors 10 || exit 1
EOF
        fi
    fi
    # Pass all material choices explicitly; do not inherit another image's local.
    mkqnximage --type=qemu --arch=x86_64 --cpu=4 --ram=2G --hostname="$hostname" \
        --graphics=no --secpol="$security" --policy="$policy" \
        --ssh-ident="$HOME/.ssh/id_ed25519.pub" --sshd-pregen=yes \
        --secure-procfs=no --sys-size=32 --data-size=256 --build=all
    printf '%s\n' "$MODE" > output/reprieve-mode
    echo "built $MODE image: $VM"
    exit 0
fi

test -s "$DISK"
test -s "$VM/output/ifs.bin"
test -f "$VM/output/build/qemu_options"
if [ "$(cat "$VM/output/reprieve-mode")" != "$MODE" ]; then
    echo "image mode does not match; first build $MODE" >&2
    exit 1
fi
rm -f "$PIDFILE"
QEMUOPT=()
QEMU_TEXT=$(cat "$VM/output/build/qemu_options")
if [ -n "$QEMU_TEXT" ]; then read -r -a QEMUOPT <<< "$QEMU_TEXT"; fi
qemu-system-x86_64 -daemonize -pidfile "$PIDFILE" -display none \
    -serial "file:$VM/output/serial.log" -smp 4 -enable-kvm -cpu host -m "$MEM" \
    -drive "file=$DISK,if=ide,id=drv0" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -kernel "$VM/output/ifs.bin" "${QEMUOPT[@]}"
for ((i=0; i<60; i++)); do
    if ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 true; then
        if [ "$MODE" != baseline ]; then
            if ! ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 \
                'test -e /proc/boot/reprieve-policy && test -e /dev/reprieve0 && test -e /dev/secpolgenerate/errors && mount | grep -q "^/dev/reprieve0 on /var/reprieve type qnx6[[:space:]]*$" && secpol -Q'; then
                sleep 1
                continue
            fi
        fi
        echo "booted $MODE image on 127.0.0.1:$PORT"
        exit 0
    fi
    sleep 1
done
echo "guest did not become ready; inspect $VM/output/serial.log" >&2
exit 1
