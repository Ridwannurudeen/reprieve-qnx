#!/bin/bash
# The two-boot antidote trial, one cycle: boot 1 records a real crash and
# exports its operator-signed case as a file; boot 2 is a fresh boot of the same
# image that imports that file with --from, re-proves it FATAL ALONE, arms, and
# never dies on the poison. Plain image only.
# Usage: bash build/run_twoboot_trials.sh            (one two-boot cycle)
# The baseline image must already be built and booted; REPRIEVE_SECPOL_VM,
# REPRIEVE_SECPOL_PORT and REPRIEVE_SECPOL_MEM move it. Each round keeps its
# private logs on the host in a new directory of its own, $REPRIEVE_WORK.runs/round-N,
# and never touches an earlier round's. The case file travels off the guest into
# a new $REPRIEVE_WORK.assets.* directory between the boots, as a mounted image
# would carry it; the round removes those copies, here and on the guest, when it ends.
set -euo pipefail

IMAGE=baseline
SRC=$(cd "$(dirname "$0")/.." && pwd)
export REPRIEVE_GUEST_PORT=${REPRIEVE_SECPOL_PORT:-2234}
export REPRIEVE_WORK=${REPRIEVE_WORK:-$HOME/work/reprieve-twoboot}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/twoboot}
GDIR=$REPRIEVE_GUEST_DIR
[[ "$GDIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo 'guest directory must be an absolute shell-safe path' >&2; exit 2; }
mkdir -p "$REPRIEVE_WORK.runs"
n=1
until mkdir "$REPRIEVE_WORK.runs/round-$n" 2>/dev/null; do
    [ -e "$REPRIEVE_WORK.runs/round-$n" ] || { echo "cannot create $REPRIEVE_WORK.runs/round-$n" >&2; exit 1; }
    n=$((n+1))
done
LOGDIR=$REPRIEVE_WORK.runs/round-$n
ASSETS=$(mktemp -d "$REPRIEVE_WORK.assets.XXXXXX")
SSHOPT=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
guest() { ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 "$@"; }

# The case file and key this round carried, on the host and on the guest.
remove_assets() {
    local left=0
    rm -f "$ASSETS/twoboot.ad" "$ASSETS/twoboot.pub"
    rmdir "$ASSETS" || { echo "$ASSETS: not removed, it holds files this round did not put there" >&2; left=1; }
    guest "rm -f $GDIR/twoboot.ad $GDIR/twoboot.pub" ||
        { echo "the guest's copies of twoboot.ad and twoboot.pub were not removed" >&2; left=1; }
    [ "$left" -eq 0 ] || exit 1
}
trap remove_assets EXIT
run_log() { local name=$1; shift; "$@" 2>&1 | tee "$LOGDIR/$name.log"; }

# The plain image must have no active security policy.
guest 'test ! -e /proc/boot/reprieve-policy && secpol -Q' | tee "$LOGDIR/policy.log"
grep -qx 'policy id:0' "$LOGDIR/policy.log" || { echo 'twoboot trials require no active policy' >&2; exit 1; }

run_log build bash "$SRC/build/build_antidote.sh"
scp "${SSHOPT[@]}" -P "$REPRIEVE_GUEST_PORT" "$SRC/build/twoboot_trials.sh" root@127.0.0.1:"$GDIR"/ >/dev/null

run_log boot1 guest "sh $GDIR/twoboot_trials.sh $GDIR boot1"
# The signed case and the operator's public key leave the guest as files, the
# way a mounted image would carry the antidote to a unit that was off.
scp "${SSHOPT[@]}" -P "$REPRIEVE_GUEST_PORT" \
    root@127.0.0.1:"$GDIR/twoboot.ad" root@127.0.0.1:"$GDIR/twoboot.pub" "$ASSETS"/ >/dev/null
test -s "$ASSETS/twoboot.ad" -a -s "$ASSETS/twoboot.pub" ||
    { echo 'boot 1 did not leave the signed case and the operator key on the host' >&2; exit 1; }

# A fresh boot of the same image: the unit's in-memory state is dropped, but the
# image and its deployed binaries are unchanged.
run_log sync guest sync
run_log stop bash "$SRC/build/build_secpol_image.sh" stop "$IMAGE"
run_log boot bash "$SRC/build/build_secpol_image.sh" boot "$IMAGE"

# Hand the surviving files back to the fresh boot and import them.
scp "${SSHOPT[@]}" -P "$REPRIEVE_GUEST_PORT" "$ASSETS/twoboot.ad" "$ASSETS/twoboot.pub" root@127.0.0.1:"$GDIR"/ >/dev/null
run_log boot2 guest "sh $GDIR/twoboot_trials.sh $GDIR boot2"

echo "twoboot trial passed: boot 1 exported the case, boot 2 re-proved and armed; logs: $LOGDIR"
