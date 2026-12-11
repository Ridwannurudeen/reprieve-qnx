#!/bin/bash
# The sequential fleet capture: units recorded one at a time, never
# together, 2 to 26 of them (unit-a to unit-z). Run inside WSL from a clean export:
#   REPRIEVE_GUEST_PORT=<port> bash build/run_fleet_capture.sh [units] [n] [name] [record] [commit]
#                                                  (default 3 100 fleet)
# REPRIEVE_FLEET_MODE is secure (the default) or baseline. Secure runs every
# unit on the enforcing image: the typed launchers of build/runtime_types.sh,
# the re-proof in its own types and uids, and unit-a's secpol_denials.sh result
# sealed in its pack. Baseline runs the plain image, with no policy. Each unit
# fails closed if its image's policy is not the one the mode names (secure: an
# immutable policy with a non-zero id). The pins and every unit.meta name the policy.
# Each unit is a fresh image (build_secpol_image.sh build <mode>, so its disk
# holds no earlier unit's state), booted alone, run, sealed and stopped before
# the next unit's image is built:
#   unit-a  (origin) dies once under the poison; its supervisor records the
#           case; the operator, on unit-a, signs it as the antidote and signs a
#           case that claims the harmless good.id3 is fatal
#   unit-b, unit-c, ...  (receivers) take the antidote from a file (--from),
#           re-prove it FATAL ALONE on their own copy and arm it; unit-b is also
#           offered the signed harmless case, which re-proves NOT REPRODUCED and
#           is declined
# Then every unit faces the campaign (build/campaign_trials.sh, its "armed" arm)
# with its own armed case: n poisons, each between two good tags, 0 crashes.
# Every unit seals its own pack with a key made on that unit for this run. Only
# the antidote, the signed harmless case and the operator's public key travel
# between units, as files through the host; the binaries deployed to each unit
# are the same build. The packs come back to evidence/runs/<name>/packs/
# (gitignored) with the roster of the units' public keys and the operator's
# pinned key. Beside them the runner writes evidence/runs/<name>/fleet-pins.json:
# the units and their keys, the digest of the operator's key file, and the
# counts this design must give (units, n, exposures, crashes), from what the
# runner itself ran, never from the packs. evidence/verify.py checks the packs as
# a fleet against those pins with no QNX SDK, and writes the offline report
# evidence/replay.html reads (fleet-report.json and fleet-report.js, beside the
# packs). Exits non-zero on any failed check or unexpected count.
# A fourth argument, "record", marks every pack, and the pins, as the run of
# record; anything else (the default) marks them not the run of record. The
# fifth argument is the full commit id (40 or 64 lower-case hex digits) the
# export must have been archived from: build/COMMIT, which git archive fills in
# (export-subst), must equal it, checked before the first unit boots. It is
# required for the run of record, and checked whenever it is given. Archive the
# commit by its full id, never by a branch name or HEAD.
# REPRIEVE_GUEST_PORT (required), REPRIEVE_SECPOL_VM (the image directory,
# default ~/vm-fleet-capture) and REPRIEVE_SECPOL_MEM move the guest;
# REPRIEVE_WORK and REPRIEVE_GUEST_DIR are as in build/build.sh. Host logs stay
# in $REPRIEVE_WORK.fleet-runs/<name>.
set -euo pipefail

UNITS=${1:-3}
N=${2:-100}
NAME=${3:-fleet}
USAGE='usage: run_fleet_capture.sh [units 2-26] [n] [name] [record [commit]]; the run of record needs its commit'
[ "$#" -le 5 ] && [[ "$UNITS" =~ ^([2-9]|1[0-9]|2[0-6])$ && "$N" =~ ^[1-9][0-9]*$ && "$NAME" =~ ^[a-z0-9-]+$ ]] ||
    { echo "$USAGE" >&2; exit 2; }
MODE=${REPRIEVE_FLEET_MODE:-secure}
case "$MODE" in secure|baseline) ;; *) echo 'REPRIEVE_FLEET_MODE is secure or baseline' >&2; exit 2 ;; esac
[ -n "${REPRIEVE_GUEST_PORT:-}" ] || { echo 'set REPRIEVE_GUEST_PORT to the guest ssh port' >&2; exit 2; }
# The run of record is an explicit argument: a stray value in the caller's
# environment must never mark a development run as the run of record.
case "${4:-}" in
    "") RECORD=no ;;
    record) RECORD=yes ;;
    *) echo "$USAGE" >&2; exit 2 ;;
esac
WANT=${5:-}
if [ -n "$WANT" ]; then
    { [[ "$WANT" =~ ^[0-9a-f]{40}$ ]] || [[ "$WANT" =~ ^[0-9a-f]{64}$ ]]; } || { echo "$USAGE" >&2; exit 2; }
elif [ "$RECORD" = yes ]; then
    echo "$USAGE" >&2; exit 2
fi
SRC=$(cd "$(dirname "$0")/.." && pwd)
# The commit this export was archived from (build/COMMIT, substituted by git
# archive through export-subst): the code the run exercises, pinned beside the
# counts so the pins' digest binds the run to its commit. It must be a commit
# id, and the expected one, before anything boots: a plain checkout or an
# archive of a tree leaves the unsubstituted format.
COMMIT=$(tr -d '[:space:]' < "$SRC/build/COMMIT")
{ [[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || [[ "$COMMIT" =~ ^[0-9a-f]{64}$ ]]; } ||
    { echo 'build/COMMIT is not a commit id (archive the commit with git archive)' >&2; exit 1; }
[ -z "$WANT" ] || [ "$COMMIT" = "$WANT" ] ||
    { echo "build/COMMIT is not the expected commit: it holds $COMMIT, expected $WANT" >&2; exit 1; }
# The run of record is x86_64, whatever the calling shell has set.
export REPRIEVE_ARCH=x86_64
export REPRIEVE_SECPOL_PORT=$REPRIEVE_GUEST_PORT
export REPRIEVE_SECPOL_VM=${REPRIEVE_SECPOL_VM:-$HOME/vm-fleet-capture}
export REPRIEVE_WORK=${REPRIEVE_WORK:-$HOME/work/reprieve-fleet}
export REPRIEVE_GUEST_DIR=${REPRIEVE_GUEST_DIR:-/tmp/fleet}
GDIR=$REPRIEVE_GUEST_DIR
[[ "$GDIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo 'guest directory must be an absolute shell-safe path' >&2; exit 2; }
RUN=$SRC/evidence/runs/$NAME
OUT=$RUN/packs
[ ! -e "$RUN" ] || { echo "$RUN already exists" >&2; exit 1; }
LOGDIR=$REPRIEVE_WORK.fleet-runs/$NAME
rm -rf "$LOGDIR"
mkdir -p "$LOGDIR"
CARRY=$(mktemp -d "$REPRIEVE_WORK.carry.XXXXXX")
# Where each unit's supervisor keeps its spool: the enforcing image's own
# spool filesystem, or the guest directory on the plain image.
if [ "$MODE" = secure ]; then SPOOLDIR=/var/reprieve/fleet-spool; else SPOOLDIR=$GDIR/fleet-spool; fi
GUESTENV="REPRIEVE_FLEET_POLICY=$MODE"
SSHOPT=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
guest() { ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 "$@"; }
image() { bash "$SRC/build/build_secpol_image.sh" "$1" "$MODE"; }

# Whatever happens, the guest is stopped and the carried files are removed.
finish() {
    image stop > "$LOGDIR/final-stop.log" 2>&1 || echo "the guest did not stop; see $LOGDIR/final-stop.log" >&2
    rm -rf "$CARRY"
}
trap finish EXIT

run_log() { # $1 log name, rest: command; its output also goes to the log
    local name=$1; shift
    echo "--- $name"
    "$@" 2>&1 | tee "$LOGDIR/$name.log"
}

# The same build on every unit: what the steps and the campaign run.
BINS="reprieved reprieve-cases reprieve-repro radio_rm radio_rm_write headunit reprieve-antidote evidence_sign"
deploy() { # $1 order
    local extra=
    # the denial checks and their probe go to the first unit of a secure run only
    if [ "$MODE" = secure ] && [ "$1" = 1 ]; then extra="secpol_probe $SRC/build/secpol_denials.sh"; fi
    guest "mkdir -p $GDIR/.fleet-deploy"
    (cd "$REPRIEVE_WORK" && scp "${SSHOPT[@]}" -P "$REPRIEVE_GUEST_PORT" $BINS good.id3 poison.id3 good.case $extra \
        "$SRC/build/runtime_types.sh" "$SRC/build/campaign_trials.sh" "$SRC/build/fleet_capture_guest.sh" \
        root@127.0.0.1:"$GDIR"/.fleet-deploy/ >/dev/null)
    guest "cd $GDIR && for f in .fleet-deploy/*; do mv -f \"\$f\" . || exit 1; done && rmdir .fleet-deploy"
}

# true when the file is exactly one line: one newline, and it is the last byte
one_line() {
    local c nl=$'\n'
    c=$(cat "$1" && echo x) || return 1
    c=${c%x}
    [[ $c == *"$nl" && ${c%"$nl"} != *"$nl"* ]]
}

unit() { # $1 order
    local order=$1 u
    u=unit-$(printf "\\x$(printf %x $((96 + order)))")
    echo "=== $u: unit $order of $UNITS, a fresh image booted alone"
    run_log "$u-image" image build
    run_log "$u-boot" image boot
    if [ "$MODE" = secure ]; then
        guest 'test -e /proc/boot/reprieve-policy && test ! -e /proc/boot/reprieve-test-policy && secpol -Q' \
            > "$LOGDIR/$u-policy.log" || { echo "$u: the image is not the secure image" >&2; exit 1; }
        # fail closed: an immutable policy whose id is not zero
        one_line "$LOGDIR/$u-policy.log" &&
            grep -Eq '^policy id:[0-9a-fA-F]*[1-9a-fA-F][0-9a-fA-F]* \(immutable\)$' "$LOGDIR/$u-policy.log" ||
            { echo "$u: the secure fleet capture requires an immutable enforcing policy, not policy id:0" >&2; exit 1; }
    else
        guest 'test ! -e /proc/boot/reprieve-policy && secpol -Q' \
            > "$LOGDIR/$u-policy.log" || { echo "$u: the image is not the baseline image" >&2; exit 1; }
        # fail closed: exactly one line, no active policy
        one_line "$LOGDIR/$u-policy.log" &&
            grep -qx 'policy id:0' "$LOGDIR/$u-policy.log" ||
            { echo "$u: the baseline fleet capture requires no active policy" >&2; exit 1; }
    fi
    guest "test ! -e $GDIR" || { echo "$u: $GDIR already exists on a fresh image" >&2; exit 1; }
    if [ "$order" = 1 ]; then
        run_log build bash "$SRC/build/build_antidote.sh"
        (
            set +u
            source "${QNX_SDP:-$HOME/qnx800}/qnxsdp-env.sh" >/dev/null
            set -u
            cd "$REPRIEVE_WORK"
            cp "$SRC/tools/evidence_sign.c" .
            qcc -Vgcc_nto${REPRIEVE_ARCH:-x86_64} -Wall -O0 -g -I. -o evidence_sign evidence_sign.c herd.o -lsocket -lcrypto
            # build_antidote.sh has built secpol_probe beside the other binaries
            [ "$MODE" != secure ] || [ -s secpol_probe ] || { echo 'secpol_probe was not built' >&2; exit 1; }
        )
    fi
    deploy "$order"
    if [ "$order" = 1 ]; then
        if [ "$MODE" = secure ]; then
            run_log "$u-denials" timeout 600 ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 \
                "$GUESTENV sh $GDIR/fleet_capture_guest.sh $GDIR denials"
        fi
        run_log "$u-origin" timeout 300 ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 \
            "$GUESTENV sh $GDIR/fleet_capture_guest.sh $GDIR origin"
        scp "${SSHOPT[@]}" -P "$REPRIEVE_GUEST_PORT" root@127.0.0.1:"$GDIR/fleet-carry/antidote.ad" \
            root@127.0.0.1:"$GDIR/fleet-carry/harmless.ad" root@127.0.0.1:"$GDIR/fleet-carry/operator.pub" \
            "$CARRY"/ >/dev/null
    else
        local offer= files="$CARRY/antidote.ad $CARRY/operator.pub"
        if [ "$order" = 2 ]; then offer=harmless; files="$files $CARRY/harmless.ad"; fi
        guest "mkdir -p $GDIR/fleet-carry"
        scp "${SSHOPT[@]}" -P "$REPRIEVE_GUEST_PORT" $files root@127.0.0.1:"$GDIR/fleet-carry"/ >/dev/null
        run_log "$u-receive" timeout 600 ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 \
            "$GUESTENV sh $GDIR/fleet_capture_guest.sh $GDIR receive $offer"
    fi
    run_log "$u-campaign" timeout $((600 + 3 * N)) ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 \
        "cd $GDIR; sh campaign_trials.sh $GDIR $N armed $SPOOLDIR > fleet-campaign.log 2>&1; s=\$?; cat fleet-campaign.log; exit \$s"
    run_log "$u-seal" timeout 120 ssh "${SSHOPT[@]}" -p "$REPRIEVE_GUEST_PORT" root@127.0.0.1 \
        "$GUESTENV sh $GDIR/fleet_capture_guest.sh $GDIR seal $u $order $GDIR/fleet-campaign.log $RECORD"
    local key
    key=$(sed -n "s/^UNIT-KEY $u \([0-9a-f]\{64\}\)$/\1/p" "$LOGDIR/$u-seal.log")
    [ -n "$key" ] || { echo "$u: the seal printed no public key" >&2; exit 1; }
    echo "$u $key active" >> "$OUT/roster"
    PINNED+=("\"$u\": \"$key\"")
    mkdir "$OUT/$u"
    local f
    for f in MANIFEST MANIFEST.sig $(guest "sed -n '3,\$s/^[0-9a-f]\{64\}  //p' $GDIR/fleet-pack/MANIFEST"); do
        [[ "$f" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "$u: the manifest names an unexpected file" >&2; exit 1; }
        scp "${SSHOPT[@]}" -P "$REPRIEVE_GUEST_PORT" root@127.0.0.1:"$GDIR/fleet-pack/$f" "$OUT/$u/" >/dev/null
    done
    run_log "$u-sync" guest sync
    run_log "$u-stop" image stop
}

PINNED=()
mkdir -p "$OUT"
for ((i = 1; i <= UNITS; i++)); do unit "$i"; done
grep -qx '[0-9a-f]\{64\}' "$CARRY/operator.pub" || { echo 'the operator key is not 64 hex digits' >&2; exit 1; }
printf 'ops %s active\n' "$(cat "$CARRY/operator.pub")" > "$OUT/operators"

# The pins: what this run did, by its design. The origin sends the poison twice
# in its trial (one crash, one refusal), unit-b twice (before and after it
# declines the harmless case), every later unit once; every unit then faces n.
EXPOSURES=$((2 + 2 + (UNITS - 2) + UNITS * N))
if [ "$RECORD" = yes ]; then REC=true; else REC=false; fi
{
    printf '{\n  "reprieve-fleet-pins": 1,\n  "run": "%s",\n  "record": %s,\n  "commit": "%s",\n  "policy": "%s",\n' "$NAME" "$REC" "$COMMIT" "$MODE"
    printf '  "units": {%s},\n' "$(IFS=,; echo "${PINNED[*]}" | sed 's/,/, /g')"
    printf '  "operators-sha256": "%s",\n' "$(sha256sum "$OUT/operators" | cut -c1-64)"
    printf '  "n": %s,\n  "exposures": %s,\n  "crashes": 1\n}\n' "$N" "$EXPOSURES"
} > "$RUN/fleet-pins.json"

# No QNX SDK: an emptied environment, the system's Python and its cryptography.
echo "=== the fleet, verified on this host"
env -i PATH=/usr/bin:/bin python3 -B "$SRC/evidence/verify.py" --fleet "$OUT" \
    --roster "$OUT/roster" --operators "$OUT/operators" --pins "$RUN/fleet-pins.json" \
    --units "$UNITS" --n "$N" --json "$OUT/fleet-report.json" --report-js "$OUT/fleet-report.js" | tee "$LOGDIR/verify.log"
echo "fleet capture passed: $UNITS units, one at a time; packs: $OUT; pins: $RUN/fleet-pins.json; logs: $LOGDIR"
