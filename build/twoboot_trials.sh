#!/bin/sh
# The two-boot antidote trial, run inside the QNX guest. Counts only. Each check
# prints "label | expected | got" and PASS or FAIL; exits non-zero on a failure.
#   sh twoboot_trials.sh <deployed directory> boot1
#       Record one real crash and export its operator-signed case as a file:
#       leaves the signed antidote in <dir>/twoboot.ad and the operator's public
#       key in <dir>/twoboot.pub (copy both off the guest between the boots).
#   sh twoboot_trials.sh <deployed directory> boot2
#       On a fresh boot of the same image: pin the operator from twoboot.pub,
#       import twoboot.ad with --from, re-prove it FATAL ALONE, arm, and face the
#       poison without dying.
# The re-proof runs item 3's clean-start engine (reprieve-repro), so this needs
# the plain image (R1b confines the re-proof on the enforcing image later).
DIR=$1
STEP=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
[ "$REPRIEVE_TYPED" = 0 ] || { echo 'the two-boot trial runs on the plain image' >&2; exit 2; }
SPOOL=$DIR/twoboot
OPS=$DIR/twoboot-op
AD=$DIR/twoboot.ad
PUB=$DIR/twoboot.pub
fails=0

check() { # $1 label, $2 expected, $3 got
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-64s | expected %s | got %s | %s\n' "$1" "$2" "$3" "$r"
}

field() { # $1 case file, $2 key
    sed -n "s/^$2: //p" "$1"
}

# Wait until a case's re-proof finishes and records a verdict; the minimiser's
# clean starts take tens of seconds, so the budget mirrors build/door_trials.sh.
reprove_wait() { # $1 case number
    k=0
    while [ -z "$(field /dev/reprieve/cases/$1 verdict 2>/dev/null)" ] && [ "$k" -lt 450 ]; do
        sleep 0.2; k=$((k+1))
    done
}

cleanup() {
    if [ -n "$RXP" ]; then kill -TERM "$RXP" 2>/dev/null; wait "$RXP" 2>/dev/null; fi
    if [ -n "$SVC" ]; then kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; fi
    if [ -n "$SUP" ]; then kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

die() { echo "twoboot trials: $*" >&2; exit 1; }

reset() {
    slay -s SIGCONT -f reprieved 2>/dev/null
    for p in reprieve-antidote reprieve-repro radio_rm radio_rm_write reprieved reprieve-cases dumper; do
        slay -f "$p" 2>/dev/null
    done
    k=0
    while { [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ ! -e /dev/radio ] && [ ! -e /dev/reprieve/import ] || die "earlier processes did not stop"
}

start_sup() { # $1 spool name
    ./reprieved "$SPOOL/$1" > twoboot-sup.out 2>&1 < /dev/null &
    SUP=$!
    k=0
    while { ! grep -q READY twoboot-sup.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    grep -q READY twoboot-sup.out && [ -e /dev/reprieve/import ] ||
        { cat twoboot-sup.out; die "supervisor for $1 did not start"; }
}

stop_sup() {
    kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; SUP=
    k=0
    while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ ! -e /dev/reprieve/import ] || die "the case manager did not stop"
}

start_svc() {
    ./radio_rm ledger > twoboot-radio.out 2>&1 < /dev/null &
    SVC=$!
    k=0
    while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ -e /dev/radio ] || { cat twoboot-radio.out; die "the radio service did not start"; }
}

stop_svc() {
    kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; SVC=
    k=0
    while [ -e /dev/radio ] && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
}

send_tag() { # $1 tag
    out=$(./radio_rm_write "$1" -1 2>&1)
    case "$out" in
        *"Bad message"*) echo refused ;;
        *wrote*) echo ok ;;
        *) echo lost ;;
    esac
}

svc_wait() {
    k=0
    while kill -0 "$SVC" 2>/dev/null && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    if kill -0 "$SVC" 2>/dev/null; then STATUS=alive; else wait "$SVC" 2>/dev/null; STATUS=$?; SVC=; fi
}

case "$STEP" in
boot1)
    reset
    rm -rf "$SPOOL" "$OPS"
    mkdir -p "$SPOOL" "$OPS" || exit 1
    chmod 700 "$OPS" || exit 1

    echo "== boot 1: one death, the case exported and signed"
    start_sup boot1
    start_svc
    check "boot 1 serves a good tag" ok "$(send_tag good.id3)"
    check "the poison kills the service once" lost "$(send_tag poison.id3)"
    svc_wait
    check "  the service died of SIGSEGV" 139 "$STATUS"
    start_svc
    check "the restarted service refuses that poison" refused "$(send_tag poison.id3)"
    check "it still serves a good tag" ok "$(send_tag good.id3)"
    cat /dev/reprieve/cases/0 > "$OPS/poison.case" || exit 1
    check "one case, local and armed" "local yes" \
        "$(field "$OPS/poison.case" origin) $(field "$OPS/poison.case" armed)"
    target=$(field "$OPS/poison.case" binary-sha256)
    [ -n "$target" ] || die "the exported case has no binary digest"

    pub=$(./reprieve-antidote keygen "$OPS/ops.key") || die "operator keygen failed"
    printf '%s\n' "$pub" > "$PUB" || exit 1
    ./reprieve-antidote sign -k "$OPS/ops.key" -n ops -q 1 -t "$target" "$OPS/poison.case" "$AD" > /dev/null ||
        die "signing the case failed"
    chmod 644 "$AD" "$PUB"
    check "the signed case is exported as a file" yes "$([ -s "$AD" ] && echo yes)"
    check "the operator's public key is on file" yes "$([ -s "$PUB" ] && echo yes)"
    stop_svc
    stop_sup
    ;;

boot2)
    reset
    rm -rf "$SPOOL" "$OPS"
    mkdir -p "$SPOOL" "$OPS/seq" || exit 1
    chmod 700 "$OPS" || exit 1
    [ -s "$AD" ] || die "no twoboot.ad to import; run boot1 first"
    [ -s "$PUB" ] || die "no twoboot.pub to pin; run boot1 first"

    echo "== boot 2: a fresh boot imports the case and re-proves it"
    start_sup boot2
    start_svc
    check "boot 2 serves a good tag" ok "$(send_tag good.id3)"
    printf 'ops %s active\n' "$(cat "$PUB")" > "$OPS/operators" || exit 1
    chmod 644 "$OPS/operators"
    target=$(awk '/^target-sha256: /{print $2; exit}' "$AD")
    out=$(./reprieve-antidote receive -o "$OPS/operators" -s "$OPS/seq/state" --from "$AD" 2>&1)
    status=$?
    check "the signed case is imported from the file" \
        "stored: operator ops sequence 1 target $(echo "$target" | cut -c1-16), IMPORTED, UNPROVEN, not armed (exit 0)" \
        "$(echo "$out" | grep '^  antidote ' | sed 's/^  antidote file [^:]*: //') (exit $status)"

    echo "-- it re-proves FATAL ALONE and arms"
    reprove_wait 0
    check "  its re-proof verdict" "FATAL ALONE" "$(field /dev/reprieve/cases/0 verdict)"
    check "  its re-proof crashes" "3/3" "$(field /dev/reprieve/cases/0 crashes)"
    check "  it is armed" "import IMPORTED, PROVEN yes" \
        "$(field /dev/reprieve/cases/0 origin) $(field /dev/reprieve/cases/0 status) $(field /dev/reprieve/cases/0 armed)"

    echo "-- the poison is refused, and the unit never dies"
    check "the poison arrives: refused, no death" refused "$(send_tag poison.id3)"
    check "  the service is still alive" yes "$(kill -0 "$SVC" 2>/dev/null && echo yes)"
    check "it still serves a good tag" ok "$(send_tag good.id3)"
    check "there is exactly one case: the re-proved import" 1 "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
    stop_svc
    stop_sup
    ;;

*)
    die "unknown step $STEP (boot1|boot2)"
    ;;
esac
echo "== twoboot $STEP: $fails failed"
[ "$fails" -eq 0 ]
