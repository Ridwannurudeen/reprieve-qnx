#!/bin/sh
# The sequential fleet capture, one unit's steps, run inside the QNX guest
# from the directory build/run_fleet_capture.sh deployed to. Counts only. Each
# check prints "label | expected | got" and PASS or FAIL; a step exits non-zero
# on a failure. Every unit is its own fresh boot; only the files in
# <dir>/fleet-carry travel between units. REPRIEVE_FLEET_POLICY (required) is
# "baseline" for the plain image (no policy: the engine and the services run as
# root) or "secure" for the enforcing image (typed launchers from
# runtime_types.sh: the supervisor, the case manager, the services, the antidote
# receiver and the re-proof's engine and copies each run in their own type and
# uid; the fixture sender runs under its own uid, 1009, in the operator's
# administrative login type, which it needs to read the fixture tags, so it is
# not confined by a type of its own). A secure capture refuses the image that
# carries the trial-only test policy.
#   sh fleet_capture_guest.sh <dir> denials
#       The first unit of a secure capture only: run secpol_denials.sh (with
#       secpol_probe) and keep its summary line in secpol_denials.log, which
#       the seal then puts in the pack.
#   sh fleet_capture_guest.sh <dir> origin
#       The first unit: one real crash under the poison, then the door. The
#       operator, on this unit, signs the case as the antidote (sequence 1) and
#       signs a case that claims the harmless good.id3 is fatal (sequence 2).
#       Leaves fleet-carry/antidote.ad, harmless.ad and operator.pub.
#   sh fleet_capture_guest.sh <dir> receive [harmless]
#       A later unit: pin the operator from fleet-carry/operator.pub, take
#       fleet-carry/antidote.ad with --from, re-prove it FATAL ALONE on this
#       unit's own copy, arm, and face the poison once with no death. With
#       "harmless", then take fleet-carry/harmless.ad the same way: it re-proves
#       NOT REPRODUCED and is declined.
#   sh fleet_capture_guest.sh <dir> seal <unit> <order> <campaign log> <record>
#       Collect this unit's pack in fleet-pack/ and seal it with a key made on
#       this unit for this run; prints the unit's public key. The private key
#       stays on the guest. <record> is yes only for the run of record; the
#       pack's unit.meta says which, and which policy the unit ran under.
# Each send of a tag is noted in the pack's unit.txt as
# "send <tag>: ok|refused|lost: <the writer's own line>", which evidence/verify.py
# counts.
DIR=$1
STEP=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
POLICY=${REPRIEVE_FLEET_POLICY:-}
case "$POLICY" in
    secure) want_typed=1 ;;
    baseline) want_typed=0 ;;
    *) echo 'set REPRIEVE_FLEET_POLICY to secure or baseline' >&2; exit 2 ;;
esac
[ "$REPRIEVE_TYPED" = "$want_typed" ] ||
    { echo "the $POLICY fleet capture runs on the $POLICY image: the image marker says otherwise" >&2; exit 2; }
[ "$REPRIEVE_TEST_POLICY" = 0 ] ||
    { echo 'the fleet capture refuses the image with the trial-only test policy' >&2; exit 2; }
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/fleet-spool
OPS=$DIR/fleet-op
CARRY=$DIR/fleet-carry
RX=$DIR/fleet-rx
R_RX=
if [ "$REPRIEVE_TYPED" = 1 ]; then
    RX=/data/var/reprieve-fleet-rx
    R_RX='on -T reprieve_antidote_t -u 1019:1010'
fi
PACK=$DIR/fleet-pack
KEYS=$DIR/fleet-keys
NOTES=$DIR/fleet-notes.txt
fails=0
SUP=
SVC=

check() { # $1 label, $2 expected, $3 got
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-64s | expected %s | got %s | %s\n' "$1" "$2" "$3" "$r"
}

field() { # $1 case file, $2 key
    sed -n "s/^$2: //p" "$1"
}

# Wait until a case's re-proof finishes and records a verdict; the budget
# mirrors build/twoboot_trials.sh.
reprove_wait() { # $1 case number
    k=0
    while [ -z "$(field /dev/reprieve/cases/$1 verdict 2>/dev/null)" ] && [ "$k" -lt 450 ]; do
        sleep 0.2; k=$((k+1))
    done
}

cleanup() {
    if [ -n "$SVC" ]; then kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; fi
    if [ -n "$SUP" ]; then kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

die() { echo "fleet capture: $*" >&2; exit 1; }

reset() {
    slay -s SIGCONT -f reprieved 2>/dev/null
    for p in reprieve-antidote reprieve-repro radio_rm radio_rm_write reprieved reprieve-cases dumper; do
        slay -f "$p" 2>/dev/null
    done
    k=0
    while { [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ ! -e /dev/radio ] && [ ! -e /dev/reprieve/import ] || die "earlier processes did not stop"
}

start_sup() {
    $R_SUP ./reprieved $R_CASES "$SPOOL" > fleet-sup.out 2>&1 < /dev/null &
    SUP=$!
    k=0
    while { ! grep -q READY fleet-sup.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    grep -q READY fleet-sup.out && [ -e /dev/reprieve/import ] ||
        { cat fleet-sup.out; die "the supervisor did not start"; }
}

stop_sup() {
    kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; SUP=
    k=0
    while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ ! -e /dev/reprieve/import ] || die "the case manager did not stop"
}

start_svc() {
    $R_RADIO ./radio_rm ledger > fleet-radio.out 2>&1 < /dev/null &
    SVC=$!
    k=0
    while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ -e /dev/radio ] || { cat fleet-radio.out; die "the radio service did not start"; }
    # /dev/radio appears before the service subscribes; the subscription is what
    # tells the supervisor the executable's digest, without which an import of a
    # case for it is refused, and what gives this service the door's table. Wait
    # for this service's own line: a restarted service must not be taken for
    # the one before it.
    k=0
    while ! grep -q "^  door: pid $SVC subscribed; executable sha256 " "$SPOOL/reprieved.log" 2>/dev/null &&
        [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    grep -q "^  door: pid $SVC subscribed; executable sha256 " "$SPOOL/reprieved.log" ||
        { grep 'door: pid' "$SPOOL/reprieved.log"; die "the radio service, pid $SVC, did not subscribe to the door"; }
}

stop_svc() {
    p=$SVC
    kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; SVC=
    k=0
    while [ -e /dev/radio ] && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
    # the supervisor logs the death; let it finish the line before it is stopped
    k=0
    while ! grep -q "^  service: pid $p died; slot freed; [0-9]* of [0-9]* slots used\$" "$SPOOL/reprieved.log" &&
        [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
}

# One tag to /dev/radio: ok, refused (the door), or lost (the service died
# under it); the outcome and the writer's own line go into the notes.
send_tag() { # $1 tag
    out=$($R_SEND ./radio_rm_write "$1" -1 2>&1)
    case "$out" in
        *"Bad message"*) r=refused ;;
        *wrote*) r=ok ;;
        *) r=lost ;;
    esac
    echo "send $1: $r: $(echo "$out" | tr -c ' -~\n' '?' | tr '\n' ' ' | sed 's/ *$//')" >> "$NOTES"
    echo "$r"
}

svc_wait() {
    k=0
    while kill -0 "$SVC" 2>/dev/null && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    if kill -0 "$SVC" 2>/dev/null; then STATUS=alive; else wait "$SVC" 2>/dev/null; STATUS=$?; SVC=; fi
}

note() { echo "$*" >> "$NOTES"; }

# What secpol -Q prints is taken whole, trailing blank lines included. On the
# enforcing image the policy in force is immutable and not the empty one:
# exactly one such line. On the plain image there is no policy: exactly the line
# "policy id:0", and no policy in the boot image. Otherwise the step stops
# before it does anything.
policy_check() {
    q=$(secpol -Q 2>&1 && echo x) || die "secpol -Q failed: $q"
    q=${q%x}
    # exactly one line: one newline, and it is the last byte
    nl='
'
    body=${q%"$nl"}
    pn=0
    case $q in *"$nl") case $body in *"$nl"*) ;; *) pn=1 ;; esac ;; esac
    if [ "$POLICY" = secure ]; then
        if [ "$pn" = 1 ] &&
            printf '%s\n' "$body" | grep -Eq '^policy id:[0-9a-fA-F]*[1-9a-fA-F][0-9a-fA-F]* \(immutable\)$'; then
            check "an immutable enforcing policy is active" yes yes
        else
            die "the secure fleet capture needs an immutable enforcing policy with a non-zero id; secpol -Q says: $q"
        fi
    else
        if [ ! -e /proc/boot/reprieve-policy ] && [ "$pn" = 1 ] &&
            printf '%s\n' "$body" | grep -qx 'policy id:0'; then
            check "no policy is active" yes yes
        else
            die "the baseline fleet capture needs no active policy; secpol -Q says: $q"
        fi
    fi
}

# What the re-proof could not do for want of a type or uid: its engine (1017)
# logs to the supervisor's log, its copies (1020-1051) to the engine's own log.
# Prints "unreadable" instead of a count when either log is missing or cannot
# be read, so a check against 0 fails.
reprove_refusals() {
    [ -r "$SPOOL/reprieved.log" ] && [ -r "$SPOOL/repro.log" ] || { echo unreadable; return 1; }
    rl=$(cat "$SPOOL/reprieved.log" "$SPOOL/repro.log") || { echo unreadable; return 1; }
    printf '%s\n' "$rl" | grep -c 'type/uid not set'
    return 0
}

# Take one antidote file with --from; prints the receiver's line for it.
take() { # $1 antidote file
    out=$($R_RX ./reprieve-antidote receive -o "$RX/operators" -s "$RX/seq/state" --from "$1" 2>&1)
    status=$?
    line=$(echo "$out" | grep '^  antidote ' | sed 's/^  antidote file [^:]*: //')
    note "take $(basename "$1"): $line (exit $status)"
    echo "$line (exit $status)"
}

case "$STEP" in
origin)
    [ ! -e "$SPOOL" ] || die "this unit already has a spool; every unit starts from a fresh boot"
    policy_check
    reset
    rm -rf "$OPS" "$CARRY" "$NOTES"
    mkdir -p "$OPS" "$CARRY" || exit 1
    chmod 700 "$OPS" || exit 1
    note "role: origin. reprieved and /dev/radio (radio_rm ledger) on a fresh boot"

    echo "== origin: one death, the case recorded, then the door"
    start_sup
    start_svc
    check "a good tag is served" ok "$(send_tag good.id3)"
    check "the poison kills the service once" lost "$(send_tag poison.id3)"
    svc_wait
    check "  the service died of SIGSEGV" 139 "$STATUS"
    note "the service exited with status $STATUS"
    start_svc
    check "the restarted service refuses that poison" refused "$(send_tag poison.id3)"
    check "it still serves a good tag" ok "$(send_tag good.id3)"
    cat /dev/reprieve/cases/0 > "$OPS/poison.case" || exit 1
    check "one case, local and armed" "local yes" \
        "$(field "$OPS/poison.case" origin) $(field "$OPS/poison.case" armed)"
    check "the case's request is the poison, byte for byte" yes "$(cmp -s "$SPOOL/case-0.bin" poison.id3 && echo yes)"
    target=$(field "$OPS/poison.case" binary-sha256)
    [ -n "$target" ] || die "the exported case has no binary digest"
    stop_svc
    stop_sup

    echo "== origin: the operator signs the antidote and a harmless case"
    pub=$(./reprieve-antidote keygen "$OPS/ops.key") || die "operator keygen failed"
    printf '%s\n' "$pub" > "$CARRY/operator.pub" || exit 1
    ./reprieve-antidote sign -k "$OPS/ops.key" -n ops -q 1 -t "$target" "$OPS/poison.case" "$CARRY/antidote.ad" > /dev/null ||
        die "signing the antidote failed"
    # good.id3 does not crash radio_rm; this case claims it does, for the same
    # executable, so a unit that takes it must decline it on its re-proof
    sed "s/^binary-sha256: .*/binary-sha256: $target/" good.case > "$OPS/good.case" || exit 1
    ./reprieve-antidote sign -k "$OPS/ops.key" -n ops -q 2 -t "$target" "$OPS/good.case" "$CARRY/harmless.ad" > /dev/null ||
        die "signing the harmless case failed"
    check "the antidote is a file to carry" yes "$([ -s "$CARRY/antidote.ad" ] && echo yes)"
    check "the signed harmless case is a file to carry" yes "$([ -s "$CARRY/harmless.ad" ] && echo yes)"
    check "the operator's public key is on file" yes "$([ -s "$CARRY/operator.pub" ] && echo yes)"
    note "the operator signed case 0 as the antidote (sequence 1) and a harmless case (sequence 2)"
    rm -f "$OPS/ops.key"
    chmod 755 "$CARRY" || exit 1
    chmod 644 "$CARRY"/* || exit 1
    ;;

denials)
    [ "$POLICY" = secure ] || die "the denial checks need the enforcing image"
    policy_check
    [ -s secpol_denials.sh ] && [ -s secpol_probe ] || die "no secpol_denials.sh and secpol_probe to run"
    rm -f secpol_denials.log fleet-denials.out
    sh ./secpol_denials.sh "$DIR" > fleet-denials.out 2>&1
    status=$?
    cat fleet-denials.out
    # the script's own last line, as printed; it exits 0 only when every denial held
    line=$(grep -E '^secpol denials: [0-9]+ passed, [0-9]+ failed$' fleet-denials.out | tail -1)
    check "the denial checks pass" 0 "$status"
    check "  and print their one summary line" 1 "$(printf '%s' "$line" | grep -c .)"
    if [ "$fails" -eq 0 ]; then printf '%s\n' "$line" > secpol_denials.log || exit 1; fi
    ;;

receive)
    policy_check
    [ ! -e "$SPOOL" ] || die "this unit already has a spool; every unit starts from a fresh boot"
    [ -s "$CARRY/antidote.ad" ] && [ -s "$CARRY/operator.pub" ] || die "no antidote and operator key to take"
    if [ "$3" = harmless ]; then [ -s "$CARRY/harmless.ad" ] || die "no harmless case to offer"; fi
    reset
    rm -rf "$RX" "$NOTES"
    mkdir -p "$RX/seq" || exit 1
    # the receiver's own files belong to its uid; the carried files are for anyone to read
    if [ "$REPRIEVE_TYPED" = 1 ]; then chown 1019:1010 "$RX" "$RX/seq" || exit 1; fi
    chmod 700 "$RX" "$RX/seq" || exit 1
    note "role: receiver. reprieved and /dev/radio (radio_rm ledger) on a fresh boot"

    echo "== receiver: the antidote from a file, re-proved on this unit"
    start_sup
    start_svc
    check "a good tag is served" ok "$(send_tag good.id3)"
    printf 'ops %s active\n' "$(cat "$CARRY/operator.pub")" > "$RX/operators" || exit 1
    if [ "$REPRIEVE_TYPED" = 1 ]; then chown 1019:1010 "$RX/operators" || exit 1; fi
    chmod 644 "$RX/operators" || exit 1
    target=$(awk '/^target-sha256: /{print $2; exit}' "$CARRY/antidote.ad")
    check "the antidote is taken from the file" \
        "stored: operator ops sequence 1 target $(echo "$target" | cut -c1-16), IMPORTED, UNPROVEN, not armed (exit 0)" \
        "$(take "$CARRY/antidote.ad")"
    reprove_wait 0
    check "  its re-proof verdict" "FATAL ALONE" "$(field /dev/reprieve/cases/0 verdict)"
    check "  its re-proof crashes" "3/3" "$(field /dev/reprieve/cases/0 crashes)"
    check "  it is armed" "import IMPORTED, PROVEN yes" \
        "$(field /dev/reprieve/cases/0 origin) $(field /dev/reprieve/cases/0 status) $(field /dev/reprieve/cases/0 armed)"
    note "case 0: $(field /dev/reprieve/cases/0 status), verdict $(field /dev/reprieve/cases/0 verdict) $(field /dev/reprieve/cases/0 crashes), armed $(field /dev/reprieve/cases/0 armed)"
    if [ "$POLICY" = secure ]; then
        # the re-proof spawns its engine (uid 1017) and copies (1020-1051) in their
        # own types; if they could not be set it is left unproven and says so
        check "  the re-proof was not refused its type and uid (1017, 1020-1051)" 0 "$(reprove_refusals)"
    fi

    echo "-- the poison arrives"
    check "the poison: refused, no death" refused "$(send_tag poison.id3)"
    check "  the service is still alive" yes "$(kill -0 "$SVC" 2>/dev/null && echo yes)"
    check "it still serves a good tag" ok "$(send_tag good.id3)"

    want=1
    if [ "$3" = harmless ]; then
        echo "== receiver: a signed harmless case is offered"
        check "the harmless case is taken from the file" \
            "stored: operator ops sequence 2 target $(echo "$target" | cut -c1-16), IMPORTED, UNPROVEN, not armed (exit 0)" \
            "$(take "$CARRY/harmless.ad")"
        reprove_wait 1
        check "  its re-proof verdict" "NOT REPRODUCED" "$(field /dev/reprieve/cases/1 verdict)"
        check "  its re-proof crashes" "0/3" "$(field /dev/reprieve/cases/1 crashes)"
        check "  declined: origin, status and arming" "import IMPORTED, NOT REPRODUCED no" \
            "$(field /dev/reprieve/cases/1 origin) $(field /dev/reprieve/cases/1 status) $(field /dev/reprieve/cases/1 armed)"
        check "  its request is the exact harmless tag" same "$(cmp -s "$SPOOL/case-1.bin" good.id3 && echo same)"
        note "case 1: $(field /dev/reprieve/cases/1 status), verdict $(field /dev/reprieve/cases/1 verdict) $(field /dev/reprieve/cases/1 crashes), armed $(field /dev/reprieve/cases/1 armed)"
        if [ "$POLICY" = secure ]; then
            check "  the second re-proof was not refused its type and uid either" 0 "$(reprove_refusals)"
        fi
        check "the harmless tag is still served" ok "$(send_tag good.id3)"
        check "the poison is still refused" refused "$(send_tag poison.id3)"
        want=2
    fi
    check "the service never died" yes "$(kill -0 "$SVC" 2>/dev/null && echo yes)"
    check "the unit's cases" "$want" "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
    check "no case was recovered from a crash on this unit" 0 "$(grep -c 'RECOVERED via' "$SPOOL/reprieved.log")"
    stop_svc
    stop_sup
    ;;

seal)
    UNIT=$3
    ORDER=$4
    CLOG=$5
    RECORD=$6
    case "$UNIT" in unit-[a-z]) ;; *) die "a unit is named unit-a to unit-z" ;; esac
    case "$ORDER" in [1-9]|[1-9][0-9]) ;; *) die "an order is 1 to 99" ;; esac
    case "$RECORD" in yes|no) ;; *) die "record is yes or no" ;; esac
    policy_check
    [ -s "$CLOG" ] || die "no campaign log to seal"
    [ -s campaign-sends.txt ] || die "no campaign sends to seal"
    [ -s campaign-reprieved.log ] && [ -z "$(tail -c 1 campaign-reprieved.log)" ] ||
        die "no whole campaign supervisor log to seal"
    [ -d "$SPOOL" ] || die "no spool to seal"
    rm -rf "$PACK" "$KEYS"
    mkdir -p "$PACK" "$KEYS" && chmod 700 "$KEYS" || exit 1
    if [ -e "$SPOOL/case-0.meta" ] && [ "$(field "$SPOOL/case-0.meta" origin)" = local ]; then role=origin; else role=receiver; fi
    harmless=no
    [ "$role" = receiver ] && [ -e "$SPOOL/case-1.meta" ] && harmless=yes
    printf 'reprieve-fleet-unit: 1\nunit: %s\norder: %s\nrole: %s\nharmless: %s\nrecord: %s\npolicy: %s\n' \
        "$UNIT" "$ORDER" "$role" "$harmless" "$RECORD" "$POLICY" > "$PACK/unit.meta"
    cp "$NOTES" "$PACK/unit.txt" || exit 1
    [ -z "$(tail -c 1 "$SPOOL/reprieved.log")" ] || die "the supervisor's log ends mid-line"
    cp "$SPOOL/reprieved.log" "$PACK/reprieved.log" || exit 1
    # the campaign's every send, then its counts of this unit's service: not
    # its setup lines, and not its readings of free space on /data
    { cat campaign-sends.txt; grep -E '^(CAMPAIGN |== campaign n=)' "$CLOG" |
        sed 's/ free_before_kb=[^ ]*//; s/ free_after_kb=[^ ]*//; s/ used_kb=[^ ]*//'; } > "$PACK/campaign.txt"
    cp campaign-reprieved.log "$PACK/campaign.log" || exit 1
    cp "$CARRY/antidote.ad" "$PACK/antidote.ad" || exit 1
    if [ "$role" = origin ]; then
        cp "$SPOOL/case-0.meta" "$PACK/case.meta" &&
        cp "$SPOOL/case-0.bin" "$PACK/request.bin" &&
        cp "$OPS/poison.case" "$PACK/export.case" &&
        cp "$CARRY/harmless.ad" "$PACK/harmless.ad" || exit 1
        files="unit.meta unit.txt reprieved.log campaign.txt campaign.log antidote.ad case.meta request.bin export.case harmless.ad"
        if [ "$POLICY" = secure ]; then
            [ -s secpol_denials.log ] || die "no secpol_denials.log to seal"
            cp secpol_denials.log "$PACK/secpol_denials.log" || exit 1
            files="$files secpol_denials.log"
        fi
    else
        cp "$RX/operators" "$PACK/operators" &&
        cp "$SPOOL/case-0.meta" "$PACK/received.meta" &&
        cp "$SPOOL/case-0.bin.min" "$PACK/minimised.bin" || exit 1
        files="unit.meta unit.txt reprieved.log campaign.txt campaign.log antidote.ad operators received.meta minimised.bin"
        if [ "$harmless" = yes ]; then
            cp "$CARRY/harmless.ad" "$PACK/harmless.ad" &&
            cp "$SPOOL/case-1.meta" "$PACK/declined.meta" || exit 1
            files="$files harmless.ad declined.meta"
        fi
    fi
    pub=$(./reprieve-antidote keygen "$KEYS/$UNIT.key") || die "the unit's keygen failed"
    ./evidence_sign -n "$UNIT" -k "$KEYS/$UNIT.key" "$PACK" $files || die "sealing failed"
    rm -rf "$KEYS"
    check "the pack is sealed by $UNIT" yes "$([ -s "$PACK/MANIFEST.sig" ] && echo yes)"
    echo "UNIT-KEY $UNIT $pub"
    ;;

*)
    die "unknown step $STEP (denials|origin|receive|seal)"
    ;;
esac
echo "== fleet $STEP: $fails failed"
[ "$fails" -eq 0 ]
