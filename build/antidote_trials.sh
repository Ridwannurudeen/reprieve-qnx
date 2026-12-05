#!/bin/sh
# The antidote trials on one guest, run inside the QNX guest from the directory
# build/build_antidote.sh copied them to. Counts only.
#   sh antidote_trials.sh <deployed directory> all            # every trial, from a clean state
#   sh antidote_trials.sh <deployed directory> after-reboot   # the unit's state after a reboot
#   sh antidote_trials.sh <deployed directory> denials        # enforcing image: what the receiver's type may not do
#   sh antidote_trials.sh <deployed directory> status         # what this image supports for an imported case
#
# Two units on one guest, one after the other (a guest has one dumper slot):
#   canary  meets the poison before any antidote exists: it dies once, then
#           refuses. Its case is what the operator signs.
#   unit    receives the antidote one way: from the operator's multicast group
#           (loopback here; build/antidote_demo.sh crosses a real segment) and
#           from a file, as a mounted image would carry it. Every forged,
#           replayed, older and malformed antidote is dropped; a genuine one is
#           stored and then re-proved on item 3's clean-start engine: a poison
#           re-proves FATAL ALONE and is armed (the poison is then refused with
#           no death), and an operator-signed harmless case re-proves NOT
#           REPRODUCED and is declined (left unarmed).
# On an enforcing image the receiver runs as uid 1019 in reprieve_antidote_t,
# and re-proof arming is not supported yet: a genuine antidote is stored
# IMPORTED, UNPROVEN and never armed, and the unit dies once on exposure. The
# status step states which of the two this image supports; each step's checks
# follow it.
DIR=$1
STEP=${2:-all}
cd "$DIR" || exit 1
. ./runtime_types.sh
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/antidote
OPS=$DIR/antidote-operator   # the operator's side: its keys and what it signs
IMG=$DIR/antidote-image      # the antidotes, as files anyone on the unit can read
RX=$DIR/antidote-unit        # the receiver's own files: pinned operators, sequence state
RXLOG=$DIR/antidote-rx.log
R_RX=
if [ "$REPRIEVE_TYPED" = 1 ]; then
    RX=/data/var/reprieve-antidote
    R_RX='on -T reprieve_antidote_t -u 1019:1010'
fi
if [ "$REPRIEVE_TYPED" = 1 ]; then REPROOF=unsupported; else REPROOF=armed; fi
SEQ=$RX/seq                  # the sequence state and its lock, in their own directory
STATE=$SEQ/state
fails=0
passes=0
SUP=
SVC=
RXP=

check() {
    if [ "$2" = "$3" ]; then r=PASS; passes=$((passes+1)); else r=FAIL; fails=$((fails+1)); fi
    printf '%-66s | expected %s | got %s | %s\n' "$1" "$2" "$3" "$r"
}

cleanup() {
    if [ -n "$RXP" ]; then kill -TERM "$RXP" 2>/dev/null; wait "$RXP" 2>/dev/null; fi
    if [ -n "$SVC" ]; then kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; fi
    if [ -n "$SUP" ]; then kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

die() {
    echo "antidote trials: $*" >&2
    exit 1
}

start_sup() {
    $R_SUP ./reprieved $R_CASES "$SPOOL/$1" > antidote-supervisor.out 2>&1 < /dev/null &
    SUP=$!
    k=0
    while { ! grep -q READY antidote-supervisor.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    grep -q READY antidote-supervisor.out && [ -e /dev/reprieve/import ] ||
        { cat antidote-supervisor.out; die "supervisor for $1 did not start"; }
}

stop_sup() {
    kill "$SUP" 2>/dev/null
    wait "$SUP" 2>/dev/null
    SUP=
    k=0
    while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ ! -e /dev/reprieve/import ] || die "the case manager did not stop"
}

start_svc() {
    $R_RADIO ./radio_rm ledger > antidote-radio.out 2>&1 < /dev/null &
    SVC=$!
    k=0
    while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ -e /dev/radio ] || { cat antidote-radio.out; die "the radio service did not start"; }
}

stop_svc() {
    kill "$SVC" 2>/dev/null
    wait "$SVC" 2>/dev/null
    SVC=
    k=0
    while [ -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}

# One tag to /dev/radio: ok, refused (the door), or lost (the service died under it).
send_tag() {
    out=$($R_SEND ./radio_rm_write "$1" -1 2>&1)
    case "$out" in
        *"Bad message"*) echo refused ;;
        *wrote*) echo ok ;;
        *) echo lost ;;
    esac
}

# The service should have died: its exit status in STATUS once it is gone (139
# is SIGSEGV). Not in a subshell, which cannot wait for this shell's child.
svc_wait() {
    k=0
    while kill -0 "$SVC" 2>/dev/null && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    if kill -0 "$SVC" 2>/dev/null; then
        STATUS=alive
    else
        wait "$SVC" 2>/dev/null
        STATUS=$?
        SVC=
    fi
}

field() { # $1 case file, $2 key
    sed -n "s/^$2: //p" "$1"
}

# Wait until a case's re-proof finishes and records a verdict. Item 3's
# byte-level minimisation re-runs the victim once per candidate cut, so a
# non-shrinking request can take tens of seconds; the budget mirrors
# build/door_trials.sh and fails the check that follows on timeout.
reprove_wait() { # $1 case number
    k=0
    while [ -z "$(field /dev/reprieve/cases/$1 verdict 2>/dev/null)" ] && [ "$k" -lt 450 ]; do
        sleep 0.2; k=$((k+1))
    done
}

# Wait until the supervisor's log says how a case's re-proof ended, or that
# none was started: armed, not armed, or left unproven. A row read before that
# could pass on a record the re-proof is about to change.
reprove_settle() { # $1 case number, $2 the supervisor's log
    k=0
    while ! grep -q -e "case-$1: .*armed\$" -e "case-$1: .*left unproven\$" -e "faulted; case-$1 left unproven" "$2" 2>/dev/null &&
        [ "$k" -lt 450 ]; do
        sleep 0.2; k=$((k+1))
    done
}

rx_start() {
    $R_RX ./reprieve-antidote receive -o "$RX/operators" -s "$STATE" > "$RXLOG" 2>&1 < /dev/null &
    RXP=$!
    k=0
    while ! grep -q '^  receiving antidotes: ' "$RXLOG" 2>/dev/null && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    grep -q '^  receiving antidotes: ' "$RXLOG" || { cat "$RXLOG"; die "the receiver did not start"; }
}

rx_stop() {
    kill -TERM "$RXP"
    k=0
    while kill -0 "$RXP" 2>/dev/null && [ "$k" -lt 60 ]; do sleep 0.05; k=$((k+1)); done
    if kill -0 "$RXP" 2>/dev/null; then
        kill -KILL "$RXP"
        wait "$RXP"
        check "receiver stopped within 3 s of SIGTERM" 0 killed
    else
        wait "$RXP"
        check "receiver stopped cleanly" 0 "$?"
    fi
    RXP=
}

# One datagram on the operator's group; what the unit logged for it.
deliver() { # $1 send|raw, $2 file
    before=$(grep -c '^  antidote ' "$RXLOG")
    if [ "$1" = raw ]; then ./antidote_forge send "$2" > /dev/null; else ./reprieve-antidote send "$2" > /dev/null; fi
    k=0
    while [ "$(grep -c '^  antidote ' "$RXLOG")" -le "$before" ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    grep '^  antidote ' "$RXLOG" | sed -n "$((before + 1))p" | sed 's/^  antidote from 127\.0\.0\.1: //'
}

# The same bytes from a file; the verdict and the exit status, on one line.
from_file() {
    out=$($R_RX ./reprieve-antidote receive -o "$RX/operators" -s "$STATE" --from "$1" 2>&1)
    status=$?
    echo "$(echo "$out" | grep '^  antidote ' | sed 's/^  antidote file [^:]*: //') (exit $status)"
}

sign() { # $1 key, $2 operator, $3 sequence, $4 target, $5 case file, $6 out
    ./reprieve-antidote sign -k "$OPS/$1.key" -n "$2" -q "$3" -t "$4" "$5" "$6" > antidote-sign.out 2>&1 ||
        { cat antidote-sign.out; die "signing $6 failed"; }
    chmod 644 "$6"
}

bytes() { wc -c < "$1" | tr -d ' '; }

reset() {
    slay -s SIGCONT -f reprieved 2>/dev/null  # a supervisor left stopped takes no other signal
    for p in reprieve-antidote radio_rm radio_rm_write reprieved reprieve-cases dumper; do slay -f "$p" 2>/dev/null; done
    k=0
    while { [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ ! -e /dev/radio ] && [ ! -e /dev/reprieve/import ] || die "earlier processes did not stop"
}

echo "re-proof arming: $REPROOF"
case "$STEP" in
status)
    if [ "$REPROOF" = armed ]; then
        echo "  plain image: an imported case is re-proved on item 3's clean-start engine;"
        echo "  FATAL ALONE arms it, NOT REPRODUCED declines it"
    else
        echo "  enforcing image: an imported case is stored IMPORTED, UNPROVEN and never armed;"
        echo "  the unit dies once on exposure (re-proof under the policy is not supported yet)"
    fi
    exit 0
    ;;
all)
    reset
    rm -rf "$SPOOL" "$OPS" "$IMG" "$RX" "$RXLOG"
    mkdir -p "$SPOOL" "$OPS" "$IMG" "$SEQ" || exit 1
    if [ "$REPRIEVE_TYPED" = 1 ]; then
        chown 1010:1010 "$SPOOL" || exit 1
        chown 1019:1010 "$RX" "$SEQ" || exit 1
    fi
    chmod 750 "$SPOOL" || exit 1
    chmod 700 "$OPS" "$RX" "$SEQ" || exit 1
    chmod 755 "$IMG" || exit 1

    echo "== canary: the poison arrives before any antidote"
    start_sup canary
    start_svc
    check "canary serves a good tag" ok "$(send_tag good.id3)"
    check "canary meets the poison: the service dies under it" lost "$(send_tag poison.id3)"
    svc_wait
    check "canary's service died of SIGSEGV" 139 "$STATUS"
    start_svc
    refused=0
    for i in 1 2 3; do [ "$(send_tag poison.id3)" = refused ] && refused=$((refused+1)); done
    check "canary refuses that poison from then on" 3 "$refused"
    check "a 6 KB poison: dies once" lost "$(send_tag big_poison.id3)"
    svc_wait
    check "canary's service died of SIGSEGV again, for the other request" 139 "$STATUS"
    start_svc
    check "the 6 KB poison is then refused" refused "$(send_tag big_poison.id3)"
    check "a third poison: dies once" lost "$(send_tag poison-05.id3)"
    svc_wait
    check "canary's service died of SIGSEGV a third time" 139 "$STATUS"
    start_svc
    check "canary still serves a good tag" ok "$(send_tag good.id3)"
    check "canary: one case per request that killed it" "LOCAL, UNPROVEN yes LOCAL, UNPROVEN yes LOCAL, UNPROVEN yes" \
        "$(field /dev/reprieve/cases/0 status) $(field /dev/reprieve/cases/0 armed) $(field /dev/reprieve/cases/1 status) $(field /dev/reprieve/cases/1 armed) $(field /dev/reprieve/cases/2 status) $(field /dev/reprieve/cases/2 armed)"
    cat /dev/reprieve/cases/0 > "$OPS/poison.case" || exit 1
    cat /dev/reprieve/cases/1 > "$OPS/big.case" || exit 1
    cat /dev/reprieve/cases/2 > "$OPS/third.case" || exit 1
    stop_svc
    stop_sup
    target=$(field "$OPS/poison.case" binary-sha256)

    echo "== operator: keys, and the antidotes it signs"
    ops_pub=$(./reprieve-antidote keygen "$OPS/ops.key") || exit 1
    old_pub=$(./reprieve-antidote keygen "$OPS/old.key") || exit 1
    ./reprieve-antidote keygen "$OPS/stranger.key" > /dev/null || exit 1
    # the unit pins the operator's current key; its old key is revoked
    pin() { # the operators file, one line per argument
        printf '%s\n' "$@" > "$RX/operators" || exit 1
        if [ "$REPRIEVE_TYPED" = 1 ]; then chown 1019:1010 "$RX/operators" || exit 1; fi
        chmod 644 "$RX/operators" || exit 1
    }
    pin "ops $old_pub revoked" "ops $ops_pub active"
    # the genuine antidote is exactly one datagram long: the poison's case, padded.
    # The header grows with case-bytes' digits, so pad once more if it did.
    sign ops ops 2 "$target" "$OPS/poison.case" "$OPS/probe.ad"
    want=$((8192 - $(bytes "$OPS/probe.ad") + $(bytes "$OPS/poison.case")))
    ./antidote_forge pad "$OPS/poison.case" "$want" "$OPS/poison-cap.case" > /dev/null || exit 1
    sign ops ops 2 "$target" "$OPS/poison-cap.case" "$IMG/genuine.ad"
    want=$((want - $(bytes "$IMG/genuine.ad") + 8192))
    ./antidote_forge pad "$OPS/poison.case" "$want" "$OPS/poison-cap.case" > /dev/null || exit 1
    sign ops ops 2 "$target" "$OPS/poison-cap.case" "$IMG/genuine.ad"
    check "the genuine antidote is exactly the datagram limit" 8192 "$(bytes "$IMG/genuine.ad")"
    ./antidote_forge pad "$OPS/poison.case" $((want + 1)) "$OPS/poison-over.case" > /dev/null || exit 1
    sign ops ops 9 "$target" "$OPS/poison-over.case" "$IMG/over.ad"
    check "and one a byte over it" 8193 "$(bytes "$IMG/over.ad")"
    # forgeries of a shorter genuine antidote, so a byte added still fits a datagram
    for m in signature case sequence short long version oversize; do
        ./antidote_forge $m "$OPS/probe.ad" "$IMG/forged-$m.ad" > /dev/null || exit 1
    done
    sign stranger stranger 2 "$target" "$OPS/poison.case" "$IMG/unknown-operator.ad"
    sign stranger ops 2 "$target" "$OPS/poison.case" "$IMG/unpinned-key.ad"
    sign old ops 3 "$target" "$OPS/poison.case" "$IMG/revoked-key.ad"
    other=abababababababababababababababababababababababababababababababab
    sign ops ops 1 "$other" "$OPS/poison.case" "$IMG/wrong-target.ad"
    sign ops ops 1 "$target" "$OPS/poison.case" "$IMG/older.ad"
    sed 's/^REPRIEVE-CASE 1$/REPRIEVE-CASE 2/' "$OPS/poison.case" > "$OPS/bad-format.case"
    sign ops ops 3 "$target" "$OPS/bad-format.case" "$IMG/bad-format.ad"
    sed '$s/^end$/note-1: weekend/' "$OPS/poison.case" > "$OPS/no-end.case"
    sign ops ops 4 "$target" "$OPS/no-end.case" "$IMG/no-end.ad"
    sed "s/^binary-sha256: .*/binary-sha256: $other/" "$OPS/poison.case" > "$OPS/unknown-binary.case"
    sign ops ops 5 "$other" "$OPS/unknown-binary.case" "$IMG/unknown-binary.ad"
    sign ops ops 6 "$target" "$OPS/poison.case" "$IMG/same-case.ad"
    sign ops ops 7 "$target" "$OPS/big.case" "$IMG/big.ad"
    sign ops ops 8 "$target" "$OPS/third.case" "$IMG/race.ad"

    echo "== unit: the antidote arrives one way, before the poison"
    start_sup unit
    start_svc
    # a unit takes a case only for an executable it has seen run
    check "unit serves a good tag" ok "$(send_tag good.id3)"
    rx_start
    if [ "$REPRIEVE_TYPED" = 1 ]; then
        # pidin prints a type name in 16 columns; no other type shares that prefix
        check "receiver runs as uid 1019 in reprieve_antidote_t" "1019 $(echo reprieve_antidote_t | cut -c1-16)" \
            "$(pidin -p reprieve-antidote -F '%U' | awk '$1 ~ /^[0-9]+$/ {print $1}') $(pidin -p reprieve-antidote -f _ | tail -1 | tr -d ' ')"
    fi
    for m in signature case sequence; do
        check "forged ($m byte or field changed): dropped" "dropped: forged signature for operator ops" \
            "$(deliver send "$IMG/forged-$m.ad")"
    done
    check "one byte short: dropped" "dropped: malformed: its size does not match the declared length and one signature" \
        "$(deliver send "$IMG/forged-short.ad")"
    check "one byte after the signature: dropped" "dropped: malformed: its size does not match the declared length and one signature" \
        "$(deliver send "$IMG/forged-long.ad")"
    check "another format version: dropped" "dropped: malformed: not a version 1 antidote" \
        "$(deliver send "$IMG/forged-version.ad")"
    check "the sender will not send one over the limit" "NOT SENT $IMG/over.ad is not 1 to 8192 bytes" \
        "$(./reprieve-antidote send "$IMG/over.ad")"
    check "a signed antidote one byte over the limit, sent raw: dropped" "dropped: over 8192 bytes" \
        "$(deliver raw "$IMG/over.ad")"
    check "filler past the limit, sent raw: dropped" "dropped: over 8192 bytes" \
        "$(deliver raw "$IMG/forged-oversize.ad")"
    check "an operator no unit pins: dropped" "dropped: unknown operator stranger" \
        "$(deliver send "$IMG/unknown-operator.ad")"
    check "the operator's name, another key: dropped" "dropped: forged signature for operator ops" \
        "$(deliver send "$IMG/unpinned-key.ad")"
    check "the operator's revoked key: dropped" "dropped: revoked key for operator ops" \
        "$(deliver send "$IMG/revoked-key.ad")"
    pin "ops $old_pub active" "ops $ops_pub active" "ops $old_pub revoked"
    check "  revoked after an active line for the same key: still dropped" "dropped: revoked key for operator ops" \
        "$(deliver send "$IMG/revoked-key.ad")"
    pin "ops $old_pub revoked" "ops $ops_pub active"
    check "signed for another executable than the case names: dropped" \
        "dropped: operator ops sequence 1: malformed: the body names another executable than the signed target" \
        "$(deliver send "$IMG/wrong-target.ad")"
    check "the genuine antidote, after a forged sequence 999999999999999999" \
        "stored: operator ops sequence 2 target $(echo "$target" | cut -c1-16), IMPORTED, UNPROVEN, not armed" \
        "$(deliver send "$IMG/genuine.ad")"
    check "the genuine antidote replayed: dropped" \
        "dropped: operator ops sequence 2 is not after 2 (replayed or older)" "$(deliver send "$IMG/genuine.ad")"
    check "an older sequence, validly signed: dropped" \
        "dropped: operator ops sequence 1 is not after 2 (replayed or older)" "$(deliver send "$IMG/older.ad")"
    check "a malformed case, validly signed: dropped by the import" \
        "dropped: operator ops sequence 3: refused by the import: EINVAL" "$(deliver send "$IMG/bad-format.ad")"
    check "  a definitive refusal uses the sequence up" "ops 3" "$(cat "$STATE")"
    check "a last line ending in end that is not the end line: dropped" \
        "dropped: operator ops sequence 4: malformed: the body has no end line" "$(deliver send "$IMG/no-end.ad")"
    check "  a malformed body does not use the sequence up" "ops 3" "$(cat "$STATE")"
    check "a case for an executable never run here: dropped by the import" \
        "dropped: operator ops sequence 5: refused by the import: ENOENT" \
        "$(deliver send "$IMG/unknown-binary.ad")"
    check "the same case under a new sequence: dropped by the import" \
        "dropped: operator ops sequence 6: refused by the import: EEXIST" "$(deliver send "$IMG/same-case.ad")"
    check "the unit holds one case: the antidote" 1 "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
    if [ "$REPROOF" = armed ]; then
        reprove_wait 0
        check "  its re-proof verdict" "FATAL ALONE" "$(field /dev/reprieve/cases/0 verdict)"
        check "  its re-proof crashes" "3/3" "$(field /dev/reprieve/cases/0 crashes)"
        check "  its origin, status and arming" "import IMPORTED, PROVEN yes" \
            "$(field /dev/reprieve/cases/0 origin) $(field /dev/reprieve/cases/0 status) $(field /dev/reprieve/cases/0 armed)"
    else
        reprove_settle 0 "$SPOOL/unit/reprieved.log"
        check "  its origin, status and arming" "import IMPORTED, UNPROVEN no" \
            "$(field /dev/reprieve/cases/0 origin) $(field /dev/reprieve/cases/0 status) $(field /dev/reprieve/cases/0 armed)"
    fi
    check "  its request is the exact poison" same "$(cmp -s "$SPOOL/unit/case-0.bin" poison.id3 && echo same)"
    check "the unit's sequence state" "ops 6" "$(cat "$STATE")"
    rx_stop
    check "receiver's tally" "  ANTIDOTE received=20 stored=1 dropped=19 held=0" "$(grep '^  ANTIDOTE ' "$RXLOG")"
    rx_start
    check "after a receiver restart, the genuine antidote replayed: dropped" \
        "dropped: operator ops sequence 2 is not after 6 (replayed or older)" "$(deliver send "$IMG/genuine.ad")"
    rx_stop

    echo "== unit: the same bytes from a file"
    check "the 6 KB poison's antidote is too large for one datagram" "NOT SENT $IMG/big.ad is not 1 to 8192 bytes" \
        "$(./reprieve-antidote send "$IMG/big.ad")"
    stop_svc
    stop_sup
    check "from a file while the import is down: held back, not used up" \
        "held back: /dev/reprieve/import: ENOENT; operator ops stays at sequence 6 (exit 1)" "$(from_file "$IMG/big.ad")"
    check "  the sequence is unchanged" "ops 6" "$(cat "$STATE")"
    start_sup unit
    cases_before=$(ls /dev/reprieve/cases | wc -l | tr -d ' ')
    mv "$SEQ" "$SEQ.away" || exit 1
    check "the state's directory missing: held back" \
        "held back: state lock for $STATE: ENOENT (exit 1)" "$(from_file "$IMG/big.ad")"
    mv "$SEQ.away" "$SEQ" || exit 1
    if [ "$REPRIEVE_TYPED" = 1 ]; then
        # root writes through any mode bits; the receiver's own uid does not
        chmod 500 "$SEQ" || exit 1
        check "the state's directory unwritable: held back, nothing imported" \
            "held back: state $STATE not saved: EACCES; nothing imported (exit 1)" "$(from_file "$IMG/big.ad")"
        chmod 700 "$SEQ" || exit 1
    fi
    # the import cannot answer: its supervisor is stopped with the write in
    # flight, then killed, so the write fails with no verdict on the case
    # by name: on an enforcing image $SUP is the launcher, not the supervisor
    slay -s SIGSTOP -f reprieved > /dev/null  # slay exits with the count it signalled
    from_file "$IMG/big.ad" > antidote-transient.out &
    bg=$!
    sleep 0.5
    slay -s SIGKILL -f reprieved > /dev/null
    wait "$SUP" 2>/dev/null
    SUP=
    wait "$bg"
    # where the kill lands decides the errno (ESRCH, EBADF, ...); any answer
    # outside the import's definitive set must hold the antidote back
    transient=$(sed -n 's/^held back: the import answered \([^;]*\); .*/\1/p' antidote-transient.out)
    case "$transient" in
    ""|EINVAL|EBADMSG|ENOENT|EEXIST|EFBIG) shown=$(cat antidote-transient.out) ;;
    *) shown=$(sed "s/answered $transient;/answered a non-definitive errno;/" antidote-transient.out) ;;
    esac
    check "the import's supervisor killed mid-write: held back" \
        "held back: the import answered a non-definitive errno; operator ops stays at sequence 6 (exit 1)" "$shown"
    k=0
    while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    check "  the sequence is unchanged" "ops 6" "$(cat "$STATE")"
    start_sup unit
    check "  none of those stored a case" "$cases_before" "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
    start_svc
    check "from a file, sent again: stored" \
        "stored: operator ops sequence 7 target $(echo "$target" | cut -c1-16), IMPORTED, UNPROVEN, not armed (exit 0)" "$(from_file "$IMG/big.ad")"
    check "from a file, again: dropped" "dropped: operator ops sequence 7 is not after 7 (replayed or older) (exit 1)" "$(from_file "$IMG/big.ad")"
    check "from a file, forged: dropped" "dropped: forged signature for operator ops (exit 1)" "$(from_file "$IMG/forged-signature.ad")"
    # The same antidote by file and by group, forced to overlap: with the
    # supervisor stopped, the --from run blocks in its import write while it
    # holds the state's lock; the group receiver must wait for that lock.
    rx_start
    cases_before=$(ls /dev/reprieve/cases | wc -l | tr -d ' ')
    slay -s SIGSTOP -f reprieved > /dev/null
    from_file "$IMG/race.ad" > antidote-race.out &
    bg=$!
    sleep 0.5
    before=$(grep -c '^  antidote ' "$RXLOG")
    ./reprieve-antidote send "$IMG/race.ad" > /dev/null
    sleep 1
    check "while a --from run holds the state's lock, the group receiver waits" "$before" \
        "$(grep -c '^  antidote ' "$RXLOG")"
    slay -s SIGCONT -f reprieved > /dev/null
    wait "$bg"
    check "  then the --from run: stored" \
        "stored: operator ops sequence 8 target $(echo "$target" | cut -c1-16), IMPORTED, UNPROVEN, not armed (exit 0)" \
        "$(cat antidote-race.out)"
    k=0
    while [ "$(grep -c '^  antidote ' "$RXLOG")" -le "$before" ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    check "  and the group receiver, after it: a replay" \
        "dropped: operator ops sequence 8 is not after 8 (replayed or older)" \
        "$(grep '^  antidote ' "$RXLOG" | sed -n "$((before + 1))p" | sed 's/^  antidote from 127\.0\.0\.1: //')"
    check "  one case more" "$((cases_before + 1))" "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
    check "  the sequence" "ops 8" "$(cat "$STATE")"
    rx_stop

    # --from as root on a state directory another uid owns would leave root's
    # 0600 files there and lock that owner out: refused before anything is made.
    # On an enforcing image that owner is the receiver's own uid 1019.
    if [ "$REPRIEVE_TYPED" = 1 ]; then
        foreign=$SEQ
    else
        foreign=$DIR/antidote-foreign
        rm -rf "$foreign"
        mkdir -p "$foreign" && chown 1019:1010 "$foreign" || exit 1
    fi
    out=$(./reprieve-antidote receive -o "$RX/operators" -s "$foreign/state" --from "$IMG/race.ad" 2>&1)
    status=$?
    check "--from as root on uid 1019's state directory: refused (exit 2)" \
        "reprieve-antidote: state directory $foreign belongs to uid 1019, not 0: run as its owner (on an enforcing unit: on -T reprieve_antidote_t -u 1019:1010) (exit 2)" \
        "$out (exit $status)"
    check "  and it made nothing there as root" 0 "$(ls -ln "$foreign" | awk '$3 == 0' | wc -l | tr -d ' ')"

    # a temporary state file a killed run left behind is removed at start
    printf 'ops 1\n' > "$STATE.4242.new" || exit 1
    if [ "$REPRIEVE_TYPED" = 1 ]; then chown 1019:1010 "$STATE.4242.new" || exit 1; fi
    out=$($R_RX ./reprieve-antidote receive -o "$RX/operators" -s "$STATE" --from "$IMG/forged-signature.ad" 2>&1)
    check "a stale temporary state file: removed at start" \
        "  state $STATE: removed the stale state.4242.new gone" \
        "$(echo "$out" | grep '^  state ') $([ -e "$STATE.4242.new" ] || echo gone)"
    check "  the sequence untouched" "ops 8" "$(cat "$STATE")"

    if [ "$REPROOF" = armed ]; then
        echo "== unit: the file-borne antidotes re-prove and arm"
        reprove_wait 1
        check "the 6 KB poison's antidote: re-proof verdict" "FATAL ALONE" "$(field /dev/reprieve/cases/1 verdict)"
        check "  armed" yes "$(field /dev/reprieve/cases/1 armed)"
        reprove_wait 2
        check "the third poison's antidote: re-proof verdict" "FATAL ALONE" "$(field /dev/reprieve/cases/2 verdict)"
        check "  armed" yes "$(field /dev/reprieve/cases/2 armed)"

        echo "== unit: a harmless case, signed by the operator, is declined"
        # good.id3 does not crash radio_rm. The operator signs a case that claims it
        # does (the same executable, the harmless bytes); this unit's re-proof must
        # decline it: stored, verdict NOT REPRODUCED, and left unarmed.
        sed "s/^binary-sha256: .*/binary-sha256: $target/" "$DIR/good.case" > "$OPS/good.case" || exit 1
        sign ops ops 9 "$target" "$OPS/good.case" "$IMG/harmless.ad"
        check "the harmless case is stored, then re-proved" \
            "stored: operator ops sequence 9 target $(echo "$target" | cut -c1-16), IMPORTED, UNPROVEN, not armed (exit 0)" \
            "$(from_file "$IMG/harmless.ad")"
        check "the unit's sequence state" "ops 9" "$(cat "$STATE")"
        check "the unit holds four cases now" 4 "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
        reprove_wait 3
        check "  its re-proof verdict" "NOT REPRODUCED" "$(field /dev/reprieve/cases/3 verdict)"
        check "  its re-proof crashes" "0/3" "$(field /dev/reprieve/cases/3 crashes)"
        check "  declined: status and arming" "import IMPORTED, NOT REPRODUCED no" \
            "$(field /dev/reprieve/cases/3 origin) $(field /dev/reprieve/cases/3 status) $(field /dev/reprieve/cases/3 armed)"
        check "  its request is the exact harmless tag" same "$(cmp -s "$SPOOL/unit/case-3.bin" good.id3 && echo same)"

        echo "== unit: exposure, with the antidote re-proved and armed"
        # the receiver stays up, so the supervisor's walk of every process meets it
        rx_start
        check "the poison, re-proved FATAL ALONE: refused, no death" refused "$(send_tag poison.id3)"
        check "  the service never died on it" yes "$(kill -0 "$SVC" 2>/dev/null && echo yes)"
        check "the unit still serves a good tag" ok "$(send_tag good.id3)"
        check "the imports: three poisons armed, the harmless one not" "yes yes yes no" \
            "$(field /dev/reprieve/cases/0 armed) $(field /dev/reprieve/cases/1 armed) $(field /dev/reprieve/cases/2 armed) $(field /dev/reprieve/cases/3 armed)"
        LOG=$SPOOL/unit/reprieved.log
        check "unit supervisor: imports stored, imports rejected, cases recovered" "4 3 0" \
            "$(grep -c 'import: stored' "$LOG") $(grep -c 'import rejected' "$LOG") $(grep -c 'RECOVERED via' "$LOG")"
    else
        echo "== unit: exposure, with the antidote stored and unarmed"
        reprove_settle 1 "$SPOOL/unit/reprieved.log"
        reprove_settle 2 "$SPOOL/unit/reprieved.log"
        # the receiver stays up, so the supervisor's walk of every process meets it
        rx_start
        check "the poison: not refused, the service dies once" lost "$(send_tag poison.id3)"
        svc_wait
        check "the unit's service died of SIGSEGV" 139 "$STATUS"
        start_svc
        refused=0
        for i in 1 2 3; do [ "$(send_tag poison.id3)" = refused ] && refused=$((refused+1)); done
        check "the unit refuses that poison from then on" 3 "$refused"
        check "the unit still serves a good tag" ok "$(send_tag good.id3)"
        check "the unit's own case is local and armed" "local yes" \
            "$(field /dev/reprieve/cases/3 origin) $(field /dev/reprieve/cases/3 armed)"
        check "the imports are still unarmed" "no no no" \
            "$(field /dev/reprieve/cases/0 armed) $(field /dev/reprieve/cases/1 armed) $(field /dev/reprieve/cases/2 armed)"
        LOG=$SPOOL/unit/reprieved.log
        check "unit supervisor: imports stored, imports refused, cases recovered" "3 3 1" \
            "$(grep -c 'import: stored' "$LOG") $(grep -c 'import rejected' "$LOG") $(grep -c 'RECOVERED via' "$LOG")"
    fi
    rx_stop
    stop_svc
    stop_sup
    ;;
after-reboot)
    reset
    rm -f "$RXLOG"
    echo "== unit, after a reboot: its sequence and its cases"
    if [ "$REPROOF" = armed ]; then seq=9; else seq=8; fi
    check "the sequence state survived" "ops $seq" "$(cat "$STATE")"
    rx_start
    check "the genuine antidote replayed after a reboot: dropped" \
        "dropped: operator ops sequence 2 is not after $seq (replayed or older)" "$(deliver send "$IMG/genuine.ad")"
    rx_stop
    check "the file replayed after a reboot: dropped" "dropped: operator ops sequence 7 is not after $seq (replayed or older) (exit 1)" "$(from_file "$IMG/big.ad")"
    start_sup unit
    start_svc
    if [ "$REPROOF" = armed ]; then
        check "after a reboot the unit still refuses the poison from the re-proved antidote" refused "$(send_tag poison.id3)"
        check "  the three poisons stay armed, the harmless one stays declined" "yes yes yes no" \
            "$(field /dev/reprieve/cases/0 armed) $(field /dev/reprieve/cases/1 armed) $(field /dev/reprieve/cases/2 armed) $(field /dev/reprieve/cases/3 armed)"
    else
        check "after a reboot the unit still refuses the poison it died of" refused "$(send_tag poison.id3)"
        check "  and the imports are still unarmed" "no no no yes" \
            "$(field /dev/reprieve/cases/0 armed) $(field /dev/reprieve/cases/1 armed) $(field /dev/reprieve/cases/2 armed) $(field /dev/reprieve/cases/3 armed)"
    fi
    stop_svc
    stop_sup
    ;;
denials)
    [ "$REPRIEVE_TYPED" = 1 ] || die "the denial trials need an enforcing image"
    reset
    # What the receiver's type may not do, each beside a positive control on the
    # same object, and each confirmed by a policy audit record for that process.
    denied() { # audit operation, then probe arguments
        operation=$1
        shift
        secpolgenerate -C clear errors || { check "audit cleared" yes no; return; }
        on -T reprieve_antidote_t -u 1019:1010 ./secpol_probe "$@" > antidote-denial.out 2>&1
        pid=$(sed -n 's/^TYPE pid=\([0-9][0-9]*\) type=[0-9][0-9]* uid=1019$/\1/p' antidote-denial.out)
        k=0
        seen=no
        # a denied probe says DENIED; one refused before it gets that far (no
        # channel of its own, so no dumper) says ERROR with EPERM or EACCES
        while [ -n "$pid" ] && grep -Eq '^(DENIED .* (EACCES|EPERM)|ERROR .* errno=(1|13)) ' antidote-denial.out &&
              [ "$k" -lt 40 ]; do
            sleep 0.1
            cat /dev/secpolgenerate/errors > antidote-denial.audit || break
            if grep -F "pid:$pid type:reprieve_antidote_t)" antidote-denial.audit | grep -F "failed to use ability $operation " > /dev/null; then
                seen=yes
                break
            fi
            k=$((k+1))
        done
        [ "$seen" = yes ] || { cat antidote-denial.out; cat antidote-denial.audit; }
        check "reprieve_antidote_t denied $operation ($1), and audited" yes "$seen"
    }
    allowed() {
        "$@" > antidote-control.out 2>&1
        grep -q '^ALLOWED ' antidote-control.out
    }
    mkdir -p "$SPOOL/denials" && chown 1010:1010 "$SPOOL/denials" && chmod 750 "$SPOOL/denials" || exit 1
    printf 'antidote denial fixture\n' > "$SPOOL/denials/protected" || exit 1
    chown 1010:1010 "$SPOOL/denials/protected" && chmod 640 "$SPOOL/denials/protected" || exit 1
    start_sup denials
    start_svc
    if allowed on -T user_root_t -u 1019:1010 ./secpol_probe open "$SPOOL/denials/protected" r; then
        denied channel_connect:reprieve_spool_t open "$SPOOL/denials/protected" r
    else
        check "control: uid 1019 in an administrative type reads the spool file" ALLOWED "$(cat antidote-control.out)"
    fi
    if allowed ./secpol_probe open /dev/radio w; then
        denied channel_connect:radio_rm_t open /dev/radio w
    else
        check "control: the administrator opens /dev/radio" ALLOWED "$(cat antidote-control.out)"
    fi
    # The supervisor's channel: the administrator connects, and the supervisor
    # itself refuses an import from anyone but its case manager; the receiver's
    # type cannot connect at all.
    if [ "$(./antidote_forge sup-import)" = "SUP-IMPORT refused EPERM" ]; then
        secpolgenerate -C clear errors || exit 1
        out=$(on -T reprieve_antidote_t -u 1019:1010 ./antidote_forge sup-import)
        pid=$(echo "$out" | sed -n 's/^SUP-IMPORT pid=\([0-9][0-9]*\) not connected errno=1$/\1/p')
        k=0
        seen=no
        while [ -n "$pid" ] && [ "$k" -lt 40 ]; do
            sleep 0.1
            cat /dev/secpolgenerate/errors > antidote-denial.audit || break
            if grep -F "pid:$pid type:reprieve_antidote_t)" antidote-denial.audit |
                grep -F "failed to use ability channel_connect:reprieved_t " > /dev/null; then
                seen=yes
                break
            fi
            k=$((k+1))
        done
        [ "$seen" = yes ] || { echo "$out"; cat antidote-denial.audit; }
        check "reprieve_antidote_t denied channel_connect:reprieved_t (the supervisor), and audited" yes "$seen"
    else
        check "control: the administrator reaches the supervisor, which refuses its import" \
            "SUP-IMPORT refused EPERM" "$(./antidote_forge sup-import)"
    fi
    denied public_channel dumper
    stop_svc
    stop_sup
    ;;
*)
    die "unknown step $STEP"
    ;;
esac
echo "== antidote $STEP: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
