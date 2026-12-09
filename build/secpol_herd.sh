#!/bin/sh
# One guest, two fleet identities: authenticated export and re-proved import.
# On every image the import re-proves FATAL ALONE and arms; on an
# enforcing image the re-proof and its copies run in their own least-privilege
# types (R1b) and the same holds.
# Usage: sh secpol_herd.sh <deployed directory>
DIR=$1
cd "$DIR" || exit 1
. ./runtime_types.sh
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/herd
KEYS=$DIR/herd-files
R_HERD=
if [ "$REPRIEVE_TYPED" = 1 ]; then
    KEYS=/data/var/reprieve-herd
    R_HERD='on -T reprieve_herd_t -u 1012:1010'
fi
fails=0
SUP=
SVC=
HERD=

check() {
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-62s | expected %6s | got %6s | %s\n' "$1" "$2" "$3" "$r"
}

cleanup() {
    if [ -n "$HERD" ]; then kill -TERM "$HERD" 2>/dev/null; wait "$HERD" 2>/dev/null; fi
    if [ -n "$SVC" ]; then kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; fi
    if [ -n "$SUP" ]; then kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

start_sup() {
    $R_SUP ./reprieved $R_CASES "$SPOOL/$1" > herd-supervisor.out 2>&1 < /dev/null &
    SUP=$!
    k=0
    while { ! grep -q READY herd-supervisor.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    if ! grep -q READY herd-supervisor.out || [ ! -e /dev/reprieve/import ]; then
        echo "Herd supervisor did not start" >&2
        cat herd-supervisor.out
        exit 1
    fi
}

stop_sup() {
    kill "$SUP" 2>/dev/null
    wait "$SUP" 2>/dev/null
    SUP=
    k=0
    while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    if [ -e /dev/reprieve/import ]; then
        echo "Herd case manager did not stop" >&2
        exit 1
    fi
}

start_svc() {
    $R_RADIO ./radio_rm ledger > herd-radio.out 2>&1 < /dev/null &
    SVC=$!
    k=0
    while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    if [ ! -e /dev/radio ]; then
        echo "Herd radio service did not start" >&2
        cat herd-radio.out
        exit 1
    fi
}

for p in reprieve-herd radio_rm reprieved reprieve-cases dumper; do slay -f "$p" 2>/dev/null; done
k=0
while { [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
    sleep 0.05; k=$((k+1))
done
if [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; then
    echo "Previous Herd processes did not stop" >&2
    exit 1
fi
rm -rf "$SPOOL" "$KEYS"
mkdir -p "$SPOOL" "$KEYS" || exit 1
if [ "$REPRIEVE_TYPED" = 1 ]; then
    chown 1010:1010 "$SPOOL" || exit 1
    chown 1012:1010 "$KEYS" || exit 1
fi
chmod 750 "$SPOOL" || exit 1
chmod 700 "$KEYS" || exit 1
sender_pub=$($R_HERD ./reprieve-herd keygen "$KEYS/sender.key") || exit 1
receiver_pub=$($R_HERD ./reprieve-herd keygen "$KEYS/receiver.key") || exit 1
chmod 600 "$KEYS/sender.key" "$KEYS/receiver.key" || exit 1
# the first line is a comment longer than the reader's buffer; its tail reads as a revoked entry
pad=$(printf '%253s' '' | tr ' ' x)
printf '# %s sender %s revoked\nsender %s active\nreceiver %s active\n' "$pad" "$sender_pub" "$sender_pub" "$receiver_pub" > "$KEYS/roster" || exit 1
chmod 644 "$KEYS/roster" || exit 1

echo "== Herd: record a local case and export it"
start_sup producer
start_svc
$R_SEND ./radio_rm_write poison.id3 -1 > herd-poison.out 2>&1
k=0
while kill -0 "$SVC" 2>/dev/null && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
if kill -0 "$SVC" 2>/dev/null; then
    echo "Producer poison did not terminate the radio service" >&2
    cat herd-poison.out
    exit 1
fi
wait "$SVC" 2>/dev/null
check "producer service died from the poison" 139 "$?"
SVC=
cat /dev/reprieve/cases/0 > "$KEYS/export.case" || exit 1
if [ "$REPRIEVE_TYPED" = 1 ]; then chown 1012:1010 "$KEYS/export.case" || exit 1; fi
chmod 644 "$KEYS/export.case" || exit 1
check "producer case is local" 'origin: local' "$(grep '^origin:' "$KEYS/export.case")"
check "producer recovered the exact poison" same "$(cmp -s "$SPOOL/producer/case-0.bin" poison.id3 && echo same)"
stop_sup

echo "== Herd: import over an authenticated localhost connection"
start_sup receiver
start_svc
# Registration subscribes the live binary, making its hash known to this fresh supervisor.
$R_SEND ./radio_rm_write good.id3 -1 > herd-good.out 2>&1
check "receiver serves a good tag before import" 1 "$(grep -c '^radio_rm_write: wrote [0-9][0-9]* bytes$' herd-good.out)"
$R_HERD ./reprieve-herd serve -n receiver -k "$KEYS/receiver.key" -r "$KEYS/roster" -l 127.0.0.1:5011 \
    > herd-serve.log 2>&1 < /dev/null &
HERD=$!
k=0
while ! grep -q 'listening on 127.0.0.1:5011' herd-serve.log 2>/dev/null && [ "$k" -lt 100 ]; do
    sleep 0.05; k=$((k+1))
done
if ! grep -q 'listening on 127.0.0.1:5011' herd-serve.log; then
    echo "Herd receiver did not start" >&2
    cat herd-serve.log
    exit 1
fi
answer=$($R_HERD ./reprieve-herd send -n sender -k "$KEYS/sender.key" -r "$KEYS/roster" \
    receiver@127.0.0.1:5011 "$KEYS/export.case")
check "authenticated sender completed" 0 "$?"
check "sender received the uniform receipt" RECEIVED "$answer"
k=0
while ! grep -q 'as sender: STORED' herd-serve.log && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "receiver authenticated sender and imported its case" 1 "$(grep -c 'as sender: STORED' herd-serve.log)"
cat /dev/reprieve/cases/0 > herd-import.case
check "imported case is readable" 0 "$?"
check "receiver assigned import origin" 'origin: import' "$(grep '^origin:' herd-import.case)"
check "receiver supervisor recorded the unproven import" 1 \
    "$(grep -c 'import: stored as case-0, IMPORTED, UNPROVEN, not armed' "$SPOOL/receiver/reprieved.log")"
if [ "$REPRIEVE_TYPED" = 1 ]; then
    # While the re-proof runs, look at the live processes: the engine and a
    # clean-start copy must each hold their own uid and type. A copy is a
    # radio_rm that is not the receiver's own service. pidin prints a type name
    # in 16 columns; the two prefixes differ.
    repro_ids=; repro_type=; copy_ids=; copy_type=
    k=0
    while { [ -z "$repro_type" ] || [ -z "$copy_type" ]; } && [ "$k" -lt 600 ]; do
        if [ -z "$repro_type" ]; then
            set -- $(pidin -p reprieve-repro -F '%a %U %V %W %X %Y %Z' | awk '$1 ~ /^[0-9]+$/ && NF == 7 {print; exit}')
            if [ "$#" = 7 ]; then
                pid=$1; shift; ids="$*"
                t=$(pidin -p "$pid" -f a_ | awk -v p="$pid" '$1 == p {print $2}')
                if [ -n "$t" ]; then repro_ids=$ids; repro_type=$t; fi
            fi
        fi
        if [ -z "$copy_type" ]; then
            set -- $(pidin -p radio_rm -F '%a %U %V %W %X %Y %Z' |
                awk -v s="$SVC" '$1 ~ /^[0-9]+$/ && NF == 7 && $1 != s && $2 != 1013 {print; exit}')
            if [ "$#" = 7 ]; then
                pid=$1; shift; ids="$*"
                t=$(pidin -p "$pid" -f a_ | awk -v p="$pid" '$1 == p {print $2}')
                if [ -n "$t" ]; then copy_ids=$ids; copy_type=$t; fi
            fi
        fi
        [ -n "$(grep '^verdict: ' "$SPOOL/receiver/case-0.meta" 2>/dev/null)" ] && break
        k=$((k+1))
    done
    check "live re-proof engine: uid and gid" "1017 1010 1017 1010 1017 1010" "$repro_ids"
    check "live re-proof engine: type" "$(echo reprieve_repro_t | cut -c1-16)" "$repro_type"
    # Each copy's uid is a fresh value from the reserved range, never a fixed
    # one: its three uid fields (real/effective/saved) are in 1020-1051 and its
    # three gid fields are 1010.
    set -- $copy_ids
    copy_ok=no
    if [ "$#" = 6 ]; then
        copy_ok=yes
        for u in "$1" "$3" "$5"; do
            case "$u" in ''|*[!0-9]*) copy_ok=no ;;
                         *) [ "$u" -ge 1020 ] && [ "$u" -le 1051 ] || copy_ok=no ;;
            esac
        done
        for g in "$2" "$4" "$6"; do
            [ "$g" = 1010 ] || copy_ok=no
        done
    fi
    check "live re-proof copy: its own uid in the reserved range, gid 1010" yes "$copy_ok"
    check "live re-proof copy: type" "$(echo reprieve_repro_copy_t | cut -c1-16)" "$copy_type"
fi
# Both images: the re-proof engine re-proves the received case on the receiver's own copy and
# arms it on the FATAL ALONE verdict. The minimiser's clean starts take tens of
# seconds; the budget mirrors build/door_trials.sh.
k=0; while [ -z "$(grep '^verdict: ' "$SPOOL/receiver/case-0.meta" 2>/dev/null)" ] && [ $k -lt 450 ]; do
    sleep 0.2; k=$((k+1))
done
cat /dev/reprieve/cases/0 > herd-import.case
check "receiver re-proved the poison" 'verdict: FATAL ALONE' "$(grep '^verdict:' herd-import.case)"
check "receiver assigned proven status" 'status: IMPORTED, PROVEN' "$(grep '^status:' herd-import.case)"
check "import armed the door" 'armed: yes' "$(grep '^armed:' herd-import.case)"
check "import preserved the request digest" "$(grep '^request-sha256:' "$KEYS/export.case")" \
    "$(grep '^request-sha256:' herd-import.case)"
check "import persisted the exact poison" same "$(cmp -s "$SPOOL/receiver/case-0.bin" poison.id3 && echo same)"
check "receiver has exactly one case" 1 "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
# A revocation appended after the sender's active line refuses the sender.
printf 'sender %s revoked\n' "$sender_pub" >> "$KEYS/roster" || exit 1
$R_HERD ./reprieve-herd send -n sender -k "$KEYS/sender.key" -r "$KEYS/roster" \
    receiver@127.0.0.1:5011 "$KEYS/export.case" > herd-revoked.out 2>&1
k=0
while ! grep -q 'as sender: REJECTED revoked key' herd-serve.log && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
check "a revoked line after an active one: the sender is refused" 1 \
    "$(grep -c 'as sender: REJECTED revoked key' herd-serve.log)"
check "  and nothing more was stored" 1 "$(ls /dev/reprieve/cases | wc -l | tr -d ' ')"
kill -TERM "$HERD"
wait "$HERD"
check "Herd receiver stopped cleanly" 0 "$?"
HERD=
check "Herd summary has two connections, one stored, one rejected" \
    'HERD-SERVE connections=2 stored=1 rejected=1 busy=0' "$(grep '^HERD-SERVE' herd-serve.log)"
kill "$SVC" 2>/dev/null
wait "$SVC" 2>/dev/null
SVC=
stop_sup
echo "== secpol Herd: $fails failed"
[ "$fails" -eq 0 ]
