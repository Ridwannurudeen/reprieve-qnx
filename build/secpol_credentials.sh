#!/bin/sh
# Run administratively in the guest: option parsing and actual child credentials.
[ "$#" = 1 ] || { echo 'usage: sh secpol_credentials.sh <guest-dir>'; exit 2; }
cd "$1" || exit 1
DIR=$PWD
BIN=$DIR/reprieved
WORK=$DIR/credential-trials
SPOOL_ROOT=$WORK
ADMIN=
if [ -e /proc/boot/reprieve-policy ] || [ -e .reprieve-typed ]; then
    ADMIN='-T user_root_t'
fi
SUP_TYPE=$ADMIN
fails=0
passes=0
SUP=

check() {
    if [ "$2" = "$3" ]; then
        echo "PASS: $1"
        passes=$((passes+1))
    else
        echo "FAIL: $1: expected [$2], got [$3]"
        fails=$((fails+1))
    fi
}

stop_sup() {
    [ -z "$SUP" ] || kill "$SUP" 2>/dev/null
    # on may leave its launched daemon alive when the launcher is signalled.
    slay -f reprieved 2>/dev/null
    slay -f reprieve-cases 2>/dev/null
    wait 2>/dev/null
    SUP=
    k=0
    while { [ -e /dev/reprieve/import ] || [ -e /dev/name/local/reprieve_sup ]; } && [ "$k" -lt 100 ]; do
        sleep 0.02; k=$((k+1))
    done
    if [ -e /dev/reprieve/import ] || [ -e /dev/name/local/reprieve_sup ]; then
        echo 'FAIL: credential trial processes did not stop'
        fails=$((fails+1))
    fi
}
trap stop_sup EXIT
trap 'exit 1' HUP INT TERM
slay -f reprieved reprieve-cases dumper 2>/dev/null
k=0
while { [ -e /dev/reprieve/import ] || [ -e /dev/name/local/reprieve_sup ]; } && [ "$k" -lt 100 ]; do
    sleep 0.02; k=$((k+1))
done
[ ! -e /dev/reprieve/import ] && [ ! -e /dev/name/local/reprieve_sup ] ||
    { echo 'FAIL: stale supervisor or case manager'; exit 1; }
rm -rf "$WORK"
mkdir -p "$WORK/invalid" || exit 1
cd "$WORK/invalid" || exit 1

reject() {
    label=$1
    shift
    "$BIN" "$@" > "$WORK/invalid.out" 2>&1 &
    SUP=$!
    k=0
    while kill -0 "$SUP" 2>/dev/null && [ "$k" -lt 50 ]; do sleep 0.02; k=$((k+1)); done
    if kill -0 "$SUP" 2>/dev/null; then kill "$SUP"; fi
    wait "$SUP" 2>/dev/null
    status=$?
    SUP=
    slay -f reprieve-cases 2>/dev/null
    check "$label: startup rejected" 2 "$status"
    check "$label: diagnostic identifies credentials or usage" yes \
        "$(grep -Eq 'invalid case parser credentials|usage: reprieved' "$WORK/invalid.out" && echo yes)"
    check "$label: no spool side effects" yes \
        "$([ ! -e "$WORK/invalid-spool" ] && [ ! -e ./-c ] && echo yes)"
}

for value in '' 1 1: :1 : 1:2:3 a:2 1:b -1:2 1:-2 +1:2 1:+2 \
    ' 1:2' '1: 2' '1:2 ' 0x10:2 1:0x10 2147483648:2 1:2147483648 \
    4294967296:2 1:4294967296 18446744073709551616:2 1:18446744073709551616; do
    reject "malformed [$value]" -c "$value" "$WORK/invalid-spool"
done
reject 'missing credential argument' -c
reject 'duplicate credential option' -c 1:2 -c 3:4 "$WORK/invalid-spool"
reject 'extra positional argument' -c 1:2 "$WORK/invalid-spool" extra
cd "$WORK" || exit 1

start_sup() { # parent uid:gid, spool name, optional -c credentials
    parent=$1
    SPOOL=$SPOOL_ROOT/$2
    shift 2
    mkdir -p "$SPOOL" || exit 1
    chown "$parent" "$SPOOL" || exit 1
    chmod 750 "$SPOOL" || exit 1
    on $SUP_TYPE -u "$parent" "$BIN" "$@" "$SPOOL" > "$WORK/supervisor.out" 2>&1 &
    SUP=$!
    k=0
    while { ! grep -q READY "$WORK/supervisor.out" || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    if ! grep -q READY "$WORK/supervisor.out" || [ ! -e /dev/reprieve/import ]; then
        cat "$WORK/supervisor.out"
        check 'supervisor and parser ready' yes no
        return 1
    fi
    check 'supervisor and parser ready' yes yes
}

parser_credentials() {
    pidin -p reprieve-cases -F '%a %U %V %W %X %Y %Z' | awk '$1 ~ /^[0-9]+$/ && NF == 7 {print}'
}

if [ -n "$ADMIN" ]; then
    SUP_TYPE='-T reprieved_t'
    SPOOL_ROOT=/var/reprieve/credential-trials
    explicit_parent=1010:1010
    parser_uid=1011
    parser_gid=1010
else
    # The baseline's non-root parser needs an inherited pathspace ability.
    SUP_TYPE='-A pathspace,allow,nonroot,inherit'
    explicit_parent=0:1018
    parser_uid=1017
    parser_gid=1018
fi
if start_sup "$explicit_parent" explicit -c "00$parser_uid:00$parser_gid"; then
    set -- $(parser_credentials)
    parser=$1
    shift
    expected="$parser_uid $parser_gid $parser_uid $parser_gid $parser_uid $parser_gid"
    check 'explicit real/effective/saved uid and gid' "$expected" "$*"
    if [ -n "$ADMIN" ]; then
        check 'typed parser has forced case-manager type' reprieve_cases_t \
            "$(pidin -p reprieve-cases -f _ | tail -1 | tr -d ' ')"
    fi
    kill -SEGV "$parser"
    check 'parser fault signal delivered' 0 "$?"
    k=0
    while ! grep -q "reprieve-cases pid $parser faulted" "$SPOOL/reprieved.log" && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    check 'supervisor handled parser fault and restarted it' 1 \
        "$(grep -c "reprieve-cases pid $parser faulted; released without a case and restarted" "$SPOOL/reprieved.log")"
    k=0
    while [ "$k" -lt 100 ]; do
        set -- $(parser_credentials)
        if [ "$#" = 7 ] && [ "$1" != "$parser" ] && [ -e /dev/reprieve/import ]; then break; fi
        sleep 0.05; k=$((k+1))
    done
    set -- $(parser_credentials)
    restarted=$1
    shift
    check 'restarted parser has a new pid' yes "$([ -n "$restarted" ] && [ "$restarted" != "$parser" ] && echo yes)"
    check 'restarted parser retains explicit credentials' "$expected" "$*"
    check 'restarted parser publishes import node' yes "$([ -e /dev/reprieve/import ] && echo yes)"
fi
stop_sup

if [ -n "$ADMIN" ]; then
    # Only the product supervisor type has the required non-root dumper rights.
    SUP_TYPE='-T reprieved_t'
    SPOOL_ROOT=/var/reprieve/credential-trials
    inherited_uid=1010
else
    # The baseline has no policy granting non-root access to the dumper slot.
    SUP_TYPE=
    inherited_uid=0
fi
if start_sup "$inherited_uid:$inherited_uid" inherited; then
    set -- $(parser_credentials)
    shift
    check 'omitted option inherits credentials' \
        "$inherited_uid $inherited_uid $inherited_uid $inherited_uid $inherited_uid $inherited_uid" "$*"
fi
stop_sup

echo "secpol credentials: $passes passed, $fails failed"
[ "$fails" = 0 ]
