#!/bin/bash
# Host regressions for stock dumper startup. No QNX or guest is used.
# An optional runtime_types.sh path lets the same tests exercise an older file.
set -uo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
RUNTIME=${1:-$SRC/build/runtime_types.sh}
case "$RUNTIME" in /*) ;; *) RUNTIME=$PWD/$RUNTIME ;; esac
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0

check() { # $1 label, $2 expected, $3 got
    if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
    printf '%-66s | expected %s | got %s | %s\n' "$1" "$2" "$3" "$r"
}

setup() {
    MODE=$1
    D=$T/$MODE
    mkdir "$D"
    : > "$D/calls"
    case "$MODE" in
        existing|changing) printf '4101\n' > "$D/dumper-pid" ;;
        owned|foreign|changed_owner|stop_failed|stop_pending) : > "$D/supervisor-alive" ;;
    esac
}

run() (
    cd "$D" || exit 1
    pidin() {
        printf 'pidin %s\n' "$*" >> "$D/calls"
        case "$*" in
            '-p dumper -f a')
                [ "$MODE" != inspect_failed ] || return 1
                if [ "$MODE" = verify_failed ] && [ -f "$D/dumper-args" ]; then return 1; fi
                if [ -f "$D/dumper-pid" ]; then
                    if [ "$MODE" = changing ]; then
                        read -r p < "$D/dumper-pid"
                        if [ "$p" = 4101 ]; then printf '4102\n' > "$D/dumper-pid"; else printf '4101\n' > "$D/dumper-pid"; fi
                    fi
                    printf '  pid\n  '
                    command cat "$D/dumper-pid"
                fi
                ;;
            '-p reprieved -f a')
                [ "$MODE" != supervisors_failed ] || return 1
                [ ! -f "$D/supervisor-alive" ] || printf '  pid\n  5101\n'
                ;;
            *) return 1 ;;
        esac
    }
    cat() {
        if [ "$#" = 1 ] && [ "$1" = /proc/5101/exefile ]; then
            printf 'exefile\n' >> "$D/calls"
            if [ "$MODE" = foreign ] || { [ "$MODE" = changed_owner ] && [ -f "$D/exefile-read" ]; }; then
                printf '/another-suite/reprieved\n'
            else
                printf '%s/reprieved\n' "$PWD"
            fi
            : > "$D/exefile-read"
        else
            command cat "$@"
        fi
    }
    kill() {
        printf 'kill %s\n' "$*" >> "$D/calls"
        case "$*" in
            '-KILL 5101')
                [ "$MODE" != stop_failed ] || return 1
                : > "$D/stop-requested"
                ;;
            '-0 5101')
                [ -f "$D/supervisor-alive" ] || return 1
                [ "$MODE" != stop_pending ] || return 0
                if [ -f "$D/stop-requested" ]; then
                    if [ -f "$D/stop-polled" ]; then
                        rm "$D/supervisor-alive"
                        printf 'stopped\n' >> "$D/calls"
                        return 1
                    fi
                    : > "$D/stop-polled"
                fi
                ;;
            *) return 1 ;;
        esac
    }
    dumper() {
        printf 'dumper\n' >> "$D/calls"
        printf '%s\n' "$@" > "$D/dumper-args"
        if [ -f "$D/supervisor-alive" ]; then
            printf 'started before supervisor stopped\n' > "$D/bad-start"
            return 1
        fi
        if [ "$MODE" = launch_failed ]; then
            printf 'stub dumper could not acquire its slot\n'
            return 1
        fi
        printf '4101\n' > "$D/dumper-pid"
    }
    sleep() { :; }
    . "$RUNTIME"
    if [ "$MODE" = typed ]; then REPRIEVE_TYPED=1; fi
    ensure_stock_dumper
)

exercise() {
    setup "$1"
    run > "$D/out" 2>&1
    RC=$?
}

called() { grep -cE "$1" "$D/calls" || true; }
said() { grep -cF "$1" "$D/out" || true; }

echo '== sourcing runtime_types.sh has no process or EXIT effects'
setup source
(
    cd "$D" || exit 1
    pidin() { printf 'pidin\n' >> "$D/calls"; }
    dumper() { printf 'dumper\n' >> "$D/calls"; }
    kill() { printf 'kill\n' >> "$D/calls"; }
    trap 'printf kept > "$D/exit-kept"' EXIT
    . "$RUNTIME"
)
check 'sourcing does not inspect or start a dumper' 0 "$(wc -l < "$D/calls" | tr -d ' ')"
check 'sourcing preserves the caller EXIT trap' yes "$([ -f "$D/exit-kept" ] && echo yes || echo no)"

echo '== a missing dumper is started with the image arguments'
exercise absent
check 'missing dumper startup succeeds' 0 "$RC"
check 'missing dumper is launched once' 1 "$(called '^dumper$')"
printf '%s\n' -U 30:30 -d /data/var/dumper -M 1000 -D cores > "$D/expected-args"
check 'image arguments are eight separate words' yes "$(cmp -s "$D/expected-args" "$D/dumper-args" && echo yes || echo no)"
check 'startup is reported only after verification' 1 "$(said 'stock dumper running')"

echo '== an existing dumper is verified without another launch'
exercise existing
check 'existing dumper is accepted' 0 "$RC"
check 'existing dumper is not launched again' 0 "$(called '^dumper$')"
check 'existing dumper is observed at least twice' yes "$([ "$(called '^pidin -p dumper -f a$')" -ge 2 ] && echo yes || echo no)"
exercise changing
check 'changing dumper PIDs fail verification' 1 "$RC"
check 'changing dumper PIDs do not cause another launch' 0 "$(called '^dumper$')"
check 'unstable dumper failure is explicit' 1 "$(said 'stock dumper did not start or stay running')"

echo '== an owned stale supervisor is stopped and gone before startup'
exercise owned
check 'owned stale supervisor can be replaced by the stock dumper' 0 "$RC"
check 'the owned supervisor is stopped by its PID' 1 "$(called '^kill -KILL 5101$')"
check 'ownership is rechecked before signalling' 2 "$(called '^exefile$')"
check 'the old supervisor is polled until gone' yes "$([ "$(called '^kill -0 5101$')" -ge 2 ] && echo yes || echo no)"
check 'dumper starts only after the old supervisor is gone' no "$([ -f "$D/bad-start" ] && echo yes || echo no)"
check 'the replacement dumper is launched once' 1 "$(called '^dumper$')"

echo '== a foreign or changed supervisor is refused without signals'
exercise foreign
check 'foreign supervisor refuses startup' 1 "$RC"
check 'foreign supervisor receives no signal' 0 "$(called '^kill ')"
check 'foreign supervisor prevents dumper launch' 0 "$(called '^dumper$')"
check 'foreign supervisor failure identifies the ownership problem' 1 "$(said 'outside this suite directory')"
exercise changed_owner
check 'changed executable refuses startup' 1 "$RC"
check 'changed executable receives no signal' 0 "$(called '^kill ')"
check 'changed executable prevents dumper launch' 0 "$(called '^dumper$')"
check 'changed executable failure is explicit' 1 "$(said 'changed before stop')"

echo '== stop and launch failures never report successful startup'
exercise stop_failed
check 'failed supervisor signal fails startup' 1 "$RC"
check 'failed supervisor signal prevents dumper launch' 0 "$(called '^dumper$')"
check 'failed supervisor signal is reported' 1 "$(said 'could not stop suite supervisor pid')"
exercise stop_pending
check 'supervisor that stays alive fails startup' 1 "$RC"
check 'supervisor that stays alive prevents dumper launch' 0 "$(called '^dumper$')"
check 'supervisor stop timeout is reported' 1 "$(said 'did not stop; stock dumper not started')"
exercise launch_failed
check 'failed dumper launch fails startup' 1 "$RC"
check 'failed dumper launch is reported' 1 "$(said 'stock dumper did not start or stay running')"
check 'failed dumper launch includes its diagnostic' 1 "$(said 'stub dumper could not acquire its slot')"
check 'failed dumper launch never reports success' 0 "$(said 'stock dumper running')"

echo '== failed process inspection and typed guests refuse startup'
exercise inspect_failed
check 'failed initial dumper inspection fails startup' 1 "$RC"
check 'failed initial dumper inspection prevents launch' 0 "$(called '^dumper$')"
check 'failed initial dumper inspection is reported' 1 "$(said 'could not inspect the stock dumper')"
exercise supervisors_failed
check 'failed supervisor inspection fails startup' 1 "$RC"
check 'failed supervisor inspection prevents launch' 0 "$(called '^dumper$')"
check 'failed supervisor inspection is reported' 1 "$(said 'could not inspect supervisors')"
exercise verify_failed
check 'failed process inspection after launch fails startup' 1 "$RC"
check 'failed process inspection after launch is reported' 1 "$(said 'could not verify stock dumper startup')"
exercise typed
check 'typed image refuses stock dumper startup' 1 "$RC"
check 'typed image does not inspect processes' 0 "$(called '^pidin ')"
check 'typed image does not launch a stock dumper' 0 "$(called '^dumper$')"
check 'typed image failure is explicit' 1 "$(said 'stock dumper requires the plain image')"

echo "== stock dumper host test: $fails failed"
[ "$fails" -eq 0 ]
