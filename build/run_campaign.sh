#!/bin/bash
#
# Build Reprieve and the head unit and run the campaign trials on the QEMU
# guest: n poisons among good tags against three arms (restart only, door, door
# with rewind), for a number of rounds. Plain image only. Run inside WSL:
#   bash build/run_campaign.sh [n] [rounds]       (default 100 1)
#   bash build/run_campaign.sh summary [-n n] <log>...   (parse guest logs only)
# REPRIEVE_GUEST_PORT must be set: the runner never falls back to a default
# guest. REPRIEVE_WORK and REPRIEVE_GUEST_DIR are as in build/build.sh. Each
# round's guest log stays on the host in $REPRIEVE_WORK.campaign-runs, and each
# round is stopped after 600 s + 3 s per poison. The summary reads only the
# CAMPAIGN lines and the suite's last line, requires n to be the n requested,
# checks every arm's counts against n on its own, prints one table row per arm
# and round, and fails on any missing arm or unexpected count.
set -euo pipefail

DISK_MAX_KB=1024
WANT_N= # the n requested; empty in summary mode without -n

field() { sed -n "s/.* $2=\([^ ]*\).*/\1/p" <<< " $1"; }

# One log: prints its table rows; returns 1 if anything in it is unexpected.
summarize() { # $1 round label, $2 log
    local bad=0 arm line n crashes refused rewound good sent used free cores want
    local tail_line
    tail_line=$(grep '^== campaign n=' "$2" | tail -1 || true)
    if [ -z "$tail_line" ]; then
        echo "$1: the suite did not finish (no '== campaign' line)" >&2
        bad=1
    elif [ "${tail_line##*: }" != "0 failed" ]; then
        echo "$1: the guest suite reported: ${tail_line##*: }" >&2
        bad=1
    fi
    if [ -n "$WANT_N" ] && [ -n "$tail_line" ] && [ "$(field "$tail_line" n | tr -d :)" != "$WANT_N" ]; then
        echo "$1: the suite ran n=$(field "$tail_line" n | tr -d :), not the n requested, $WANT_N" >&2
        bad=1
    fi
    for arm in restart door rewind; do
        if [ "$(grep -c "^CAMPAIGN arm=$arm " "$2" || true)" != 1 ]; then
            echo "$1: arm $arm: not exactly one CAMPAIGN line" >&2
            bad=1
            continue
        fi
        line=$(grep "^CAMPAIGN arm=$arm " "$2")
        n=$(field "$line" n)
        crashes=$(field "$line" crashes)
        refused=$(field "$line" refused)
        rewound=$(field "$line" rewound)
        good=$(field "$line" good_answered)
        sent=$(field "$line" good_sent)
        used=$(field "$line" used_kb)
        free=$(field "$line" free_after_kb)
        cores=$(field "$line" core_files_new)
        for v in "$n" "$crashes" "$refused" "$rewound" "$good" "$sent" "$used" "$free" "$cores"; do
            if ! [[ "$v" =~ ^-?[0-9]+$ ]]; then
                echo "$1: arm $arm: a count is missing or not a number: $line" >&2
                bad=1
                continue 2
            fi
        done
        case $arm in
            restart) want="$n 0 0" ;;
            door) want="1 $((n - 1)) 0" ;;
            rewind) want="0 $((n - 1)) 1" ;;
        esac
        if [ -n "$WANT_N" ] && [ "$n" != "$WANT_N" ]; then
            echo "$1: arm $arm: n=$n, not the n requested, $WANT_N" >&2; bad=1
        fi
        if [ "$n" -lt 1 ]; then
            echo "$1: arm $arm: n must be at least 1" >&2; bad=1
        fi
        if [ "$crashes $refused $rewound" != "$want" ]; then
            echo "$1: arm $arm: crashes refusals rewound = $crashes $refused $rewound, expected $want" >&2; bad=1
        fi
        if [ "$sent" != $((2 * n)) ] || [ "$good" != "$sent" ]; then
            echo "$1: arm $arm: good tags answered $good of $sent, expected $((2 * n)) of $((2 * n))" >&2; bad=1
        fi
        if [ "$used" -gt "$DISK_MAX_KB" ] || [ "$free" -lt "$DISK_MAX_KB" ]; then
            echo "$1: arm $arm: /data used $used KB, $free KB left; bound $DISK_MAX_KB KB" >&2; bad=1
        fi
        if [ "$cores" != 0 ]; then
            echo "$1: arm $arm: $cores new core file(s)" >&2; bad=1
        fi
        printf '| %s | %s | %s | %s | %s | %s | %s/%s | %s |\n' \
            "$1" "$arm" "$n" "$crashes" "$refused" "$rewound" "$good" "$sent" "$used"
    done
    return $bad
}

summary() { # logs, one per round
    local fail=0 r=0 log
    [ "$#" -ge 1 ] || { echo "usage: run_campaign.sh summary [-n n] <log>..." >&2; return 2; }
    echo "| round | arm | n | crashes | refusals | rewound | good tags answered | /data used (KB) |"
    echo "|---|---|---|---|---|---|---|---|"
    for log in "$@"; do
        r=$((r + 1))
        summarize "$r" "$log" || fail=1
    done
    if [ "$fail" -eq 0 ]; then echo "campaign: every count as expected"; else echo "campaign: FAIL" >&2; fi
    return $fail
}

if [ "${1:-}" = summary ]; then
    shift
    if [ "${1:-}" = -n ]; then
        [[ "${2:-}" =~ ^[1-9][0-9]*$ ]] || { echo "usage: run_campaign.sh summary [-n n] <log>..." >&2; exit 2; }
        WANT_N=$2
        shift 2
    fi
    summary "$@"
    exit
fi

N=${1:-100}
ROUNDS=${2:-1}
[[ "$N" =~ ^[1-9][0-9]*$ && "$ROUNDS" =~ ^[1-9][0-9]*$ ]] ||
    { echo "usage: run_campaign.sh [n] [rounds] | summary [-n n] <log>..." >&2; exit 2; }
[ -n "${REPRIEVE_GUEST_PORT:-}" ] || { echo 'set REPRIEVE_GUEST_PORT to the guest ssh port' >&2; exit 2; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${REPRIEVE_WORK:-$HOME/work/reprieve-build}
GDIR=${REPRIEVE_GUEST_DIR:-/tmp}
[[ "$GDIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo 'guest directory must be an absolute shell-safe path' >&2; exit 2; }
PORT=$REPRIEVE_GUEST_PORT
LOGDIR=$WORK.campaign-runs
SSHOPT=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
guest() { ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 "$@"; }

# The plain image must have no active security policy.
guest 'test ! -e /proc/boot/reprieve-policy && secpol -Q' | grep -qx 'policy id:0' ||
    { echo 'campaign trials require the plain image (no active policy)' >&2; exit 1; }
guest "mkdir -p $GDIR"
scp "${SSHOPT[@]}" -P "$PORT" "$SRC/build/runtime_types.sh" root@127.0.0.1:"$GDIR"/ >/dev/null
guest "cd $GDIR && . ./runtime_types.sh && ensure_stock_dumper" ||
    { echo 'campaign startup: could not establish the stock dumper' >&2; exit 1; }
bash "$SRC/build/build_stack.sh"
scp "${SSHOPT[@]}" -P "$PORT" "$SRC/build/campaign_trials.sh" root@127.0.0.1:"$GDIR"/ >/dev/null
rm -rf "$LOGDIR"
mkdir -p "$LOGDIR"
logs=()
dirty=0
for r in $(seq 1 "$ROUNDS"); do
    echo "=== round $r of $ROUNDS, n=$N"
    timeout $((600 + 3 * N)) ssh "${SSHOPT[@]}" -p "$PORT" root@127.0.0.1 "cd $GDIR; sh campaign_trials.sh $GDIR $N" 2>&1 | tee "$LOGDIR/round-$r.log" || true
    logs+=("$LOGDIR/round-$r.log")
    if ! grep -q '^== campaign n=' "$LOGDIR/round-$r.log"; then
        echo "round $r did not finish cleanly (no '== campaign n=' line); inspect its guest log before another run" >&2
        dirty=1
        break
    fi
done

echo "=== summary (logs: $LOGDIR)"
WANT_N=$N
if summary "${logs[@]}"; then sfail=0; else sfail=1; fi
[ "$dirty" = 0 ] || sfail=1
exit "$sfail"
