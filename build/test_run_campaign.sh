#!/bin/bash
#
# Host test of build/run_campaign.sh's summary: parses inert campaign logs (text
# only; no QNX, no guest) and checks the table and the exit status. Runs on any
# host with bash:
#   bash build/test_run_campaign.sh
set -uo pipefail

RUNNER="$(cd "$(dirname "$0")" && pwd)/run_campaign.sh"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %4s | got %4s | %s\n' "$1" "$2" "$3" "$r"
}

# A passing round for n: the three CAMPAIGN lines and the suite's last line.
good_log() { # $1 n
  local n=$1
  echo "== arm restart: noise the parser must skip | expected 1 | got 1 | PASS"
  echo "CAMPAIGN arm=restart n=$n crashes=$n refused=0 rewound=0 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=$n poison_ebadmsg=0 poison_admitted=0 cases=0 service_runs=$((n+1)) same_pid=no holder_restarts=40 free_before_kb=254000 free_after_kb=253990 used_kb=10 core_files_new=0"
  echo "CAMPAIGN arm=door n=$n crashes=1 refused=$((n-1)) rewound=0 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=1 poison_ebadmsg=$((n-1)) poison_admitted=0 cases=1 service_runs=2 same_pid=no holder_restarts=1 free_before_kb=254000 free_after_kb=253980 used_kb=20 core_files_new=0"
  echo "CAMPAIGN arm=rewind n=$n crashes=0 refused=$((n-1)) rewound=1 good_answered=$((2*n)) good_sent=$((2*n)) poison_lost=0 poison_ebadmsg=$n poison_admitted=0 cases=1 service_runs=1 same_pid=yes holder_restarts=0 free_before_kb=254000 free_after_kb=253980 used_kb=20 core_files_new=0"
  echo "== campaign n=$n: 0 failed"
}

# run <name> <logs...>: the summary's exit status and output, kept for checks.
run() {
  local name=$1; shift
  bash "$RUNNER" summary "$@" > "$T/$name.out" 2> "$T/$name.err"
  echo $?
}

good_log 100 > "$T/r1.log"
good_log 100 > "$T/r2.log"
good_log 1000 > "$T/r3.log"
check "three passing rounds: exit 0" 0 "$(run pass "$T/r1.log" "$T/r2.log" "$T/r3.log")"
check "  one table row per arm and round" 9 "$(grep -c '^| [0-9]' "$T/pass.out")"
check "  door row, round 1" "| 1 | door | 100 | 1 | 99 | 0 | 200/200 | 20 |" "$(grep '^| 1 | door ' "$T/pass.out")"
check "  rewind row, round 3 (n=1000)" "| 3 | rewind | 1000 | 0 | 999 | 1 | 2000/2000 | 20 |" "$(grep '^| 3 | rewind ' "$T/pass.out")"
check "  restart row, round 2" "| 2 | restart | 100 | 100 | 0 | 0 | 200/200 | 10 |" "$(grep '^| 2 | restart ' "$T/pass.out")"
check "  verdict line" "campaign: every count as expected" "$(tail -1 "$T/pass.out")"
check "n=1 passes (no later poison to refuse)" 0 "$(good_log 1 > "$T/n1.log"; run n1 "$T/n1.log")"

# Each bad log changes one thing in a passing round.
bad() { # $1 name, $2 sed expression applied to a passing n=100 round
  good_log 100 | sed "$2" > "$T/$1.log"
  run "$1" "$T/$1.log"
}
check "door arm crashes twice: fails" 1 "$(bad door2 '/arm=door/s/crashes=1 /crashes=2 /')"
check "  says why" 1 "$(grep -c 'arm door: crashes refusals rewound = 2 99 0, expected 1 99 0' "$T/door2.err")"
check "restart arm one crash short: fails" 1 "$(bad restart99 '/arm=restart/s/crashes=100 /crashes=99 /')"
check "rewind arm records a crash: fails" 1 "$(bad rewcrash '/arm=rewind/s/crashes=0 /crashes=1 /')"
check "rewind arm rewinds twice: fails" 1 "$(bad rew2 '/arm=rewind/s/rewound=1 /rewound=2 /')"
check "door arm one refusal short: fails" 1 "$(bad ref98 '/arm=door/s/refused=99 /refused=98 /')"
check "a good tag unanswered in the door arm: fails" 1 "$(bad good199 '/arm=door/s/good_answered=200 /good_answered=199 /')"
check "  says why" 1 "$(grep -c 'arm door: good tags answered 199 of 200' "$T/good199.err")"
check "a good tag unanswered in the restart arm: fails" 1 "$(bad rgood '/arm=restart/s/good_answered=200 /good_answered=199 /')"
check "too few good tags sent: fails" 1 "$(bad sent '/arm=rewind/s/good_answered=200 good_sent=200 /good_answered=198 good_sent=198 /')"
check "/data grew past the bound: fails" 1 "$(bad disk '/arm=restart/s/used_kb=10 /used_kb=5000 /')"
check "/data exhausted: fails" 1 "$(bad full '/arm=door/s/free_after_kb=253980 /free_after_kb=12 /')"
check "a core file written: fails" 1 "$(bad core '/arm=restart/s/core_files_new=0/core_files_new=1/')"
check "an arm missing: fails" 1 "$(bad noarm '/arm=rewind/d')"
check "  says which" 1 "$(grep -c 'arm rewind: not exactly one CAMPAIGN line' "$T/noarm.err")"
check "an arm twice: fails" 1 "$(bad twice '/arm=door/p')"
check "a count missing: fails" 1 "$(bad nocount '/arm=door/s/ refused=99//')"
check "a count not a number: fails" 1 "$(bad nan '/arm=door/s/crashes=1 /crashes=x /')"
check "the suite reported a failure: fails" 1 "$(bad guestfail 's/0 failed$/2 failed/')"
check "a truncated log (no last line): fails" 1 "$(bad trunc '/^== campaign n=/d')"
check "  says why" 1 "$(grep -c 'the suite did not finish' "$T/trunc.err")"
check "  says the guest may need a reboot" 1 "$(grep -c 'may need a reboot' "$T/trunc.err")"
check "an empty log: fails" 1 "$(: > "$T/empty.log"; run empty "$T/empty.log")"
check "one bad round among good ones: fails" 1 "$(run mixed "$T/r1.log" "$T/door2.log" "$T/r2.log")"
check "no logs: usage" 2 "$(run none)"
check "-n with the n run: exit 0" 0 "$(run wantn -n 100 "$T/r1.log" "$T/r2.log")"
check "-n with another n: fails" 1 "$(run wrongn -n 1000 "$T/r1.log")"
check "  says why" 3 "$(grep -c ': n=100, not the n requested, 1000' "$T/wrongn.err")"
check "  and for the suite's last line" 1 "$(grep -c 'the suite ran n=100, not the n requested, 1000' "$T/wrongn.err")"
check "only the last line's n differs: fails" 1 \
  "$(good_log 100 | sed 's/^== campaign n=100:/== campaign n=99:/' > "$T/tailn.log"; run tailn -n 100 "$T/tailn.log")"
check "-n without a number: usage" 2 "$(run badn -n x "$T/r1.log")"
check "the runner refuses to run with no guest port" 2 \
  "$(env -u REPRIEVE_GUEST_PORT bash "$RUNNER" 5 1 > /dev/null 2>&1; echo $?)"

echo "== run_campaign summary host test: $fails failed"
[ "$fails" -eq 0 ]
