#!/bin/sh
# Reprieve item 3 re-proof trials, run inside the QNX guest. Counts only. Each
# check prints "label | expected | got" and PASS or FAIL.
# Usage: sh repro_trials.sh <dir>
DIR=$1
cd "$DIR"
RUNS=3
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %12s | got %12s | %s\n' "$1" "$2" "$3" "$r"
}

verdict() { ./reprieve-repro "$1" "$2" "$3" | grep '^verdict' | cut -d' ' -f2-; }
crashes() { ./reprieve-repro "$1" "$2" "$3" | grep '^crashes' | cut -d' ' -f2-; }

echo "== item 3: sandbox re-run and verdicts"

echo "-- a poison request re-proved on a clean copy"
v=$(verdict radio_rm poison.id3 "-runs=$RUNS")
check "poison vs vulnerable radio_rm: verdict" "FATAL ALONE" "$v"
c=$(crashes radio_rm poison.id3 "-runs=$RUNS")
check "poison: crashes N/N from clean start" "$RUNS/$RUNS" "$c"

echo "-- a harmless tag is not flagged"
v=$(verdict radio_rm good.id3 "-runs=$RUNS")
check "good tag vs radio_rm: verdict" "NOT REPRODUCED" "$v"

echo "-- the patched build no longer dies (honest fixed-build retirement)"
v=$(verdict radio_rm_fixed poison.id3 "-runs=$RUNS")
check "poison vs patched radio_rm_fixed: verdict" "NOT REPRODUCED" "$v"

echo "-- a request that never reproduced even on the vulnerable build stays honest"
v=$(verdict radio_rm good.id3 "-runs=5")
check "good tag, more runs: still NOT REPRODUCED" "NOT REPRODUCED" "$v"

echo "== item 3: delta-debug minimisation"

./reprieve-repro radio_rm big_poison.id3 "-runs=$RUNS" -min > repro.out 2>&1
v=$(grep '^verdict' repro.out | cut -d' ' -f2-)
check "big_poison 6036B: verdict" "FATAL ALONE" "$v"
line=$(grep '^minimised' repro.out)
minfile=$(grep '^file' repro.out | cut -d' ' -f2-)
check "big_poison: minimised file written" "yes" "$([ -f "$minfile" ] && echo yes)"

echo "-- the minimised bytes are re-proved FATAL ALONE, not just smaller"
v=$(verdict radio_rm "$minfile" "-runs=$RUNS")
check "minimised input re-proved: verdict" "FATAL ALONE" "$v"
# Byte-level delta-debug only shrinks an input when some contiguous attack
# chunk can go while the tag still parses enough to reach the bad frame. The
# 6KB variant's trigger sits behind a 6000-byte title, so no single contiguous
# removal keeps the crash: the honest result is the request reported back whole
# (or nearly), not a fabricated smaller claim.
echo "  note: big_poison.min expected near 6036 unless a contiguous cut survives; reported: $line"

echo "-- a poison minimised too (the 47-byte trigger shrinks, never grows)"
./reprieve-repro radio_rm poison.id3 "-runs=$RUNS" -min > repro2.out 2>&1
len2=$(grep '^minimised' repro2.out | cut -d' ' -f2)
check "poison.id3: minimised length <= original" "yes" "$([ -n "$len2" ] && [ "$len2" -le "$(wc -c < poison.id3)" ] && echo yes)"

echo "== item 3: failure honesty"
./reprieve-repro a-nonexistent-binary poison.id3 "-runs=$RUNS" > repro3.out 2>&1 || true
v=$(grep '^verdict' repro3.out | cut -d' ' -f2-)
check "unspawnable binary: no fabricated FATAL ALONE" "yes" "$([ -n "$v" ] && [ "$v" != "FATAL ALONE" ] && echo yes)"

rm -f repro.out repro2.out repro3.out
echo "== item 3: $fails failed"
