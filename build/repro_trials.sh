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
check "unspawnable binary: honest UNPROVEN, never a fabricated verdict" "UNPROVEN" "$v"
u=$(grep '^undriven' repro3.out | cut -d' ' -f2)
check "unspawnable binary: every clean start counted undriven" "$RUNS" "$u"

# The copy mounts its device one level below the name it was given, so that name
# exists, but as the directory the process manager shows: the process manager,
# not the copy, answers it, so the request never reaches the copy, and a copy
# that merely stays alive is not a survive.
printf '#!/bin/sh\nexec %s/radio_rm "$1/sub" nodoor\n' "$DIR" > repro-openfail.sh
chmod 755 repro-openfail.sh
./reprieve-repro "$DIR/repro-openfail.sh" poison.id3 "-runs=$RUNS" > repro4.out 2>&1
v=$(grep '^verdict' repro4.out | cut -d' ' -f2-)
check "name not served by the copy: UNPROVEN, never NOT REPRODUCED" "UNPROVEN" "$v"
u=$(grep '^undriven' repro4.out | cut -d' ' -f2)
check "name not served by the copy: every start counted undriven" "$RUNS" "$u"

echo "== item 3: a hung or externally-killed copy is undriven, never a survive"
# repro_hang mounts its device, receives the write, and never replies. The
# engine's write timeout must turn that into an undriven run, not a stall and
# not a survive.
./reprieve-repro "$DIR/repro_hang" poison.id3 "-runs=$RUNS" "-timeout=900" > repro5.out 2>&1
v=$(grep '^verdict' repro5.out | cut -d' ' -f2-)
check "copy hung in its parse: UNPROVEN, never NOT REPRODUCED" "UNPROVEN" "$v"
u=$(grep '^undriven' repro5.out | cut -d' ' -f2)
check "copy hung in its parse: every start undriven" "$RUNS" "$u"
# repro_killed receives the write then dies by SIGTERM, a non-fault signal,
# before parsing: the reaper must count it undriven, never a survive.
./reprieve-repro "$DIR/repro_killed" poison.id3 "-runs=$RUNS" > repro6.out 2>&1
v=$(grep '^verdict' repro6.out | cut -d' ' -f2-)
check "copy killed by a non-fault signal: UNPROVEN, never NOT REPRODUCED" "UNPROVEN" "$v"
u=$(grep '^undriven' repro6.out | cut -d' ' -f2)
check "copy killed by a non-fault signal: every start undriven" "$RUNS" "$u"
# repro_error receives the write, answers EIO, and keeps serving. The engine
# must kill and reap it (undriven) and leave no live stub behind, not leak a
# copy on every trial. The stub drops a marker so the row proves the write
# reached it (its stdio is closed by the engine).
rm -f /tmp/repro_error.marker
./reprieve-repro "$DIR/repro_error" poison.id3 "-runs=$RUNS" > repro7.out 2>&1
v=$(grep '^verdict' repro7.out | cut -d' ' -f2-)
check "copy answering EIO and staying up: UNPROVEN, never NOT REPRODUCED" "UNPROVEN" "$v"
u=$(grep '^undriven' repro7.out | cut -d' ' -f2)
check "copy answering EIO and staying up: every start undriven" "$RUNS" "$u"
check "copy answering EIO: the write reached the stub" yes "$([ -f /tmp/repro_error.marker ] && echo yes)"
rm -f /tmp/repro_error.marker
k=0
while pidin -p repro_error -f a | grep -q '[0-9]' && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
alive=$(pidin -p repro_error -f a | grep -c '[0-9]')
check "copy answering EIO: no repro_error left alive" 0 "$alive"

rm -f repro.out repro2.out repro3.out repro4.out repro5.out repro6.out repro7.out repro-openfail.sh
echo "== item 3: $fails failed"
[ "$fails" -eq 0 ]
