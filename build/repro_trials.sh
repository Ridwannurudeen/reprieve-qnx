#!/bin/sh
# Reprieve re-proof trials, run inside the QNX guest. Counts only. Each
# check prints "label | expected | got" and PASS or FAIL.
# Usage: sh repro_trials.sh <dir>
DIR=$1
cd "$DIR"
. ./runtime_types.sh
RUNS=3
fails=0

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %12s | got %12s | %s\n' "$1" "$2" "$3" "$r"
}

verdict() { ./reprieve-repro "$1" "$2" "$3" | grep '^verdict' | cut -d' ' -f2-; }
crashes() { ./reprieve-repro "$1" "$2" "$3" | grep '^crashes' | cut -d' ' -f2-; }

echo "== the re-proof: sandbox re-run and verdicts"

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

echo "== the re-proof: delta-debug minimisation"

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

echo "== the re-proof: failure honesty"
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

echo "== the re-proof: a hung or externally-killed copy is undriven, never a survive"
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
# repro_abort receives the write then calls abort(): SIGABRT is a crash, as in the
# supervisor, so every start counts as a crash and the verdict is FATAL ALONE.
./reprieve-repro "$DIR/repro_abort" poison.id3 "-runs=$RUNS" > repro8.out 2>&1
check "copy dying by SIGABRT: every start crashes" "$RUNS/$RUNS" "$(grep '^crashes' repro8.out | cut -d' ' -f2-)"
check "copy dying by SIGABRT: FATAL ALONE" "FATAL ALONE" "$(grep '^verdict' repro8.out | cut -d' ' -f2-)"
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
if [ "$REPRIEVE_TYPED" = 0 ]; then
    # The copy's marker proves the write reached it; on the enforcing image the
    # copy type cannot write /tmp, so only the undriven count is asserted there.
    check "copy answering EIO: the write reached the stub" yes "$([ -f /tmp/repro_error.marker ] && echo yes)"
fi
rm -f /tmp/repro_error.marker
k=0
while pidin -p repro_error -f a | grep -q '[0-9]' && [ "$k" -lt 50 ]; do sleep 0.05; k=$((k+1)); done
alive=$(pidin -p repro_error -f a | grep -c '[0-9]')
check "copy answering EIO: no repro_error left alive" 0 "$alive"

# ---- -P: a local case re-proved in place; PROVEN or disarmed ----
die() { echo "repro trials: $*" >&2; exit 1; }
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-repro-local
case_field() { sed -n "s/^$2: //p" "/dev/reprieve/cases/$1"; }
# On the enforcing image the supervisor runs as reprieved_t (1010), so the
# spool it writes must be that uid's; on the plain image it runs as root and
# the ownership does not matter.
mk_spool() {
    rm -rf "$SPOOL"
    mkdir -p "$SPOOL" || die "could not make the spool"
    if [ "$REPRIEVE_TYPED" = 1 ]; then
        chown 1010:1010 "$SPOOL" || die "could not chown the spool"
        chmod 750 "$SPOOL" || die "could not chmod the spool"
    fi
}
sup_start() { # "$@" (e.g. -P) prepended before the spool argument
    slay -f reprieved dumper 2>/dev/null
    k=0; while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    $R_SUP ./reprieved $R_CASES "$@" "$SPOOL" > reprieved-P.out 2>&1 < /dev/null &
    SUP=$!
    k=0
    while { ! grep -q READY reprieved-P.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ "$k" -lt 100 ]; do
        sleep 0.05; k=$((k+1))
    done
    grep -q READY reprieved-P.out && [ -e /dev/reprieve/import ] || { cat reprieved-P.out; die "-P supervisor did not start"; }
}
sup_stop() {
    kill "$SUP" 2>/dev/null; wait "$SUP" 2>/dev/null; SUP=
    k=0; while [ -e /dev/reprieve/import ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}
svc_start() { # $1... radio_rm arguments
    $R_RADIO ./radio_rm "$@" > radio-P.out 2>&1 < /dev/null &
    SVC=$!
    k=0; while [ ! -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
    [ -e /dev/radio ] || { cat radio-P.out; die "radio service did not start"; }
}
svc_stop() {
    kill "$SVC" 2>/dev/null; wait "$SVC" 2>/dev/null; SVC=
    k=0; while [ -e /dev/radio ] && [ "$k" -lt 100 ]; do sleep 0.05; k=$((k+1)); done
}
send_tag() { # $1 tag file
    out=$($R_SEND ./radio_rm_write "$1" -1 2>&1)
    case "$out" in
        *"Bad message"*) echo refused ;;
        *"wrote"*) echo ok ;;
        *) echo lost ;;
    esac
}
repro_field() { # $1 case number: wait for the re-proof verdict
    k=0
    while [ -z "$(case_field "$1" verdict 2>/dev/null)" ] && [ "$k" -lt 300 ]; do sleep 0.2; k=$((k+1)); done
}

echo "== -P: opt-in local re-proof (a poison is PROVEN, a coincidence is disarmed)"

# -P is off by default: a local case is never re-proved in place.
mk_spool
sup_start
svc_start ledger
check "-P is off: a poison kills it and arms a case" lost "$(send_tag poison.id3)"
sleep 0.3
check "  the case is LOCAL, UNPROVEN and armed" "LOCAL, UNPROVEN yes" "$(case_field 0 status) $(case_field 0 armed)"
check "  no local re-proof ran" 0 "$(grep -c 'local case-' "$SPOOL/reprieved.log" 2>/dev/null)"
check "  no verdict is recorded" yes "$([ -z "$(case_field 0 verdict)" ] && echo yes)"
svc_stop
sup_stop

# (a) a genuine poison: armed at capture, then upgraded to LOCAL, PROVEN
mk_spool
sup_start -P
svc_start ledger
check "the service serves a good tag first" ok "$(send_tag good.id3)"
check "a poison kills it and arms a case" lost "$(send_tag poison.id3)"
sleep 0.3
check "the case arms at capture, before any verdict" "LOCAL, UNPROVEN yes" "$(case_field 0 status) $(case_field 0 armed)"
repro_field 0
check "  re-proof verdict" "FATAL ALONE" "$(case_field 0 verdict)"
check "  crashes" "3/3" "$(case_field 0 crashes)"
check "  upgraded to LOCAL, PROVEN" "LOCAL, PROVEN yes" "$(case_field 0 status) $(case_field 0 armed)"
mbytes=$(case_field 0 minimised-bytes)
check "  minimised bytes written" yes "$([ -n "$mbytes" ] && [ "$mbytes" -gt 0 ] && echo yes)"
svc_stop
svc_start ledger
check "the proved poison is refused" refused "$(send_tag poison.id3)"
cp "$SPOOL/case-0.bin.min" repro-min.id3 && chmod 644 repro-min.id3
check "its minimised bytes are refused" refused "$(send_tag repro-min.id3)"
svc_stop
sup_stop
sup_start -P
svc_start ledger
check "still refused after a supervisor restart" refused "$(send_tag poison.id3)"
check "  and its minimised bytes too" refused "$(send_tag repro-min.id3)"
rm -f repro-min.id3
svc_stop
sup_stop

# (b) a coincidence: the service faults on an innocent request; a clean copy of
# the same bytes survives, so -P disarms it live. The supervisor stays up and a
# subscribed service stays alive across the verdict: the request is refused
# while armed at capture, then admitted after the disarm through the mapped
# table, and stays admitted past a supervisor restart.
mk_spool
sup_start -P
svc_start ledger coincide
check "an innocent tag faults the coincident service" lost "$(send_tag good.id3)"
sleep 0.3
check "the innocent request is armed at capture" "LOCAL, UNPROVEN yes" "$(case_field 0 status) $(case_field 0 armed)"
svc_stop
svc_start ledger
check "refused while the verdict is still pending" refused "$(send_tag good.id3)"
repro_field 0
check "  re-proof verdict: not reproduced" "NOT REPRODUCED" "$(case_field 0 verdict)"
check "  crashes" "0/3" "$(case_field 0 crashes)"
check "  disarmed" "LOCAL, NOT REPRODUCED no" "$(case_field 0 status) $(case_field 0 armed)"
check "admitted again after the disarm" ok "$(send_tag good.id3)"
check "  and again, still the same service" "ok yes" "$(send_tag good.id3) $(kill -0 "$SVC" 2>/dev/null && echo yes)"
svc_stop
sup_stop
sup_start -P
svc_start ledger
check "still admitted after a supervisor restart" ok "$(send_tag good.id3)"
svc_stop
sup_stop

rm -f repro.out repro2.out repro3.out repro4.out repro5.out repro6.out repro7.out repro8.out repro-openfail.sh reprieved-P.out radio-P.out
echo "== the re-proof: $fails failed"
[ "$fails" -eq 0 ]
