#!/bin/sh
# Reprieve campaign trials, run inside the QNX guest. Counts only.
# Usage: sh campaign_trials.sh <dir> <n>
#        sh campaign_trials.sh <dir> <n> armed <spool>
#
# The campaign: n sends of the same poison (poison.id3), each between two good
# tags (good.id3), against three arms. Each arm starts a fresh service under the
# same plain relaunch loop (as build/stack_guest.sh), with a head unit holding a
# connection to /dev/radio throughout:
#   restart  radio_rm ledger, no reprieved and no dumper: every poison kills the
#            service and the loop restarts it; nothing records the crash, so no
#            core files are written
#   door     radio_rm ledger under reprieved: the first poison kills it once,
#            the restarted service refuses every later copy at the door
#   rewind   radio_rm ledger rewind under reprieved: the first poison is rewound
#            in the same process, every later copy is refused at the door
# With "armed <spool>" only one arm runs instead (build/run_fleet_capture.sh):
#   armed    radio_rm ledger under reprieved started on a copy of a unit's own
#            spool, whose case for this poison is already armed (its own crash,
#            or an antidote it re-proved): every poison is refused at the door,
#            none crashes the service, and no new case is recorded. The
#            restarted supervisor re-arms the door from the spool's records;
#            its CAMPAIGN line adds armed_cases= (armed records in the spool)
#            and rearmed= (door entries the supervisor re-armed from them).
#            The arm keeps every send as a line "send <tag>: ok|refused|lost:
#            <the writer's own line>" in <dir>/campaign-sends.txt, and the
#            supervisor's log in <dir>/campaign-reprieved.log, for the fleet
#            capture to seal.
# Crashes come from the loop's exit log (139 = SIGSEGV), refusals and rewinds
# from the service's own status as the head unit read it last, good tags from
# what each sender was told. Each send waits until the service is back before
# the next is made, so the restart arm's good-tag count says nothing about tags
# sent while it restarts. Free space on /data (where <dir> must live) is read
# before and after each arm; an arm may use at most DISK_MAX_KB of it, a bound
# that does not grow with n.
# The suite ensures the stock dumper at startup, then stops it for its arms.
# It removes its own files when it ends.
# The suite never waits on a pipe's end of file in its send loop: a send's
# output goes to a file in RAM and is read back from it, with no command
# substitution and no pipeline. A guest run once stopped for good between two
# sends, the sender gone, the service idle and its shell reading a pipe that
# never ended. As a bound whatever the cause, a watchdog (stall_watchdog)
# counts the suite's steps; when none finishes in CAMPAIGN_STALL_S seconds
# (default 60) it prints "campaign: no step finished ..." to stderr, stops the
# suite's processes and ends it with a failure.
# Each arm prints one line, "CAMPAIGN arm=... n=... key=value ...", which
# build/run_campaign.sh parses.
DIR=$1
N=$2
SEED=
cd "$DIR" || exit 1
. ./runtime_types.sh
case "$N" in ''|*[!0-9]*|0) echo 'usage: sh campaign_trials.sh <dir> <n> [armed <spool>], n >= 1' >&2; exit 2 ;; esac
if [ $# -gt 2 ]; then
  [ $# = 4 ] && [ "$3" = armed ] && [ -d "$4" ] ||
    { echo 'usage: sh campaign_trials.sh <dir> <n> [armed <spool>], n >= 1' >&2; exit 2; }
  SEED=$4
fi
# On an enforcing image only the armed arm runs: the other arms start no
# supervisor, or the stock dumper, under the typed uids.
if [ "$REPRIEVE_TYPED" = 1 ] && [ -z "$SEED" ]; then
  echo 'on an enforcing image the campaign runs only its armed arm' >&2
  exit 2
fi
[ "$REPRIEVE_TYPED" = 1 ] || ensure_stock_dumper || exit 1
SPOOL=${REPRIEVE_SPOOL_ROOT:-$DIR}/reprieve-campaign
LOG=$SPOOL/reprieved.log
DUMPS=/data/var/dumper
DISK_MAX_KB=1024
# The head unit redraws on every change, so its log grows with n; it is kept in
# RAM, outside the /data count. The count still includes the loop's exit log,
# one line per service run, which grows with n in the restart arm.
HOLDLOG=/dev/shmem/campaign-holder.log
SENDS=/dev/shmem/campaign-sends.txt
# Files of the send loop and the watchdog, in RAM like the two above.
BEAT=/dev/shmem/campaign-beat
SENDOUT=/dev/shmem/campaign-send.out
SENDTMP=/dev/shmem/campaign-send.tmp
SENDTMP2=/dev/shmem/campaign-send.tmp2
RUNSTMP=/dev/shmem/campaign-runs.tmp
WDPID=/dev/shmem/campaign-watchdog.pid
STALLED=/dev/shmem/campaign-stalled
# QNX /dev/shmem does not support directories.
TEARDOWN=$DIR/.campaign-teardown
PROCS=/dev/shmem/campaign-processes
HELPERS=/dev/shmem/campaign-helpers
rm -f "$WDPID" "$STALLED" "$PROCS" "$HELPERS" "$HELPERS.stopped"
if ! rm -rf "$TEARDOWN" || [ -e "$TEARDOWN" ] || [ -L "$TEARDOWN" ]; then
  echo 'campaign: cannot remove stale teardown claim' >&2
  exit 1
fi
STALL_S=${CAMPAIGN_STALL_S:-60}
fails=0
beats=0
RUNS=0
SEND_R=lost
WD=

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %6s | got %6s | %s\n' "$1" "$2" "$3" "$r"
}

running() { pidin -p $1 -f a | grep -c '[0-9]'; }

# Undo what the suite did to the guest: stop this run's relaunch loop and
# processes and remove its files. Its own output goes to /dev/null so it also
# works when the ssh session is gone and a write would raise SIGPIPE.
cleanup() {
  # A losing EXIT must not interrupt watchdog teardown or remove the
  # ancestry root before capture.
  cleanup_failed=0
  if [ "${1:-}" != stalled ]; then
    if [ -e "$STALLED" ] && [ ! -d "$TEARDOWN" ]; then exit 1; fi
    if ! mkdir "$TEARDOWN" 2>/dev/null; then
      if [ -d "$TEARDOWN" ]; then
        trap '' HUP INT TERM PIPE
        kill -STOP "$$"
        exit 1
      fi
      cleanup_failed=1
    fi
  fi
  {
    if [ "${1:-}" != stalled ]; then
      if [ -n "${WD:-}" ]; then
        kill "$WD" 2>/dev/null
        wait "$WD" 2>/dev/null
      fi
      # No watchdog can publish after it has been reaped.
      if [ -e "$STALLED" ]; then cleanup_failed=1; fi
      stop_helpers "$$" "${WD:-}"
    fi
    if [ "${1:-}" = stalled ]; then
      LOOP=
    fi
    touch stop
    # Slay the children first so a
    # relaunch loop blocked inside one run can see 'stop' and exit.
    for p in headunit radio_rm_write radio_rm reprieved; do slay -f "$p" 2>/dev/null; done
    if [ -n "${LOOP:-}" ]; then
      k=0
      while kill -0 "$LOOP" 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
    fi
    if [ -n "${LOOP:-}" ]; then
      kill -KILL "$LOOP" 2>/dev/null
      if [ "${1:-}" != stalled ]; then wait "$LOOP" 2>/dev/null; fi
    fi
    # Even an unpublished loop or a process still leaving must see stop.
    # The next invocation removes it before starting its arm.
    if [ "${1:-}" != stalled ]; then rm -f stop; fi
    rm -rf "$SPOOL" exits.log radio_rm.out reprieved.out "$HOLDLOG" "$SENDS" "$BEAT" "$SENDOUT" "$SENDTMP" "$SENDTMP2" "$RUNSTMP" "$WDPID" "$STALLED" "$PROCS" "$HELPERS" "$HELPERS.stopped"
    # The watchdog is reaped, or the suite and its descendants are killed.
    # Neither contender can acquire a new claim after this removal.
    if [ -d "$TEARDOWN" ]; then rmdir "$TEARDOWN" || cleanup_failed=1; fi
  } > /dev/null 2>&1
  if [ "$cleanup_failed" = 1 ]; then exit 1; fi
}
# A signal ends the suite through EXIT so cleanup runs only as it ends.
trap cleanup EXIT
trap 'exit 1' HUP INT TERM PIPE

# One more step finished: the watchdog sees the counter change.
beat() { beats=$((beats+1)); echo $beats > "$BEAT"; }

# The suite's bound on its own waits ($1 is the suite's pid). It runs beside the
# suite and checks the beat counter once a second. When the counter has not
# moved for STALL_S seconds it says so on stderr, ends the suite (TERM, then
# KILL two seconds later) and calls stall_release to stop what the suite
# started. The suite's own exit status is then non-zero, so no arm passes.
stall_watchdog() {
  seen=; idle=0
  while kill -0 "$1" 2>/dev/null; do
    sleep 1
    cur=
    read cur 2>/dev/null < "$BEAT"
    if [ "$cur" = "$seen" ]; then idle=$((idle+1)); else seen=$cur; idle=0; fi
    if [ "$idle" -ge "$STALL_S" ]; then
      stall_prepare "$1" || return 0
      echo "campaign: no step finished in ${STALL_S}s (last step ${seen:-none}); the suite fails closed" >&2
      kill -TERM "$1" 2>/dev/null
      kill -CONT "$1" 2>/dev/null
      sleep 2
      kill -KILL "$1" 2>/dev/null
      stall_release
      return 1
    fi
  done
  return 0
}
# Freeze every owned descendant before killing any parent. A child forked
# after a snapshot stays attached to a stopped ancestor for the next pass.
# Keep stopped PIDs as roots too; never select unrelated processes by name.
stop_helpers() {
  : > "$HELPERS.stopped"
  while :; do
    pidin -f aen > "$PROCS"
    awk -v root="$1" -v watchdog="$2" '
      FILENAME == ARGV[1] { owned[$1]=1; next }
      $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ { parent[$1]=$2 }
      END {
        owned[root]=1; excluded[watchdog]=1
        do {
          changed=0
          for (p in parent) {
            if (owned[parent[p]] && !owned[p]) { owned[p]=1; changed=1 }
            if (excluded[parent[p]] && !excluded[p]) { excluded[p]=1; changed=1 }
          }
        } while (changed)
        for (p in owned)
          if (owned[p] && p != root && p > 1 && !excluded[p]) print p
      }' "$HELPERS.stopped" "$PROCS" > "$HELPERS"
    found=0
    while read helper; do
      if ! grep -qx "$helper" "$HELPERS.stopped" &&
          kill -STOP "$helper" 2>/dev/null; then
        echo "$helper" >> "$HELPERS.stopped"
        found=1
      fi
    done < "$HELPERS"
    [ "$found" = 0 ] && break
  done
  while read helper; do kill -KILL "$helper" 2>/dev/null; done < "$HELPERS.stopped"
}
stall_prepare() {
  # Normal EXIT must wait for this decision, even if the filesystem fails.
  trap '' TERM
  if ! mkdir "$TEARDOWN" 2>/dev/null; then
    [ -d "$TEARDOWN" ] && return 1
    echo 'campaign: cannot claim teardown; the suite fails closed' >&2
    # Without a claim, keep EXIT from seeing STALLED before capture can begin.
    kill -STOP "$1" 2>/dev/null
  fi
  touch "$STALLED"
  touch stop
  kill -STOP "$1" 2>/dev/null
  watchdog=
  read watchdog < "$WDPID"
  stop_helpers "$1" "$watchdog"
  return 0
}
stall_release() { cleanup stalled; }

# Free KB on /data, after a sync so the count is current.
free_kb() { sync; df -k /data | tail -1 | awk '{print $4}'; }

start_sup() {
  $R_SUP ./reprieved $R_CASES "$SPOOL" > reprieved.out 2>&1 &
  SUP=$!
  k=0
  while { ! grep -q READY reprieved.out 2>/dev/null || [ ! -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do
    sleep 0.05; k=$((k+1))
  done
}

stop_sup() {
  kill "$SUP" 2>/dev/null
  wait "$SUP" 2>/dev/null
}

# Send one tag; sets SEND_R to ok, refused or lost (the service died under it).
# The shell does not wait on a pipe's end of file here: no command
# substitution and no pipeline, so the sender's output goes through files in
# RAM, and grep, tr and read take it from there.
send() { # $1 tag
  $R_SEND ./radio_rm_write $1 -1 > "$SENDOUT" 2>&1
  if grep -q "Bad message" "$SENDOUT"; then
    SEND_R=refused
  elif grep -q "wrote" "$SENDOUT"; then
    SEND_R=ok
  else
    SEND_R=lost
  fi
  if [ -n "$SEED" ]; then
    # the writer's own text, as one line of printable characters
    tr -c ' -~\n' '?' < "$SENDOUT" > "$SENDTMP"
    tr '\n' ' ' < "$SENDTMP" > "$SENDTMP2"
    line=
    IFS= read -r line < "$SENDTMP2"
    line=${line%"${line##*[! ]}"}
    echo "send $1: $SEND_R: $line" >> "$SENDS"
  fi
}

runs() { if [ -f exits.log ]; then wc -l < exits.log | tr -d ' '; else echo 0; fi; }

# The same count as runs, left in RUNS, for the send loop's use.
count_runs() {
  RUNS=0
  if [ -f exits.log ]; then
    wc -l < exits.log > "$RUNSTMP"
    read RUNS < "$RUNSTMP"
  fi
}

# After a lost send: wait for the loop to log the exit, then for the new service.
relaunched() { # $1 runs before the send
  k=0; count_runs
  while [ "$RUNS" -le $1 ] && [ $k -lt 250 ]; do sleep 0.04; k=$((k+1)); count_runs; done
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 250 ]; do sleep 0.04; k=$((k+1)); done
}

field() { echo "$1" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }
cases() { c=$(grep -c "^case" "$LOG" 2>/dev/null); echo ${c:-0}; }
deaths() { grep -c '^  service: pid [0-9]* died; slot freed; [0-9]* of [0-9]* slots used$' "$LOG"; }
doorsubs() { grep -c '^  door: pid [0-9]* subscribed' "$LOG"; }
outcomes() { cat "$SPOOL"/case-*.meta 2>/dev/null | grep -c "^outcome: $1$"; }

arm() { # $1 name, $2 sup/nosup, rest: radio_rm arguments
  name=$1; sup=$2; shift 2
  echo "== arm $name: $N poisons, each between two good tags; radio_rm $*"
  for p in headunit radio_rm_write radio_rm reprieved dumper; do slay -f $p 2>/dev/null; done
  k=0; while { [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  rm -rf "$SPOOL" stop exits.log radio_rm.out "$HOLDLOG" "$SENDS" reprieved.out campaign-sends.txt campaign-reprieved.log
  extra=
  if [ $name = armed ]; then
    # modes and owners kept: on an enforcing image the case manager (uid 1011,
    # group 1010) appends to the log through the group-write bit
    cp -Rp "$SEED" "$SPOOL" || exit 1
    if [ "$REPRIEVE_TYPED" = 1 ]; then chown -R 1010:1010 "$SPOOL" || exit 1; fi
    deaths0=$(deaths)
    # what the supervisor's load_one re-arms: each armed record's request, and
    # its minimised form when the record binds one
    armed_cases=0; want_rearmed=0
    for m in "$SPOOL"/case-*.meta; do
      [ -e "$m" ] && grep -qx 'armed: yes' "$m" || continue
      armed_cases=$((armed_cases+1)); want_rearmed=$((want_rearmed+1))
      # the minimised form is its own entry only when it differs from the request
      req=$(sed -n 's/^request-sha256: //p' "$m"); min=$(sed -n 's/^minimised-sha256: //p' "$m")
      if [ -n "$min" ] && [ "$min" != "$req" ]; then want_rearmed=$((want_rearmed+1)); fi
    done
  fi
  cores0=$(ls $DUMPS | wc -l | tr -d ' ')
  beat
  free0=$(free_kb)
  beat
  [ $sup = sup ] && start_sup
  beat
  check "$name: reprieved running" $([ $sup = sup ] && echo 1 || echo 0) $(running reprieved)
  check "$name: no dumper running" 0 $(running dumper)
  cases0=$(cases)
  if [ $name = armed ]; then
    rearmed=$(grep 'spool:' "$LOG" | tail -1 | sed 's/.*spool: \([0-9]*\) case.*/\1/')
    check "$name: the spool holds one armed case" 1 $armed_cases
    check "$name: the supervisor re-armed exactly its door entries" $want_rearmed "${rearmed:-none}"
    extra=" armed_cases=$armed_cases rearmed=${rearmed:-none}"
  else
    check "$name: no case at the start" 0 $cases0
  fi

  if [ $name = armed ]; then
    # The poison is refused only once this service's own subscription reaches
    # the door: /dev/radio appears first, so wait for that line before the
    # first send, as the trial's start_svc does, not a fixed sleep.
    door0=$(doorsubs)
  fi
  ( while [ ! -e stop ]; do $R_RADIO ./radio_rm "$@"; echo $? >> exits.log; done ) > radio_rm.out 2>&1 &
  LOOP=$!
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  if [ $name = armed ]; then
    k=0
    while [ "$(doorsubs)" -le "$door0" ] && [ $k -lt 250 ]; do sleep 0.04; k=$((k+1)); done
    [ "$(doorsubs)" -gt "$door0" ] ||
      echo 'armed: the service never logged its subscription before the first send; it fails closed' >&2
    check "$name: the service subscribed to the door before the first send" 1 "$([ "$(doorsubs)" -gt "$door0" ] && echo 1 || echo 0)"
  fi
  beat
  first=$(pidin -p radio_rm -f a | grep '[0-9]' | tr -d ' ')
  $R_HEAD ./headunit 50 > "$HOLDLOG" 2>&1 & HU=$!
  sleep 0.3
  beat

  good_ok=0; good_sent=0; p_ok=0; p_refused=0; p_lost=0; i=0
  while [ $i -lt $N ]; do
    for t in good poison good; do
      count_runs; before=$RUNS
      send $t.id3; r=$SEND_R
      beat
      [ $r = lost ] && relaunched $before
      if [ $t = good ]; then
        good_sent=$((good_sent+1)); [ $r = ok ] && good_ok=$((good_ok+1))
      else
        case $r in ok) p_ok=$((p_ok+1)) ;; refused) p_refused=$((p_refused+1)) ;; *) p_lost=$((p_lost+1)) ;; esac
      fi
    done
    i=$((i+1))
  done
  sleep 0.3
  last=$(pidin -p radio_rm -f a | grep '[0-9]' | tr -d ' ')

  # Stop: the loop first, so nothing restarts; then the holder. A rewound
  # service restarts itself cleanly once its last client has gone.
  touch stop
  kill -TERM $HU; wait $HU
  beat
  HOLD=$(grep '^HEADUNIT' "$HOLDLOG" | tail -1)
  k=0; while kill -0 $LOOP 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
  slay -f radio_rm 2>/dev/null
  wait $LOOP
  LOOP=
  beat
  if [ $name = armed ]; then
    # the supervisor logs the service's death; let it finish that line before
    # it is stopped, so the log kept for the seal ends on a whole line
    k=0
    while [ "$(deaths)" -le "$deaths0" ] && [ $k -lt 100 ]; do
      sleep 0.05; k=$((k+1))
    done
    [ "$(deaths)" -gt "$deaths0" ] ||
      echo 'armed: the service death was not logged within 5s; the seal will likely fail closed' >&2
  fi
  [ $sup = sup ] && stop_sup
  beat
  free1=$(free_kb)
  beat
  cores1=$(ls $DUMPS | wc -l | tr -d ' ')
  if [ $name = armed ]; then
    cp "$SENDS" campaign-sends.txt && cp "$LOG" campaign-reprieved.log || exit 1
  fi

  crashes=$(grep -c '^139$' exits.log)
  refused=$(field "$HOLD" refused)
  rewound=$(field "$HOLD" rewound)
  ncases=$(cases)
  used=$((free0 - free1))
  same=$([ -n "$first" ] && [ "$first" = "$last" ] && [ "$first" = "$(field "$HOLD" pid)" ] && echo yes || echo no)
  echo "CAMPAIGN arm=$name n=$N crashes=$crashes refused=$refused rewound=$rewound good_answered=$good_ok good_sent=$good_sent poison_lost=$p_lost poison_ebadmsg=$p_refused poison_admitted=$p_ok cases=$ncases service_runs=$(runs) same_pid=$same holder_restarts=$(field "$HOLD" restarts) free_before_kb=$free0 free_after_kb=$free1 used_kb=$used core_files_new=$((cores1 - cores0)) cases_before=$cases0$extra"

  check "$name: every good tag answered" $good_sent $good_ok
  check "$name: no poison admitted" 0 $p_ok
  check "$name: every poison lost was a crash" $crashes $p_lost
  check "$name: every EBADMSG a refusal or a rewind" $p_refused $((refused + rewound))
  check "$name: no new core file" 0 $((cores1 - cores0))
  check "$name: /data used within ${DISK_MAX_KB} KB" yes $([ $used -le $DISK_MAX_KB ] && echo yes || echo no)
  check "$name: /data not exhausted (>= ${DISK_MAX_KB} KB free)" yes $([ $free1 -ge $DISK_MAX_KB ] && echo yes || echo no)
  case $name in
  restart)
    check "$name: crashes, one per poison" $N $crashes
    check "$name: refusals" 0 $refused
    check "$name: rewound" 0 $rewound
    check "$name: service runs (crashes + the final stop)" $((N + 1)) $(runs)
    check "$name: no case recorded (no supervisor)" 0 $ncases
    ;;
  door)
    check "$name: crashes" 1 $crashes
    check "$name: refusals (every later poison)" $((N - 1)) $refused
    check "$name: rewound" 0 $rewound
    check "$name: one case, crashed and armed" "1 1 yes" \
      "$ncases $(outcomes crashed) $(sed -n 's/^armed: //p' "$SPOOL/case-0.meta")"
    check "$name: head unit saw one restart" 1 "$(field "$HOLD" restarts)"
    check "$name: service runs (one crash + the final stop)" 2 $(runs)
    ;;
  rewind)
    check "$name: crashes" 0 $crashes
    check "$name: refusals (every later poison)" $((N - 1)) $refused
    check "$name: rewound" 1 $rewound
    check "$name: one case, rewound and armed, none crashed" "1 1 0 yes" \
      "$ncases $(outcomes rewound) $(outcomes crashed) $(sed -n 's/^armed: //p' "$SPOOL/case-0.meta")"
    check "$name: the same process answered throughout" yes $same
    check "$name: it parsed every good tag" $good_sent "$(field "$HOLD" parsed)"
    check "$name: head unit restarts" 0 "$(field "$HOLD" restarts)"
    check "$name: head unit reconnects" 0 "$(field "$HOLD" reconnects)"
    check "$name: one run, a clean exit when idle" 0 "$(cat exits.log)"
    check "$name:   and it says why" 1 $(grep -c "clean restart (idle) after 1 rewind" radio_rm.out)
    ;;
  armed)
    check "$name: crashes" 0 $crashes
    check "$name: refusals (every poison)" $N $refused
    check "$name: rewound" 0 $rewound
    check "$name: no new case" $cases0 $ncases
    check "$name: the same process answered throughout" yes $same
    check "$name: head unit restarts" 0 "$(field "$HOLD" restarts)"
    check "$name: one run, ended by the final stop" 1 $(runs)
    ;;
  esac
}

mnt() { df -k "$1" | tail -1 | awk '{print $NF}'; }
check "guest dir is on /data (the disk check measures it)" "$(mnt /data)" "$(mnt "$DIR")"
# With no dumper running nothing can write a core file, so the core count below
# guards the setup (an existing dumper directory, no dumper), not an observation.
check "dumper directory exists" yes $([ -d $DUMPS ] && echo yes || echo no)

beat
( trap - EXIT HUP INT TERM PIPE; stall_watchdog $$ ) &
WD=$!
echo "$WD" > "$WDPID"

if [ -n "$SEED" ]; then
  arm armed sup ledger
else
  arm restart nosup ledger
  arm door sup ledger
  arm rewind sup ledger rewind
fi

echo "== campaign n=$N: $fails failed"
[ "$fails" -eq 0 ]
