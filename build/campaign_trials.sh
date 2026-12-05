#!/bin/sh
# Reprieve campaign trials (R2), run inside the QNX guest. Counts only.
# Usage: sh campaign_trials.sh <dir> <n>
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
# Crashes come from the loop's exit log (139 = SIGSEGV), refusals and rewinds
# from the service's own status as the head unit read it last, good tags from
# what each sender was told. Each send waits until the service is back before
# the next is made, so the restart arm's good-tag count says nothing about tags
# sent while it restarts. Free space on /data (where <dir> must live) is read
# before and after each arm; an arm may use at most DISK_MAX_KB of it, a bound
# that does not grow with n.
# The suite stops the guest's dumper; at the end it starts it again with the
# arguments it had, and removes its own files.
# Each arm prints one line, "CAMPAIGN arm=... n=... key=value ...", which
# build/run_campaign.sh parses.
DIR=$1
N=$2
cd "$DIR" || exit 1
. ./runtime_types.sh
if [ "$REPRIEVE_TYPED" = 1 ]; then
  echo 'campaign trials run on the plain image only' >&2
  exit 2
fi
case "$N" in ''|*[!0-9]*|0) echo 'usage: sh campaign_trials.sh <dir> <n>, n >= 1' >&2; exit 2 ;; esac
SPOOL=$DIR/reprieve-campaign
LOG=$SPOOL/reprieved.log
DUMPS=/data/var/dumper
DISK_MAX_KB=1024
# The head unit redraws on every change, so its log grows with n; it is kept in
# RAM, outside the /data count. The count still includes the loop's exit log,
# one line per service run, which grows with n in the restart arm.
HOLDLOG=/dev/shmem/campaign-holder.log
fails=0
# The stock dumper's command line, to start it again after the suite.
DUMPER_CMD=$(pidin -p dumper arg | grep '^ *[0-9]' | head -1 | sed 's/^ *[0-9]* *//')
echo "dumper before the suite: ${DUMPER_CMD:-none}"

check() { # $1 label, $2 expected, $3 got
  if [ "$2" = "$3" ]; then r=PASS; else r=FAIL; fails=$((fails+1)); fi
  printf '%-58s | expected %6s | got %6s | %s\n' "$1" "$2" "$3" "$r"
}

running() { pidin -p $1 -f a | grep -c '[0-9]'; }

# Undo what the suite did to the guest: stop this run's relaunch loop and
# processes, remove its files, and start the dumper again (only if none is
# running) with the exact arguments it had before the suite. Idempotent, so it
# is safe to run more than once; its own output goes to /dev/null so it also
# works when the ssh session is gone and a write would raise SIGPIPE.
restore() {
  {
    touch stop
    # slay takes one name at a time (a multi-name call was never verified);
    # the dumper is restarted below, never slain. Slay the children first so a
    # relaunch loop blocked inside one run can see 'stop' and exit.
    for p in headunit radio_rm_write radio_rm reprieved; do slay -f "$p" 2>/dev/null; done
    if [ -n "${LOOP:-}" ]; then
      k=0
      while kill -0 "$LOOP" 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
    fi
    wait 2>/dev/null
    rm -rf "$SPOOL" stop exits.log radio_rm.out reprieved.out "$HOLDLOG"
    if [ -n "$DUMPER_CMD" ] && [ "$(running dumper)" = 0 ]; then
      $DUMPER_CMD > /dev/null 2>&1 < /dev/null &
    fi
  } > /dev/null 2>&1
}
# A signal ends the suite through EXIT so the dumper is always put back; a trap
# that ran restore and returned would let the next arm slay it again.
trap restore EXIT
trap 'exit 1' HUP INT TERM PIPE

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

# Send one tag; prints ok, refused or lost (the service died under it).
send() { # $1 tag
  out=$($R_SEND ./radio_rm_write $1 -1 2>&1)
  case "$out" in
    *"Bad message"*) echo refused ;;
    *"wrote"*) echo ok ;;
    *) echo lost ;;
  esac
}

runs() { if [ -f exits.log ]; then wc -l < exits.log | tr -d ' '; else echo 0; fi; }

# After a lost send: wait for the loop to log the exit, then for the new service.
relaunched() { # $1 runs before the send
  k=0; while [ "$(runs)" -le $1 ] && [ $k -lt 250 ]; do sleep 0.04; k=$((k+1)); done
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 250 ]; do sleep 0.04; k=$((k+1)); done
}

field() { echo "$1" | sed -n "s/.* $2=\([^ ]*\).*/\1/p"; }
cases() { c=$(grep -c "^case" "$LOG" 2>/dev/null); echo ${c:-0}; }
outcomes() { cat "$SPOOL"/case-*.meta 2>/dev/null | grep -c "^outcome: $1$"; }

arm() { # $1 name, $2 sup/nosup, rest: radio_rm arguments
  name=$1; sup=$2; shift 2
  echo "== arm $name: $N poisons, each between two good tags; radio_rm $*"
  for p in headunit radio_rm_write radio_rm reprieved dumper; do slay -f $p 2>/dev/null; done
  k=0; while { [ -e /dev/radio ] || [ -e /dev/reprieve/import ]; } && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  rm -rf "$SPOOL" stop exits.log radio_rm.out "$HOLDLOG" reprieved.out
  cores0=$(ls $DUMPS | wc -l | tr -d ' ')
  free0=$(free_kb)
  [ $sup = sup ] && start_sup
  check "$name: reprieved running" $([ $sup = sup ] && echo 1 || echo 0) $(running reprieved)
  check "$name: no dumper running" 0 $(running dumper)
  check "$name: no case at the start" 0 $(cases)

  ( while [ ! -e stop ]; do $R_RADIO ./radio_rm "$@"; echo $? >> exits.log; done ) > radio_rm.out 2>&1 &
  LOOP=$!
  k=0; while [ ! -e /dev/radio ] && [ $k -lt 100 ]; do sleep 0.05; k=$((k+1)); done
  first=$(pidin -p radio_rm -f a | grep '[0-9]' | tr -d ' ')
  $R_HEAD ./headunit 50 > "$HOLDLOG" 2>&1 & HU=$!
  sleep 0.3

  good_ok=0; good_sent=0; p_ok=0; p_refused=0; p_lost=0; i=0
  while [ $i -lt $N ]; do
    for t in good poison good; do
      before=$(runs)
      r=$(send $t.id3)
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
  HOLD=$(grep '^HEADUNIT' "$HOLDLOG" | tail -1)
  k=0; while kill -0 $LOOP 2>/dev/null && [ $k -lt 50 ]; do sleep 0.04; k=$((k+1)); done
  slay -f radio_rm 2>/dev/null
  wait $LOOP
  [ $sup = sup ] && stop_sup
  free1=$(free_kb)
  cores1=$(ls $DUMPS | wc -l | tr -d ' ')

  crashes=$(grep -c '^139$' exits.log)
  refused=$(field "$HOLD" refused)
  rewound=$(field "$HOLD" rewound)
  ncases=$(cases)
  used=$((free0 - free1))
  same=$([ -n "$first" ] && [ "$first" = "$last" ] && [ "$first" = "$(field "$HOLD" pid)" ] && echo yes || echo no)
  echo "CAMPAIGN arm=$name n=$N crashes=$crashes refused=$refused rewound=$rewound good_answered=$good_ok good_sent=$good_sent poison_lost=$p_lost poison_ebadmsg=$p_refused poison_admitted=$p_ok cases=$ncases service_runs=$(runs) same_pid=$same holder_restarts=$(field "$HOLD" restarts) free_before_kb=$free0 free_after_kb=$free1 used_kb=$used core_files_new=$((cores1 - cores0))"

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
  esac
}

mnt() { df -k "$1" | tail -1 | awk '{print $NF}'; }
check "guest dir is on /data (the disk check measures it)" "$(mnt /data)" "$(mnt "$DIR")"
# With no dumper running nothing can write a core file, so the core count below
# guards the setup (an existing dumper directory, no dumper), not an observation.
check "dumper directory exists" yes $([ -d $DUMPS ] && echo yes || echo no)

arm restart nosup ledger
arm door sup ledger
arm rewind sup ledger rewind

echo "== campaign n=$N: $fails failed"
[ "$fails" -eq 0 ]
