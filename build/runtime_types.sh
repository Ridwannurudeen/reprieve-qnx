#!/bin/sh
# The image marker selects typed launches; ordinary guests keep their launch ABI.
R_SUP=
R_CASES=
R_RADIO=
R_HEAD=
R_TOWER=
R_PROBE=
R_SEND=
R_SEND_UID=0
REPRIEVE_TEST_POLICY=0
REPRIEVE_TYPED=0
if [ -e /proc/boot/reprieve-policy ] || [ -e .reprieve-typed ]; then
    REPRIEVE_TYPED=1
    REPRIEVE_SPOOL_ROOT=/var/reprieve
    R_SUP='on -T reprieved_t -u 1010:1010'
    R_CASES='-c 1011:1010'
    R_RADIO='on -T radio_rm_t -u 1013:1013'
    R_HEAD='on -T headunit_t -u 1015:1015'
    R_TOWER='on -T tower_t -u 1014:1014'
    # The product-image Herd driver sends as the real sender's UID, retaining
    # its administrative fixture-file access. It is not the confined tuner.
    R_SEND='on -u 1009:1009'
    R_SEND_UID=1009
    if [ -e /proc/boot/reprieve-test-policy ]; then
        REPRIEVE_TEST_POLICY=1
        R_SEND='on -u 1016:1016'
        R_SEND_UID=1016
        R_PROBE='on -T reprieve_probe_t -u 1013:1013'
    fi
fi

# A local case's route and the sender it names must agree: a client route read
# the request from a still-alive, REPLY-blocked sender and names it with a
# numeric uid, while a ledger route means the sender was gone (or its memory
# unreadable) and names no one. Returns 0 when they agree, 1 when they
# contradict. A route other than client or ledger (e.g. "none") is not a sender
# classification here.
route_matches_sender() { # $1 route, $2 sender-uid
    case "$1" in
        client) case "$2" in ''|unknown|*[!0-9]*) return 1 ;; esac ;;
        ledger) [ "$2" = unknown ] ;;
        *) return 0 ;;
    esac
}
