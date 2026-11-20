#!/bin/sh
# The image marker selects typed launches; ordinary guests keep their launch ABI.
R_SUP=
R_CASES=
R_RADIO=
R_HEAD=
R_TOWER=
R_PROBE=
REPRIEVE_TYPED=0
if [ -e /proc/boot/reprieve-policy ] || [ -e .reprieve-typed ]; then
    REPRIEVE_TYPED=1
    REPRIEVE_SPOOL_ROOT=/var/reprieve
    R_SUP='on -T reprieved_t -u 1010:1010'
    R_CASES='-c 1011:1010'
    R_RADIO='on -T radio_rm_t -u 1013:1013'
    R_HEAD='on -T headunit_t -u 1015:1015'
    R_TOWER='on -T tower_t -u 1014:1014'
    R_PROBE='on -T reprieve_probe_t -u 1013:1013'
fi
