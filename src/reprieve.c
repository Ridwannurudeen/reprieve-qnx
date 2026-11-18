#include "reprieve.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <unistd.h>

int reprieve_register(reprieve_slot_t *slots, unsigned nslots) {
    if (slots == NULL || nslots == 0 || nslots > REPRIEVE_MAX_SLOTS) {
        errno = EINVAL;
        return -1;
    }
    for (unsigned i = 0; i < nslots; i++) {
        slots[i].magic = REPRIEVE_LEDGER_MAGIC;
        slots[i].len = 0;
        slots[i].tid = 0;
    }
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        return -1;
    }
    reprieve_register_msg_t msg = {
        .type = REPRIEVE_MSG_REGISTER,
        .nslots = (uint16_t)nslots,
        .stride = (uint32_t)sizeof(reprieve_slot_t),
        .addr = (uint64_t)(uintptr_t)slots,
    };
    long r = MsgSend(coid, &msg, sizeof(msg), NULL, 0);
    int saved = errno;
    name_close(coid);
    errno = saved;
    return r == -1 ? -1 : 0;
}

reprieve_slot_t *reprieve_claim(reprieve_slot_t *slots, unsigned index) {
    slots[index].tid = (uint32_t)pthread_self();
    return &slots[index];
}
