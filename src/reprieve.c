#include "reprieve.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/stat.h>
#include <unistd.h>
#include "sha256.h"

static const reprieve_door_table_t *door;
static uint8_t door_binary[32];
static int door_err;
static pthread_once_t door_once = PTHREAD_ONCE_INIT;

/* Map the refusal table read-only. The handle opens only for this pid and only
 * read-only, and the table is checked against the size of the object actually
 * mapped, so a bad or stale table can make the door admit, never fault. */
static void door_subscribe(void) {
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        door_err = errno;
        return;
    }
    reprieve_door_msg_t msg = {.type = REPRIEVE_MSG_DOOR};
    reprieve_door_reply_t rep;
    long r = MsgSend(coid, &msg, sizeof(msg), &rep, sizeof(rep));
    door_err = errno;
    name_close(coid);
    if (r == -1) {
        return;
    }
    int fd = shm_open_handle((shm_handle_t)rep.handle, O_RDONLY);
    if (fd == -1) {
        door_err = errno;
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == -1 || st.st_size < (off_t)sizeof(reprieve_door_table_t)) {
        door_err = EINVAL;
        close(fd);
        return;
    }
    const reprieve_door_table_t *t = mmap(NULL, sizeof(*t), PROT_READ, MAP_SHARED, fd, 0);
    door_err = errno;
    close(fd);
    if (t == MAP_FAILED) {
        return;
    }
    if (t->magic != REPRIEVE_DOOR_MAGIC || t->version != REPRIEVE_DOOR_VERSION || t->capacity != REPRIEVE_DOOR_MAX) {
        door_err = EINVAL;
        munmap((void *)t, sizeof(*t));
        return;
    }
    memcpy(door_binary, rep.binary_sha256, sizeof(door_binary));
    door = t;
}

long reprieve_door_check(const void *req, size_t len) {
    pthread_once(&door_once, door_subscribe);
    if (door == NULL) {
        return -1;
    }
    uint32_t count = __atomic_load_n(&door->count, __ATOMIC_ACQUIRE);
    if (count > REPRIEVE_DOOR_MAX) {
        count = REPRIEVE_DOOR_MAX;
    }
    /* Length and binary first: almost every request leaves here without hashing. */
    bool have_fnv = false, have_sha = false;
    uint64_t fnv = 0;
    uint8_t sha[32];
    for (uint32_t i = 0; i < count; i++) {
        const reprieve_door_entry_t *e = &door->entry[i];
        if (e->len != len || memcmp(e->binary_sha256, door_binary, sizeof(door_binary)) != 0) {
            continue;
        }
        if (!have_fnv) {
            fnv = reprieve_fnv64(req, len);
            have_fnv = true;
        }
        if (e->fnv != fnv) {
            continue;
        }
        if (!have_sha) {
            sha256(req, len, sha);
            have_sha = true;
        }
        if (memcmp(e->request_sha256, sha, sizeof(sha)) == 0) {
            return (long)e->case_no;
        }
    }
    return -1;
}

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
    if (r == -1) {
        return -1;
    }
    pthread_once(&door_once, door_subscribe);
    if (door == NULL) {
        errno = door_err;
        return -1;
    }
    return 0;
}

int reprieve_unregister(void) {
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        return -1;
    }
    uint16_t type = REPRIEVE_MSG_UNREGISTER;
    long r = MsgSend(coid, &type, sizeof(type), NULL, 0);
    int saved = errno;
    name_close(coid);
    errno = saved;
    return r == -1 ? -1 : 0;
}

reprieve_slot_t *reprieve_claim(reprieve_slot_t *slots, unsigned index) {
    slots[index].tid = (uint32_t)pthread_self();
    return &slots[index];
}
