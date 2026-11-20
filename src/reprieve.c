#include "reprieve.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "sha256.h"

/* A subscribed service asks for the table again this often: the supervisor may
 * have restarted, and a restarted one has a different table holding the cases
 * it re-armed. A service without a table tries again this often, so one that
 * started before the supervisor begins to refuse soon after it comes up. The
 * admit path costs one clock read per request, never a message. */
#define DOOR_REFRESH_MS 250
#define DOOR_RETRY_MS 100

static const reprieve_door_table_t *door; /* the mapped table, or NULL */
static uint8_t door_binary[32];
static int door_err;
static uint64_t door_id;            /* the supervisor whose table is mapped, or 0 */
static uint64_t door_reg_id;        /* the supervisor this process registered its slots with, or 0 */
static int64_t door_next_try;       /* CLOCK_MONOTONIC ns: no try before this */
static int door_busy;               /* one thread is asking the supervisor */
static reprieve_slot_t *door_slots; /* what reprieve_register() handed over */
static unsigned door_nslots;
static bool door_registered;        /* a registration has succeeded at least once */

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

/* Register the ledger slots with the supervisor this connection reaches.
 * Returns 0, or -1 with door_err set. */
static int door_register(int coid) {
    reprieve_register_msg_t reg = {
        .type = REPRIEVE_MSG_REGISTER,
        .nslots = (uint16_t)door_nslots,
        .stride = (uint32_t)sizeof(reprieve_slot_t),
        .addr = (uint64_t)(uintptr_t)door_slots,
    };
    long r = MsgSend(coid, &reg, sizeof(reg), NULL, 0);
    door_err = errno;
    if (r == -1) {
        return -1;
    }
    door_registered = true;
    return 0;
}

/* Whether a table's header describes a table this supervisor made. */
static bool door_header_ok(const reprieve_door_table_t *t, uint64_t id) {
    return t->magic == REPRIEVE_DOOR_MAGIC && t->version == REPRIEVE_DOOR_VERSION &&
           t->capacity == REPRIEVE_DOOR_MAX && t->id == id;
}

/* Register the ledger slots with this supervisor if they are not registered
 * with it yet, then ask it for the refusal table. A reply with no handle means
 * the table this process holds is already this supervisor's: nothing is mapped,
 * no registration is sent and the digest is not read again. A different
 * supervisor's table replaces the one held at the same addresses, so a process
 * maps the table once and holds exactly one table mapping however often the
 * supervisor restarts. Returns 0 once a table is mapped, or -1 with door_err. */
static int door_subscribe(void) {
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        door_err = errno;
        return -1;
    }
    reprieve_door_msg_t msg = {.type = REPRIEVE_MSG_DOOR, .known_id = door_id};
    reprieve_door_reply_t rep;
    long r = MsgSend(coid, &msg, sizeof(msg), &rep, sizeof(rep));
    door_err = errno;
    if (r == -1) {
        name_close(coid);
        return -1;
    }
    /* The subscribe itself gave this supervisor a service entry, so a rewind
     * report is authorized from here on; the slots are what a crash needs, and
     * a supervisor that started after this process has none of them. */
    if (door_slots != NULL && door_reg_id != rep.id && door_register(coid) == 0) {
        door_reg_id = rep.id;
    }
    name_close(coid);
    if (rep.handle == 0) {
        return 0; /* the table already held is this supervisor's */
    }
    int fd = shm_open_handle((shm_handle_t)rep.handle, O_RDONLY);
    if (fd == -1) {
        door_err = errno;
        return -1;
    }
    /* Check the header through the descriptor first: a reply that is not a
     * table must not cost this process the one it holds. */
    reprieve_door_table_t hdr;
    struct stat st;
    if (fstat(fd, &st) == -1 || st.st_size < (off_t)sizeof(reprieve_door_table_t) ||
        pread(fd, &hdr, offsetof(reprieve_door_table_t, entry), 0) !=
            (ssize_t)offsetof(reprieve_door_table_t, entry) ||
        !door_header_ok(&hdr, rep.id)) {
        door_err = EINVAL;
        close(fd);
        return -1;
    }
    const reprieve_door_table_t *cur = __atomic_load_n(&door, __ATOMIC_ACQUIRE);
    int flags = MAP_SHARED;
    if (cur != NULL) {
        flags |= MAP_FIXED; /* measured: same addresses, one mapping, new table */
    }
    const reprieve_door_table_t *t = mmap((void *)cur, sizeof(*t), PROT_READ, flags, fd, 0);
    door_err = errno;
    close(fd);
    if (t == MAP_FAILED) {
        return -1;
    }
    if (!door_header_ok(t, rep.id)) {
        door_err = EINVAL;
        munmap((void *)t, sizeof(*t));
        __atomic_store_n(&door, (const reprieve_door_table_t *)NULL, __ATOMIC_RELEASE);
        return -1;
    }
    /* the digest first: a reader has it before the table it is compared against */
    memcpy(door_binary, rep.binary_sha256, sizeof(door_binary));
    door_id = rep.id;
    __atomic_store_n(&door, t, __ATOMIC_RELEASE);
    return 0;
}

/* Ask the supervisor, if this thread may and the last try is old enough, and
 * never inside a rewind window: the message would close the window and the
 * request in it could no longer be rewound. rewind.c calls this once per
 * dispatched message, outside the window, so a rewind-enabled service still
 * follows a restarted supervisor. */
void reprieve_door_tick(void) {
    int64_t now = now_ns();
    if (now < __atomic_load_n(&door_next_try, __ATOMIC_RELAXED)) {
        return;
    }
    /* The window is checked before the flag is taken: a tick that cannot ask
     * must not keep the flag, or no later tick could ever ask again. A door
     * check inside a window (a handler that outlives the retry interval) meets
     * exactly that, and it used to leave the flag set for the life of the
     * process. */
    if (reprieve_rewind_window_open()) {
        return; /* the next window-closed point asks */
    }
    if (__atomic_exchange_n(&door_busy, 1, __ATOMIC_ACQUIRE)) {
        return; /* another thread is already asking */
    }
    if (reprieve_rewind_window_open()) {
        __atomic_store_n(&door_busy, 0, __ATOMIC_RELEASE);
        return; /* the window opened between the check and the flag */
    }
    int r = door_subscribe();
    int64_t next = r == 0 ? DOOR_REFRESH_MS : DOOR_RETRY_MS;
    __atomic_store_n(&door_next_try, now + next * 1000000, __ATOMIC_RELEASE);
    __atomic_store_n(&door_busy, 0, __ATOMIC_RELEASE);
}

long reprieve_door_check(const void *req, size_t len) {
    if (door == NULL || now_ns() >= __atomic_load_n(&door_next_try, __ATOMIC_RELAXED)) {
        reprieve_door_tick();
    }
    const reprieve_door_table_t *t = __atomic_load_n(&door, __ATOMIC_ACQUIRE);
    if (t == NULL) {
        return -1;
    }
    uint32_t count = __atomic_load_n(&t->count, __ATOMIC_ACQUIRE);
    if (count > REPRIEVE_DOOR_MAX) {
        count = REPRIEVE_DOOR_MAX;
    }
    /* Length and binary first: almost every request leaves here without hashing. */
    bool have_fnv = false, have_sha = false;
    uint64_t fnv = 0;
    uint8_t sha[32];
    for (uint32_t i = 0; i < count; i++) {
        const reprieve_door_entry_t *e = &t->entry[i];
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
    door_slots = slots;
    door_nslots = nslots;
    door_registered = false;
    door_reg_id = 0;
    __atomic_store_n(&door_next_try, 0, __ATOMIC_RELAXED);
    /* best effort: a supervisor that is not up yet is picked up by the door
     * tick, and until then the service admits as it would without Reprieve */
    reprieve_door_tick();
    return 0;
}

int reprieve_unregister(void) {
    if (!door_registered) {
        return 0; /* the supervisor never heard from this process */
    }
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        return -1;
    }
    uint16_t type = REPRIEVE_MSG_UNREGISTER;
    long r = MsgSend(coid, &type, sizeof(type), NULL, 0);
    int saved = errno;
    name_close(coid);
    errno = saved;
    if (r != -1) {
        door_registered = false;
        door_reg_id = 0;
    }
    return r == -1 ? -1 : 0;
}

reprieve_slot_t *reprieve_claim(reprieve_slot_t *slots, unsigned index) {
    slots[index].tid = (uint32_t)pthread_self();
    return &slots[index];
}
