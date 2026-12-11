#include "reprieve.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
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
static pthread_rwlock_t door_lock = PTHREAD_RWLOCK_INITIALIZER;
static uint8_t door_binary[32];
static int door_err;
static uint64_t door_id;            /* the supervisor whose table is mapped, or 0 */
static uint64_t door_reg_id;        /* the supervisor this process registered its slots with, or 0 */
static shm_handle_t door_held;      /* a handle given but not opened yet, or 0 */
static uint64_t door_held_id;       /* the supervisor whose table that handle carries */
static uint8_t door_held_binary[32]; /* that table's executable digest, from the reply */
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
 * supervisor's table replaces the one held after its readers finish, so a
 * process keeps one table mapping however often the supervisor restarts.
 * A handle that could not be opened is kept and opened on
 * the next try instead of asking for another, so a process has at most one
 * unopened handle at a time. Returns 0 once a table is mapped, or -1 with
 * door_err. */
static int door_subscribe(void) {
    reprieve_door_reply_t rep;
    memset(&rep, 0, sizeof(rep));
    int fd = -1;
    if (door_held != 0) {
        /* Unopened handles count against their creator's allowance. Retry this
         * one after resource exhaustion instead of asking for another. */
        fd = shm_open_handle(door_held, O_RDONLY);
        if (fd == -1) {
            door_err = errno;
            if (errno != ESRCH) {
                return -1; /* still exists: open this one later */
            }
            door_held = 0; /* the object went with the supervisor that made it */
        } else {
            rep.id = door_held_id;
            memcpy(rep.binary_sha256, door_held_binary, sizeof(rep.binary_sha256));
            door_held = 0; /* opening consumes the handle, even if mapping fails */
        }
    }
    if (fd == -1) {
        int coid = name_open(REPRIEVE_SUP_NAME, 0);
        if (coid == -1) {
            door_err = errno;
            return -1;
        }
        reprieve_door_msg_t msg = {.type = REPRIEVE_MSG_DOOR, .known_id = door_id};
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
        fd = shm_open_handle((shm_handle_t)rep.handle, O_RDONLY);
        if (fd == -1) {
            door_err = errno;
            /* kept, not discarded: a retry opens this handle, not a new one */
            door_held = (shm_handle_t)rep.handle;
            door_held_id = rep.id;
            memcpy(door_held_binary, rep.binary_sha256, sizeof(door_held_binary));
            return -1;
        }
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
    const reprieve_door_table_t *t = mmap(NULL, sizeof(*t), PROT_READ, MAP_SHARED, fd, 0);
    door_err = errno;
    close(fd);
    if (t == MAP_FAILED) {
        return -1;
    }
    if (!door_header_ok(t, rep.id)) {
        door_err = EINVAL;
        munmap((void *)t, sizeof(*t));
        return -1;
    }
    /* A reader traverses one whole table. Wait for those using the old one,
     * publish its replacement with its digest, then release the old mapping.
     * At most two mappings exist during replacement, one between restarts. */
    pthread_rwlock_wrlock(&door_lock);
    const reprieve_door_table_t *cur = __atomic_load_n(&door, __ATOMIC_ACQUIRE);
    memcpy(door_binary, rep.binary_sha256, sizeof(door_binary));
    door_id = rep.id;
    door_held = 0; /* opened: nothing is pending for this table */
    __atomic_store_n(&door, t, __ATOMIC_RELEASE);
    if (cur != NULL) {
        munmap((void *)cur, sizeof(*cur));
    }
    pthread_rwlock_unlock(&door_lock);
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

/* Whether the calling thread runs under a per-request deadline (below). */
static __thread bool deadline_armed;

/* The pre-admission check: send the request to the supervisor and wait for its
 * trial copy's verdict. Returns the number of the case that now refuses it, or
 * -1 to admit, which is also the answer when the supervisor cannot be asked or
 * the wait is cut short (EINTR: the thread was signalled while it waited; the
 * supervisor logs that admission). */
static long door_precheck(const void *req, size_t len) {
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        return -1;
    }
    reprieve_precheck_msg_t m = {.type = REPRIEVE_MSG_PRECHECK, .len = (uint32_t)len};
    iov_t siov[2];
    SETIOV(&siov[0], &m, sizeof(m));
    SETIOV(&siov[1], (void *)req, len); /* the send only reads it */
    int32_t verdict = -1;
    iov_t riov;
    SETIOV(&riov, &verdict, sizeof(verdict));
    long r = MsgSendv(coid, siov, 2, &riov, 1);
    name_close(coid);
    return r == -1 || verdict < 0 ? -1 : (long)verdict;
}

long reprieve_door_check(const void *req, size_t len) {
    if (__atomic_load_n(&door, __ATOMIC_ACQUIRE) == NULL ||
        now_ns() >= __atomic_load_n(&door_next_try, __ATOMIC_RELAXED)) {
        reprieve_door_tick();
    }
    pthread_rwlock_rdlock(&door_lock);
    const reprieve_door_table_t *t = __atomic_load_n(&door, __ATOMIC_ACQUIRE);
    if (t == NULL) {
        pthread_rwlock_unlock(&door_lock);
        return -1;
    }
    uint32_t count = __atomic_load_n(&t->count, __ATOMIC_ACQUIRE);
    if (count > REPRIEVE_DOOR_MAX) {
        count = REPRIEVE_DOOR_MAX;
    }
    /* A live entry bound to this executable makes the service cautious: with
     * the pre-admission check on, a request no entry refuses is tried first. */
    bool precheck = (t->flags & REPRIEVE_DOOR_PRECHECK) != 0 && len > 0 && len <= REPRIEVE_REQUEST_MAX;
    bool cautious = false;
    /* Length and binary first: almost every request leaves here without hashing. */
    bool have_fnv = false, have_sha = false;
    uint64_t fnv = 0;
    uint8_t sha[32];
    for (uint32_t i = 0; i < count; i++) {
        const reprieve_door_entry_t *e = &t->entry[i];
        uint32_t elen = __atomic_load_n(&e->len, __ATOMIC_ACQUIRE);
        if (elen == 0 || memcmp(e->binary_sha256, door_binary, sizeof(door_binary)) != 0) {
            continue;
        }
        cautious = true;
        if (elen != len) {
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
            long c = (long)e->case_no;
            pthread_rwlock_unlock(&door_lock);
            return c;
        }
    }
    pthread_rwlock_unlock(&door_lock);
    /* No lock is held while the check waits, and none is asked for inside a
     * rewind window (the message would close it, and rewind already survives
     * a fault in place) or on a thread under a per-request deadline (the wait
     * would count against the deadline, and its SIGABRT would fault the live
     * service on a request a copy might have answered). */
    if (!precheck || !cautious || reprieve_rewind_window_open() || deadline_armed) {
        return -1;
    }
    return door_precheck(req, len);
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

/* ---- opt-in per-request deadline ---- */

/* A per-thread CLOCK_MONOTONIC timer that raises SIGABRT on the calling thread
 * when it fires. SIGABRT's default action cores, so a deadline overrun is a
 * fault the supervisor's dumper slot captures, and the request still held in
 * the worker's ledger slot is the case. The timer is cancelled cleanly in
 * reprieve_deadline_end(), which is idempotent and safe to call when begin()
 * was never called or failed. begin(0) is refused (EINVAL): a deadline of zero
 * cannot bound work. A second begin() while one is already armed re-arms the
 * same timer to the new deadline with timer_settime, so the caller may narrow
 * or extend the budget in place. */
static __thread timer_t deadline_timer;

int reprieve_deadline_begin(unsigned timeout_ms) {
    if (timeout_ms == 0) {
        errno = EINVAL;
        return -1;
    }
    if (!deadline_armed) {
        struct sigevent sev;
        memset(&sev, 0, sizeof(sev));
        SIGEV_SIGNAL_THREAD_INIT(&sev, SIGABRT, NULL, 0);
        if (timer_create(CLOCK_MONOTONIC, &sev, &deadline_timer) == -1) {
            return -1;
        }
    }
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_sec = (time_t)(timeout_ms / 1000);
    its.it_value.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
    if (timer_settime(deadline_timer, 0, &its, NULL) == -1) {
        if (!deadline_armed) {
            timer_delete(deadline_timer);
            deadline_timer = 0;
        }
        return -1;
    }
    deadline_armed = true;
    return 0;
}

void reprieve_deadline_end(void) {
    if (!deadline_armed) {
        return;
    }
    timer_delete(deadline_timer);
    deadline_timer = 0;
    deadline_armed = false;
}

/* Parse one service command-line argument for the two standard per-process
 * options the library's examples share: "dev=<path>" names the device path
 * the resource manager mounts, and "nodoor" opts the process out of the door
 * (reprieve-repro's clean copies pass it). Returns 1 when the argument was one
 * of these, 0 otherwise. */
int reprieve_parse_arg(const char *arg, const char **dev_out, int *nodoor_out) {
    if (strncmp(arg, "dev=", 4) == 0) {
        if (dev_out != NULL) {
            *dev_out = arg + 4;
        }
        return 1;
    }
    if (strcmp(arg, "nodoor") == 0) {
        if (nodoor_out != NULL) {
            *nodoor_out = 1;
        }
        return 1;
    }
    return 0;
}

reprieve_slot_t *reprieve_claim(reprieve_slot_t *slots, unsigned index) {
    slots[index].tid = (uint32_t)pthread_self();
    return &slots[index];
}
