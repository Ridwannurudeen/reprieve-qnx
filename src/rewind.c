/*
 * Rewind: same-process survival of a fatal request (see reprieve.h).
 *
 * Everything the restore must not roll back lives in one excluded mapping: the
 * jump buffer, the window flag, the budget, the counters, the region list and
 * both stacks the fault path runs on. The snapshot has a mapping of its own,
 * writable only while it is being taken. The worker's ledger slot is excluded
 * too, so after a rewind it still holds the request that faulted.
 */
#include "reprieve.h"

#include <dlfcn.h>
#include <errno.h>
#include <malloc.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/introspection.h>
#include <sys/mman.h>
#include <sys/mman_peer.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <ucontext.h>
#include <unistd.h>

#if !defined(__x86_64__)
/* Rewind resets FPU control state and rewrites the saved context with x86_64
 * instructions and registers. On any other architecture libreprieve carries
 * only this: rewind cannot be turned on, and dispatch is dispatch_handler(). */
int reprieve_rewind_enable(reprieve_slot_t *slot, unsigned budget, unsigned flags) {
    errno = ENOTSUP;
    return -1;
}

int reprieve_rewind_dispatch(dispatch_context_t *ctp) {
    return dispatch_handler(ctp);
}

int reprieve_rewind_window_open(void) {
    return 0;
}

int reprieve_rewind_restart_due(void) {
    return 0;
}

void reprieve_rewind_stats(reprieve_rewind_stats_t *out) {
    memset(out, 0, sizeof(*out));
}
#else

#define MAX_MAPS 128
#define MAX_SPANS 192
#define ALT_STACK_BYTES (64 * 1024)
#define RESUME_STACK_BYTES (16 * 1024)
#define MMAP_THRESHOLD (64 * 1024 * 1024) /* allocations below this come from the arena */
#define HEAP_PREGROW (128 * 1024)         /* grown once at enable, never trimmed */
#define NFAULT 4
#define NEXCLUDE 3

static const int fault_signals[NFAULT] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE};

struct span {
    uintptr_t addr;
    size_t len;
};

struct rewind_state {
    sigjmp_buf env;
    volatile sig_atomic_t window; /* a request is armed and nothing has left yet */
    unsigned flags;
    unsigned budget;
    int restart;
    pthread_t worker;
    pid64_t self;
    size_t page;
    reprieve_slot_t *slot;
    uintptr_t resume_top;
    struct span exclude[NEXCLUDE]; /* this mapping, the snapshot, the worker's ledger slot */
    struct _procfs_map_info maps[MAX_MAPS];
    unsigned nmaps;
    struct span spans[MAX_SPANS]; /* what the snapshot holds, in store order */
    unsigned nspans;
    unsigned char *store;
    size_t store_cap;
    size_t stored;
    uint64_t store_sum;
    uint16_t fcw;
    uint32_t mxcsr;
    /* the request in the window, from the library's own receive record */
    rcvid_t rcvid;
    pid_t sender;
    uint16_t io;
    /* the fault that was rewound */
    int signo;
    uint64_t fault_ip;
    uint64_t fault_addr;
    reprieve_rewind_stats_t stats;
};

/* Set once by reprieve_rewind_enable() and never changed, so restoring the
 * library's own .bss puts back the same value. */
static struct rewind_state *rw;

/* The next definition of name after this executable's: libc's. Resolved on
 * first use, because libc calls these before main(). */
static void *next_fn(void **cache, const char *name) {
    void *f = __atomic_load_n(cache, __ATOMIC_ACQUIRE);
    if (f == NULL) {
        f = dlsym(RTLD_NEXT, name);
        if (f == NULL) {
            abort();
        }
        __atomic_store_n(cache, f, __ATOMIC_RELEASE);
    }
    return f;
}

#define REAL(name) ((__typeof__(&name))next_fn(&next_##name, #name))

/* Something may have left the process, or the mappings changed: from here on a
 * fault is not rewound. */
static void window_close(bool mapping) {
    struct rewind_state *s = rw;
    if (s == NULL) {
        return;
    }
    if (s->window) {
        s->window = 0;
        s->stats.closed++;
        if (mapping) {
            s->stats.closed_mapping++;
        }
    }
}

/* Define name in the executable so that every caller, libc's own resource
 * manager code included (its calls go through the PLT), reaches it first. */
#define CLOSES(mapping, ret, name, params, args) \
    static void *next_##name;                    \
    ret name params {                            \
        window_close(mapping);                   \
        return REAL(name) args;                  \
    }

/* Messages, replies, errors, writes into a client, events, pulses and signals
 * leave the process; a receive takes a message that a restore cannot give back. */
CLOSES(false, long, MsgSend, (int c, const void *s, size_t sb, void *r, size_t rb), (c, s, sb, r, rb))
CLOSES(false, long, MsgSend_r, (int c, const void *s, size_t sb, void *r, size_t rb), (c, s, sb, r, rb))
CLOSES(false, long, MsgSendnc, (int c, const void *s, size_t sb, void *r, size_t rb), (c, s, sb, r, rb))
CLOSES(false, long, MsgSendnc_r, (int c, const void *s, size_t sb, void *r, size_t rb), (c, s, sb, r, rb))
CLOSES(false, long, MsgSendsv, (int c, const void *s, size_t sb, const iov_t *r, size_t rp), (c, s, sb, r, rp))
CLOSES(false, long, MsgSendsv_r, (int c, const void *s, size_t sb, const iov_t *r, size_t rp), (c, s, sb, r, rp))
CLOSES(false, long, MsgSendsvnc, (int c, const void *s, size_t sb, const iov_t *r, size_t rp), (c, s, sb, r, rp))
CLOSES(false, long, MsgSendsvnc_r, (int c, const void *s, size_t sb, const iov_t *r, size_t rp), (c, s, sb, r, rp))
CLOSES(false, long, MsgSendvs, (int c, const iov_t *s, size_t sp, void *r, size_t rb), (c, s, sp, r, rb))
CLOSES(false, long, MsgSendvs_r, (int c, const iov_t *s, size_t sp, void *r, size_t rb), (c, s, sp, r, rb))
CLOSES(false, long, MsgSendvsnc, (int c, const iov_t *s, size_t sp, void *r, size_t rb), (c, s, sp, r, rb))
CLOSES(false, long, MsgSendvsnc_r, (int c, const iov_t *s, size_t sp, void *r, size_t rb), (c, s, sp, r, rb))
CLOSES(false, long, MsgSendv, (int c, const iov_t *s, size_t sp, const iov_t *r, size_t rp), (c, s, sp, r, rp))
CLOSES(false, long, MsgSendv_r, (int c, const iov_t *s, size_t sp, const iov_t *r, size_t rp), (c, s, sp, r, rp))
CLOSES(false, long, MsgSendvnc, (int c, const iov_t *s, size_t sp, const iov_t *r, size_t rp), (c, s, sp, r, rp))
CLOSES(false, long, MsgSendvnc_r, (int c, const iov_t *s, size_t sp, const iov_t *r, size_t rp), (c, s, sp, r, rp))
CLOSES(false, int, MsgReply, (rcvid_t id, long st, const void *m, size_t b), (id, st, m, b))
CLOSES(false, int, MsgReply_r, (rcvid_t id, long st, const void *m, size_t b), (id, st, m, b))
CLOSES(false, int, MsgReplyv, (rcvid_t id, long st, const iov_t *v, size_t p), (id, st, v, p))
CLOSES(false, int, MsgReplyv_r, (rcvid_t id, long st, const iov_t *v, size_t p), (id, st, v, p))
CLOSES(false, int, MsgError, (rcvid_t id, int e), (id, e))
CLOSES(false, int, MsgError_r, (rcvid_t id, int e), (id, e))
CLOSES(false, ssize_t, MsgWrite, (rcvid_t id, const void *m, size_t b, size_t o), (id, m, b, o))
CLOSES(false, ssize_t, MsgWrite_r, (rcvid_t id, const void *m, size_t b, size_t o), (id, m, b, o))
CLOSES(false, ssize_t, MsgWritev, (rcvid_t id, const iov_t *v, size_t p, size_t o), (id, v, p, o))
CLOSES(false, ssize_t, MsgWritev_r, (rcvid_t id, const iov_t *v, size_t p, size_t o), (id, v, p, o))
CLOSES(false, int, MsgDeliverEvent, (rcvid_t id, const struct sigevent *e), (id, e))
CLOSES(false, int, MsgDeliverEvent_r, (rcvid_t id, const struct sigevent *e), (id, e))
CLOSES(false, int, MsgSendPulse, (int c, int pr, int code, long v), (c, pr, code, v))
CLOSES(false, int, MsgSendPulse_r, (int c, int pr, int code, long v), (c, pr, code, v))
CLOSES(false, int, MsgSendPulsePtr, (int c, int pr, int code, void *v), (c, pr, code, v))
CLOSES(false, int, MsgSendPulsePtr_r, (int c, int pr, int code, void *v), (c, pr, code, v))
CLOSES(false, int, MsgQueueSend, (int fd, char const *m, size_t n, unsigned pr), (fd, m, n, pr))
CLOSES(false, int, SignalKill, (_Uint32t nd, pid_t pid, int tid, int sig, int code, int v), (nd, pid, tid, sig, code, v))
CLOSES(false, int, SignalKill_r, (_Uint32t nd, pid_t pid, int tid, int sig, int code, int v), (nd, pid, tid, sig, code, v))
CLOSES(false, int, SignalKillSigval, (_Uint32t nd, pid_t pid, int tid, int sig, int code, const union sigval *v),
       (nd, pid, tid, sig, code, v))
CLOSES(false, int, SignalKillSigval_r, (_Uint32t nd, pid_t pid, int tid, int sig, int code, const union sigval *v),
       (nd, pid, tid, sig, code, v))
CLOSES(false, rcvid_t, MsgReceive, (int ch, void *m, size_t b, struct _msg_info *i), (ch, m, b, i))
CLOSES(false, rcvid_t, MsgReceive_r, (int ch, void *m, size_t b, struct _msg_info *i), (ch, m, b, i))
CLOSES(false, rcvid_t, MsgReceivev, (int ch, const iov_t *v, size_t p, struct _msg_info *i), (ch, v, p, i))
CLOSES(false, rcvid_t, MsgReceivev_r, (int ch, const iov_t *v, size_t p, struct _msg_info *i), (ch, v, p, i))
CLOSES(false, int, MsgReceivePulse, (int ch, void *m, size_t b, struct _msg_info *i), (ch, m, b, i))
CLOSES(false, int, MsgReceivePulse_r, (int ch, void *m, size_t b, struct _msg_info *i), (ch, m, b, i))
CLOSES(false, int, MsgQueueReceive, (int fd, char *m, size_t n, unsigned *pr), (fd, m, n, pr))

/* A mapping made, removed or re-protected inside the window would not be undone
 * (or would fault the restore), and the region list is stale after any of them. */
CLOSES(true, void *, mmap, (void *a, size_t l, int p, int f, int fd, off_t o), (a, l, p, f, fd, o))
CLOSES(true, int, mmap_r, (void *a, size_t l, int p, int f, int fd, off_t o, void **m), (a, l, p, f, fd, o, m))
CLOSES(true, void *, _mmap,
       (void *a, size_t l, int p, int f, int fd, off64_t o, unsigned al, void **b, size_t *sz),
       (a, l, p, f, fd, o, al, b, sz))
CLOSES(true, void *, _mmap2,
       (void *a, size_t l, int p, int f, int fd, off64_t o, unsigned al, size_t pre, void **b, size_t *sz),
       (a, l, p, f, fd, o, al, pre, b, sz))
CLOSES(true, int, _mmap64_r,
       (void *a, size_t l, int p, int f, int fd, off64_t o, size_t al, size_t pre, void **m, void **b, size_t *sz),
       (a, l, p, f, fd, o, al, pre, m, b, sz))
CLOSES(true, void *, mmap_handle, (void *a, size_t l, int p, int f, shm_handle_t h, off_t o), (a, l, p, f, h, o))
CLOSES(true, void *, mmap_handle_pid, (void *a, size_t l, int p, int f, shm_handle_t h, pid_t pid, off_t o),
       (a, l, p, f, h, pid, o))
CLOSES(true, void *, mmap_peer, (pid_t pid, void *a, size_t l, int p, int f, int fd, off_t o), (pid, a, l, p, f, fd, o))
CLOSES(true, _Uintptrt, mmap_device_io, (size_t l, _Uint64t io), (l, io))
CLOSES(true, void *, mmap_device_memory, (void *a, size_t l, int p, int f, _Uint64t phys), (a, l, p, f, phys))
CLOSES(true, int, munmap, (void *a, size_t l), (a, l))
CLOSES(true, int, munmap_r, (void *a, size_t l, unsigned f), (a, l, f))
CLOSES(true, int, munmap_flags, (void *a, size_t l, unsigned f), (a, l, f))
CLOSES(true, int, munmap_peer, (pid_t pid, void *a, size_t l), (pid, a, l))
CLOSES(true, int, munmap_device_io, (_Uintptrt io, size_t l), (io, l))
CLOSES(true, int, munmap_device_memory, (void *a, size_t l), (a, l))
CLOSES(true, int, mprotect, (void *a, size_t l, int p), (a, l, p))
CLOSES(true, int, mprotect_r, (void *a, size_t l, int p), (a, l, p))

static size_t round_page(const struct rewind_state *s, size_t n) {
    return (n + s->page - 1) & ~(s->page - 1);
}

/* This process's mappings, read for every window: a heap grown by brk or a
 * mapping made since the last request changes what a restore must cover, and
 * neither is a reason to refuse the rewind. Returns 0, or -1 with errno. */
static int load_maps(struct rewind_state *s) {
    int n = introspection_get_virtual_regions(s->self, 0, UINTPTR_MAX, s->maps, sizeof(s->maps));
    if (n < 0) {
        errno = -n;
        return -1;
    }
    if ((size_t)n > sizeof(s->maps)) {
        errno = ENOMEM;
        return -1;
    }
    s->nmaps = (unsigned)((size_t)n / sizeof(s->maps[0]));
    return 0;
}

/* Add [lo, hi) less the excluded ranges from k on. */
static bool add_span(struct rewind_state *s, uintptr_t lo, uintptr_t hi, unsigned k) {
    for (; k < NEXCLUDE; k++) {
        uintptr_t elo = s->exclude[k].addr, ehi = elo + s->exclude[k].len;
        if (ehi <= lo || elo >= hi) {
            continue;
        }
        if (elo > lo && !add_span(s, lo, elo, k + 1)) {
            return false;
        }
        if (ehi >= hi) {
            return true;
        }
        lo = ehi;
    }
    if (s->nspans == MAX_SPANS) {
        return false;
    }
    s->spans[s->nspans++] = (struct span){lo, hi - lo};
    return true;
}

/* What a snapshot taken with the stack pointer at sp covers: every writable
 * private mapping, less the excluded ranges, and of the worker stack only the
 * part from sp up (the dispatch frame and its callers). Returns the bytes, or
 * -1 when a writable mapping is shared or does not fit the span table. */
static long plan_spans(struct rewind_state *s, uintptr_t sp) {
    s->nspans = 0;
    for (unsigned i = 0; i < s->nmaps; i++) {
        const struct _procfs_map_info *m = &s->maps[i];
        if ((m->flags & PROT_WRITE) == 0) {
            continue;
        }
        if ((m->flags & MAP_TYPE) != MAP_PRIVATE) {
            return -1;
        }
        uintptr_t lo = (uintptr_t)m->vaddr, hi = (uintptr_t)(m->vaddr + m->size);
        if (sp >= lo && sp < hi) {
            lo = sp;
        }
        if (!add_span(s, lo, hi, 0)) {
            return -1;
        }
    }
    size_t total = 0;
    for (unsigned i = 0; i < s->nspans; i++) {
        total += s->spans[i].len;
    }
    return (long)total;
}

/* Copy the spans into the store, checksum it and make it read-only. Called
 * from reprieve_rewind_dispatch(), so this frame lies below the dispatch frame
 * and the stack span starts under it. */
static bool take_snapshot(struct rewind_state *s) {
    char here;
    if (load_maps(s) == -1) {
        return false;
    }
    long total = plan_spans(s, (uintptr_t)&here);
    if (total < 0 || (size_t)total > s->store_cap) {
        return false;
    }
    size_t len = round_page(s, (size_t)total);
    if (REAL(mprotect)(s->store, len, PROT_READ | PROT_WRITE) == -1) {
        return false;
    }
    unsigned char *p = s->store;
    for (unsigned i = 0; i < s->nspans; i++) {
        memcpy(p, (const void *)s->spans[i].addr, s->spans[i].len);
        p += s->spans[i].len;
    }
    s->stored = (size_t)total;
    s->store_sum = reprieve_fnv64(s->store, s->stored);
    if (REAL(mprotect)(s->store, len, PROT_READ) == -1) {
        return false;
    }
    __asm__ volatile("fnstcw %0" : "=m"(s->fcw));
    __asm__ volatile("stmxcsr %0" : "=m"(s->mxcsr));
    return true;
}

static void restore(const struct rewind_state *s) {
    const unsigned char *p = s->store;
    for (unsigned i = 0; i < s->nspans; i++) {
        memcpy((void *)s->spans[i].addr, p, s->spans[i].len);
        p += s->spans[i].len;
    }
}

/* Entered by returning from the fault handler (REPRIEVE_REWIND_UCONTEXT), on
 * the resume stack, outside any handler. */
static void resume(void) {
    siglongjmp(rw->env, 1);
}

/* Not ours to rewind: put back the default action. A fault the kernel raised
 * repeats when the handler returns and then takes the default action (core,
 * the dumper event, the crash path); a sent signal is sent again. */
static void fall_through(int signo, const siginfo_t *si) {
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigaction(signo, &dfl, NULL);
    if (SI_FROMUSER(si)) {
        raise(signo);
    }
}

/* Runs on the alternate stack. Only a fault the kernel raised on the worker
 * while the window is open, with an intact snapshot, is rewound. */
static void on_fault(int signo, siginfo_t *si, void *ctx) {
    struct rewind_state *s = rw;
    if (!s->window || !SI_FROMKERNEL(si) || !pthread_equal(pthread_self(), s->worker) ||
        reprieve_fnv64(s->store, s->stored) != s->store_sum) {
        fall_through(signo, si);
        return;
    }
    ucontext_t *uc = ctx;
    s->window = 0;
    s->budget--;
    s->signo = signo;
    s->fault_ip = uc->uc_mcontext.cpu.rip;
    s->fault_addr = (uint64_t)(uintptr_t)si->si_addr;
    restore(s);
    s->stats.rewound++;
    if (s->flags & REPRIEVE_REWIND_UCONTEXT) {
        uc->uc_mcontext.cpu.rip = (uintptr_t)resume;
        uc->uc_mcontext.cpu.rsp = s->resume_top - 8; /* as if called */
        return;
    }
    siglongjmp(s->env, 1);
}

/* Tell the supervisor: it records the case and arms the door before replying.
 * The request is the worker's ledger slot, which the restore left alone. */
static int report(const struct rewind_state *s) {
    uint32_t len = s->slot->len < REPRIEVE_REQUEST_MAX ? s->slot->len : REPRIEVE_REQUEST_MAX;
    reprieve_rewound_msg_t m = {
        .type = REPRIEVE_MSG_REWOUND,
        .io = s->io,
        .signo = s->signo,
        .len = len,
        .sender_pid = s->sender,
        .fault_ip = s->fault_ip,
        .fault_addr = s->fault_addr,
        .rewinds = s->stats.rewound,
        .budget_left = s->budget,
    };
    iov_t iov[2];
    SETIOV(&iov[0], &m, sizeof(m));
    SETIOV(&iov[1], s->slot->data, len);
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        return -1;
    }
    long r = REAL(MsgSendvs)(coid, iov, 2, NULL, 0);
    int saved = errno;
    name_close(coid);
    errno = saved;
    return r == -1 ? -1 : 0;
}

/* Back in the dispatch frame with memory as it was before the request. */
static int rewound(struct rewind_state *s) {
    /* leaving the handler early skipped the kernel's FPU restore */
    __asm__ volatile("fninit");
    __asm__ volatile("fldcw %0" : : "m"(s->fcw));
    __asm__ volatile("ldmxcsr %0" : : "m"(s->mxcsr));
    if (report(s) == -1) {
        s->stats.report_failed++;
        s->restart = REPRIEVE_RESTART_NOW;
    } else if (s->restart == 0) {
        s->restart = REPRIEVE_RESTART_IDLE;
    }
    /* Fails only when the sender has already gone (hit and run): there is no
     * one left to answer, and the case is recorded either way. */
    REAL(MsgError)(s->rcvid, EBADMSG);
    return 0;
}

int reprieve_rewind_dispatch(dispatch_context_t *ctp) {
    struct rewind_state *s = rw;
    if (s == NULL || s->budget == 0 || ctp->resmgr_context.rcvid == 0) {
        return dispatch_handler(ctp);
    }
    /* nothing has left the process since the last window closed: the one safe
     * point to ask the supervisor for its table again */
    reprieve_door_tick();
    s->rcvid = ctp->resmgr_context.rcvid;
    s->sender = ctp->resmgr_context.info.pid;
    s->io = ctp->resmgr_context.msg->type;
    /* from here the slot speaks only for this request */
    s->slot->len = 0;
    if (sigsetjmp(s->env, 1) != 0) {
        return rewound(rw);
    }
    if (!take_snapshot(s)) {
        s->stats.unarmed++;
        return dispatch_handler(ctp);
    }
    s->stats.armed++;
    s->stats.snapshot_bytes = (uint32_t)s->stored;
    s->window = 1;
    int r = dispatch_handler(ctp);
    s->window = 0;
    return r;
}

static int count_threads(pid64_t self) {
    unsigned tid = 1;
    int n = 0;
    debug_thread_t st;
    while (introspection_get_thread_status(self, tid, &st) == 0 && (unsigned)st.tid >= tid) {
        n++;
        tid = (unsigned)st.tid + 1;
    }
    return n;
}

int reprieve_rewind_enable(reprieve_slot_t *slot, unsigned budget, unsigned flags) {
    if (rw != NULL || slot == NULL || slot->magic != REPRIEVE_LEDGER_MAGIC || slot->tid != (uint32_t)pthread_self() ||
        budget == 0 || (flags & ~REPRIEVE_REWIND_UCONTEXT) != 0) {
        errno = EINVAL;
        return -1;
    }
    /* introspection calls take a plain pid as well as a pid64 */
    pid64_t self = getpid();
    if (count_threads(self) != 1) {
        errno = ENOTSUP;
        return -1;
    }
    for (int i = 0; i < NFAULT; i++) {
        struct sigaction old;
        if (sigaction(fault_signals[i], NULL, &old) == -1) {
            return -1;
        }
        if (old.sa_handler != SIG_DFL) {
            errno = EBUSY;
            return -1;
        }
    }
    /* No mmap or trim inside a request: big blocks come from the arena, which
     * is grown once here and never given back. */
    if (mallopt(M_MMAP_THRESHOLD, MMAP_THRESHOLD) == -1 || mallopt(M_TRIM_THRESHOLD, -1) == -1) {
        return -1;
    }
    void *grow = malloc(HEAP_PREGROW);
    if (grow == NULL) {
        return -1;
    }
    free(grow);

    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t state_len = (sizeof(struct rewind_state) + page - 1) & ~(page - 1);
    size_t len = state_len + ALT_STACK_BYTES + RESUME_STACK_BYTES;
    unsigned char *base = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, NOFD, 0);
    if (base == MAP_FAILED) {
        return -1;
    }
    struct rewind_state *s = (struct rewind_state *)base;
    s->flags = flags;
    s->budget = budget;
    s->worker = pthread_self();
    s->self = self;
    s->page = page;
    s->slot = slot;
    s->resume_top = (uintptr_t)(base + len) & ~(uintptr_t)15;
    s->exclude[0] = (struct span){(uintptr_t)base, len};
    s->exclude[2] = (struct span){(uintptr_t)slot, sizeof(*slot)};
    s->stats.budget_left = budget;

    /* Size the store from today's footprint, with room to grow. */
    char here;
    long total;
    int saved;
    if (load_maps(s) == -1) {
        goto unmap_state;
    }
    if ((total = plan_spans(s, (uintptr_t)&here)) < 0) {
        errno = ENOTSUP;
        goto unmap_state;
    }
    s->store_cap = round_page(s, 2 * (size_t)total);
    s->store = mmap(NULL, s->store_cap, PROT_READ, MAP_PRIVATE | MAP_ANON, NOFD, 0);
    if (s->store == MAP_FAILED) {
        goto unmap_state;
    }
    s->exclude[1] = (struct span){(uintptr_t)s->store, s->store_cap};

    stack_t ss = {.ss_sp = base + state_len, .ss_size = ALT_STACK_BYTES, .ss_flags = 0};
    if (sigaltstack(&ss, NULL) == -1) {
        goto unmap_store;
    }
    /* published before the handlers that read it */
    rw = s;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    for (int i = 0; i < NFAULT; i++) {
        if (sigaction(fault_signals[i], &sa, NULL) == -1) {
            saved = errno;
            struct sigaction dfl;
            memset(&dfl, 0, sizeof(dfl));
            dfl.sa_handler = SIG_DFL;
            while (i-- > 0) {
                sigaction(fault_signals[i], &dfl, NULL);
            }
            rw = NULL;
            stack_t off = {.ss_flags = SS_DISABLE};
            sigaltstack(&off, NULL);
            errno = saved;
            goto unmap_store;
        }
    }
    return 0;

unmap_store:
    saved = errno;
    munmap(s->store, s->store_cap);
    errno = saved;
unmap_state:
    saved = errno;
    munmap(base, len);
    errno = saved;
    return -1;
}

int reprieve_rewind_window_open(void) {
    return rw != NULL && rw->window;
}

int reprieve_rewind_restart_due(void) {
    return rw != NULL ? rw->restart : 0;
}

void reprieve_rewind_stats(reprieve_rewind_stats_t *out) {
    if (rw == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    rw->stats.budget_left = rw->budget;
    *out = rw->stats;
}
#endif
