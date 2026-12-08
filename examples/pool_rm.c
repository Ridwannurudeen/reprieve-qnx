/*
 * A resource manager on the SDP's thread pool:
 * the worked example in docs/PROTECT-YOURS.md and the fixture build/pool_trials.sh
 * drives to show which requests in flight become cases. It is not part of
 * Reprieve: a stranger's server, with its own parser and its own planted bugs.
 *
 * /dev/pool takes one write() per request, text lines of "key=value":
 *   park=<name>   hold this request until a release: a request in flight
 *   release=<x>   answer every parked request
 *   go=<path>     hold until <path> exists, so a trial decides when the next
 *                 line is parsed
 *   ack=<x>       answer the client now and go on parsing, as a server that
 *                 acknowledges a request before it does the work
 *   spin          (with deadline=<ms>) loop until the per-request deadline
 *                 timer raises SIGABRT
 *   bounded       (with deadline=<ms>) arm the deadline, do short work, then
 *                 reprieve_deadline_end() before the reply, so no SIGABRT fires
 * The planted bug: the parser writes through strchr()'s result, so a line with
 * no '=' is a write through NULL (SIGSEGV).
 *
 * devctl POOL_DCMD_DEFER (0x550) schedules tidy-up work that the worker runs
 * after it has replied, outside any request; the tidy-up has a planted bug of
 * its own (a write through NULL). It is how a trial makes a worker fault while
 * no request is in its slot. Options -n, -i and -t (see main) make it stand in
 * for other servers in the case-to-test trials.
 *
 * Built four ways (build/build_pool.sh), from this one file:
 *   pool_rm         no Reprieve at all
 *   pool_rm_door    -DPOOL_DOOR: libreprieve linked and one door check before the parse
 *   pool_rm_ledger  -DPOOL_DOOR -DPOOL_LEDGER: and a ledger slot per worker thread
 *   pool_rm_fixed   -DPOOL_FIXED: the parser checks for the '='
 */
#define THREAD_POOL_PARAM_T dispatch_context_t
#include <devctl.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <unistd.h>
#if defined(POOL_DOOR)
#include "reprieve.h"
#endif

#define POOL_THREADS 4
#define POOL_REQUEST_MAX 4096
#define POOL_DCMD_DEFER __DION(_DCMD_MISC, 0x50)

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t attr;

static pthread_mutex_t park_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t park_cond = PTHREAD_COND_INITIALIZER;
static unsigned release_gen;

static const char *dev_path = "/dev/pool";
#if defined(POOL_DOOR)
static int no_door;          /* nodoor: skip the door check (a bare copy) */
static int deadline_ms; /* deadline=<ms>: the spin and bounded requests' budget */
#endif

#if defined(POOL_LEDGER)
/* One slot per worker. The pool never retires a worker (hi_water is maximum),
 * so a slot claimed by a thread is never left holding a dead thread's tid. */
static reprieve_slot_t slots[POOL_THREADS];
static unsigned claimed;
static __thread reprieve_slot_t *my_slot;
#else
static __thread unsigned char own[POOL_REQUEST_MAX];
#endif
/* The parse works on a copy: a ledger slot must still hold the request exactly
 * as it arrived when the parser dies on it. */
static __thread char work[POOL_REQUEST_MAX + 1];
static __thread int tidy_due;

/* Where this worker receives its request: its own ledger slot, claimed on its
 * first request, or a buffer of its own. NULL when every slot is taken. */
static unsigned char *request_buffer(void) {
#if defined(POOL_LEDGER)
    if (my_slot == NULL) {
        unsigned index = __atomic_fetch_add(&claimed, 1, __ATOMIC_RELAXED);
        if (index >= POOL_THREADS) {
            return NULL;
        }
        my_slot = reprieve_claim(slots, index);
    }
    return my_slot->data;
#else
    return own;
#endif
}

static void park(const char *name) {
    pthread_mutex_lock(&park_lock);
    unsigned gen = release_gen;
    fprintf(stderr, "pool_rm: parked %s\n", name);
    while (gen == release_gen) {
        pthread_cond_wait(&park_cond, &park_lock);
    }
    pthread_mutex_unlock(&park_lock);
}

static void release(void) {
    pthread_mutex_lock(&park_lock);
    release_gen++;
    pthread_cond_broadcast(&park_cond);
    pthread_mutex_unlock(&park_lock);
}

static void hold_until(const char *path) {
    fprintf(stderr, "pool_rm: holding for %s\n", path);
    while (access(path, F_OK) != 0) {
        usleep(10000);
    }
}

/* Apply each "key=value" line of one request (NUL-terminated, edited in place).
 * *acked is set once the client has been answered. */
static int apply(resmgr_context_t *ctp, char *text, size_t got, int *acked) {
    char *save;
    for (char *line = strtok_r(text, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(line, '=');
#if defined(POOL_FIXED)
        if (eq == NULL) {
            return EINVAL;
        }
#endif
        *eq = '\0';
        const char *value = eq + 1;
        if (strcmp(line, "park") == 0) {
            park(value);
        } else if (strcmp(line, "release") == 0) {
            release();
        } else if (strcmp(line, "go") == 0) {
            hold_until(value);
        } else if (strcmp(line, "ack") == 0 && !*acked) {
            /* a failed reply means the writer has gone; the parse goes on either way */
            MsgReply(ctp->rcvid, (long)got, NULL, 0);
            *acked = 1;
            fprintf(stderr, "pool_rm: acknowledged\n");
        } else if (strcmp(line, "spin") == 0) {
#if defined(POOL_DOOR)
            /* spin until the deadline timer raises SIGABRT: the request held in
             * this worker's slot is then the case reprieved captures. */
            if (deadline_ms <= 0) {
                return EINVAL;
            }
            if (reprieve_deadline_begin((unsigned)deadline_ms) == -1) {
                return EINVAL;
            }
            for (;;) {
            }
#else
            return EINVAL;
#endif
        } else if (strcmp(line, "bounded") == 0) {
#if defined(POOL_DOOR)
            /* Arm the deadline, do a short piece of work, then end() before the
             * reply: the timer is cancelled, so no SIGABRT fires after the
             * budget would have passed and no case is made. */
            if (deadline_ms <= 0) {
                return EINVAL;
            }
            if (reprieve_deadline_begin((unsigned)deadline_ms) == -1) {
                return EINVAL;
            }
            usleep(1000); /* short work, well inside the deadline */
            reprieve_deadline_end();
#else
            return EINVAL;
#endif
        } else {
            return EINVAL;
        }
    }
    return EOK;
}

/* One received request, from the door check to the reply status. */
static int serve(resmgr_context_t *ctp, unsigned char *buf, ssize_t got) {
#if defined(POOL_DOOR)
    if (!no_door && reprieve_door_check(buf, (size_t)got) != -1) {
        return EBADMSG;
    }
#endif
    memcpy(work, buf, (size_t)got);
    work[got] = '\0';
    int acked = 0;
    int status = apply(ctp, work, (size_t)got, &acked);
    if (acked) {
        return _RESMGR_NOREPLY;
    }
    if (status != EOK) {
        return status;
    }
    _IO_SET_WRITE_NBYTES(ctp, got);
    return EOK;
}

static int pool_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes > POOL_REQUEST_MAX) {
        return EMSGSIZE;
    }
    unsigned char *buf = request_buffer();
    if (buf == NULL) {
        return EAGAIN;
    }
    ssize_t got = resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
#if defined(POOL_LEDGER)
    my_slot->len = (uint32_t)got;
#endif
    status = serve(ctp, buf, got);
#if defined(POOL_LEDGER)
    /* The request is answered: a fault on this worker from now on is not this
     * request's, so the slot must not offer it. */
    my_slot->len = 0;
#endif
    return status;
}

static int pool_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }
    if (msg->i.dcmd != POOL_DCMD_DEFER) {
        return ENOSYS;
    }
    tidy_due = 1;
    memset(&msg->o, 0, sizeof(msg->o));
    return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
}

/* The deferred tidy-up, run after the reply. Its planted bug: it empties a
 * list it never allocated. */
static void tidy(void) {
    char *list = NULL;
    list[0] = '\0';
}

static int pool_handler(dispatch_context_t *ctp) {
    int r = dispatch_handler(ctp);
    if (tidy_due) {
        tidy_due = 0;
        tidy();
    }
    return r;
}

/* Refuse opens for writing; the path still exists for stat(). */
static int refuse_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra) {
    if (msg->connect.ioflag & _IO_FLAG_WR) {
        return EACCES;
    }
    return iofunc_open_default(ctp, msg, handle, extra);
}

/* Tidy up on the way out, through the same planted bug. */
static void on_term(int signo) {
    (void)signo;
    tidy();
}

int main(int argc, char **argv) {
    /* Options for the case-to-test trials, each a stand-in for a server:
     *   -n  refuses every open for writing, as one whose permissions keep the
     *       client out
     *   -i  ignores SIGTERM
     *   -t  tidies up on SIGTERM, and faults doing it */
    int opt, refuse = 0;
    while ((opt = getopt(argc, argv, "nit")) != -1) {
        if (opt == 'n') {
            refuse = 1;
        } else if (opt == 'i') {
            signal(SIGTERM, SIG_IGN);
        } else if (opt == 't') {
            signal(SIGTERM, on_term);
        } else {
            fprintf(stderr, "usage: pool_rm [-n] [-i] [-t]\n");
            return 2;
        }
    }
#if defined(POOL_DOOR)
    /* A libreprieve build also takes the shared dev=<path> / nodoor options
     * (reprieve_parse_arg) and deadline=<ms>, the spin request's budget. */
    for (int i = optind; i < argc; i++) {
        const char *dev = NULL;
        int nodoor = 0;
        if (reprieve_parse_arg(argv[i], &dev, &nodoor)) {
            if (dev != NULL) {
                dev_path = dev;
            }
            if (nodoor) {
                no_door = 1;
            }
        } else if (strncmp(argv[i], "deadline=", 9) == 0) {
            deadline_ms = atoi(argv[i] + 9);
        } else {
            fprintf(stderr, "usage: pool_rm [-n] [-i] [-t] [deadline=<ms>] [dev=<path>] [nodoor]\n");
            return 2;
        }
    }
#endif
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("dispatch_create");
        return 1;
    }
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    if (refuse) {
        connect_funcs.open = refuse_open;
    }
    io_funcs.write = pool_write;
    io_funcs.devctl = pool_devctl;
    /* The default OCB lock holds the device's attribute for a whole handler, so
     * one parked request would stop every other. The handlers touch no shared
     * iofunc state, so requests run in parallel, as a pool server's do. */
    io_funcs.lock_ocb = NULL;
    io_funcs.unlock_ocb = NULL;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    if (resmgr_attach(dpp, &rattr, dev_path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach");
        return 1;
    }
#if defined(POOL_LEDGER)
    if (reprieve_register(slots, POOL_THREADS) == -1) {
        perror("reprieve_register");
        return 1;
    }
#endif
    thread_pool_attr_t pool;
    memset(&pool, 0, sizeof(pool));
    pool.handle = dpp;
    pool.context_alloc = dispatch_context_alloc;
    pool.block_func = dispatch_block;
    pool.unblock_func = dispatch_unblock;
    pool.handler_func = pool_handler;
    pool.context_free = dispatch_context_free;
    pool.lo_water = 2;
    pool.increment = 1;
    pool.hi_water = POOL_THREADS;
    pool.maximum = POOL_THREADS;
    thread_pool_t *tp = thread_pool_create(&pool, POOL_FLAG_EXIT_SELF);
    if (tp == NULL) {
        perror("thread_pool_create");
        return 1;
    }
    fprintf(stderr, "pool_rm: ready pid %d\n", getpid());
    thread_pool_start(tp);
    perror("thread_pool_start");
    return 1;
}
