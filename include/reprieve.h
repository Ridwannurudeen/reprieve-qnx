/*
 * Service-side library. A service gives Reprieve an array of ledger slots,
 * one per worker thread, and receives each request straight into its own slot.
 * reprieve_register() tells the supervisor where the slots are, by message: the
 * kernel stamps the sender's pid, so a process can only register its own memory.
 */
#ifndef REPRIEVE_H
#define REPRIEVE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/dispatch.h>

#define REPRIEVE_LEDGER_MAGIC 0x52505256u /* "RPRV" */
/*
 * The largest request the service's resource manager accepts, and the size of
 * one ledger slot, the supervisor's recovery buffer and every copy of a request.
 * The victim sizes its resmgr receive buffer from this and refuses a larger
 * write (EMSGSIZE) instead of truncating it, so a request that reaches the
 * ledger is always whole. A case file carries the request as hex, so its limit
 * follows from this one.
 */
#define REPRIEVE_REQUEST_MAX 65536
#define REPRIEVE_CASE_FILE_MAX (REPRIEVE_REQUEST_MAX * 4 + 8192)
#define REPRIEVE_MAX_SLOTS 64
#define REPRIEVE_MSG_REGISTER 0x5250      /* outside the _IO_* range */
#define REPRIEVE_SUP_NAME "reprieve_sup"

typedef struct {
    uint32_t magic;
    uint32_t len;  /* bytes of the request currently in data */
    uint32_t tid;  /* thread that owns this slot */
    uint32_t pad;
    unsigned char data[REPRIEVE_REQUEST_MAX];
} reprieve_slot_t;

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_REGISTER */
    uint16_t nslots;
    uint32_t stride;
    uint64_t addr;
} reprieve_register_msg_t;

/*
 * Usage contract:
 *   - The service owns the slots array for its whole lifetime (static or heap).
 *   - For each request, the handling thread receives the request bytes straight
 *     into its slot's data[] and sets len to the byte count, before parsing. The
 *     service accepts a request of up to REPRIEVE_REQUEST_MAX bytes and refuses
 *     a larger one (EMSGSIZE) rather than truncating it, so a slot always holds
 *     the whole request.
 *   - reprieve_claim() must run on the thread that will handle requests in that
 *     slot; the supervisor matches the faulting thread to its slot by tid.
 */

/* Mark every slot and register the array with the supervisor by message, then
 * subscribe to the refusal table (see reprieve_door_check).
 * A service may start before the supervisor: registration and subscription are
 * remembered and retried, at a bounded rate, by the door check, so a service
 * that came up first begins to refuse as soon as the supervisor is running.
 * Returns 0, or -1 with errno set (EINVAL for bad arguments). */
int reprieve_register(reprieve_slot_t *slots, unsigned nslots);

/* Bind slot index to the calling thread and return it, so requests on this
 * thread are received into it. Call once per handling thread after registering. */
reprieve_slot_t *reprieve_claim(reprieve_slot_t *slots, unsigned index);

/*
 * The door. reprieved keeps one refusal table in an anonymous shared-memory
 * object. A service subscribes by message and gets back a handle that only its
 * own pid can open, read-only, plus the SHA-256 of its own executable as the
 * supervisor reads it from the process's mapped executable segments (never from
 * a path), so replacing the file on disk cannot change what the door binds to.
 * Entries are only ever appended: the supervisor fills an entry, then publishes
 * it by storing count with release order.
 *
 * Every table carries the identity of the supervisor that made it (a random
 * 64-bit id chosen at start, also in the reply), so a subscriber that already
 * holds the current table says so in its message and gets no handle, no digest
 * and no log line back: a refresh against the same supervisor costs one small
 * message. When the id changes the supervisor has restarted, and the service
 * maps the new table, waits for readers of the old one, publishes the new table
 * and unmaps the old one under a write lock. A reader holds the read lock for
 * its whole check, so it traverses one table with its matching digest. There
 * are at most two mappings during replacement, one between restarts.
 */
#define REPRIEVE_MSG_IMPORT 0x5252 /* reprieve-cases -> reprieved: store a validated case */
#define REPRIEVE_MSG_DOOR 0x5253   /* subscribe to the refusal table */
#define REPRIEVE_DOOR_MAGIC 0x52504452u /* "RPDR" */
#define REPRIEVE_DOOR_VERSION 2
#define REPRIEVE_DOOR_MAX 256

typedef struct {
    uint32_t case_no;
    uint32_t len;
    uint64_t fnv;                /* FNV-1a 64 of the request, a cheap pre-filter */
    uint8_t request_sha256[32];  /* the exact recovered request */
    uint8_t binary_sha256[32];   /* the executable it killed */
} reprieve_door_entry_t;

/* Table flags. REPRIEVE_DOOR_PRECHECK: the supervisor runs the pre-admission
 * check (reprieved -A); see REPRIEVE_MSG_PRECHECK. */
#define REPRIEVE_DOOR_PRECHECK 0x1u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t capacity;
    uint32_t flags;              /* REPRIEVE_DOOR_*; 0 in a table made without them */
    uint64_t id;                 /* the supervisor that made this table; never 0 */
    uint32_t count;
    reprieve_door_entry_t entry[REPRIEVE_DOOR_MAX];
} reprieve_door_table_t;

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_DOOR */
    uint16_t pad;
    uint64_t known_id; /* the table this process holds, or 0 for none */
} reprieve_door_msg_t;

typedef struct {
    uint64_t id;     /* the supervisor's identity, also in the table header */
    uint64_t handle; /* shm_handle_t, read-only, bound to the subscriber's pid;
                        0 when the subscriber already holds this table */
    uint8_t binary_sha256[32];
} reprieve_door_reply_t;

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_IMPORT; the request bytes follow */
    uint16_t pad;
    uint32_t len;
    uint8_t request_sha256[32];
    uint8_t binary_sha256[32];
} reprieve_import_msg_t;

/* reprieve-repro -> reprieved: the re-proof verdict for an imported case. The
 * minimised request bytes follow the header when verdict is FATAL ALONE and
 * len > 0. */
#define REPRIEVE_MSG_REPROVED 0x5256
#define REPRIEVE_VERDICT_NOT_REPRODUCED 0
#define REPRIEVE_VERDICT_FATAL_ALONE 1
#define REPRIEVE_VERDICT_STATE_DEPENDENT 2
#define REPRIEVE_VERDICT_UNDRIVEN 3 /* at least one clean start could not run:
                                       the verdict is honest UNPROVEN, never a
                                       NOT REPRODUCED or FATAL ALONE */

/* reprieve-repro -> reprieved: "the clean-start copy with this pid is running
 * the executable this re-proof is bound to?" The supervisor digests the copy's
 * mapped code as it digests a subscribing service (see exec_digest in
 * src/reprieved.c) and compares it with the binary-sha256 of the case in
 * flight; EOK when equal, EACCES when not, EPERM from any process but the
 * re-proof in flight. The engine drives a copy only after EOK. */
#define REPRIEVE_MSG_COPY 0x5257
typedef struct {
    uint16_t type; /* REPRIEVE_MSG_COPY */
    uint16_t pad;
    int32_t  pid;  /* the copy */
} reprieve_copy_msg_t;
/* Enforcing-image identities for the re-proof engine (reprieve_repro_t) and its
 * vulnerable clean-start copies (reprieve_repro_copy_t), matched by
 * build/secpol/reprieve.policy (settypeid, spawn_setuid, xprocess_query) and
 * checked live by build/secpol_herd.sh. On the plain image there is no
 * policy, so the child and its copies keep the supervisor's own credentials,
 * as before. */
#define REPRIEVE_REPRO_UID 1017
/* Each clean-start copy gets its own uid from a reserved range, cycling within
 * one engine. A copy's uid is not fresh across re-proofs: every engine restarts
 * its sequence at 1020, so a copy left alive by a dead re-proof or a supervisor
 * restart could share a uid with the next re-proof's copies and kill one by DAC
 * (a same-uid signal needs no ability). The supervisor therefore refuses to
 * start a re-proof while any process runs under a re-proof uid (1017 or
 * 1020-1051): fail-closed, that halts re-proofs until an operator removes the
 * stale process, drops imports beyond the queue depth while held, and loses
 * held cases on a supervisor restart. The policy grants the re-proof the whole
 * range (spawn_setuid below). */
#define REPRIEVE_REPRO_COPY_UID_BASE 1020
#define REPRIEVE_REPRO_COPY_UID_COUNT 32 /* 1020 .. 1051 inclusive */
#define REPRIEVE_REPRO_GID 1010

/*
 * The pre-admission check (opt-in: reprieved -A). Once a case is armed for an
 * executable, a service running it is cautious: a request the door does not
 * refuse is first run against one trial copy of the same executable on a
 * private device, by a long-lived trial engine (reprieve-repro -serve). The
 * door sends the request to the supervisor (REPRIEVE_MSG_PRECHECK) and stays
 * blocked, with its own client still blocked on it, until the verdict: a copy
 * that faulted or stopped answering makes the request a case of its own, armed
 * before the reply, and the reply is its number; otherwise the reply is -1 and
 * the service parses the request. When the check cannot run the request is
 * admitted, as without the option. The engine pulls work: each
 * REPRIEVE_MSG_TRIAL carries the outcome of its last job and is answered with
 * the next one. The engine and its copies run under their own uids, apart
 * from the re-proof's, in the re-proof's types.
 */
#define REPRIEVE_MSG_PRECHECK 0x5258 /* service -> reprieved; the request bytes follow */
#define REPRIEVE_MSG_TRIAL 0x5259    /* trial engine -> reprieved */
#define REPRIEVE_TRIAL_UID 1052
#define REPRIEVE_TRIAL_COPY_UID_BASE 1053
#define REPRIEVE_TRIAL_COPY_UID_COUNT 32 /* 1053 .. 1084 inclusive */
#define REPRIEVE_TRIAL_EXE_MAX 256
#define REPRIEVE_TRIAL_NONE -1    /* the engine's first ask: no job done yet */
#define REPRIEVE_TRIAL_ANSWERED 0 /* the copy answered the request */
#define REPRIEVE_TRIAL_FAULTED 1  /* the copy died by a fault signal */
#define REPRIEVE_TRIAL_HUNG 2     /* the copy did not answer within the bound */
#define REPRIEVE_TRIAL_UNDRIVEN 3 /* the copy could not be driven to an outcome */

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_PRECHECK */
    uint16_t pad;
    uint32_t len;  /* request bytes that follow */
} reprieve_precheck_msg_t;

typedef struct {
    uint16_t type;   /* REPRIEVE_MSG_TRIAL */
    uint16_t pad;
    uint32_t job;    /* the job this outcome is for (0 with REPRIEVE_TRIAL_NONE) */
    int32_t outcome; /* REPRIEVE_TRIAL_* */
    int32_t signo;   /* the copy's signal when FAULTED */
} reprieve_trial_msg_t;

typedef struct {
    uint32_t job;
    uint32_t len;                      /* request bytes that follow */
    char exe[REPRIEVE_TRIAL_EXE_MAX]; /* the executable to start, NUL-terminated */
} reprieve_trial_job_t;

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_REPROVED */
    uint16_t pad;
    int32_t  case_no;
    int32_t  verdict; /* REPRIEVE_VERDICT_* */
    int32_t  crashes;
    int32_t  runs;
    int32_t  undriven; /* clean starts that could not run (honest UNPROVEN) */
    uint32_t len;      /* minimised request bytes that follow (0 if none) */
} reprieve_reproved_msg_t;

static inline uint64_t reprieve_fnv64(const void *p, size_t n) {
    const unsigned char *b = p;
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h = (h ^ b[i]) * 0x100000001b3ull;
    }
    return h;
}

/* Check one request against the refusal table before parsing it. Returns -1 to
 * admit the request, or the number of the case that refuses it. A request is
 * refused only when it is byte-identical to a recovered request that killed
 * this same executable (same SHA-256 of the mapped executable). When the
 * supervisor cannot be reached or the table is not valid, every request is
 * admitted, which is the crash-and-restart behaviour a service has without
 * Reprieve; the subscription is retried later, so the service refuses again
 * once the supervisor is up. With the pre-admission check on (reprieved -A)
 * and a case armed for this executable, a request the table does not refuse
 * waits here for its trial copy's verdict (REPRIEVE_MSG_PRECHECK), except
 * inside a rewind window, where a message would close the window. */
long reprieve_door_check(const void *req, size_t len);

/* Tell the supervisor this process is going away cleanly, so its service entry
 * is freed at once (the supervisor frees the entry of any dead service it looks
 * up, so a death by signal costs it nothing). Returns 0, or -1 with errno; a
 * service that never reached the supervisor has nothing to unregister. */
int reprieve_unregister(void);

/*
 * Opt-in per-request deadline (see build/deadline_trials.sh). A service that
 * wants one request bounded by time calls reprieve_deadline_begin(ms) on the
 * thread handling it, does its work, and calls reprieve_deadline_end() before
 * it replies (before MsgReply, or before the handler returns through the
 * resource manager). If the deadline passes first, a CLOCK_MONOTONIC timer
 * raises SIGABRT on that thread via SIGEV_SIGNAL_THREAD, whose default action
 * cores, so the supervisor's dumper slot captures it and the request still held
 * in the worker's ledger slot is the case.
 *
 * Contract the caller must keep:
 *   - SIGABRT must not be blocked, ignored or handled on the deadline thread,
 *     or the overrun will not core and the case is lost.
 *   - end() must run on every exit path after a successful begin(), including
 *     error paths; a thread that exits still holding the timer leaves it armed.
 *   - end() is idempotent and safe to call when begin() was never called or
 *     failed.
 *
 * begin(0) is refused with EINVAL. A second begin() while one is armed re-arms
 * the same timer to the new deadline. begin() returns -1 with errno if the
 * timer could not be armed.
 */
int reprieve_deadline_begin(unsigned timeout_ms);
void reprieve_deadline_end(void);

/* Parse one service command-line argument for the two standard per-process
 * options the examples share: "dev=<path>" names the device path the resource
 * manager mounts (returned through *dev_out, unchanged otherwise), and
 * "nodoor" opts the process out of the door (sets *nodoor_out). Returns 1 when
 * the argument was one of these, 0 when the caller should handle it itself.
 * Either out pointer may be NULL. */
int reprieve_parse_arg(const char *arg, const char **dev_out, int *nodoor_out);

/*
 * Rewind (opt-in): the service survives the request that would have killed it.
 *
 * Each received message is a window. Before the handler runs, the library
 * takes a copy of every writable private mapping (data, bss, heap, and the
 * worker stack above the dispatch frame), found by querying its own process
 * with introspection_get_virtual_regions(); the copy is then made read-only
 * and checksummed. A fault on the worker while the window is open restores
 * that copy on an alternate stack, jumps back to the dispatch frame, reports
 * the case to the supervisor (which records it and arms the door before
 * replying) and answers the sender with EBADMSG: same process, every client
 * still connected.
 *
 * The window closes at the first output-capable call (any message send, reply,
 * error, write to a client, event, pulse or signal, any receive, any mapping
 * change), which the library interposes. A fault after that is not rewound:
 * the default action runs and the crash path takes the case, as without rewind.
 * Pulses are never armed. The library's own state, the alternate stack, the
 * snapshot and the worker's ledger slot are kept out of the restore, so the
 * slot still holds the request that faulted.
 *
 * Not restored, and not observed: timers, signal dispositions, abilities,
 * rlimits, scheduling, runmask, sync objects and connections opened inside the
 * window. A rewind restores earlier corruption faithfully, so after any rewind
 * the service should restart cleanly at its next idle point
 * (reprieve_rewind_restart_due()).
 */
#define REPRIEVE_MSG_REWOUND 0x5254    /* service -> reprieved: a fault was rewound */
#define REPRIEVE_MSG_UNREGISTER 0x5255 /* service -> reprieved: clean exit */
#define REPRIEVE_REWIND_UCONTEXT 0x1u  /* leave the handler by rewriting its saved
                                          context instead of siglongjmp */
#define REPRIEVE_RESTART_IDLE 1        /* restart at the next idle point */
#define REPRIEVE_RESTART_NOW 2         /* restart now: the case was not recorded */

typedef struct {
    uint16_t type;       /* REPRIEVE_MSG_REWOUND; the request bytes follow */
    uint16_t io;         /* message type of the request (_IO_WRITE, _IO_DEVCTL, ...) */
    int32_t signo;
    uint32_t len;        /* request bytes that follow */
    int32_t sender_pid;  /* from the service's own receive record */
    uint64_t fault_ip;   /* from the fault's saved context */
    uint64_t fault_addr;
    uint32_t rewinds;    /* by this process, this one included */
    uint32_t budget_left;
} reprieve_rewound_msg_t;

typedef struct {
    uint32_t armed;          /* requests handled inside a window */
    uint32_t unarmed;        /* requests handled without one (snapshot did not fit, region query failed) */
    uint32_t closed;         /* windows closed by an output-capable call */
    uint32_t closed_mapping; /* of those, by a mapping change */
    uint32_t rewound;        /* faults rewound */
    uint32_t budget_left;    /* rewinds this process may still make */
    uint32_t report_failed;  /* rewinds the supervisor did not record */
    uint32_t snapshot_bytes; /* size of the last snapshot */
} reprieve_rewind_stats_t;

/* Turn rewind on for the calling thread, which must be the only thread and own
 * slot (registered, then claimed). budget is the number of faults this process
 * may rewind; when it is spent, faults crash as without rewind. flags is 0 or
 * REPRIEVE_REWIND_UCONTEXT. Returns 0, or -1 with errno: EINVAL (bad slot or
 * budget), ENOTSUP (more than one thread, a writable shared mapping, or a build
 * for an architecture other than x86_64), EBUSY
 * (a fault signal already has a handler), or the errno of a failed set-up call. */
int reprieve_rewind_enable(reprieve_slot_t *slot, unsigned budget, unsigned flags);

/* Use in place of dispatch_handler() (resource managers and message_attach()
 * servers). Without reprieve_rewind_enable() it is dispatch_handler(). After a
 * rewind it returns 0 having replied EBADMSG to the sender. */
int reprieve_rewind_dispatch(dispatch_context_t *ctp);

/* 0, REPRIEVE_RESTART_IDLE once this process has rewound a fault, or
 * REPRIEVE_RESTART_NOW when a rewound fault could not be recorded. */
int reprieve_rewind_restart_due(void);

void reprieve_rewind_stats(reprieve_rewind_stats_t *out);

/* Library-internal, used between reprieve.c and rewind.c, not by services.
 * reprieve_rewind_window_open() is 1 while a rewind window is armed, so the
 * door never asks the supervisor for its table inside one (a message would
 * close the window). reprieve_door_tick() is that ask, rate-bounded, at a point
 * where nothing has left the process. */
int reprieve_rewind_window_open(void);
void reprieve_door_tick(void);

#endif
