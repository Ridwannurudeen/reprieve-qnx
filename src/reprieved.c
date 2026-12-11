/*
 * reprieved - the Reprieve supervisor daemon.
 *
 * Holds the QNX system-dumper slot (8.0.5 Introspection API) and serves
 * REPRIEVE_SUP_NAME, where services register their ledger slots by message (the
 * kernel stamps the sender's pid, so a process can only register its own memory).
 * When a held process faults it:
 *   1. finds the faulting thread and maps its rip to the object and offset;
 *   2. recovers the request in flight:
 *        client: the one REPLY-blocked client's send arguments, read from its
 *                registers and buffers; an _IO_WRITE/_IO_DEVCTL header is stripped;
 *        ledger: the faulting thread's own registered ledger slot;
 *   3. writes the recovered request (case-N.bin) and its case record
 *      (case-N.meta: sender, binary hash, route, bytes, digest, status) to the
 *      spool, fsynced, before letting termination continue
 *      (_PROC_COREDUMP_CONT_TERM);
 *   4. arms the door: appends the request's digest, bound to the digest of the
 *      executable that died - read from that process's own mapped code, never
 *      from a file at a path - to the refusal table services check before
 *      parsing.
 * A service that rewinds a fault in place (reprieve_rewind_enable) reports it by
 * message instead (REPRIEVE_MSG_REWOUND): no dumper event fires for a handled
 * fault, the service is alive, and the case is recorded and armed the same way
 * before the reply lets the service answer its sender.
 * Services subscribe to the refusal table by message (REPRIEVE_MSG_DOOR); the
 * supervisor digests the subscriber's running executable at its first
 * subscription, never during a hold, and keeps that digest for the life of the
 * process. One table entry per service, keyed by pid and the kernel's start
 * time, so a pid handed out again inherits nothing; an entry whose process is
 * gone is freed on the next look-up. Each table and reply carries this
 * supervisor's identity (64 random bits at start), so a subscriber that already
 * holds the current table is answered with one message and no new handle.
 * It also runs reprieve-cases, the /dev/reprieve resource manager, as a separate
 * process: untrusted case files are parsed there, not here, and only that child
 * may hand the supervisor a case to import (REPRIEVE_MSG_IMPORT).
 * The stock /system/bin/dumper holds the slot until it is stopped; registration
 * returns EBUSY until then, and a second registrant is refused.
 *
 * With -A it runs the pre-admission check: a request that reaches a service
 * running an executable with an armed case is first tried on a trial copy (see
 * REPRIEVE_MSG_PRECHECK in reprieve.h).
 *
 * Usage: reprieved [-P] [-A] [-c uid:gid] [spool_dir]   (default /var/reprieve)
 */
#include <dirent.h>
#include <elfdefinitions.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <secpol/secpol.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/introspection.h>
#include <sys/iomsg.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/procmsg.h>
#include <sys/procmgr.h>
#include <sys/stat.h>
#include <sys/states.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include "arch_regs.h"
#include "case_id.h"
#include "reprieve.h"
#include "sha256.h"
#include "svcslot.h"

#define DUMP_PULSE_CODE _PULSE_CODE_MINAVAIL
#define DEATH_PULSE_CODE (_PULSE_CODE_MINAVAIL + 1)
#define HOLD_RETRY_PULSE_CODE (_PULSE_CODE_MINAVAIL + 2)
#define MAX_PARTS 16
#define MAX_KNOWN 64
#define META_MAX 4096

extern char **environ;

/* One request, plus the I/O header the client route reads in front of it: a
 * write() reaches the supervisor's client read as one message, header and
 * payload together, and the payload alone must still fit REPRIEVE_REQUEST_MAX. */
static char req[REPRIEVE_REQUEST_MAX + 64];
static unsigned char minbuf[REPRIEVE_REQUEST_MAX]; /* minimised bytes reported by a re-proof */
static char spool_dir[256];
static int log_fd = -1;
/* While a case is held, a 1 s pulse retries start_repro so a queue held only
 * because the previous engine has not stopped answering introspection yet (or
 * because death events could not be registered) still proceeds. Set up in
 * main once a side-channel coid exists. */
static timer_t hold_timer;
static bool have_hold_timer = false;

static reprieve_door_table_t *door;
static int door_fd = -1;
static uint64_t door_id; /* this supervisor's identity, in the table header and
                            in every reply: a subscriber compares it before it
                            maps anything, so a refresh against this same
                            supervisor costs no handle and no digest */
struct known_exe {
    uint8_t hash[32];
    char path[PATH_MAX]; /* set when we see it run (door subscription); empty after a restart */
};
static struct known_exe known[MAX_KNOWN];
static int nknown;
static char cases_path[PATH_MAX];
static char repro_path[PATH_MAX];
static pid_t cases_pid;
static uint64_t cases_start_time;
static bool cases_credentials;
static uid_t cases_uid;
static gid_t cases_gid;

static reprieve_service_t services[SVC_SLOTS];

/* Imported cases to re-prove. Re-proofs run one at a time: repro[0] is the one
 * in flight (pid set) and the rest wait their turn (pid 0), so no other
 * re-proof's copy is alive during a trial. Each copy gets its own uid from a
 * reserved range (see reprieve_repro.c), cycling within one engine, so it is
 * not fresh across re-proofs: a copy left alive by a dead re-proof or a
 * supervisor restart could still share a uid with the next re-proof's copies.
 * start_repro therefore refuses to spawn while any process runs under a
 * re-proof uid (1017, 1020-1051). That fails closed: reprieved cannot signal,
 * so one stale process halts re-proofs until an operator removes it; imports
 * that arrive while it is held beyond MAX_REPRO are dropped, and a held case
 * is lost when the supervisor restarts (the queue is in memory). */
#define MAX_REPRO 8
#define REPRO_RUNS 3
static struct repro_pending {
    pid_t pid; /* 0 while waiting its turn */
    int case_no;
    uint8_t binary[32];
    long bytes;
    uint8_t request[32];
    bool local;       /* -P: a local case re-proved in place, not an import */
    bool held_logged; /* the hold for this case has been logged */
} repro[MAX_REPRO];
static int nrepro;
static bool repro_local; /* -P: re-prove and re-arm local cases in place */

/* The pre-admission check (-A). A cautious service's door sends a request it
 * does not refuse and waits; its rcvid is held here, never answered until the
 * verdict, so this daemon never blocks on a check. One long-lived trial engine
 * (reprieve-repro -serve, uid 1052, copies 1053-1084) runs one job at a time;
 * up to PRECHECK_MAX more wait in order. The bytes stay in the waiting
 * service's send buffer and are read at hand-off into trial_req, which keeps
 * them for the verdict whatever reuses req meanwhile. Whenever the check cannot
 * run, the request is admitted unchecked and logged. A copy that stops
 * answering is tried once more on a second copy before the request is declined,
 * so one slow start does not refuse a request for good. Declined cases may fill
 * the refusal table only up to PRECHECK_TABLE_ROOM, so room is always left for
 * the cases of live faults. */
#define PRECHECK_MAX 8
#define PRECHECK_TABLE_ROOM (REPRIEVE_DOOR_MAX - 64)
#define TRIAL_PULSE_CODE (_PULSE_CODE_MINAVAIL + 3)
#define TRIAL_BACKSTOP_S 8
#define TRIAL_EARLY_MAX 3
struct precheck_wait {
    rcvid_t rcvid;      /* 0 once the waiting service has gone */
    pid_t pid;
    uint8_t binary[32]; /* the waiting service's own digest, from its entry */
    uint32_t len;
    bool hung_once;     /* a first trial copy stopped answering; this is the second */
};
static bool precheck_on;
static struct precheck_wait precheck_q[PRECHECK_MAX];
static int nprecheck;
static pid_t trial_pid;           /* the trial engine, or 0 */
static rcvid_t trial_rcvid;       /* the engine's ask, held while it waits for a job, or 0 */
static uint32_t trial_job;        /* the job in flight, or 0 */
static uint32_t trial_seq;
static struct precheck_wait trial_cur; /* the request in flight when trial_job != 0 */
static bool trial_stuck;          /* the backstop fired; the engine has not asked since */
static bool trial_retry;          /* trial_cur waits for its second copy */
static bool trial_asked;          /* the running engine has asked for work */
static int trial_early;           /* engines in a row that ended before they asked */
static int64_t trial_deadline;    /* the backstop's expiry, CLOCK_MONOTONIC ns, or 0 */
static unsigned char trial_req[REPRIEVE_REQUEST_MAX];
static timer_t trial_timer;

/* Everything case-N.meta says about one case. */
struct case_record {
    const char *origin;  /* local or import */
    const char *status;
    const char *outcome; /* local: crashed or rewound */
    unsigned rewinds;    /* rewound: by this process so far */
    unsigned budget_left;
    bool armed;
    const char *arming; /* why it is or is not armed */
    const char *verdict; /* import: FATAL ALONE / NOT REPRODUCED / STATE-DEPENDENT / UNPROVEN */
    int crashes;         /* import: fatal runs out of runs */
    int runs;
    int undriven;        /* import: clean starts that could not run */
    long min_bytes;      /* import: minimised request length (armed on it) */
    bool min_hashed;
    uint8_t min_sha[32];
    char service[PATH_MAX];
    pid_t pid;
    int signo;
    char fault_object[PATH_MAX];
    char fault_offset[24];
    const char *route; /* client, ledger or none */
    const char *io;    /* write, devctl, raw or unknown */
    long bytes;
    bool truncated;
    bool sender_known;
    pid_t sender_pid;
    debug_process_t sender;
    bool hashed;
    uint8_t binary[32];
    uint8_t request[32];
};

static int register_dumper_event(int coid) {
    proc_coredump_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.i.type = _PROC_COREDUMP;
    msg.i.subtype = _PROC_COREDUMP_REGISTER_EVENT;
    SIGEV_PULSE_INIT(&msg.i.event, coid, -1, DUMP_PULSE_CODE, 0);
    SIGEV_MAKE_UPDATEABLE(&msg.i.event);
    if (MsgRegisterEvent(&msg.i.event, PROCMGR_COID) == -1) {
        return -1;
    }
    return MsgSend(PROCMGR_COID, &msg, sizeof(msg), NULL, 0);
}

/* The process manager can tell every registrant when a process dies. Ask for
 * that on the channel the dumper event already uses: a service killed by a
 * signal, or one that exits without unregistering, frees its slot then and
 * there; the look-up sweep remains the backstop if the event cannot be
 * registered. */
static int register_death_event(int coid) {
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, -1, DEATH_PULSE_CODE, 0);
    SIGEV_MAKE_UPDATEABLE(&ev);
    if (MsgRegisterEvent(&ev, SYSMGR_COID) == -1) {
        return -1;
    }
    return procmgr_event_notify(PROCMGR_EVENT_PROCESS_DEATH, &ev);
}

static int cont_term(pid64_t pid) {
    proc_coredump_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.i.type = _PROC_COREDUMP;
    msg.i.subtype = _PROC_COREDUMP_CONT_TERM;
    msg.i.pid = pid;
    msg.i.status = true;
    return MsgSend(PROCMGR_COID, &msg, sizeof(msg), NULL, 0);
}

/* A recorded process is the same service only while that pid still belongs to
 * the process that started then: a pid the kernel hands out again is a
 * different process, and inherits neither the ledger nor the executable digest. */
static bool svc_alive(pid_t pid, uint64_t start_time) {
    debug_process_t info;
    if (introspection_get_proc_info((pid64_t)pid, &info) != 0) {
        return false;
    }
    return (uint64_t)info.start_time == start_time;
}

/* The kernel's start time for a live process: the half of the key a message
 * cannot supply. */
static bool proc_identity(pid_t pid, uint64_t *start_time) {
    debug_process_t info;
    if (introspection_get_proc_info((pid64_t)pid, &info) != 0) {
        return false;
    }
    *start_time = (uint64_t)info.start_time;
    return true;
}

/* The live process's own entry, if it has one. */
static reprieve_service_t *service_of(pid_t pid) {
    uint64_t start_time;
    if (!proc_identity(pid, &start_time)) {
        return NULL;
    }
    return svc_find(services, SVC_SLOTS, pid, start_time, svc_alive);
}

/* Free the entry of a process the process manager says has died. The pulse
 * carries the pid, and no new process can be given it before this runs, so a
 * match is the process that died; an entry already free, or already cleared by
 * the crash path, is left alone. */
static void service_died(pid_t pid) {
    for (unsigned i = 0; i < SVC_SLOTS; i++) {
        if (services[i].pid != pid) {
            continue;
        }
        memset(&services[i], 0, sizeof(services[i]));
        dprintf(log_fd, "  service: pid %d died; slot freed; %u of %d slots used\n", pid,
                svc_used(services, SVC_SLOTS, svc_alive), SVC_SLOTS);
        return;
    }
}

/* introspection_read_process_memory can return fewer bytes than asked for on a
 * single call (observed: 4032 of 6036). Loop until the whole span is read or a
 * read fails. Returns the bytes read (want on success), or the first call's
 * negative error code. */
static int read_mem_full(pid64_t pid, uintptr_t addr, void *out, size_t want) {
    size_t total = 0;
    while (total < want) {
        int n = introspection_read_process_memory(pid, addr + total, (char *)out + total, want - total);
        if (n <= 0) {
            return total > 0 ? (int)total : n;
        }
        total += (size_t)n;
    }
    return (int)total;
}

/* Client route: kernel-call args are in rdi, rsi, rdx order: rsi is the send buffer
 * or iov array, rdx is -length for a direct buffer or the number of iov parts. */
static long read_from_client(pid64_t pid, unsigned tid, char *out, size_t outsz) {
    debug_greg_t regs;
    int gr = introspection_get_generalpurpose_regs(pid, tid, &regs);
    if (gr < 0) {
        return -1000 + gr; /* -1000 - errno: registers unreadable */
    }
    long sparts = (long)REG_SEND_PARTS(regs);
    uintptr_t smsg = REG_SEND_MSG(regs);
    if (sparts < 0) {
        size_t len = (size_t)-sparts < outsz ? (size_t)-sparts : outsz;
        int n = read_mem_full(pid, smsg, out, len);
        return n < 0 ? -3 : n;
    }
    if (sparts > MAX_PARTS) {
        return -4;
    }
    iov_t iov[MAX_PARTS];
    size_t want = (size_t)sparts * sizeof(iov_t);
    if (read_mem_full(pid, smsg, iov, want) != (int)want) {
        return -2;
    }
    size_t total = 0;
    for (long i = 0; i < sparts && total < outsz; i++) {
        size_t len = iov[i].iov_len < outsz - total ? iov[i].iov_len : outsz - total;
        int n = read_mem_full(pid, (uintptr_t)iov[i].iov_base, out + total, len);
        if (n < 0) {
            return -3;
        }
        total += (size_t)n;
    }
    return (long)total;
}

/* Strip an I/O message header and keep its payload. Returns the new length;
 * *kind is set to "io_write", "io_devctl" or NULL. */
static long strip_io_header(char *buf, long n, const char **kind) {
    *kind = NULL;
    if (n < 2) {
        return n;
    }
    uint16_t type;
    memcpy(&type, buf, sizeof(type));
    size_t hdr_len;
    long nbytes;
    if ((type == _IO_WRITE || type == _IO_WRITE64) && n >= (long)sizeof(struct _io_write)) {
        struct _io_write h;
        memcpy(&h, buf, sizeof(h));
        hdr_len = sizeof(h);
        nbytes = (long)h.nbytes;
        *kind = "io_write";
    } else if (type == _IO_DEVCTL && n >= (long)sizeof(struct _io_devctl)) {
        struct _io_devctl h;
        memcpy(&h, buf, sizeof(h));
        hdr_len = sizeof(h);
        nbytes = (long)h.nbytes;
        *kind = "io_devctl";
    } else {
        return n;
    }
    long payload = n - (long)hdr_len;
    if (nbytes < payload) {
        payload = nbytes;
    }
    memmove(buf, buf + hdr_len, (size_t)payload);
    return payload;
}

/* Ledger route: the slot owned by the faulting thread. */
static long read_from_ledger(pid64_t dead, unsigned fault_tid, char *out, size_t outsz, int *slot_out) {
    reprieve_service_t *s = service_of((pid_t)(dead & 0xffffffff));
    if (s == NULL) {
        return -1;
    }
    for (unsigned i = 0; i < s->nslots; i++) {
        uint64_t base = s->addr + (uint64_t)i * s->stride;
        uint32_t hdr[3];
        if (read_mem_full(dead, (uintptr_t)base, hdr, sizeof(hdr)) != (int)sizeof(hdr)) {
            return -2;
        }
        if (hdr[0] != REPRIEVE_LEDGER_MAGIC) {
            return -3;
        }
        if (hdr[2] != fault_tid) {
            continue;
        }
        if (hdr[1] > outsz) {
            return -4; /* a length no slot can hold: corrupt, not a request */
        }
        size_t len = hdr[1];
        int n = read_mem_full(dead, (uintptr_t)(base + offsetof(reprieve_slot_t, data)), out, len);
        *slot_out = (int)i;
        return n < 0 ? -4 : n;
    }
    return -5;
}

static bool is_fault_signal(int signo) {
    /* SIGABRT is included so a reprieve_deadline_begin() overrun (which raises
     * SIGABRT) is treated as the fault: its faulting thread is the worker the
     * timer signalled, whose ledger slot then names the request. */
    return signo == SIGSEGV || signo == SIGBUS || signo == SIGILL || signo == SIGFPE || signo == SIGABRT;
}

/* Find the thread that faulted and log every thread of the dead process.
 * Measured: in a held process every thread is STOPPED and carries the signal
 * number, but only the faulting thread has why == _DEBUG_WHY_SIGNALLED; the
 * others have _DEBUG_WHY_REQUESTED. */
static unsigned faulting_thread(pid64_t dead, int fd, int *signo) {
    unsigned tid = 1, fault = 0, current = 0;
    debug_thread_t st;
    *signo = 0;
    while (introspection_get_thread_status(dead, tid, &st) == 0 && (unsigned)st.tid >= tid) {
        dprintf(fd, "  thread %d: state %d why %d flags %#x signo %d\n",
                st.tid, st.state, st.why, st.flags, st.info.si_signo);
        if (fault == 0 && (st.why == _DEBUG_WHY_SIGNALLED || st.why == _DEBUG_WHY_FAULTED) &&
            is_fault_signal(st.info.si_signo)) {
            fault = (unsigned)st.tid;
            *signo = st.info.si_signo;
        }
        if (current == 0 && (st.flags & _DEBUG_FLAG_CURTID)) {
            current = (unsigned)st.tid;
        }
        tid = (unsigned)st.tid + 1;
    }
    return fault ? fault : (current ? current : 1);
}

/* Log the fault site at rip and keep its object (final path component) and
 * load-base-relative offset for the case record. */
static void resolve_fault_site(pid64_t pid, uint64_t rip, int fd, struct case_record *rec) {
    snprintf(rec->fault_object, sizeof(rec->fault_object), "unknown");
    snprintf(rec->fault_offset, sizeof(rec->fault_offset), "unknown");
    union {
        procfs_debuginfo info;
        char raw[sizeof(procfs_debuginfo) + 512];
    } u;
    memset(&u, 0, sizeof(u));
    if (introspection_get_mapped_object_path(pid, (uintptr_t)rip, &u.info, sizeof(u)) < 0) {
        dprintf(fd, "  fault rip %#llx: object unknown\n", (unsigned long long)rip);
        return;
    }
    /* vaddr comes back relative to the object's load base (measured, not documented) */
    dprintf(fd, "  fault rip %#llx = %s +%#llx (load base %#llx)\n", (unsigned long long)rip,
            u.info.path, (unsigned long long)u.info.vaddr, (unsigned long long)(rip - u.info.vaddr));
    const char *base = strrchr(u.info.path, '/');
    snprintf(rec->fault_object, sizeof(rec->fault_object), "%s", base != NULL ? base + 1 : u.info.path);
    snprintf(rec->fault_offset, sizeof(rec->fault_offset), "%#llx", (unsigned long long)u.info.vaddr);
}

/* The fault site of a held process, from its faulting thread's registers. */
static void log_fault_site(pid64_t dead, unsigned ftid, int fd, struct case_record *rec) {
    debug_greg_t regs;
    if (introspection_get_generalpurpose_regs(dead, ftid, &regs) < 0) {
        snprintf(rec->fault_object, sizeof(rec->fault_object), "unknown");
        snprintf(rec->fault_offset, sizeof(rec->fault_offset), "unknown");
        dprintf(fd, "  fault rip: registers unreadable\n");
        return;
    }
    resolve_fault_site(dead, REG_IP(regs), fd, rec);
}

static int save_case(int c, long n) {
    char path[320];
    snprintf(path, sizeof(path), "%s/case-%d.bin", spool_dir, c);
    int cf = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    if (cf == -1) {
        return -1;
    }
    size_t done = 0;
    while (done < (size_t)n) {
        ssize_t wrote = write(cf, req + done, (size_t)n - done);
        if (wrote <= 0) {
            close(cf);
            return -1;
        }
        done += (size_t)wrote;
    }
    if (fsync(cf) == -1) {
        close(cf);
        return -1;
    }
    return close(cf);
}

/* Write a whole spool file under a dot-name, fsync it, then rename it into
 * place, so anyone who sees the final name sees it complete. */
static int write_atomic(const char *name, const char *data, size_t len) {
    char tmp[320], path[320];
    snprintf(tmp, sizeof(tmp), "%s/.%s.tmp", spool_dir, name);
    snprintf(path, sizeof(path), "%s/%s", spool_dir, name);
    int f = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    if (f == -1) {
        return -1;
    }
    bool ok = true;
    size_t done = 0;
    while (ok && done < len) {
        ssize_t wrote = write(f, data + done, len - done);
        if (wrote <= 0) {
            ok = false;
        } else {
            done += (size_t)wrote;
        }
    }
    if (ok && fsync(f) == -1) {
        ok = false;
    }
    int saved = errno;
    if (close(f) == -1 && ok) {
        ok = false;
        saved = errno;
    }
    if (!ok) {
        unlink(tmp);
        errno = saved;
        return -1;
    }
    return rename(tmp, path);
}

static size_t meta_add(char *text, size_t n, const char *fmt, ...) {
    if (n >= META_MAX) {
        return n;
    }
    va_list ap;
    va_start(ap, fmt);
    n += (size_t)vsnprintf(text + n, META_MAX - n, fmt, ap);
    va_end(ap);
    return n;
}

/* case-N.meta: one "key: value" per line, the format tag first. */
static int write_meta(int c, const struct case_record *r) {
    char text[META_MAX];
    size_t n = meta_add(text, 0, "reprieve-meta: 1\ncase: %d\norigin: %s\nstatus: %s\narmed: %s\narming: %s\n",
                        c, r->origin, r->status, r->armed ? "yes" : "no", r->arming);
    if (strcmp(r->origin, "local") == 0) {
        n = meta_add(text, n, "outcome: %s\n", r->outcome);
        if (strcmp(r->outcome, "rewound") == 0) {
            n = meta_add(text, n, "rewinds: %u\nbudget-left: %u\n", r->rewinds, r->budget_left);
        }
        n = meta_add(text, n, "service: %s\npid: %d\nsignal: %d\nfault-object: %s\nfault-offset: %s\nroute: %s\nio: %s\n",
                     r->service, r->pid, r->signo, r->fault_object, r->fault_offset, r->route, r->io);
        if (r->sender_known) {
            n = meta_add(text, n, "sender-pid: %d\nsender-uid: %d\nsender-euid: %d\nsender-type: %u\n", r->sender_pid,
                         (int)r->sender.uid, (int)r->sender.euid, (unsigned)r->sender.type_id);
        } else {
            n = meta_add(text, n, "sender-pid: unknown\nsender-uid: unknown\nsender-euid: unknown\nsender-type: unknown\n");
        }
    }
    if (r->verdict != NULL) {
        n = meta_add(text, n, "verdict: %s\ncrashes: %d/%d\nundriven: %d\n", r->verdict, r->crashes, r->runs, r->undriven);
        if (r->min_hashed) {
            char vhex[65];
            sha256_hex(r->min_sha, vhex);
            n = meta_add(text, n, "minimised-bytes: %ld\nminimised-sha256: %s\n", r->min_bytes, vhex);
        }
    }
    n = meta_add(text, n, "request-bytes: %ld\ntruncated: %s\n", r->bytes, r->truncated ? "yes" : "no");
    char hex[65];
    if (r->hashed) {
        sha256_hex(r->binary, hex);
        n = meta_add(text, n, "binary-sha256: %s\n", hex);
    } else {
        n = meta_add(text, n, "binary-sha256: unknown\n");
    }
    if (r->bytes > 0) {
        sha256_hex(r->request, hex);
        n = meta_add(text, n, "request-sha256: %s\n", hex);
    }
    if (n >= META_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    char name[64];
    snprintf(name, sizeof(name), "case-%d.meta", c);
    return write_atomic(name, text, n);
}

/* Read case-N.meta into text (NUL-terminated); it must carry the format tag. */
static int read_meta(int c, char *text, size_t textsz) {
    char path[320];
    snprintf(path, sizeof(path), "%s/case-%d.meta", spool_dir, c);
    int f = open(path, O_RDONLY);
    if (f == -1) {
        return -1;
    }
    ssize_t n = read(f, text, textsz - 1);
    close(f);
    if (n < 0) {
        return -1;
    }
    text[n] = '\0';
    if (strncmp(text, "reprieve-meta: 1\n", 17) != 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

/* Copy the value of "key: value" out of a record. Returns 0, or -1 if absent. */
static int meta_value(const char *text, const char *key, char *out, size_t outsz) {
    size_t klen = strlen(key);
    const char *line = text;
    while (*line != '\0') {
        const char *eol = strchr(line, '\n');
        size_t len = eol != NULL ? (size_t)(eol - line) : strlen(line);
        if (len > klen + 2 && memcmp(line, key, klen) == 0 && line[klen] == ':' && line[klen + 1] == ' ') {
            size_t vlen = len - klen - 2;
            if (vlen >= outsz) {
                return -1;
            }
            memcpy(out, line + klen + 2, vlen);
            out[vlen] = '\0';
            return 0;
        }
        if (eol == NULL) {
            break;
        }
        line = eol + 1;
    }
    return -1;
}

/* Read a case's request file (suffix ".bin" or ".bin.min") into req. Returns
 * its length, or -1. */
static long read_case_bin(int c, const char *suffix) {
    char path[320];
    snprintf(path, sizeof(path), "%s/case-%d%s", spool_dir, c, suffix);
    int f = open(path, O_RDONLY);
    if (f == -1) {
        return -1;
    }
    long total = 0;
    ssize_t n;
    while (total < (long)sizeof(req) && (n = read(f, req + total, sizeof(req) - (size_t)total)) > 0) {
        total += n;
    }
    close(f);
    return total;
}

/* The spool's case numbers that have a record, via cb(number, arg). */
static void each_meta(void (*cb)(int, void *), void *arg) {
    DIR *d = opendir(spool_dir);
    if (d == NULL) {
        return;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        int num = reprieve_parse_case_filename(e->d_name, ".meta");
        if (num >= 0) {
            cb(num, arg);
        }
    }
    closedir(d);
}

static bool is_known(const uint8_t h[32]) {
    for (int i = 0; i < nknown; i++) {
        if (memcmp(known[i].hash, h, 32) == 0) {
            return true;
        }
    }
    return false;
}

/* The on-disk path of a known executable, so a re-proof can spawn it. Returns
 * 0 and copies the path, or -1 when the hash is unknown or its path was never
 * observed (a restart re-loaded the hash from the spool without a path). */
static int known_path(const uint8_t h[32], char *out, size_t outsz) {
    for (int i = 0; i < nknown; i++) {
        if (memcmp(known[i].hash, h, 32) == 0 && known[i].path[0] != '\0') {
            snprintf(out, outsz, "%s", known[i].path);
            return 0;
        }
    }
    return -1;
}

static void add_known(const uint8_t h[32], const char *path) {
    for (int i = 0; i < nknown; i++) {
        if (memcmp(known[i].hash, h, 32) == 0) {
            if (path != NULL && known[i].path[0] == '\0') {
                snprintf(known[i].path, sizeof(known[i].path), "%s", path);
            }
            return;
        }
    }
    if (nknown == MAX_KNOWN) {
        dprintf(log_fd, "  known-executable list full; a new binary hash is not remembered for imports\n");
        return;
    }
    memcpy(known[nknown].hash, h, 32);
    if (path != NULL) {
        snprintf(known[nknown].path, sizeof(known[nknown].path), "%s", path);
    } else {
        known[nknown].path[0] = '\0';
    }
    nknown++;
}

/* This supervisor's identity: 64 random bits where the guest has them, and the
 * start time and pid otherwise. Two supervisors must never share one: a
 * subscriber that already holds a table is told to keep it, so an identity a
 * previous run could repeat would leave it holding a dead supervisor's table.
 * 0 is never an identity; it is what a subscriber sends with no table. */
static uint64_t new_door_id(void) {
    uint64_t id = 0;
    int f = open("/dev/urandom", O_RDONLY);
    if (f != -1) {
        if (read(f, &id, sizeof(id)) != (ssize_t)sizeof(id)) {
            id = 0;
        }
        close(f);
    }
    if (id == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        id = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^ ((uint64_t)getpid() << 16);
    }
    return id == 0 ? 1 : id;
}

static int door_init(void) {
    door_fd = shm_open(SHM_ANON, O_RDWR | O_CREAT, 0600);
    if (door_fd == -1) {
        return -1;
    }
    /* close-on-exec: reprieve-cases parses untrusted input and must never hold
     * a writable descriptor for the table */
    if (fcntl(door_fd, F_SETFD, FD_CLOEXEC) == -1 || ftruncate(door_fd, sizeof(*door)) == -1) {
        return -1;
    }
    door = mmap(NULL, sizeof(*door), PROT_READ | PROT_WRITE, MAP_SHARED, door_fd, 0);
    if (door == MAP_FAILED) {
        return -1;
    }
    door_id = new_door_id();
    door->magic = REPRIEVE_DOOR_MAGIC;
    door->version = REPRIEVE_DOOR_VERSION;
    door->capacity = REPRIEVE_DOOR_MAX;
    door->id = door_id;
    door->count = 0;
    return 0;
}

/* Publish one refusal for the n request bytes in req. The caller has checked
 * there is room; the entry is complete before count covers it. */
static void door_arm(int c, long n, const uint8_t binary[32], const uint8_t request[32]) {
    reprieve_door_entry_t *e = &door->entry[door->count];
    e->case_no = (uint32_t)c;
    e->len = (uint32_t)n;
    e->fnv = reprieve_fnv64(req, (size_t)n);
    memcpy(e->request_sha256, request, 32);
    memcpy(e->binary_sha256, binary, 32);
    __atomic_store_n(&door->count, door->count + 1, __ATOMIC_RELEASE);
}

/* Retire every refusal bound to case_no from the table: a re-proved local case
 * that did not reproduce is disarmed, so the request it once carried is
 * admitted again. A reader loads each entry's length under __atomic_load_n
 * and skips a zero length, so the aligned release store of 0 to the length
 * field is what retires the entry, whatever other fields still hold; release
 * order also publishes every earlier write to this entry before a reader can
 * observe the zero. The slot itself is not reclaimed: a disarmed entry keeps
 * its place in the table until the table is rebuilt on the next supervisor
 * restart. */
static void door_disarm(int case_no) {
    for (unsigned i = 0; i < door->count; i++) {
        if (door->entry[i].case_no == (uint32_t)case_no) {
            __atomic_store_n(&door->entry[i].len, 0, __ATOMIC_RELEASE);
        }
    }
}

/* Re-arm one spooled case and remember its executable. A record whose .bin no
 * longer matches its digest is not re-armed. A re-proved import arms two
 * entries: the full request and, when present, its minimised form. */
static void load_one(int c, void *arg) {
    int *rearmed = arg;
    char text[META_MAX], v[80];
    uint8_t bin[32], rq[32], got[32];
    if (read_meta(c, text, sizeof(text)) == -1 || meta_value(text, "binary-sha256", v, sizeof(v)) == -1 ||
        sha256_from_hex(v, bin) == -1) {
        return;
    }
    add_known(bin, NULL);
    if (meta_value(text, "armed", v, sizeof(v)) == -1 || strcmp(v, "yes") != 0) {
        return;
    }
    long n = read_case_bin(c, ".bin");
    if (n > 0) {
        sha256(req, (size_t)n, got);
    }
    if (n <= 0 || meta_value(text, "request-sha256", v, sizeof(v)) == -1 || sha256_from_hex(v, rq) == -1 ||
        memcmp(got, rq, 32) != 0) {
        dprintf(log_fd, "  case-%d.bin does not match its record; not re-armed\n", c);
        return;
    }
    if (door->count == REPRIEVE_DOOR_MAX) {
        dprintf(log_fd, "  refusal table full; case-%d not re-armed\n", c);
        return;
    }
    door_arm(c, n, bin, rq);
    (*rearmed)++;
    uint8_t full_rq[32];
    memcpy(full_rq, rq, 32);
    /* A minimised form equal to the request is the entry just armed: no second one. */
    if (meta_value(text, "minimised-sha256", v, sizeof(v)) == 0 && sha256_from_hex(v, rq) == 0 &&
        memcmp(rq, full_rq, 32) != 0) {
        long mn = read_case_bin(c, ".bin.min");
        if (mn > 0) {
            sha256(req, (size_t)mn, got);
        }
        if (mn <= 0 || memcmp(got, rq, 32) != 0) {
            dprintf(log_fd, "  case-%d.bin.min does not match its record; only the full request re-armed\n", c);
        } else if (door->count == REPRIEVE_DOOR_MAX) {
            dprintf(log_fd, "  refusal table full; minimised entry for case-%d not re-armed\n", c);
        } else {
            door_arm(c, mn, bin, rq);
            (*rearmed)++;
        }
    }
}

struct case_key {
    const uint8_t *request;
    const uint8_t *binary;
    bool found;
};

static void match_one(int c, void *arg) {
    struct case_key *k = arg;
    char text[META_MAX], v[80];
    uint8_t h[32];
    if (read_meta(c, text, sizeof(text)) == 0 && meta_value(text, "request-sha256", v, sizeof(v)) == 0 &&
        sha256_from_hex(v, h) == 0 && memcmp(h, k->request, 32) == 0 &&
        meta_value(text, "binary-sha256", v, sizeof(v)) == 0 && sha256_from_hex(v, h) == 0 &&
        memcmp(h, k->binary, 32) == 0) {
        k->found = true;
    }
}

/* The full path of a process's executable, from procfs. */
static int exe_path(pid_t pid, char *out, size_t outsz) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/exefile", pid);
    int f = open(p, O_RDONLY);
    if (f == -1) {
        return -1;
    }
    ssize_t n = read(f, out, outsz - 1);
    int saved = errno;
    close(f);
    if (n <= 0) {
        errno = n == 0 ? ENOENT : saved;
        return -1;
    }
    out[n] = '\0';
    return 0;
}

/* The digest of the executable a process is running: its ELF header and its
 * executable (read-only, code) segments exactly as they are mapped in that
 * process, read with the Introspection API. A file replaced at the same path
 * after the process started changes nothing here, which is what the door binds
 * a refusal to. A writable segment is not part of it: it is relocated state,
 * not the program. */
static int exec_digest(pid_t pid, uint8_t out[32]) {
    debug_process_t info;
    Elf64_Ehdr eh;
    if (introspection_get_proc_info((pid64_t)pid, &info) != 0 ||
        read_mem_full(pid, (uintptr_t)info.base_address, &eh, sizeof(eh)) != (int)sizeof(eh) ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 ||
        eh.e_phnum > 32) {
        errno = ENOEXEC;
        return -1;
    }
    Elf64_Phdr ph[32];
    size_t phlen = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
    if (read_mem_full(pid, (uintptr_t)(info.base_address + eh.e_phoff), ph, phlen) != (int)phlen) {
        errno = ENOEXEC;
        return -1;
    }
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, "REPRIEVE-EXEC 1", 15);
    sha256_update(&ctx, eh.e_ident, EI_NIDENT); /* class, data, version: the ABI it runs */
    static unsigned char chunk[65536];
    unsigned segments = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        const Elf64_Phdr *p = &ph[i];
        if (p->p_type != PT_LOAD || (p->p_flags & PF_X) == 0) {
            continue;
        }
        sha256_update(&ctx, &p->p_vaddr, sizeof(p->p_vaddr));
        sha256_update(&ctx, &p->p_filesz, sizeof(p->p_filesz));
        sha256_update(&ctx, &p->p_memsz, sizeof(p->p_memsz));
        sha256_update(&ctx, &p->p_flags, sizeof(p->p_flags));
        uintptr_t at = (uintptr_t)(info.base_address + p->p_vaddr);
        size_t left = (size_t)p->p_filesz;
        while (left > 0) {
            size_t want = left < sizeof(chunk) ? left : sizeof(chunk);
            int n = read_mem_full(pid, at, chunk, want);
            if (n <= 0) {
                return -1;
            }
            sha256_update(&ctx, chunk, (size_t)n);
            at += (size_t)n;
            left -= (size_t)n;
        }
        segments++;
    }
    if (segments == 0) {
        errno = ENOEXEC;
        return -1;
    }
    sha256_final(&ctx, out);
    return 0;
}

/* A service subscribes to the door: digest the executable it is running (from
 * its own memory, at its first subscription, never during a hold), and reply
 * with a read-only handle to the table that only that pid can open. A
 * subscriber that already holds this supervisor's table (known_id) is answered
 * without minting a handle, re-reading the digest or logging: its table is
 * still this supervisor's, and the next restart changes the id. Returns EOK
 * once replied, or an errno to reply with. */
static int serve_door(rcvid_t rcvid, pid_t pid, uint64_t known_id) {
    uint64_t start_time;
    if (!proc_identity(pid, &start_time)) {
        return ESRCH;
    }
    reprieve_service_t *s = svc_acquire(services, SVC_SLOTS, pid, start_time, true, svc_alive);
    if (s == NULL) {
        return ENOSPC;
    }
    /* the digest of a live process's code never changes: read it once */
    if (!s->hashed) {
        if (exec_digest(pid, s->binary) == -1) {
            return errno;
        }
        s->hashed = true;
        /* record the executable's path alongside the digest, so an imported case
         * can be re-proved against this same binary; a path not yet seen leaves
         * the digest known without a spawn target */
        char exe[PATH_MAX];
        const char *path = exe_path(pid, exe, sizeof(exe)) == 0 ? exe : NULL;
        add_known(s->binary, path);
    }
    reprieve_door_reply_t rep = {.id = door_id};
    memcpy(rep.binary_sha256, s->binary, 32);
    if (known_id == door_id) {
        MsgReply(rcvid, EOK, &rep, sizeof(rep));
        return EOK;
    }
    shm_handle_t h;
    if (shm_create_handle(door_fd, pid, O_RDONLY, &h, 0) == -1) {
        return errno;
    }
    rep.handle = (uint64_t)h;
    char hex[65];
    sha256_hex(s->binary, hex);
    dprintf(log_fd, "  door: pid %d subscribed; executable sha256 %s; %u of %d slots used\n", pid, hex,
            svc_used(services, SVC_SLOTS, svc_alive), SVC_SLOTS);
    MsgReply(rcvid, EOK, &rep, sizeof(rep));
    return EOK;
}

static void queue_repro(int c, const uint8_t bin[32], long bytes, const uint8_t request[32], bool local);

/* Store a case handed over by reprieve-cases, which has already checked the
 * bundle's format, lengths and digest. Re-check length and digest here, then
 * what only the supervisor knows: that the binary hash is an executable seen
 * on this machine, and that the case is new. The case is stored IMPORTED,
 * UNPROVEN and is not armed: arming it needs a re-proof on this machine.
 * Returns EOK, or an errno for the importer. */
static int import_case(rcvid_t rcvid, const struct _msg_info *info, const reprieve_import_msg_t *im, int c) {
    struct case_record rec;
    memset(&rec, 0, sizeof(rec));
    const char *why = NULL;
    int err = EOK;
    if (im->len == 0 || im->len > REPRIEVE_REQUEST_MAX || info->srcmsglen != (long)(sizeof(*im) + im->len)) {
        err = EINVAL;
        why = "bad length";
    } else if (MsgRead(rcvid, req, im->len, sizeof(*im)) != (long)im->len) {
        err = EINVAL;
        why = "request unreadable";
    } else {
        sha256(req, im->len, rec.request);
        if (memcmp(rec.request, im->request_sha256, 32) != 0) {
            err = EBADMSG;
            why = "request digest mismatch";
        } else if (!is_known(im->binary_sha256)) {
            err = ENOENT;
            why = "binary hash not known on this machine";
        } else {
            struct case_key key = {.request = rec.request, .binary = im->binary_sha256};
            each_meta(match_one, &key);
            if (key.found) {
                err = EEXIST;
                why = "a case for this request and binary already exists";
            }
        }
    }
    if (err != EOK) {
        dprintf(log_fd, "  import rejected: %s\n", why);
        return err;
    }
    rec.origin = "import";
    rec.status = "IMPORTED, UNPROVEN";
    rec.arming = "re-proof pending: an imported case arms only after a FATAL ALONE re-proof on this machine";
    rec.bytes = im->len;
    rec.hashed = true;
    memcpy(rec.binary, im->binary_sha256, 32);
    if (save_case(c, im->len) == -1 || write_meta(c, &rec) == -1) {
        err = errno;
        dprintf(log_fd, "  import not stored: %s\n", strerror(err));
        return err;
    }
    dprintf(log_fd, "  import: stored as case-%d, IMPORTED, UNPROVEN, not armed\n", c);
    fsync(log_fd);
    queue_repro(c, im->binary_sha256, im->len, rec.request, false);
    return EOK;
}

/* Is an enforced security policy in effect? On the plain image the answer is
 * no, and re-proof children keep the supervisor's credentials (root, no type)
 * exactly as before; the type/uid transition is enforcing-image only. A policy
 * id that cannot be read counts as a policy in force: fail closed. */
static bool policy_active(void) {
    uint32_t id = 0;
    return secpol_get_policy_id(&id) != 0 || id != SECPOL_POLICY_ID_NO_POLICY;
}

/* The re-proof queue's log subject: an imported case says "import", a -P local
 * re-proof says "local", so the two are told apart in reprieved.log. */
static const char *repro_kind(bool local) {
    return local ? "local" : "import";
}

/* Spawn reprieve-repro to re-prove an imported case against clean starts of
 * the executable said to have died. The verdict comes back by message
 * (REPRIEVE_MSG_REPROVED). On an enforcing image the re-proof runs in its own
 * least-privilege type (reprieve_repro_t) and uid, set explicitly at spawn; if
 * either cannot be set it is not started. Returns the pid, or -1. */
static pid_t spawn_repro(int c, const uint8_t bin[32], bool local) {
    const char *kind = repro_kind(local);
    char exe[PATH_MAX];
    if (known_path(bin, exe, sizeof(exe)) == -1) {
        dprintf(log_fd, "  %s case-%d: no known executable path to re-prove; left unproven\n", kind, c);
        return -1;
    }
    char reqpath[320], casearg[32], runsarg[32];
    snprintf(reqpath, sizeof(reqpath), "%s/case-%d.bin", spool_dir, c);
    snprintf(casearg, sizeof(casearg), "-report=%d", c);
    snprintf(runsarg, sizeof(runsarg), "-runs=%d", REPRO_RUNS);
    char *argv[] = {repro_path, exe, reqpath, runsarg, "-min", casearg, NULL};
    /* The re-proof's own output goes to a spool file, not reprieved's stdout.
     * It is opened here, by the spool owner, and handed down, so the re-proof's
     * own uid needs no write access to the spool. */
    char logpath[320];
    snprintf(logpath, sizeof(logpath), "%s/repro.log", spool_dir);
    int repro_log = open(logpath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (repro_log == -1) {
        dprintf(log_fd, "  %s case-%d: re-proof not started: %s: %s; left unproven\n", kind, c, logpath,
                strerror(errno));
        return -1;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, repro_log, 1);
    posix_spawn_file_actions_adddup2(&fa, repro_log, 2);
    posix_spawnattr_t attr;
    int err = posix_spawnattr_init(&attr);
    bool have_attr = err == 0;
    if (err == 0 && policy_active()) {
        err = posix_spawnattr_setcred(&attr, REPRIEVE_REPRO_UID, REPRIEVE_REPRO_GID);
        if (err == 0 && secpol_posix_spawnattr_settypeid(NULL, &attr, "reprieve_repro_t", SECPOL_TYPE_NAME) == -1) {
            err = errno != 0 ? errno : EINVAL;
        }
        uint32_t xf = 0;
        if (err == 0) {
            err = posix_spawnattr_getxflags(&attr, &xf);
        }
        if (err == 0) {
            err = posix_spawnattr_setxflags(&attr, xf | POSIX_SPAWN_SETCRED);
        }
        if (err != 0) {
            dprintf(log_fd, "  %s case-%d: re-proof not started: type/uid not set: %s; left unproven\n", kind, c,
                    strerror(err));
        }
    }
    pid_t pid = -1;
    if (err == 0) {
        err = posix_spawn(&pid, repro_path, &fa, &attr, argv, environ);
        if (err != 0) {
            pid = -1;
            dprintf(log_fd, "  %s case-%d: reprieve-repro not started: %s; left unproven\n", kind, c, strerror(err));
        }
    }
    if (have_attr) {
        posix_spawnattr_destroy(&attr);
    }
    posix_spawn_file_actions_destroy(&fa);
    close(repro_log);
    return pid;
}

static void remove_repro(int i) {
    memmove(&repro[i], &repro[i + 1], (size_t)(nrepro - i - 1) * sizeof(repro[0]));
    nrepro--;
}

/* A uid in the reserved re-proof range: the engine (1017) or a copy
 * (1020-1051). */
static bool uid_in_reserved_range(uid_t u) {
    return u == REPRIEVE_REPRO_UID ||
           (u >= REPRIEVE_REPRO_COPY_UID_BASE &&
            u < REPRIEVE_REPRO_COPY_UID_BASE + REPRIEVE_REPRO_COPY_UID_COUNT);
}

/* A uid of the pre-admission check: its engine (1052) or a trial copy
 * (1053-1084). */
static bool uid_in_trial_range(uid_t u) {
    return u == REPRIEVE_TRIAL_UID ||
           (u >= REPRIEVE_TRIAL_COPY_UID_BASE && u < REPRIEVE_TRIAL_COPY_UID_BASE + REPRIEVE_TRIAL_COPY_UID_COUNT);
}

/* Is any process running under a uid in_range accepts (the re-proof's or the
 * trial engine's)? skip_pid, the 32-bit pid of a
 * process the caller has just seen die, is matched against the low 32 bits of
 * each 64-bit pid and ignored: procnto may still answer its introspection
 * query while it is terminating. A process whose flags say it is terminating
 * or a zombie cannot signal, so it is ignored too. A per-pid read that fails
 * with EPERM/EACCES (outside the xprocess_query uid subrange, which gates on
 * the effective uid) or ESRCH (already gone) is not a re-proof process; any
 * other error fails closed. Enumeration failure also fails closed. */
static bool repro_uid_live(pid_t skip_pid, bool (*in_range)(uid_t)) {
    pid64_t *pids = NULL;
    size_t npids = 0;
    if (introspection_allocate_and_get_all_pids(&pids, &npids) != 0) {
        return true;
    }
    bool live = false;
    for (size_t i = 0; i < npids && !live; i++) {
        if (skip_pid > 0 && (pid_t)(pids[i] & 0xffffffff) == skip_pid) {
            continue;
        }
        debug_process_t info;
        int err = introspection_get_proc_info(pids[i], &info);
        if (err != 0) {
            if (err != EPERM && err != EACCES && err != ESRCH) {
                live = true;
            }
            continue;
        }
        if (info.flags & (_NTO_PF_TERMING | _NTO_PF_ZOMBIE)) {
            continue;
        }
        if (in_range(info.uid) || in_range(info.euid)) {
            live = true;
        }
    }
    free(pids);
    return live;
}

/* Arm the hold-retry timer: while a case is held, a 1 s pulse retries
 * start_repro on the supervisor's own channel. */
static void hold_retry_start(void) {
    if (!have_hold_timer) {
        return;
    }
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_sec = 1;
    its.it_interval.tv_sec = 1;
    if (timer_settime(hold_timer, 0, &its, NULL) == -1) {
        dprintf(log_fd, "  hold-retry timer not armed: %s; a death pulse is the only retry\n", strerror(errno));
    }
}

static void hold_retry_stop(void) {
    if (!have_hold_timer) {
        return;
    }
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    if (timer_settime(hold_timer, 0, &its, NULL) == -1) {
        dprintf(log_fd, "  hold-retry timer not stopped: %s\n", strerror(errno));
    }
}

/* Start the next waiting re-proof unless one is already in flight. On an
 * enforcing image a re-proof is refused while any process still runs under a
 * re-proof uid (a stale copy, or an orphaned engine, must not collide with this
 * engine's copies); the case stays queued and UNPROVEN, the hold is logged once
 * per case, and the death pulse plus the hold-retry timer retry. A case whose
 * re-proof cannot start is left unproven and the next one is tried. */
static void start_repro(pid_t skip_pid) {
    while (nrepro > 0 && repro[0].pid == 0) {
        if (policy_active() && repro_uid_live(skip_pid, uid_in_reserved_range)) {
            if (!repro[0].held_logged) {
                dprintf(log_fd, "  %s case-%d: re-proof held: a re-proof uid (1017, 1020-1051) is still alive; waiting for it to exit\n",
                        repro_kind(repro[0].local), repro[0].case_no);
                repro[0].held_logged = true;
                fsync(log_fd);
            }
            hold_retry_start();
            return;
        }
        hold_retry_stop();
        pid_t pid = spawn_repro(repro[0].case_no, repro[0].binary, repro[0].local);
        if (pid > 0) {
            repro[0].pid = pid;
            dprintf(log_fd, "  %s case-%d: re-proof in flight (pid %d)\n", repro_kind(repro[0].local),
                    repro[0].case_no, pid);
            break;
        }
        remove_repro(0);
    }
    hold_retry_stop();
    fsync(log_fd);
}

/* Queue an imported case for its re-proof and start it if none is running.
 * local: a -P local case re-proved in place (same queue, told apart in the
 * log and in the verdict). */
static void queue_repro(int c, const uint8_t bin[32], long bytes, const uint8_t request[32], bool local) {
    if (nrepro == MAX_REPRO) {
        dprintf(log_fd, "  %s case-%d: re-proof table full; left unproven\n", repro_kind(local), c);
        return;
    }
    repro[nrepro].pid = 0;
    repro[nrepro].held_logged = false;
    repro[nrepro].case_no = c;
    repro[nrepro].local = local;
    memcpy(repro[nrepro].binary, bin, 32);
    repro[nrepro].bytes = bytes;
    memcpy(repro[nrepro].request, request, 32);
    nrepro++;
    if (nrepro > 1) {
        dprintf(log_fd, "  %s case-%d: re-proof queued behind case-%d\n", repro_kind(local), c, repro[0].case_no);
    }
    start_repro(0);
}

static int is_repro_pid(pid_t pid) {
    return pid > 0 && nrepro > 0 && repro[0].pid == pid;
}

/* The re-proof process itself faulted: release it and clear its slot; the case
 * stays unproven (no verdict was reported). The next re-proof starts. */
static void release_repro(pid64_t dead) {
    pid_t pid = (pid_t)(dead & 0xffffffff);
    if (is_repro_pid(pid)) {
        dprintf(log_fd, "  re-proof pid %d faulted; case-%d left unproven\n", pid, repro[0].case_no);
        remove_repro(0);
    }
    if (cont_term(dead) == -1) {
        dprintf(log_fd, "  cont_term failed: %s\n", strerror(errno));
    }
    fsync(log_fd);
    start_repro(0);
}

/* The re-proof in flight died without reporting a verdict (it exited or was
 * killed): its case stays unproven and the next re-proof starts. A re-proof
 * that reported, or faulted, has already left the table. */
static void repro_died(pid_t pid) {
    if (is_repro_pid(pid)) {
        dprintf(log_fd, "  re-proof pid %d ended with no verdict; case-%d left unproven\n", pid, repro[0].case_no);
        remove_repro(0);
    }
    /* Retry on every death pulse, not only the in-flight engine's, and skip the
     * process that just died: it can still answer an introspection query while
     * terminating, so it must not re-hold the queue. An engine that reported
     * its verdict is still alive (uid 1017) when the first post-report attempt
     * ran; its death — or the death of a stale copy it left — is what frees the
     * uids the next engine needs. */
    start_repro(pid);
}

/* Append one formatted piece to a bounded buffer. Returns the new length, or
 * cap when the piece does not fit (and stays at cap), so a caller checks the
 * length once at the end and never writes past the buffer. */
static size_t out_add(char *out, size_t cap, size_t o, const char *fmt, ...) {
    if (o >= cap) {
        return cap;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(out + o, cap - o, fmt, ap);
    va_end(ap);
    if (r < 0 || (size_t)r >= cap - o) {
        return cap;
    }
    return o + (size_t)r;
}

/* Rewrite case-N.meta for a -P local re-proof verdict: the fault site, route
 * and sender lines are preserved, the status/armed/arming lines are replaced,
 * and the verdict (with the minimised bytes on FATAL ALONE) is inserted ahead
 * of the request-bytes line, matching an imported record's layout. A record
 * that lacks any of those four lines, or that does not fit, is not rewritten
 * (EINVAL / EOVERFLOW). */
static int local_verdict_meta(int c, const char *status, bool armed, const char *arming, const char *verdict,
                              int crashes, int runs, int undriven, bool has_min, long min_bytes,
                              const uint8_t min_sha[32]) {
    char text[META_MAX];
    if (read_meta(c, text, sizeof(text)) == -1) {
        return -1;
    }
    char out[META_MAX + 640];
    const size_t cap = sizeof(out);
    size_t o = 0;
    char hex[65];
    if (has_min) {
        sha256_hex(min_sha, hex);
    }
    bool saw_status = false, saw_armed = false, saw_arming = false, saw_request = false;
    const char *p = text;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol != NULL ? (size_t)(eol - p) : strlen(p);
        if (strncmp(p, "status: ", 8) == 0) {
            o = out_add(out, cap, o, "status: %s\n", status);
            saw_status = true;
        } else if (strncmp(p, "armed: ", 7) == 0) {
            o = out_add(out, cap, o, "armed: %s\n", armed ? "yes" : "no");
            saw_armed = true;
        } else if (strncmp(p, "arming: ", 8) == 0) {
            o = out_add(out, cap, o, "arming: %s\n", arming);
            saw_arming = true;
        } else if (strncmp(p, "request-bytes: ", 15) == 0) {
            o = out_add(out, cap, o, "verdict: %s\ncrashes: %d/%d\nundriven: %d\n", verdict, crashes, runs, undriven);
            if (has_min) {
                o = out_add(out, cap, o, "minimised-bytes: %ld\nminimised-sha256: %s\n", min_bytes, hex);
            }
            o = out_add(out, cap, o, "%.*s\n", (int)len, p);
            saw_request = true;
        } else {
            o = out_add(out, cap, o, "%.*s\n", (int)len, p);
        }
        if (eol == NULL) {
            break;
        }
        p = eol + 1;
    }
    if (o >= META_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    if (!saw_status || !saw_armed || !saw_arming || !saw_request) {
        errno = EINVAL;
        return -1;
    }
    char name[64];
    snprintf(name, sizeof(name), "case-%d.meta", c);
    return write_atomic(name, out, o);
}

/* A -P local case reached its re-proof verdict. FATAL ALONE writes the
 * minimised bytes and arms them (the full request was armed at capture), and
 * records LOCAL, PROVEN. NOT REPRODUCED disarms the case and records LOCAL,
 * NOT REPRODUCED. STATE-DEPENDENT and UNDRIVEN keep the capture armed, honest
 * about why. Returns EOK, or an errno. */
static int reproved_local_case(rcvid_t rcvid, const struct _msg_info *info, const reprieve_reproved_msg_t *m,
                               const struct repro_pending *rp, int verdict) {
    if (verdict == REPRIEVE_VERDICT_FATAL_ALONE) {
        if (m->len == 0 || m->len > sizeof(minbuf) || info->srcmsglen != (long)(sizeof(*m) + m->len)) {
            dprintf(log_fd, "  local case-%d: FATAL ALONE with no valid minimised bytes; stays LOCAL, UNPROVEN\n",
                    m->case_no);
            return EINVAL;
        }
        if (MsgRead(rcvid, minbuf, m->len, sizeof(*m)) != (long)m->len) {
            return EINVAL;
        }
        char name[64];
        snprintf(name, sizeof(name), "case-%d.bin.min", m->case_no);
        if (write_atomic(name, (const char *)minbuf, (size_t)m->len) == -1) {
            int werr = errno;
            dprintf(log_fd, "  local case-%d: minimised bytes not written: %s; not armed on them\n", m->case_no,
                    strerror(werr));
            return werr;
        }
        uint8_t min_sha[32];
        sha256(minbuf, (size_t)m->len, min_sha);
        /* Decide before writing the record or publishing an entry. These bytes
         * are already refused when an active entry owned by this same case
         * matches them, which is the full request when minimisation kept it
         * whole. An entry owned by another case does not count: that case can
         * still be disarmed by its own re-proof. */
        bool already_refused = false;
        uint64_t fnv = reprieve_fnv64(minbuf, (size_t)m->len);
        for (unsigned i = 0; i < door->count; i++) {
            const reprieve_door_entry_t *e = &door->entry[i];
            if (e->case_no == (uint32_t)m->case_no && e->len == m->len && e->fnv == fnv &&
                memcmp(e->binary_sha256, rp->binary, 32) == 0 && memcmp(e->request_sha256, min_sha, 32) == 0) {
                already_refused = true;
                break;
            }
        }
        bool arm_min = !already_refused && door->count < REPRIEVE_DOOR_MAX;
        if (local_verdict_meta(m->case_no, "LOCAL, PROVEN", true,
                               arm_min
                                   ? "re-proved FATAL ALONE on this machine; the door refuses the request and its minimised form"
                               : already_refused
                                   ? "re-proved FATAL ALONE on this machine; the door refuses the request; its minimised form is already refused by an existing entry"
                                   : "re-proved FATAL ALONE on this machine; the door refuses the request, but the refusal table is full, so its minimised form is not armed",
                               "FATAL ALONE", m->crashes, m->runs, m->undriven, true, (long)m->len, min_sha) == -1) {
            int werr = errno;
            dprintf(log_fd, "  local case-%d: record not written: %s; not armed on the minimised form\n", m->case_no,
                    strerror(werr));
            return werr;
        }
        if (arm_min) {
            memcpy(req, minbuf, (size_t)m->len);
            door_arm(m->case_no, (long)m->len, rp->binary, min_sha);
            dprintf(log_fd, "  local case-%d: FATAL ALONE %d/%d; LOCAL, PROVEN; armed\n", m->case_no, m->crashes, m->runs);
        } else if (already_refused) {
            dprintf(log_fd, "  local case-%d: FATAL ALONE %d/%d; LOCAL, PROVEN; minimised form already refused by an existing entry\n",
                    m->case_no, m->crashes, m->runs);
        } else {
            dprintf(log_fd, "  local case-%d: FATAL ALONE %d/%d; LOCAL, PROVEN; minimised form not armed (table full)\n",
                    m->case_no, m->crashes, m->runs);
        }
    } else if (verdict == REPRIEVE_VERDICT_NOT_REPRODUCED) {
        /* The record is written first and the case disarmed only after it
         * lands: a failed write leaves the live table armed (fail closed)
         * rather than admitting a request whose record still says armed. */
        if (local_verdict_meta(m->case_no, "LOCAL, NOT REPRODUCED", false,
                               "the re-proof did not reproduce the crash on this machine; disarmed",
                               "NOT REPRODUCED", m->crashes, m->runs, m->undriven, false, 0, NULL) == -1) {
            int werr = errno;
            dprintf(log_fd, "  local case-%d: record not written: %s; still armed\n", m->case_no, strerror(werr));
            return werr;
        }
        door_disarm(m->case_no);
        dprintf(log_fd, "  local case-%d: NOT REPRODUCED %d/%d; disarmed\n", m->case_no, m->crashes, m->runs);
    } else if (verdict == REPRIEVE_VERDICT_STATE_DEPENDENT) {
        if (local_verdict_meta(m->case_no, "LOCAL, STATE-DEPENDENT", true,
                               "the re-proof crashed some clean starts, not all; stays armed on this machine's capture",
                               "STATE-DEPENDENT", m->crashes, m->runs, m->undriven, false, 0, NULL) == -1) {
            int werr = errno;
            dprintf(log_fd, "  local case-%d: record not written: %s\n", m->case_no, strerror(werr));
            return werr;
        }
        dprintf(log_fd, "  local case-%d: STATE-DEPENDENT %d/%d; stays armed\n", m->case_no, m->crashes, m->runs);
    } else {
        if (local_verdict_meta(m->case_no, "LOCAL, UNPROVEN", true,
                               "the re-proof could not run here; the capture stays armed", "UNPROVEN", m->crashes,
                               m->runs, m->undriven, false, 0, NULL) == -1) {
            int werr = errno;
            dprintf(log_fd, "  local case-%d: record not written: %s\n", m->case_no, strerror(werr));
            return werr;
        }
        dprintf(log_fd, "  local case-%d: UNPROVEN; the re-proof could not run here; stays armed\n", m->case_no);
    }
    fsync(log_fd);
    return EOK;
}

/* A re-proof copy is asked about: is it running the executable the case in
 * flight is bound to? Only the re-proof in flight may ask. The digest is of the
 * copy's own mapped code, so a file replaced on disk after the supervisor learnt
 * its path cannot pass for the binary the case names. */
static int copy_matches_binary(const struct _msg_info *info, const reprieve_copy_msg_t *m) {
    /* The trial engine asks about the copy of the request in flight, which is
     * bound to the waiting service's own digest. */
    if (trial_pid > 0 && info->pid == trial_pid) {
        if (trial_job == 0 || m->pid <= 0) {
            return EPERM;
        }
        uint8_t td[32];
        if (exec_digest(m->pid, td) == -1) {
            return errno != 0 ? errno : ENOEXEC;
        }
        return memcmp(td, trial_cur.binary, 32) == 0 ? EOK : EACCES;
    }
    if (!is_repro_pid(info->pid) || m->pid <= 0) {
        return EPERM;
    }
    uint8_t d[32];
    if (exec_digest(m->pid, d) == -1) {
        return errno != 0 ? errno : ENOEXEC;
    }
    return memcmp(d, repro[0].binary, 32) == 0 ? EOK : EACCES;
}
/* A re-proof finished and reported its verdict. FATAL ALONE arms the door on
 * the full request and on the minimised bytes; any other verdict leaves the
 * import unarmed, with the verdict recorded. A -P local case is re-proved in
 * place instead: it stays armed on the exact capture until the verdict, which
 * upgrades the record (LOCAL, PROVEN + minimised bytes on FATAL ALONE) or
 * disarms it (LOCAL, NOT REPRODUCED). Returns EOK, or an errno. */
static int reproved_case(rcvid_t rcvid, const struct _msg_info *info, const reprieve_reproved_msg_t *m) {
    if (!is_repro_pid(info->pid) || repro[0].case_no != m->case_no) {
        return EPERM; /* not the re-proof this daemon has in flight */
    }
    struct repro_pending rp = repro[0];
    remove_repro(0);

    /* Decide the verdict again from the counts, against the runs this daemon
     * asked for, and accept the reported code only when the two agree: FATAL
     * ALONE needs every clean start crashed and none undriven. Anything else is
     * UNPROVEN. */
    int verdict = REPRIEVE_VERDICT_UNDRIVEN;
    if (m->runs == REPRO_RUNS && m->undriven == 0 && m->crashes >= 0 && m->crashes <= m->runs) {
        verdict = m->crashes == m->runs ? REPRIEVE_VERDICT_FATAL_ALONE
                  : m->crashes == 0     ? REPRIEVE_VERDICT_NOT_REPRODUCED
                                        : REPRIEVE_VERDICT_STATE_DEPENDENT;
    }
    if (verdict != m->verdict) {
        if (m->verdict != REPRIEVE_VERDICT_UNDRIVEN) {
            dprintf(log_fd, "  re-proof case-%d: reported verdict %d disagrees with crashes %d/%d, undriven %d\n",
                    m->case_no, m->verdict, m->crashes, m->runs, m->undriven);
        }
        verdict = REPRIEVE_VERDICT_UNDRIVEN;
    }

    if (rp.local) {
        return reproved_local_case(rcvid, info, m, &rp, verdict);
    }

    struct case_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.origin = "import";
    rec.bytes = rp.bytes;
    rec.hashed = true;
    memcpy(rec.binary, rp.binary, 32);
    memcpy(rec.request, rp.request, 32);
    rec.verdict = verdict == REPRIEVE_VERDICT_FATAL_ALONE       ? "FATAL ALONE"
                  : verdict == REPRIEVE_VERDICT_STATE_DEPENDENT ? "STATE-DEPENDENT"
                  : verdict == REPRIEVE_VERDICT_NOT_REPRODUCED  ? "NOT REPRODUCED"
                                                                : "UNPROVEN";
    rec.crashes = m->crashes;
    rec.runs = m->runs;
    rec.undriven = m->undriven;

    if (verdict != REPRIEVE_VERDICT_FATAL_ALONE) {
        rec.armed = false;
        /* Fail closed: an UNDRIVEN, unknown or inconsistent verdict is an
         * honest UNPROVEN with the reason stated, never a NOT REPRODUCED. */
        if (verdict == REPRIEVE_VERDICT_STATE_DEPENDENT) {
            rec.status = "IMPORTED, STATE-DEPENDENT";
            rec.arming = "the re-proof crashed some clean starts, not all; not armed on this alone";
        } else if (verdict == REPRIEVE_VERDICT_NOT_REPRODUCED) {
            rec.status = "IMPORTED, NOT REPRODUCED";
            rec.arming = "the re-proof did not reproduce the crash on this machine; not armed";
        } else {
            rec.status = "IMPORTED, UNPROVEN";
            rec.arming = "the re-proof could not run here";
        }
        if (write_meta(m->case_no, &rec) == -1) {
            dprintf(log_fd, "  re-proof case-%d: record not written: %s\n", m->case_no, strerror(errno));
        } else if (verdict == REPRIEVE_VERDICT_UNDRIVEN) {
            dprintf(log_fd, "  re-proof case-%d: UNPROVEN; the re-proof could not run here; left unproven\n", m->case_no);
        } else {
            dprintf(log_fd, "  re-proof case-%d: %s %d/%d; not armed\n", m->case_no, rec.verdict, m->crashes, m->runs);
        }
        fsync(log_fd);
        return EOK;
    }

    /* FATAL ALONE: the minimised bytes follow the header. */
    if (m->len == 0 || m->len > sizeof(minbuf) || info->srcmsglen != (long)(sizeof(*m) + m->len)) {
        dprintf(log_fd, "  re-proof case-%d: FATAL ALONE with no valid minimised bytes; left unproven\n", m->case_no);
        return EINVAL;
    }
    if (MsgRead(rcvid, minbuf, m->len, sizeof(*m)) != (long)m->len) {
        return EINVAL;
    }
    char name[64];
    snprintf(name, sizeof(name), "case-%d.bin.min", m->case_no);
    if (write_atomic(name, (const char *)minbuf, (size_t)m->len) == -1) {
        int werr = errno;
        dprintf(log_fd, "  re-proof case-%d: minimised bytes not written: %s; not armed\n", m->case_no, strerror(werr));
        return werr;
    }
    sha256(minbuf, (size_t)m->len, rec.min_sha);
    rec.min_hashed = true;
    rec.min_bytes = (long)m->len;
    /* The record says armed only when the door has room to arm it: with a full
     * refusal table nothing is armed, and the record must not claim it. */
    bool room = door->count < REPRIEVE_DOOR_MAX;
    rec.armed = room;
    rec.status = "IMPORTED, PROVEN";
    rec.arming = room ? "re-proved FATAL ALONE on this machine; the door refuses the request and its minimised form"
                      : "re-proved FATAL ALONE on this machine; not armed: the refusal table is full";
    if (write_meta(m->case_no, &rec) == -1) {
        int werr = errno;
        dprintf(log_fd, "  re-proof case-%d: record not written: %s; not armed\n", m->case_no, strerror(werr));
        return werr;
    }
    if (!room) {
        dprintf(log_fd, "  re-proof case-%d: %s %d/%d; not armed: the refusal table is full\n", m->case_no, rec.verdict,
                m->crashes, m->runs);
        fsync(log_fd);
        return EOK;
    }
    /* Arm the full request (the bytes the peer proved), then the minimised
     * bytes (the smaller still-crashing form the re-proof found). */
    bool full_armed = false;
    if (door->count < REPRIEVE_DOOR_MAX) {
        long full = read_case_bin(m->case_no, ".bin");
        uint8_t fullsha[32];
        if (full > 0) {
            sha256(req, (size_t)full, fullsha);
        }
        if (full <= 0 || memcmp(fullsha, rp.request, 32) != 0) {
            dprintf(log_fd, "  re-proof case-%d: full request unreadable; armed on the minimised form only\n", m->case_no);
        } else {
            door_arm(m->case_no, full, rp.binary, rp.request);
            full_armed = true;
        }
    }
    if (full_armed && memcmp(rec.min_sha, rp.request, 32) == 0) {
        /* minimisation kept the whole request: its entry is already armed */
    } else if (door->count < REPRIEVE_DOOR_MAX) {
        memcpy(req, minbuf, (size_t)m->len);
        door_arm(m->case_no, (long)m->len, rp.binary, rec.min_sha);
    } else {
        dprintf(log_fd, "  refusal table full; minimised entry for case-%d not armed\n", m->case_no);
    }
    dprintf(log_fd, "  re-proof case-%d: %s %d/%d; armed\n", m->case_no, rec.verdict, m->crashes, m->runs);
    fsync(log_fd);
    return EOK;
}

static void spawn_cases(void) {
    char *argv[] = {cases_path, spool_dir, NULL};
    posix_spawnattr_t attr;
    int err = posix_spawnattr_init(&attr);
    if (err == 0) {
        if (cases_credentials) {
            err = posix_spawnattr_setcred(&attr, cases_uid, cases_gid);
            if (err == 0) {
                err = posix_spawnattr_setxflags(&attr, POSIX_SPAWN_SETCRED);
            }
        }
        if (err == 0) {
            err = posix_spawn(&cases_pid, cases_path, NULL, &attr, argv, environ);
        }
        posix_spawnattr_destroy(&attr);
    }
    if (err != 0) {
        cases_pid = 0;
        dprintf(log_fd, "  reprieve-cases not started: %s\n", strerror(err));
    } else if (!proc_identity(cases_pid, &cases_start_time)) {
        /* already gone, or unreadable: no identity to check imports against */
        dprintf(log_fd, "  reprieve-cases pid %d has no readable start time; imports stay unavailable\n", cases_pid);
        cases_pid = 0;
    }
}

/* reprieve-cases is this daemon's own child and parses untrusted input. If it
 * faults, release it at once and start a fresh one: no case number, no record,
 * nothing recovered from whoever was writing to it. */
static void release_cases(pid64_t dead) {
    dprintf(log_fd, "  reprieve-cases pid %d faulted; released without a case and restarted\n", cases_pid);
    if (cont_term(dead) == -1) {
        dprintf(log_fd, "  cont_term failed: %s\n", strerror(errno));
    }
    fsync(log_fd);
    spawn_cases();
}

/* Save the request recovered by route (n bytes in req; route NULL when none
 * was), decide whether the case arms the door, write the case record and arm
 * it. Shared by the crash path and the rewind path; the caller has filled in
 * everything about the process and the fault. */
static void record_case(int c, struct case_record *rec, const char *route, long n, int fd) {
    rec->route = route != NULL ? route : "none";
    reprieve_service_t *s = service_of(rec->pid);
    if (s != NULL && s->hashed) {
        rec->hashed = true;
        memcpy(rec->binary, s->binary, 32);
    }
    bool saved = false;
    if (route != NULL) {
        rec->bytes = n;
        sha256(req, (size_t)n, rec->request);
        if (save_case(c, n) == -1) {
            dprintf(fd, "  case persistence failed: %s\n", strerror(errno));
        } else {
            saved = true;
            dprintf(fd, "  RECOVERED via %s: %ld bytes -> %s/case-%d.bin\n", route, n, spool_dir, c);
        }
    } else {
        rec->truncated = false;
        dprintf(fd, "  LOST: request not recovered\n");
    }

    /* Arm on what this machine saw: the exact bytes, bound to the hash of the
     * executable that faulted. Nothing here re-proves the case. */
    if (route == NULL) {
        rec->arming = "the request was not recovered";
    } else if (!saved) {
        rec->arming = "the request could not be written to the spool";
    } else if (rec->truncated) {
        rec->arming = "the request was longer than the buffer it was read into and may be cut short";
    } else if (!rec->hashed) {
        rec->arming = "the executable's hash is unknown: it never subscribed to the door";
    } else if (door->count == REPRIEVE_DOOR_MAX) {
        rec->arming = "the refusal table is full";
    } else {
        rec->armed = true;
        rec->arming = strcmp(rec->outcome, "rewound") == 0
                          ? "this machine saw this exact request fault this executable, rewound in place; "
                            "not re-proved"
                      : strcmp(rec->outcome, "declined") != 0
                          ? "this machine saw this exact request kill this executable; not re-proved"
                      : rec->signo != 0
                          ? "a trial copy of this executable faulted on this exact request before the live "
                            "service parsed it; not re-proved"
                          : "a trial copy of this executable stopped answering this exact request before the "
                            "live service parsed it; not re-proved";
    }
    if (write_meta(c, rec) == -1) {
        dprintf(fd, "  case record not written: %s; not armed\n", strerror(errno));
    } else {
        if (rec->armed) {
            door_arm(c, n, rec->binary, rec->request);
            /* -P: a local case that armed is re-proved in the background and
             * upgraded or disarmed by the verdict; the case stays armed on the
             * exact bytes this machine saw until then. A declined case (-A) is
             * not: a trial copy already ran it, and a disarm would let every
             * retry be tried and recorded again. */
            if (repro_local && strcmp(rec->origin, "local") == 0 && strcmp(rec->outcome, "declined") != 0) {
                queue_repro(c, rec->binary, n, rec->request, true);
            }
        }
        dprintf(fd, "  record case-%d.meta: %s, armed %s: %s\n", c, rec->status, rec->armed ? "yes" : "no",
                rec->arming);
    }
    fsync(fd);
}

/* Recover the in-flight request of a faulted process, write its case and case
 * record, and arm the door when the case qualifies; then always let termination
 * continue so the held process is never stranded. */
static void handle_case(int c, pid64_t dead) {
    struct case_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.origin = "local";
    rec.status = "LOCAL, UNPROVEN";
    rec.outcome = "crashed";
    rec.pid = (pid_t)(dead & 0xffffffff);
    introspection_get_process_name(dead, rec.service, sizeof(rec.service));
    int fd = log_fd;
    dprintf(fd, "case %d: pid %d (%s) faulted\n", c, rec.pid, rec.service);
    unsigned ftid = faulting_thread(dead, fd, &rec.signo);
    dprintf(fd, "  faulting thread %u\n", ftid);
    log_fault_site(dead, ftid, fd, &rec);

    /* A service that registered ledger slots names its faulting thread's own
     * request, so the ledger is read first. The client route is kept only to
     * attribute a sender when exactly one client is REPLY-blocked and its
     * stripped payload is byte-identical to the slot; otherwise the slot's
     * bytes are the case and the sender is unknown. A service without a ledger
     * keeps the client-only rule: exactly one REPLY-blocked client, or none. */
    reprieve_service_t *svc = service_of(rec.pid);
    bool has_ledger = svc != NULL && svc->nslots > 0;

    const char *route = NULL;
    const char *client_io = "raw";
    long n = -1;

    static char lbuf[REPRIEVE_REQUEST_MAX];
    long ledger_n = -1;
    if (has_ledger) {
        int slot = -1;
        ledger_n = read_from_ledger(dead, ftid, lbuf, sizeof(lbuf), &slot);
        dprintf(fd, "  ledger: slot %d, read %ld bytes\n", slot, ledger_n);
        /* the ledger slot is REPRIEVE_REQUEST_MAX bytes and the service refuses
         * a longer request, so this route never sees a cut-short request */
        rec.truncated = false;
    }

    int candidates = 0;
    pid64_t *pids = NULL;
    size_t npids = 0;
    introspection_allocate_and_get_all_pids(&pids, &npids);
    for (size_t i = 0; i < npids; i++) {
        unsigned tid = 1;
        debug_thread_t st;
        while (introspection_get_thread_status(pids[i], tid, &st) == 0 && (unsigned)st.tid >= tid) {
            if (st.state == STATE_REPLY && (pid64_t)st.blocked.connect.pid == (dead & 0xffffffff)) {
                candidates++;
                if (candidates == 1) {
                    rec.sender_pid = (pid_t)pids[i];
                    rec.sender_known = introspection_get_proc_info(pids[i], &rec.sender) == 0;
                    memset(req, 0, sizeof(req));
                    n = read_from_client(pids[i], (unsigned)st.tid, req, sizeof(req));
                    dprintf(fd, "  client pid %d tid %d REPLY-blocked; read %ld bytes\n",
                            (int)rec.sender_pid, st.tid, n);
                    rec.truncated = n == (long)sizeof(req);
                    if (n > 0) {
                        const char *kind;
                        n = strip_io_header(req, n, &kind);
                        if (n > (long)REPRIEVE_REQUEST_MAX) {
                            n = (long)REPRIEVE_REQUEST_MAX;
                            rec.truncated = true;
                        }
                        if (kind != NULL) {
                            dprintf(fd, "  %s header stripped; payload %ld bytes\n", kind, n);
                            client_io = strcmp(kind, "io_write") == 0 ? "write" : "devctl";
                        }
                    }
                }
            }
            tid = (unsigned)st.tid + 1;
        }
    }
    free(pids);

    if (has_ledger) {
        if (candidates > 1) {
            dprintf(fd, "  client route ambiguous: %d clients REPLY-blocked\n", candidates);
        }
        if (ledger_n <= 0) {
            /* The faulting thread's slot held nothing (or could not be read):
             * fall back to the client route, as before the ledger-first change,
             * so a single REPLY-blocked client's request is still recovered.
             * The ledger-first rule only prefers the slot's bytes; an empty
             * slot has no request to prefer, so nothing here breaks that. */
            if (candidates == 1 && n > 0) {
                route = "client";
            } else {
                route = NULL;
                n = -1;
                rec.sender_known = false;
            }
        } else if (candidates == 1 && n == ledger_n && n > 0 &&
                   memcmp(req, lbuf, (size_t)ledger_n) == 0) {
            /* The one REPLY-blocked client's stripped payload is the same bytes
             * the slot holds: the sender is attributed and the client route is
             * kept for its io kind. */
            route = "client";
            /* The slot holds the whole request, so a longer client message is
             * only padding past it: the case is complete. */
            rec.truncated = false;
        } else {
            /* The slot's bytes are the case whatever the client route says. */
            memcpy(req, lbuf, (size_t)ledger_n);
            n = ledger_n;
            route = "ledger";
            rec.sender_known = false;
            rec.truncated = false;
        }
    } else {
        if (candidates == 1 && n > 0) {
            route = "client";
        } else if (candidates > 1) {
            dprintf(fd, "  client route ambiguous: %d clients REPLY-blocked\n", candidates);
        }
        if (candidates != 1 || route == NULL) {
            rec.sender_known = false;
        }
    }
    rec.io = route != NULL && strcmp(route, "client") == 0 ? client_io : "unknown";
    record_case(c, &rec, route, n, fd);
    reprieve_service_t *s = service_of(rec.pid);
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
    if (cont_term(dead) == -1) {
        dprintf(fd, "  cont_term failed: %s\n", strerror(errno));
        fsync(fd);
    }
}

static const char *io_name(uint16_t type) {
    if (type == _IO_WRITE || type == _IO_WRITE64) {
        return "write";
    }
    return type == _IO_DEVCTL ? "devctl" : "raw";
}

/* A service rewound a fault in place (reprieve_rewind_enable). It is alive and
 * send-blocked on this message, so the fault site comes from the instruction
 * pointer it saved at the fault, resolved in its live address space, and the
 * request (its ledger slot, which the rewind left alone) follows the header.
 * The case is recorded and armed exactly as for a crash, before the reply that
 * lets the service answer its sender; the service is neither released nor
 * forgotten. Returns EOK, or an errno for the service. */
static int rewound_case(rcvid_t rcvid, const struct _msg_info *info, const reprieve_rewound_msg_t *m, int c) {
    if (service_of(info->pid) == NULL) {
        return EPERM;
    }
    if (m->len > REPRIEVE_REQUEST_MAX || info->srcmsglen != (long)(sizeof(*m) + m->len)) {
        return EINVAL;
    }
    if (m->len > 0 && MsgRead(rcvid, req, m->len, sizeof(*m)) != (long)m->len) {
        return EINVAL;
    }
    struct case_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.origin = "local";
    rec.status = "LOCAL, UNPROVEN";
    rec.outcome = "rewound";
    rec.rewinds = m->rewinds;
    rec.budget_left = m->budget_left;
    rec.pid = info->pid;
    rec.signo = m->signo;
    introspection_get_process_name(info->pid, rec.service, sizeof(rec.service));
    int fd = log_fd;
    dprintf(fd, "case %d: pid %d (%s) fault rewound in place; rewinds %u, budget left %u\n", c, info->pid,
            rec.service, m->rewinds, m->budget_left);
    resolve_fault_site(info->pid, m->fault_ip, fd, &rec);
    rec.io = io_name(m->io);
    /* the sender from the service's own receive record; gone if it hit and ran */
    rec.sender_pid = m->sender_pid;
    rec.sender_known = m->sender_pid > 0 && introspection_get_proc_info(m->sender_pid, &rec.sender) == 0;
    /* the service's slot is REPRIEVE_REQUEST_MAX bytes and it refuses a longer
     * request, so a rewound request is never cut short here */
    rec.truncated = false;
    record_case(c, &rec, m->len > 0 ? "rewind" : NULL, (long)m->len, fd);
    return EOK;
}

/* ---- the pre-admission check (-A) ---- */

/* Is a case armed for this executable? A live entry bound to its digest makes
 * a service running it cautious. */
static bool cautious(const uint8_t binary[32]) {
    for (unsigned i = 0; i < door->count; i++) {
        if (door->entry[i].len != 0 && memcmp(door->entry[i].binary_sha256, binary, 32) == 0) {
            return true;
        }
    }
    return false;
}

/* The case whose live entry refuses exactly these n bytes for this executable,
 * or -1: an earlier check may have armed them while this request waited. */
static long door_refuses(const unsigned char *b, uint32_t n, const uint8_t binary[32]) {
    uint64_t fnv = reprieve_fnv64(b, n);
    uint8_t sha[32];
    bool have_sha = false;
    for (unsigned i = 0; i < door->count; i++) {
        const reprieve_door_entry_t *e = &door->entry[i];
        if (e->len != n || e->fnv != fnv || memcmp(e->binary_sha256, binary, 32) != 0) {
            continue;
        }
        if (!have_sha) {
            sha256(b, n, sha);
            have_sha = true;
        }
        if (memcmp(e->request_sha256, sha, 32) == 0) {
            return (long)e->case_no;
        }
    }
    return -1;
}

/* Answer a waiting service: the number of the case that refuses its request,
 * or -1 to admit it. A service that has gone (rcvid 0) is not answered: its
 * rcvid may already name another sender. */
static void precheck_answer(rcvid_t rcvid, int32_t verdict) {
    if (rcvid != 0) {
        MsgReply(rcvid, EOK, &verdict, sizeof(verdict));
    }
}

/* Let a waiting request go without a check, logged; a request whose service
 * has gone (rcvid 0) is only dropped, as nothing is admitted. */
static void admit_unchecked(const struct precheck_wait *w, const char *why) {
    if (w->rcvid == 0) {
        dprintf(log_fd, "  precheck: pid %d, %u bytes: dropped (the service has gone): %s\n", w->pid, w->len, why);
        return;
    }
    dprintf(log_fd, "  precheck: pid %d, %u bytes: admitted unchecked: %s\n", w->pid, w->len, why);
    precheck_answer(w->rcvid, -1);
}

static void remove_precheck(int i) {
    memmove(&precheck_q[i], &precheck_q[i + 1], (size_t)(nprecheck - i - 1) * sizeof(precheck_q[0]));
    nprecheck--;
}

/* The next request to try: the one waiting for its second copy, else the
 * oldest in the queue. take_next removes it. */
static struct precheck_wait peek_next(void) {
    return trial_retry ? trial_cur : precheck_q[0];
}

static struct precheck_wait take_next(void) {
    struct precheck_wait w = peek_next();
    if (trial_retry) {
        trial_retry = false;
    } else {
        remove_precheck(0);
    }
    return w;
}

static int64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

/* Arm (or stop) the backstop: a request still waiting TRIAL_BACKSTOP_S after
 * it was queued or handed to the engine is answered without an outcome. The
 * deadline is kept here, so a pulse from an earlier arming that arrives late
 * is told apart and ignored. */
static void trial_backstop(bool arm) {
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_sec = arm ? TRIAL_BACKSTOP_S : 0;
    trial_deadline = arm ? monotonic_ns() + (int64_t)TRIAL_BACKSTOP_S * 1000000000 : 0;
    if (timer_settime(trial_timer, 0, &its, NULL) == -1) {
        dprintf(log_fd, "  precheck: backstop timer not %s: %s\n", arm ? "armed" : "stopped", strerror(errno));
    }
}

/* Start the trial engine. On an enforcing image it runs in the re-proof's type
 * under its own uid, set at spawn; if either cannot be set it is not started.
 * Its output goes to precheck.log in the spool. Returns its pid, or -1. */
static pid_t spawn_trial(void) {
    char *argv[] = {repro_path, "-serve", NULL};
    char logpath[320];
    snprintf(logpath, sizeof(logpath), "%s/precheck.log", spool_dir);
    int tlog = open(logpath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (tlog == -1) {
        dprintf(log_fd, "  precheck: trial engine not started: %s: %s\n", logpath, strerror(errno));
        return -1;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, tlog, 1);
    posix_spawn_file_actions_adddup2(&fa, tlog, 2);
    posix_spawnattr_t attr;
    int err = posix_spawnattr_init(&attr);
    bool have_attr = err == 0;
    if (err == 0 && policy_active()) {
        err = posix_spawnattr_setcred(&attr, REPRIEVE_TRIAL_UID, REPRIEVE_REPRO_GID);
        if (err == 0 && secpol_posix_spawnattr_settypeid(NULL, &attr, "reprieve_repro_t", SECPOL_TYPE_NAME) == -1) {
            err = errno != 0 ? errno : EINVAL;
        }
        uint32_t xf = 0;
        if (err == 0) {
            err = posix_spawnattr_getxflags(&attr, &xf);
        }
        if (err == 0) {
            err = posix_spawnattr_setxflags(&attr, xf | POSIX_SPAWN_SETCRED);
        }
    }
    pid_t pid = -1;
    if (err == 0) {
        err = posix_spawn(&pid, repro_path, &fa, &attr, argv, environ);
    }
    if (err != 0) {
        pid = -1;
        dprintf(log_fd, "  precheck: trial engine not started: %s\n", strerror(err));
    }
    if (have_attr) {
        posix_spawnattr_destroy(&attr);
    }
    posix_spawn_file_actions_destroy(&fa);
    close(tlog);
    return pid;
}

/* Hand the next waiting request to the engine while it is idle. The engine
 * is started on demand, but not after TRIAL_EARLY_MAX engines in a row ended
 * before they asked for work. A request that cannot be tried is admitted
 * unchecked and the next one is taken; one the table now refuses is answered
 * with its case and never tried. The backstop runs while anything waits. */
static void precheck_next(void) {
    static reprieve_trial_job_t job;
    while (trial_job == 0 && (nprecheck > 0 || trial_retry)) {
        if (trial_stuck) {
            struct precheck_wait w = take_next();
            admit_unchecked(&w, "the trial engine has not answered within its bound");
            continue;
        }
        if (trial_pid == 0) {
            if (trial_early >= TRIAL_EARLY_MAX) {
                struct precheck_wait w = take_next();
                admit_unchecked(&w, "the trial engine ended before it asked for work 3 times in a row; not restarted");
                continue;
            }
            if (policy_active() && repro_uid_live(0, uid_in_trial_range)) {
                struct precheck_wait w = take_next();
                admit_unchecked(&w, "a trial uid (1052-1084) is still alive");
                continue;
            }
            pid_t pid = spawn_trial();
            if (pid <= 0) {
                struct precheck_wait w = take_next();
                admit_unchecked(&w, "the trial engine could not start");
                continue;
            }
            trial_pid = pid;
            trial_asked = false;
            dprintf(log_fd, "  precheck: trial engine started (pid %d)\n", pid);
        }
        if (trial_rcvid == 0) {
            break; /* the engine's next ask takes this request */
        }
        struct precheck_wait w = take_next();
        if (MsgRead(w.rcvid, trial_req, w.len, sizeof(reprieve_precheck_msg_t)) != (long)w.len) {
            admit_unchecked(&w, "the request could not be read");
            continue;
        }
        long refusing = door_refuses(trial_req, w.len, w.binary);
        if (refusing >= 0) {
            dprintf(log_fd, "  precheck: pid %d, %u bytes: refused by case-%ld with no trial\n", w.pid, w.len,
                    refusing);
            precheck_answer(w.rcvid, (int32_t)refusing);
            continue;
        }
        memset(&job, 0, sizeof(job));
        if (known_path(w.binary, job.exe, sizeof(job.exe)) == -1 || strlen(job.exe) + 1 >= sizeof(job.exe)) {
            admit_unchecked(&w, "no usable path for the executable");
            continue;
        }
        if (++trial_seq == 0) {
            trial_seq = 1;
        }
        job.job = trial_seq;
        job.len = w.len;
        iov_t iov[2];
        SETIOV(&iov[0], &job, sizeof(job));
        SETIOV(&iov[1], trial_req, w.len);
        rcvid_t engine = trial_rcvid;
        trial_rcvid = 0;
        if (MsgReplyv(engine, EOK, iov, 2) == -1) {
            admit_unchecked(&w, "the trial engine could not be given the request");
            continue;
        }
        trial_job = job.job;
        trial_cur = w;
        trial_backstop(true);
    }
    if (trial_job == 0 && nprecheck == 0 && !trial_retry) {
        if (trial_deadline != 0) {
            trial_backstop(false);
        }
    } else if (trial_deadline == 0) {
        trial_backstop(true);
    }
}

/* A cautious service's door asks for the check. Everything is decided here,
 * not by the message: the service must have subscribed, its digest is the one
 * this daemon read, and it must be cautious by this daemon's own table, so no
 * process can have copies started for a build with no case. */
static void precheck_ask(rcvid_t rcvid, const struct _msg_info *info, const reprieve_precheck_msg_t *m) {
    if (!precheck_on) {
        MsgError(rcvid, ENOSYS);
        return;
    }
    if (info->msglen < (long)sizeof(*m) || m->len == 0 || m->len > REPRIEVE_REQUEST_MAX ||
        info->srcmsglen != (long)(sizeof(*m) + m->len)) {
        MsgError(rcvid, EINVAL);
        return;
    }
    reprieve_service_t *s = service_of(info->pid);
    if (s == NULL || !s->hashed || !cautious(s->binary)) {
        precheck_answer(rcvid, -1);
        return;
    }
    struct precheck_wait w = {.rcvid = rcvid, .pid = info->pid, .len = m->len};
    memcpy(w.binary, s->binary, 32);
    if (nprecheck == PRECHECK_MAX) {
        admit_unchecked(&w, "the check queue is full");
        fsync(log_fd);
        return;
    }
    precheck_q[nprecheck++] = w;
    precheck_next();
    fsync(log_fd);
}

/* The verdict on the request in flight. A copy that faulted or stopped
 * answering makes the request a case, recorded and armed before the waiting
 * service is answered with its number. */
static void trial_verdict(const reprieve_trial_msg_t *m, int *c) {
    trial_backstop(false);
    struct precheck_wait w = trial_cur;
    trial_job = 0;
    if (m->outcome == REPRIEVE_TRIAL_ANSWERED) {
        dprintf(log_fd, "  precheck: pid %d, %u bytes: trial copy answered; admitted\n", w.pid, w.len);
        precheck_answer(w.rcvid, -1);
        return;
    }
    if (m->outcome != REPRIEVE_TRIAL_FAULTED && m->outcome != REPRIEVE_TRIAL_HUNG) {
        admit_unchecked(&w, "the trial copy could not be driven");
        return;
    }
    bool hung = m->outcome == REPRIEVE_TRIAL_HUNG;
    if (hung && !w.hung_once && w.rcvid == 0) {
        /* no second copy for a service that has gone, and one hang alone
         * declines nothing */
        dprintf(log_fd, "  precheck: pid %d, %u bytes: trial copy stopped answering; dropped (the service has gone)\n",
                w.pid, w.len);
        return;
    }
    if (hung && !w.hung_once) {
        dprintf(log_fd, "  precheck: pid %d, %u bytes: trial copy stopped answering; trying a second copy\n", w.pid,
                w.len);
        trial_cur.hung_once = true;
        trial_retry = true;
        return;
    }
    if (*c > REPRIEVE_CASE_ID_MAX || door->count >= PRECHECK_TABLE_ROOM) {
        dprintf(log_fd, "  precheck: pid %d, %u bytes: trial copy %s, but %s; admitted\n", w.pid, w.len,
                hung ? "hung" : "faulted",
                *c > REPRIEVE_CASE_ID_MAX ? "the case ID space is exhausted"
                                          : "the room for declined cases in the refusal table is used");
        precheck_answer(w.rcvid, -1);
        return;
    }
    struct case_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.origin = "local";
    rec.status = hung ? "LOCAL, TRIAL HUNG" : "LOCAL, TRIAL FAULTED";
    rec.outcome = "declined";
    rec.pid = w.pid;
    rec.signo = hung ? 0 : m->signo;
    introspection_get_process_name(w.pid, rec.service, sizeof(rec.service));
    snprintf(rec.fault_object, sizeof(rec.fault_object), "unknown (a trial copy)");
    snprintf(rec.fault_offset, sizeof(rec.fault_offset), "unknown");
    rec.io = "unknown";
    rec.hashed = true;
    memcpy(rec.binary, w.binary, 32);
    int n = (*c)++;
    if (hung) {
        dprintf(log_fd, "case %d: pid %d (%s) request declined: a trial copy stopped answering within its bound\n", n,
                w.pid, rec.service);
    } else {
        dprintf(log_fd, "case %d: pid %d (%s) request declined: a trial copy faulted (signal %d)\n", n, w.pid,
                rec.service, rec.signo);
    }
    memcpy(req, trial_req, w.len);
    record_case(n, &rec, "precheck", (long)w.len, log_fd);
    /* Refuse only with a case that now refuses these bytes: a case that did not
     * arm would be tried, and recorded, again on every retry. */
    long refusing = door_refuses(trial_req, w.len, w.binary);
    if (refusing < 0) {
        dprintf(log_fd, "  precheck: pid %d, %u bytes: case %d did not arm; admitted\n", w.pid, w.len, n);
    }
    precheck_answer(w.rcvid, (int32_t)refusing);
}

/* The trial engine reports the outcome of its job and asks for the next. Only
 * the engine this daemon started may ask. An outcome for a job the backstop
 * already answered is logged and not used. */
static void trial_ask(rcvid_t rcvid, const struct _msg_info *info, const reprieve_trial_msg_t *m, int *c) {
    if (!precheck_on) {
        MsgError(rcvid, ENOSYS);
        return;
    }
    if (trial_pid == 0 || info->pid != trial_pid || info->msglen < (long)sizeof(*m)) {
        MsgError(rcvid, EPERM);
        return;
    }
    trial_stuck = false;
    trial_asked = true;
    trial_early = 0;
    if (trial_job != 0 && m->job == trial_job) {
        trial_verdict(m, c);
    } else if (m->outcome != REPRIEVE_TRIAL_NONE) {
        dprintf(log_fd, "  precheck: trial job %u reported after its bound; not used\n", m->job);
    }
    trial_rcvid = rcvid;
    precheck_next();
    fsync(log_fd);
}

/* The backstop fired. A pulse from an earlier arming (the deadline moved on,
 * or was stopped, before it was received) is ignored; the timer is set again
 * for the time left, so a pulse that came early never leaves a wait without
 * its bound. The job in flight is
 * admitted without an outcome; with none in flight, the engine has not asked
 * for the waiting requests. Either way, while the engine stays silent every
 * request is admitted unchecked. */
static void trial_expired(void) {
    if (trial_deadline == 0) {
        return;
    }
    int64_t left = trial_deadline - monotonic_ns();
    if (left > 0) {
        struct itimerspec its;
        memset(&its, 0, sizeof(its));
        its.it_value.tv_sec = (time_t)(left / 1000000000);
        its.it_value.tv_nsec = (long)(left % 1000000000);
        if (timer_settime(trial_timer, 0, &its, NULL) == -1) {
            dprintf(log_fd, "  precheck: backstop timer not armed: %s\n", strerror(errno));
        }
        return;
    }
    trial_deadline = 0;
    if (trial_job != 0) {
        admit_unchecked(&trial_cur, "no outcome within the bound");
        trial_job = 0;
        trial_stuck = trial_rcvid == 0;
    } else {
        dprintf(log_fd, "  precheck: the trial engine has not asked for work within its bound\n");
        trial_stuck = true;
    }
    precheck_next();
    fsync(log_fd);
}

/* The trial engine ended (exited, killed, or released after a fault): the job
 * in flight is admitted unchecked, and the next check starts a new engine. An
 * engine that ended before it ever asked leaves every waiting request admitted
 * unchecked, and none restarts it until a new request comes; after
 * TRIAL_EARLY_MAX such ends in a row none is started at all. */
static void trial_died(pid_t pid) {
    if (trial_pid == 0 || pid != trial_pid) {
        return;
    }
    dprintf(log_fd, "  precheck: trial engine pid %d ended\n", pid);
    bool asked = trial_asked;
    trial_pid = 0;
    trial_rcvid = 0;
    trial_stuck = false;
    trial_asked = false;
    if (trial_job != 0) {
        trial_backstop(false);
        trial_job = 0;
        admit_unchecked(&trial_cur, "the trial engine ended during the check");
    } else if (!asked) {
        trial_early++;
        while (nprecheck > 0 || trial_retry) {
            struct precheck_wait w = take_next();
            admit_unchecked(&w, "the trial engine ended before it asked for work");
        }
    }
    precheck_next();
    fsync(log_fd);
}

/* A waiting sender asks to be let go (it was signalled or timed out): a queued
 * service is answered EINTR, which its door takes as admit, logged here as an
 * unchecked admission; the idle engine is let go the same way. The request in
 * flight is answered at its verdict, which the engine's bounds and the
 * backstop keep near. */
static void precheck_unblock(rcvid_t rcvid) {
    for (int i = 0; i < nprecheck; i++) {
        if (precheck_q[i].rcvid == rcvid) {
            dprintf(log_fd, "  precheck: pid %d, %u bytes: admitted unchecked: the service asked to be unblocked\n",
                    precheck_q[i].pid, precheck_q[i].len);
            MsgError(rcvid, EINTR);
            remove_precheck(i);
            precheck_next();
            fsync(log_fd);
            return;
        }
    }
    if (trial_rcvid != 0 && trial_rcvid == rcvid) {
        MsgError(rcvid, EINTR);
        trial_rcvid = 0;
    }
}

/* A process died: a waiting request of its is dropped unanswered (its rcvid is
 * no longer its own), and so is one waiting for its second copy; its request
 * in flight is still judged, and recorded if it faults a copy, but not
 * answered. */
static void precheck_forget(pid_t pid) {
    for (int i = 0; i < nprecheck;) {
        if (precheck_q[i].pid == pid) {
            dprintf(log_fd, "  precheck: pid %d ended while its %u bytes waited; dropped\n", pid, precheck_q[i].len);
            remove_precheck(i);
        } else {
            i++;
        }
    }
    if (trial_retry && trial_cur.pid == pid) {
        dprintf(log_fd, "  precheck: pid %d ended before its second trial copy; dropped\n", pid);
        trial_retry = false;
    } else if (trial_job != 0 && trial_cur.pid == pid) {
        trial_cur.rcvid = 0;
    }
    precheck_next();
}

/* Resume case numbering past any cases already in the spool, so a restarted
 * daemon never overwrites earlier evidence. */
static int next_case_number(const char *spool) {
    DIR *d = opendir(spool);
    if (d == NULL) {
        return 0;
    }
    int max = -1;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        /* Number past both records and request files left by partial writes. */
        int num = reprieve_parse_case_filename(e->d_name, ".meta");
        if (num < 0) {
            num = reprieve_parse_case_filename(e->d_name, ".bin");
        }
        if (num > max) {
            max = num;
        }
    }
    closedir(d);
    return max + 1;
}

int main(int argc, char **argv) {
    int opt;
    while ((opt = getopt(argc, argv, "c:PA")) != -1) {
        if (opt == 'P') {
            repro_local = true;
        } else if (opt == 'A') {
            precheck_on = true;
        } else if (opt == 'c' && !cases_credentials) {
            char *end;
            errno = 0;
            unsigned long uid = strtoul(optarg, &end, 10);
            if (errno != 0 || optarg[0] < '0' || optarg[0] > '9' || *end != ':' || uid > INT32_MAX) {
                fprintf(stderr, "reprieved: invalid case parser credentials: expected decimal uid:gid\n");
                return 2;
            }
            const char *group = end + 1;
            errno = 0;
            unsigned long gid = strtoul(group, &end, 10);
            if (errno != 0 || group[0] < '0' || group[0] > '9' || *end != '\0' || gid > INT32_MAX) {
                fprintf(stderr, "reprieved: invalid case parser credentials: expected decimal uid:gid\n");
                return 2;
            }
            cases_uid = (uid_t)uid;
            cases_gid = (gid_t)gid;
            cases_credentials = true;
        } else {
            fprintf(stderr, "reprieved: usage: reprieved [-P] [-A] [-c uid:gid] [spool_dir]\n");
            return 2;
        }
    }
    if (argc - optind > 1) {
        fprintf(stderr, "reprieved: usage: reprieved [-P] [-A] [-c uid:gid] [spool_dir]\n");
        return 2;
    }
    const char *spool = optind < argc ? argv[optind] : "/var/reprieve";
    umask(0007);
    if (mkdir(spool, 0750) == -1 && errno != EEXIST) {
        perror(spool);
        return 1;
    }
    snprintf(spool_dir, sizeof(spool_dir), "%s", spool);
    char logpath[320];
    snprintf(logpath, sizeof(logpath), "%s/reprieved.log", spool_dir);
    log_fd = open(logpath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0660);
    if (log_fd == -1) {
        perror(logpath);
        return 1;
    }
    int c = next_case_number(spool_dir);
    if (door_init() == -1) {
        perror("refusal table");
        return 1;
    }
    int rearmed = 0;
    each_meta(load_one, &rearmed);
    dprintf(log_fd, "  spool: %d case(s) re-armed, %d known executable(s)\n", rearmed, nknown);

    /* reprieve-cases lives next to this executable. */
    if (exe_path(getpid(), cases_path, sizeof(cases_path)) == -1) {
        perror("/proc/self/exefile");
        return 1;
    }
    char *slash = strrchr(cases_path, '/');
    size_t dir_len = (size_t)(slash + 1 - cases_path);
    snprintf(slash + 1, sizeof(cases_path) - dir_len, "reprieve-cases");
    snprintf(repro_path, sizeof(repro_path), "%.*sreprieve-repro", (int)dir_len, cases_path);
    signal(SIGCHLD, SIG_IGN);

    name_attach_t *att = name_attach(NULL, REPRIEVE_SUP_NAME, 0);
    if (att == NULL) {
        perror("name_attach");
        return 1;
    }
    /* Children (reprieve-cases, reprieve-repro and its re-proof copies) must
     * not inherit the supervisor's channel or side-channel connection: a copy
     * that dies while holding an inherited reference to this channel corrupts
     * the name registration, and a later name_open("reprieve_sup") in a child
     * then fails with ENOENT. */
    if (fcntl(att->chid, F_SETFD, FD_CLOEXEC) == -1) {
        perror("fcntl name channel");
    }
    int coid = ConnectAttach(0, 0, att->chid, _NTO_SIDE_CHANNEL, _NTO_COF_CLOEXEC);
    if (coid == -1) {
        perror("ConnectAttach");
        return 1;
    }
    /* The hold-retry timer: while a case is held, a 1 s pulse lands on this
     * channel and retries start_repro. It is the backstop when process-death
     * events are unavailable, and it covers the ordering between a death event
     * and the process's removal from introspection. */
    struct sigevent htev;
    SIGEV_PULSE_INIT(&htev, coid, -1, HOLD_RETRY_PULSE_CODE, 0);
    if (timer_create(CLOCK_MONOTONIC, &htev, &hold_timer) == -1) {
        dprintf(log_fd, "  hold-retry timer not available: %s; a held re-proof retries only on death pulses\n",
                strerror(errno));
    } else {
        have_hold_timer = true;
    }
    if (register_dumper_event(coid) == -1) {
        if (errno == EBUSY) {
            fprintf(stderr, "reprieved: the dumper slot is held by another process; stop it first\n");
        } else {
            perror("register dumper event");
        }
        return 1;
    }
    if (register_death_event(coid) == -1) {
        dprintf(log_fd, "  process-death events not available: %s; a dead service's slot is freed on the next look-up, and a held re-proof is retried by the hold timer\n",
                strerror(errno));
        if (precheck_on) {
            /* a trial engine's death would go unseen, and a waiting service with it */
            dprintf(log_fd, "  pre-admission check off: it needs process-death events\n");
            precheck_on = false;
        }
    }
    if (precheck_on) {
        struct sigevent tev;
        SIGEV_PULSE_INIT(&tev, coid, -1, TRIAL_PULSE_CODE, 0);
        if (timer_create(CLOCK_MONOTONIC, &tev, &trial_timer) == -1) {
            dprintf(log_fd, "  pre-admission check off: no backstop timer: %s\n", strerror(errno));
            precheck_on = false;
        } else {
            door->flags = REPRIEVE_DOOR_PRECHECK;
            dprintf(log_fd, "  pre-admission check on: a request to a service with an armed case is tried on a trial copy first\n");
        }
    }
    spawn_cases();
    printf("reprieved: holding the dumper slot; spool %s; next case %d\nREADY\n", spool_dir, c);
    fflush(stdout);

    for (;;) {
        union {
            struct _pulse pulse;
            uint16_t type;
            reprieve_register_msg_t reg;
            reprieve_import_msg_t imp;
            reprieve_door_msg_t door;
            reprieve_rewound_msg_t rew;
            reprieve_reproved_msg_t repro;
            reprieve_copy_msg_t copy;
            reprieve_precheck_msg_t pre;
            reprieve_trial_msg_t trial;
            char raw[64];
        } msg;
        struct _msg_info info;
        rcvid_t rcvid = MsgReceive(att->chid, &msg, sizeof(msg), &info);
        if (rcvid == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("MsgReceive");
            return 1;
        }
        if (rcvid == 0) {
            if (msg.pulse.code == DUMP_PULSE_CODE) {
                pid64_t dead = (pid64_t)msg.pulse.value.sival_long;
                if (cases_pid != 0 && (pid_t)(dead & 0xffffffff) == cases_pid &&
                    svc_alive(cases_pid, cases_start_time)) {
                    release_cases(dead);
                } else if (is_repro_pid((pid_t)(dead & 0xffffffff))) {
                    release_repro(dead);
                } else if (trial_pid != 0 && (pid_t)(dead & 0xffffffff) == trial_pid) {
                    /* the trial engine is never a case; its death pulse follows */
                    dprintf(log_fd, "  precheck: trial engine pid %d faulted; released without a case\n", trial_pid);
                    if (cont_term(dead) == -1) {
                        dprintf(log_fd, "  cont_term failed: %s\n", strerror(errno));
                    }
                    fsync(log_fd);
                } else if (c > REPRIEVE_CASE_ID_MAX) {
                    dprintf(log_fd, "  case ID space exhausted; releasing without capture\n");
                    if (cont_term(dead) == -1) {
                        dprintf(log_fd, "  cont_term failed: %s\n", strerror(errno));
                    }
                } else {
                    handle_case(c++, dead);
                }
            } else if (msg.pulse.code == DEATH_PULSE_CODE) {
                if (cases_pid != 0 && (pid_t)msg.pulse.value.sival_int == cases_pid) {
                    /* reprieve-cases died without a dump (killed, or it exited).
                     * The pulse names the pid before it can be reused, and a dying
                     * process may still answer the proc-info query, so clear on the
                     * pid alone and forget the start time too. */
                    dprintf(log_fd, "  reprieve-cases pid %d died; imports stay unavailable until restart\n", cases_pid);
                    cases_pid = 0;
                    cases_start_time = 0;
                }
                repro_died((pid_t)msg.pulse.value.sival_int);
                trial_died((pid_t)msg.pulse.value.sival_int);
                if (precheck_on) {
                    precheck_forget((pid_t)msg.pulse.value.sival_int);
                }
                service_died((pid_t)msg.pulse.value.sival_int);
            } else if (msg.pulse.code == HOLD_RETRY_PULSE_CODE) {
                start_repro(0);
            } else if (msg.pulse.code == TRIAL_PULSE_CODE) {
                trial_expired();
            } else if (msg.pulse.code == _PULSE_CODE_UNBLOCK) {
                precheck_unblock((rcvid_t)msg.pulse.value.sival_long);
            }
            continue;
        }
        if (msg.type == _IO_CONNECT) {
            MsgReply(rcvid, EOK, NULL, 0);
        } else if (msg.type == REPRIEVE_MSG_REGISTER && info.msglen >= (long)sizeof(msg.reg)) {
            if (msg.reg.nslots == 0 || msg.reg.nslots > REPRIEVE_MAX_SLOTS ||
                msg.reg.stride != sizeof(reprieve_slot_t) || msg.reg.addr == 0) {
                MsgError(rcvid, EINVAL);
                continue;
            }
            uint64_t start_time;
            if (!proc_identity(info.pid, &start_time)) {
                MsgError(rcvid, ESRCH);
                continue;
            }
            reprieve_service_t *s = svc_acquire(services, SVC_SLOTS, info.pid, start_time, true, svc_alive);
            if (s == NULL) {
                MsgError(rcvid, ENOSPC);
                continue;
            }
            s->addr = msg.reg.addr;
            s->stride = msg.reg.stride;
            s->nslots = msg.reg.nslots;
            dprintf(log_fd, "  service: pid %d registered %u ledger slot(s); %u of %d slots used\n", info.pid,
                    msg.reg.nslots, svc_used(services, SVC_SLOTS, svc_alive), SVC_SLOTS);
            MsgReply(rcvid, EOK, NULL, 0);
        } else if (msg.type == REPRIEVE_MSG_REWOUND) {
            if (info.msglen < (long)sizeof(msg.rew)) {
                MsgError(rcvid, EINVAL);
                continue;
            }
            if (c > REPRIEVE_CASE_ID_MAX) {
                MsgError(rcvid, ENOSPC);
                continue;
            }
            int err = rewound_case(rcvid, &info, &msg.rew, c);
            if (err != EOK) {
                dprintf(log_fd, "  rewind report from pid %d rejected: %s\n", info.pid, strerror(err));
                MsgError(rcvid, err);
                continue;
            }
            int32_t num = c++;
            MsgReply(rcvid, EOK, &num, sizeof(num));
        } else if (msg.type == REPRIEVE_MSG_UNREGISTER) {
            /* a clean exit: free the entry now, and any later look-up frees one
             * whose process died without saying so */
            reprieve_service_t *s = service_of(info.pid);
            if (s != NULL) {
                memset(s, 0, sizeof(*s));
            }
            dprintf(log_fd, "  service: pid %d unregistered; %u of %d slots used\n", info.pid,
                    svc_used(services, SVC_SLOTS, svc_alive), SVC_SLOTS);
            MsgReply(rcvid, EOK, NULL, 0);
        } else if (msg.type == REPRIEVE_MSG_DOOR) {
            if (info.msglen < (long)sizeof(msg.door)) {
                MsgError(rcvid, EINVAL);
                continue;
            }
            int err = serve_door(rcvid, info.pid, msg.door.known_id);
            if (err != EOK) {
                MsgError(rcvid, err);
            }
        } else if (msg.type == REPRIEVE_MSG_IMPORT) {
            /* only reprieve-cases, the child this daemon started, may import */
            if (cases_pid == 0 || info.pid != cases_pid || !svc_alive(cases_pid, cases_start_time)) {
                MsgError(rcvid, EPERM);
                continue;
            }
            if (info.msglen < (long)sizeof(msg.imp)) {
                MsgError(rcvid, EINVAL);
                continue;
            }
            if (c > REPRIEVE_CASE_ID_MAX) {
                MsgError(rcvid, ENOSPC);
                continue;
            }
            int err = import_case(rcvid, &info, &msg.imp, c);
            if (err != EOK) {
                MsgError(rcvid, err);
                continue;
            }
            int32_t num = c++;
            MsgReply(rcvid, EOK, &num, sizeof(num));
        } else if (msg.type == REPRIEVE_MSG_REPROVED) {
            if (info.msglen < (long)sizeof(msg.repro)) {
                MsgError(rcvid, EINVAL);
                continue;
            }
            int err = reproved_case(rcvid, &info, &msg.repro);
            if (err != EOK) {
                dprintf(log_fd, "  reproved from pid %d case %d rejected: %s\n", info.pid, msg.repro.case_no,
                        strerror(err));
                MsgError(rcvid, err);
            } else {
                MsgReply(rcvid, EOK, NULL, 0);
            }
            start_repro(0);
        } else if (msg.type == REPRIEVE_MSG_COPY) {
            int err = info.msglen < (long)sizeof(msg.copy) ? EINVAL : copy_matches_binary(&info, &msg.copy);
            if (err != EOK) {
                dprintf(log_fd, "  re-proof copy pid %d: %s\n", msg.copy.pid, strerror(err));
                MsgError(rcvid, err);
            } else {
                MsgReply(rcvid, EOK, NULL, 0);
            }
        } else if (msg.type == REPRIEVE_MSG_PRECHECK) {
            precheck_ask(rcvid, &info, &msg.pre);
        } else if (msg.type == REPRIEVE_MSG_TRIAL) {
            trial_ask(rcvid, &info, &msg.trial, &c);
        } else {
            MsgError(rcvid, ENOSYS);
        }
    }
}
