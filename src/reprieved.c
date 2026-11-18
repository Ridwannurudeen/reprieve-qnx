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
 *   3. writes the recovered request and a verdict line to the spool, fsynced,
 *      before letting termination continue (_PROC_COREDUMP_CONT_TERM).
 * The stock /system/bin/dumper holds the slot until it is stopped; registration
 * returns EBUSY until then, and a second registrant is refused.
 *
 * Usage: reprieved [spool_dir]   (default /var/reprieve)
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/introspection.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/procmsg.h>
#include <sys/stat.h>
#include <sys/states.h>
#include <sys/uio.h>
#include <unistd.h>
#include "reprieve.h"

#define DUMP_PULSE_CODE _PULSE_CODE_MINAVAIL
#define MAX_PARTS 16
#define MAX_SERVICES 64

static char req[REPRIEVE_LEDGER_BYTES];
static char spool_dir[256];
static int log_fd = -1;

static struct service {
    pid_t pid;
    uint64_t addr;
    uint32_t stride;
    uint16_t nslots;
} services[MAX_SERVICES];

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

static int cont_term(pid64_t pid) {
    proc_coredump_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.i.type = _PROC_COREDUMP;
    msg.i.subtype = _PROC_COREDUMP_CONT_TERM;
    msg.i.pid = pid;
    msg.i.status = true;
    return MsgSend(PROCMGR_COID, &msg, sizeof(msg), NULL, 0);
}

static struct service *find_service(pid_t pid, bool create) {
    struct service *free_slot = NULL;
    for (int i = 0; i < MAX_SERVICES; i++) {
        if (services[i].pid == pid) {
            return &services[i];
        }
        if (services[i].pid == 0 && free_slot == NULL) {
            free_slot = &services[i];
        }
    }
    return create ? free_slot : NULL;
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
    long sparts = (long)regs.x86_64.rdx;
    uintptr_t smsg = regs.x86_64.rsi;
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
    struct service *s = find_service((pid_t)(dead & 0xffffffff), false);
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
        size_t len = hdr[1] < outsz ? hdr[1] : outsz;
        int n = read_mem_full(dead, (uintptr_t)(base + offsetof(reprieve_slot_t, data)), out, len);
        *slot_out = (int)i;
        return n < 0 ? -4 : n;
    }
    return -5;
}

static bool is_fault_signal(int signo) {
    return signo == SIGSEGV || signo == SIGBUS || signo == SIGILL || signo == SIGFPE;
}

/* Find the thread that faulted and log every thread of the dead process.
 * Measured: in a held process every thread is STOPPED and carries the signal
 * number, but only the faulting thread has why == _DEBUG_WHY_SIGNALLED; the
 * others have _DEBUG_WHY_REQUESTED. */
static unsigned faulting_thread(pid64_t dead, int fd) {
    unsigned tid = 1, fault = 0, current = 0;
    debug_thread_t st;
    while (introspection_get_thread_status(dead, tid, &st) == 0 && (unsigned)st.tid >= tid) {
        dprintf(fd, "  thread %d: state %d why %d flags %#x signo %d\n",
                st.tid, st.state, st.why, st.flags, st.info.si_signo);
        if (fault == 0 && (st.why == _DEBUG_WHY_SIGNALLED || st.why == _DEBUG_WHY_FAULTED) &&
            is_fault_signal(st.info.si_signo)) {
            fault = (unsigned)st.tid;
        }
        if (current == 0 && (st.flags & _DEBUG_FLAG_CURTID)) {
            current = (unsigned)st.tid;
        }
        tid = (unsigned)st.tid + 1;
    }
    return fault ? fault : (current ? current : 1);
}

static void log_fault_site(pid64_t dead, unsigned ftid, int fd) {
    debug_greg_t regs;
    if (introspection_get_generalpurpose_regs(dead, ftid, &regs) < 0) {
        dprintf(fd, "  fault rip: registers unreadable\n");
        return;
    }
    uint64_t rip = regs.x86_64.rip;
    union {
        procfs_debuginfo info;
        char raw[sizeof(procfs_debuginfo) + 512];
    } u;
    memset(&u, 0, sizeof(u));
    if (introspection_get_mapped_object_path(dead, (uintptr_t)rip, &u.info, sizeof(u)) < 0) {
        dprintf(fd, "  fault rip %#llx: object unknown\n", (unsigned long long)rip);
        return;
    }
    /* vaddr comes back relative to the object's load base (measured, not documented) */
    dprintf(fd, "  fault rip %#llx = %s +%#llx (load base %#llx)\n", (unsigned long long)rip,
            u.info.path, (unsigned long long)u.info.vaddr, (unsigned long long)(rip - u.info.vaddr));
}

static int save_case(int c, long n) {
    char path[320];
    snprintf(path, sizeof(path), "%s/case-%d.bin", spool_dir, c);
    int cf = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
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

/* Recover the in-flight request of a faulted process and write its case, then
 * always let termination continue so the held process is never stranded. */
static void handle_case(int c, pid64_t dead) {
    char name[64] = {0};
    introspection_get_process_name(dead, name, sizeof(name));
    int fd = log_fd;
    dprintf(fd, "case %d: pid %lld (%s) faulted\n", c, (long long)dead, name);
    unsigned ftid = faulting_thread(dead, fd);
    dprintf(fd, "  faulting thread %u\n", ftid);
    log_fault_site(dead, ftid, fd);

    /* Client route: only when exactly one client is REPLY-blocked on the dead
     * process. With several (a multi-threaded service), the client cannot be tied
     * to the faulting thread, so the faulting thread's ledger slot decides. */
    const char *route = NULL;
    long n = -1;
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
                    memset(req, 0, sizeof(req));
                    n = read_from_client(pids[i], (unsigned)st.tid, req, sizeof(req));
                    dprintf(fd, "  client pid %lld tid %d REPLY-blocked; read %ld bytes\n",
                            (long long)pids[i], st.tid, n);
                    if (n > 0) {
                        const char *kind;
                        n = strip_io_header(req, n, &kind);
                        if (kind != NULL) {
                            dprintf(fd, "  %s header stripped; payload %ld bytes\n", kind, n);
                        }
                    }
                }
            }
            tid = (unsigned)st.tid + 1;
        }
    }
    free(pids);
    if (candidates == 1 && n > 0) {
        route = "client";
    } else if (candidates > 1) {
        dprintf(fd, "  client route ambiguous: %d clients REPLY-blocked\n", candidates);
    }
    if (route == NULL) {
        int slot = -1;
        memset(req, 0, sizeof(req));
        n = read_from_ledger(dead, ftid, req, sizeof(req), &slot);
        dprintf(fd, "  ledger: slot %d, read %ld bytes\n", slot, n);
        if (n > 0) {
            route = "ledger";
        }
    }
    if (route != NULL) {
        if (save_case(c, n) == -1) {
            dprintf(fd, "  case persistence failed: %s\n", strerror(errno));
        } else {
            dprintf(fd, "  RECOVERED via %s: %ld bytes -> %s/case-%d.bin\n", route, n, spool_dir, c);
        }
    } else {
        dprintf(fd, "  LOST: request not recovered\n");
    }
    fsync(fd);
    struct service *s = find_service((pid_t)(dead & 0xffffffff), false);
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
    if (cont_term(dead) == -1) {
        dprintf(fd, "  cont_term failed: %s\n", strerror(errno));
        fsync(fd);
    }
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
        int num;
        if (sscanf(e->d_name, "case-%d.bin", &num) == 1 && num > max) {
            max = num;
        }
    }
    closedir(d);
    return max + 1;
}

int main(int argc, char **argv) {
    const char *spool = argc > 1 ? argv[1] : "/var/reprieve";
    if (mkdir(spool, 0755) == -1 && errno != EEXIST) {
        perror(spool);
        return 1;
    }
    snprintf(spool_dir, sizeof(spool_dir), "%s", spool);
    char logpath[320];
    snprintf(logpath, sizeof(logpath), "%s/reprieved.log", spool_dir);
    log_fd = open(logpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (log_fd == -1) {
        perror(logpath);
        return 1;
    }
    int c = next_case_number(spool_dir);

    name_attach_t *att = name_attach(NULL, REPRIEVE_SUP_NAME, 0);
    if (att == NULL) {
        perror("name_attach");
        return 1;
    }
    int coid = ConnectAttach(0, 0, att->chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        perror("ConnectAttach");
        return 1;
    }
    if (register_dumper_event(coid) == -1) {
        if (errno == EBUSY) {
            fprintf(stderr, "reprieved: the dumper slot is held by another process; stop it first\n");
        } else {
            perror("register dumper event");
        }
        return 1;
    }
    printf("reprieved: holding the dumper slot; spool %s; next case %d\nREADY\n", spool_dir, c);
    fflush(stdout);

    for (;;) {
        union {
            struct _pulse pulse;
            uint16_t type;
            reprieve_register_msg_t reg;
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
                handle_case(c++, (pid64_t)msg.pulse.value.sival_long);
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
            struct service *s = find_service(info.pid, true);
            if (s == NULL) {
                MsgError(rcvid, ENOSPC);
                continue;
            }
            s->pid = info.pid;
            s->addr = msg.reg.addr;
            s->stride = msg.reg.stride;
            s->nslots = msg.reg.nslots;
            MsgReply(rcvid, EOK, NULL, 0);
        } else {
            MsgError(rcvid, ENOSYS);
        }
    }
}
