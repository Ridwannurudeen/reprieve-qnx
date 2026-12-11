/*
 * reprieve-repro - the re-proof engine.
 *
 * Runs the exact recovered request against N clean starts of the binary that
 * crashed and classes the result:
 *   FATAL ALONE     N/N clean starts died by a fault signal.
 *   STATE-DEPENDENT some crashed, some did not.
 *   NOT REPRODUCED  none crashed.
 * With -min, a FATAL ALONE request is then delta-debugged down to the smallest
 * still-crashing input the bounded search finds, and that is written to
 * <request.bin>.min. The re-proof runs here, in its own process, so it never
 * stalls the supervisor (which holds the dumper slot). It never touches the
 * live /dev/radio: each copy mounts a private device name and parses the
 * request through the same code path the crash came from.
 *
 * Usage: reprieve-repro <exe> <request.bin> [-runs=N] [-timeout=MS] [-min] [-budget=B] [-report=case]
 *        reprieve-repro -serve
 *
 * With -serve it is the pre-admission check's trial engine (reprieved -A): it
 * asks the supervisor for one request at a time (REPRIEVE_MSG_TRIAL), runs it
 * against one trial copy, and reports the outcome with its next ask. Its copies
 * draw their uids from the trial range, not the re-proof's.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <secpol/secpol.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "reprieve.h"
#include "sha256.h"

extern char **environ;

#define MAX_REQ REPRIEVE_REQUEST_MAX
#define DEFAULT_RUNS 3
#define DEFAULT_TIMEOUT_MS 2000
#define DEFAULT_BUDGET 200

static const char *exe;
static char devname[64];
static long timeout_ms = DEFAULT_TIMEOUT_MS;
/* A predicate run needs to know only "did it crash". A NULL-deref fault is
 * immediate, so a copy alive after this short window is a survive; using the
 * full timeout here would make a long minimisation wait out every candidate
 * that is not a crash. */
#define PRED_TIMEOUT_MS 400
static long trial_seq;
/* With -report, the supervisor's channel: it checks each copy runs the
 * executable the case is bound to before the copy's outcome counts. -1 until
 * opened, and in standalone use (no -report) no check is made. */
static int sup_coid = -1;
static bool check_copies;/* The next copy uid in the reserved range: each copy gets its own, cycling. */
static long copy_seq;
/* The copies' uid range: the re-proof's, or the trial engine's with -serve. */
static uid_t copy_uid_base = REPRIEVE_REPRO_COPY_UID_BASE;
static uid_t copy_uid_count = REPRIEVE_REPRO_COPY_UID_COUNT;
/* The path a copy is started from, resolved from exe once per executable. */
static char exe_path[320];
/* The trial engine waits this long for a late death after a copy answered,
 * instead of a second full timeout, so an answered request is not held. */
#define SERVE_LATE_MS 50

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int usleep_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000};
    return nanosleep(&ts, NULL);
}

/* Classify one dead copy's waitpid status:
 *    1  died by a fault signal (SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT): a crash;
 *   -1  died by any other signal (killed before it parsed): not a crash and
 *       not a survive — the run was not driven to an outcome;
 *    0  exited cleanly: a survive. */
static int fault_signo; /* the signal of the last copy classified a crash */

static int classify_death(int st) {
    if (WIFSIGNALED(st)) {
        int sig = WTERMSIG(st);
        if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE ||
            sig == SIGABRT) {
            fault_signo = sig;
            return 1;
        }
        return -1;
    }
    return 0;
}

/* Is an enforced security policy in effect? On the plain image the answer is
 * no, and the re-proof and its copies keep the supervisor's credentials exactly
 * as before; the type/uid transition is an enforcing-image concern only. A
 * policy id that cannot be read counts as a policy in force: fail closed. */
static bool policy_active(void) {
    uint32_t id = 0;
    return secpol_get_policy_id(&id) != 0 || id != SECPOL_POLICY_ID_NO_POLICY;
}

/* Spawn one copy of the binary mounting a private device. Returns its pid, or
 * -1 with errno. The copy is a bare vulnerable binary: no ledger, no door. It
 * is contained with posix_spawn (no fork) and RLIMIT_CORE=0 set in this parent
 * first, so a faulting copy dies by its signal without firing the dumper event
 * or leaving a core. On an enforcing image each copy gets its own least-
 * privilege type (reprieve_repro_copy_t) and uid, set at spawn; if either
 * cannot be set the copy is not spawned at all, so it can never run the
 * untrusted parse with the re-proof's own grants. On an enforcing image each
 * copy also draws its own uid from a reserved range, cycling, so within one
 * engine no copy shares a uid with an earlier copy still alive; the supervisor
 * (reprieved.c) refuses a re-proof while any re-proof uid lives, which is what
 * keeps a copy left alive by a dead re-proof from colliding. */
static pid_t spawn_copy(void) {
    /* execvp searches PATH (e.g. /proc/boot:/system/bin), where the demon
     * binary does not live. Resolve a relative name against the working
     * directory once, so the copy is the same file the caller named. */
    if (exe_path[0] == '\0') {
        if (strchr(exe, '/') != NULL) {
            snprintf(exe_path, sizeof(exe_path), "%s", exe);
        } else {
            char cwd[256];
            if (getcwd(cwd, sizeof(cwd)) == NULL) {
                snprintf(cwd, sizeof(cwd), ".");
            }
            snprintf(exe_path, sizeof(exe_path), "%s/%s", cwd, exe);
        }
    }

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    /* The copy inherits no stream descriptors: a crashing re-run must touch
     * nothing but its private device path, and needs no /dev/null, no spool
     * and no supervisor channel. */
    posix_spawn_file_actions_addclose(&fa, 0);
    posix_spawn_file_actions_addclose(&fa, 1);
    posix_spawn_file_actions_addclose(&fa, 2);

    posix_spawnattr_t attr;
    int serr = posix_spawnattr_init(&attr);
    if (serr != 0) {
        posix_spawn_file_actions_destroy(&fa);
        errno = serr;
        return -1;
    }
    if (policy_active()) {
        uid_t copy_uid = copy_uid_base + (uid_t)(copy_seq++ % copy_uid_count);
        serr = posix_spawnattr_setcred(&attr, copy_uid, REPRIEVE_REPRO_GID);
        if (serr == 0 && secpol_posix_spawnattr_settypeid(NULL, &attr, "reprieve_repro_copy_t", SECPOL_TYPE_NAME) == -1) {
            serr = errno != 0 ? errno : EINVAL;
        }
        uint32_t xf = 0;
        if (serr == 0) {
            serr = posix_spawnattr_getxflags(&attr, &xf);
        }
        if (serr == 0) {
            serr = posix_spawnattr_setxflags(&attr, xf | POSIX_SPAWN_SETCRED);
        }
    }
    if (serr != 0) {
        fprintf(stderr, "reprieve-repro: copy not spawned: type/uid not set: %s\n", strerror(serr));
        posix_spawnattr_destroy(&attr);
        posix_spawn_file_actions_destroy(&fa);
        errno = serr;
        return -1;
    }

    /* No core dump: a faulting copy must die by its signal, not fire the system
     * coredump event, which reprieved (the dumper-slot holder) would otherwise
     * intercept and could mistake for a real service fault. Lowering the limit
     * needs no ability, and this engine never raises it again, so it holds no
     * rlimit grant; a dead engine is covered by the death pulse, not by a core. */
    struct rlimit rl = {0, 0};
    if (setrlimit(RLIMIT_CORE, &rl) == -1) {
        /* a copy that could dump a core would fire the dumper event and could be
         * taken for a service fault: do not spawn it */
        int saved = errno;
        fprintf(stderr, "reprieve-repro: RLIMIT_CORE=0 not set: %s; copy not spawned\n", strerror(saved));
        posix_spawnattr_destroy(&attr);
        posix_spawn_file_actions_destroy(&fa);
        errno = saved;
        return -1;
    }

    char arg_dev[80];
    snprintf(arg_dev, sizeof(arg_dev), "dev=%s", devname);
    char *argv[] = {exe_path, arg_dev, "nodoor", NULL};
    pid_t pid;
    int err = posix_spawn(&pid, exe_path, &fa, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    if (err != 0) {
        errno = err;
        return -1;
    }
    return pid;
}

/* Is this copy running the executable the case is bound to? Asked of the
 * supervisor, which digests the copy's mapped code; a copy that is not (the
 * file at the path was replaced) or a check that cannot be made is not driven. */
static bool copy_is_bound_binary(pid_t pid) {
    if (!check_copies) {
        return true;
    }
    if (sup_coid == -1) {
        return false;
    }
    reprieve_copy_msg_t m = {.type = REPRIEVE_MSG_COPY, .pid = (int32_t)pid};
    return MsgSend(sup_coid, &m, sizeof(m), NULL, 0) != -1;
}

/* Wait until the copy's private device exists, so a write reaches a mounted
 * resource manager. Returns 0, or -1 if it never appears in ms. */
static int wait_for_device(long ms) {
    long end = now_ms() + ms;
    while (access(devname, F_OK) != 0 && now_ms() < end) {
        usleep_ms(10);
    }
    return access(devname, F_OK) == 0 ? 0 : -1;
}

static void kill_copy(pid_t pid) {
    if (pid > 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
}

/* The copy write is a message send that blocks until the copy's resource
 * manager replies (which it does only after the parse). It is run on a helper
 * thread so the trial thread can bound the wait and kill a copy that hangs in
 * its parse: a resource-manager channel unblocks a blocked sender only on
 * _NTO_CHF_UNBLOCK, which the server must answer, and a server stuck in its
 * parse never does, so no alarm on the writer can bound the wait. */
struct write_task {
    int fd;
    const unsigned char *req;
    size_t len;
    _Atomic int done;
    ssize_t n;
    int err;
};

static void *write_copy(void *arg) {
    struct write_task *t = arg;
    t->n = write(t->fd, t->req, t->len);
    t->err = errno;
    t->done = 1;
    return NULL;
}

/*
 * One clean-start trial: spawn a copy, wait for its device, write the request,
 * wait up to timeout for the copy to answer, then up to late ms more for it to
 * die. Returns:
 *   1  the copy died by a fault signal (crashed)
 *   0  it survived (alive at the end, or exited cleanly)
 *   2  it hung: the request reached it and no answer came within timeout
 *  -1  it could not be driven to an outcome (spawn, device or open failure, a
 *      device name the copy does not serve, or a copy killed by a non-fault
 *      signal): not a crash, and never a survive
 * The re-proof counts 2 as undriven, as it always has.
 */
static int trial(const unsigned char *req, long len, long timeout, long late) {
    /* a fresh name per run: a copy that crashed leaves its /dev node behind,
     * and re-attaching the same name (or writing a stale node without a live
     * server) can hang the re-proof forever */
    snprintf(devname, sizeof(devname), "/dev/repro/%ld-%ld", (long)getpid(), trial_seq++);
    pid_t pid = spawn_copy();
    if (pid < 0) {
        return -1;
    }
    if (wait_for_device(1500) == -1) {
        kill_copy(pid);
        return -1;
    }
    int fd = open(devname, O_WRONLY);
    if (fd < 0) {
        /* The request never reached the copy, so its survival proves nothing:
         * counted undriven (UNPROVEN), never NOT REPRODUCED. */
        kill_copy(pid);
        return -1;
    }
    /* The name must reach the copy itself. A node some other server answers
     * (the process manager's directory over a deeper mount, or a name taken by
     * another process) would never pass the request to the copy. */
    struct _server_info si;
    if (ConnectServerInfo(0, fd, &si) != fd || si.pid != pid) {
        close(fd);
        kill_copy(pid);
        return -1;
    }
    if (!copy_is_bound_binary(pid)) {
        close(fd);
        kill_copy(pid);
        return -1;
    }
    /* Bound the copy write: it is a message send waiting on the copy's reply,
     * which arrives only after its parse. A copy that hangs in the parse must
     * not stall this engine (and so the serialised import queue). The write
     * runs on a helper thread while this thread enforces the deadline. */
    struct write_task wt = {fd, req, (size_t)len, 0, -1, 0};
    pthread_t wthr;
    if (pthread_create(&wthr, NULL, write_copy, &wt) != 0) {
        close(fd);
        kill_copy(pid);
        return -1;
    }
    long end = now_ms() + timeout;
    int st;
    while (!wt.done && now_ms() < end) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            /* The copy died while the write was in flight; the helper thread's
             * write unblocks as the channel tears down. */
            pthread_join(wthr, NULL);
            close(fd);
            return classify_death(st);
        }
        usleep_ms(5);
    }
    if (!wt.done) {
        /* The deadline passed with no reply: the copy is hung in its parse.
         * Kill it (which unblocks the helper's write). */
        kill_copy(pid);
        pthread_join(wthr, NULL);
        close(fd);
        return 2;
    }
    pthread_join(wthr, NULL);
    close(fd);
    if (wt.n < 0) {
        /* The write failed. A copy that died mid-parse is reaped (the zombie
         * may take a moment to appear) and classified by its signal; a copy
         * that answered with an errno and stayed alive is killed and reaped
         * here, so no copy outlives its trial and the run is undriven. */
        pid_t r;
        int k = 0;
        while ((r = waitpid(pid, &st, WNOHANG)) == 0 && k < 100) {
            usleep_ms(5);
            k++;
        }
        if (r == pid) {
            return classify_death(st);
        }
        kill_copy(pid);
        return -1;
    }
    /* The copy replied, so the request parsed without crashing. Give it a
     * further window to die a late death, then reap it as a survive. For the
     * re-proof this is the full timeout, the same post-write window used before
     * the write bound, and it keeps a surviving copy alive long enough for the
     * trials' live identity check. */
    end = now_ms() + late;
    while (now_ms() < end) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            return classify_death(st);
        }
        usleep_ms(10);
    }
    if (waitpid(pid, &st, WNOHANG) == pid) {
        return classify_death(st);
    }
    kill_copy(pid); /* still alive: it survived; reap it */
    return 0;
}

/* The minimisation predicate: does one clean-start run of this request crash?
 * Bounded by *budget, which the caller passes down and conserves. */
static int predicate(const unsigned char *req, long len, int *budget) {
    if (*budget <= 0) {
        return 0;
    }
    (*budget)--;
    return trial(req, len, PRED_TIMEOUT_MS, PRED_TIMEOUT_MS) == 1;
}

/* Delta-debugge the request to the smallest still-crashing input the budget
 * allows (Zeller's ddmin, byte string, heuristic minimum). Returns the new
 * length; the bytes are kept in req. */
static long minimise(unsigned char *req, long len, int *budget) {
    long n = 2;
    while (len >= 2 && *budget > 0) {
        if (n > len) {
            n = len;
        }
        unsigned long chunk = (unsigned long)(len + n - 1) / (unsigned long)n;
        bool reduced = false;
        long start = 0;
        while (start < len && *budget > 0) {
            long cut = start + (long)chunk;
            if (cut > len) {
                cut = len;
            }
            /* candidate: req with [start, cut) removed */
            long clen = len - (cut - start);
            unsigned char cand[MAX_REQ];
            memcpy(cand, req, (size_t)start);
            memcpy(cand + start, req + cut, (size_t)(len - cut));
            if (predicate(cand, clen, budget)) {
                memmove(req + start, req + cut, (size_t)(len - cut));
                len = clen;
                n = n > 2 ? n - 1 : 2;
                reduced = true;
                /* the byte at start is now the one after the cut; retry it */
            } else {
                start += chunk;
            }
        }
        if (!reduced) {
            /* no chunk this granularity could go; coarsen it */
            if (n >= len) {
                break;
            }
            n = n * 2;
        }
    }
    return len;
}

static void print_usage(void) {
    fprintf(stderr,
            "usage: reprieve-repro <exe> <request.bin> [-runs=N] [-timeout=MS] [-min] [-budget=B] [-report=case]\n"
            "       reprieve-repro -serve\n");
}

/* -serve: the pre-admission check's trial engine. It asks the supervisor for a
 * job, runs the request against one trial copy of the executable the
 * supervisor names (the supervisor checks the copy runs that executable before
 * its outcome counts), and reports the outcome with its next ask. The copy's
 * answer is bounded by the re-proof's timeout; a copy that answered is given
 * only a short window to die late, so an answered request is not held. Runs
 * until the supervisor stops answering. */
static int serve(void) {
    copy_uid_base = REPRIEVE_TRIAL_COPY_UID_BASE;
    copy_uid_count = REPRIEVE_TRIAL_COPY_UID_COUNT;
    check_copies = true;
    sup_coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (sup_coid == -1) {
        fprintf(stderr, "reprieve-repro: name_open(%s) failed: %s\n", REPRIEVE_SUP_NAME, strerror(errno));
        return 1;
    }
    static reprieve_trial_job_t job;
    static unsigned char req[MAX_REQ];
    reprieve_trial_msg_t m = {.type = REPRIEVE_MSG_TRIAL, .job = 0, .outcome = REPRIEVE_TRIAL_NONE};
    for (;;) {
        iov_t siov, riov[2];
        SETIOV(&siov, &m, sizeof(m));
        SETIOV(&riov[0], &job, sizeof(job));
        SETIOV(&riov[1], req, sizeof(req));
        memset(&job, 0, sizeof(job));
        if (MsgSendv(sup_coid, &siov, 1, riov, 2) == -1) {
            fprintf(stderr, "reprieve-repro: -serve: %s\n", strerror(errno));
            return 1;
        }
        m.job = job.job;
        m.signo = 0;
        if (job.len == 0 || job.len > MAX_REQ || memchr(job.exe, '\0', sizeof(job.exe)) == NULL) {
            m.outcome = REPRIEVE_TRIAL_UNDRIVEN;
        } else {
            exe = job.exe;
            exe_path[0] = '\0';
            int r = trial(req, (long)job.len, timeout_ms, SERVE_LATE_MS);
            m.outcome = r == 1   ? REPRIEVE_TRIAL_FAULTED
                        : r == 0 ? REPRIEVE_TRIAL_ANSWERED
                        : r == 2 ? REPRIEVE_TRIAL_HUNG
                                 : REPRIEVE_TRIAL_UNDRIVEN;
            if (r == 1) {
                m.signo = fault_signo;
            }
        }
        printf("job %u: %u bytes: %s\n", (unsigned)m.job, (unsigned)job.len,
               m.outcome == REPRIEVE_TRIAL_FAULTED    ? "faulted"
               : m.outcome == REPRIEVE_TRIAL_ANSWERED ? "answered"
               : m.outcome == REPRIEVE_TRIAL_HUNG     ? "hung"
                                                      : "undriven");
        fflush(stdout);
    }
}

int main(int argc, char **argv) {
    /* reprieved ignores SIGCHLD (it never waitpids its posix_spawn'd children);
     * that disposition survives the spawn and exec, and under it the copies
     * spawned here are reaped automatically, so waitpid never observes their
     * fault signal. The re-proof must see each copy's death, so reset it. */
    signal(SIGCHLD, SIG_DFL);
    if (argc == 2 && strcmp(argv[1], "-serve") == 0) {
        return serve();
    }
    int runs = DEFAULT_RUNS;
    int budget = DEFAULT_BUDGET;
    bool do_min = false;
    int report_case = -1; /* -report=<case>: send the verdict back to reprieved */
    if (argc < 3) {
        print_usage();
        return 2;
    }
    exe = argv[1];
    const char *reqfile = argv[2];
    for (int i = 3; i < argc; i++) {
        if (strncmp(argv[i], "-runs=", 6) == 0) {
            runs = atoi(argv[i] + 6);
        } else if (strcmp(argv[i], "-min") == 0) {
            do_min = true;
        } else if (strncmp(argv[i], "-timeout=", 9) == 0) {
            char *end;
            timeout_ms = strtol(argv[i] + 9, &end, 10);
            if (end == argv[i] + 9 || *end != '\0' || timeout_ms <= 0) {
                fprintf(stderr, "reprieve-repro: -timeout needs a number of milliseconds above 0\n");
                return 2;
            }
        } else if (strncmp(argv[i], "-budget=", 8) == 0) {
            budget = atoi(argv[i] + 8);
        } else if (strncmp(argv[i], "-report=", 8) == 0) {
            report_case = atoi(argv[i] + 8);
        } else {
            print_usage();
            return 2;
        }
    }
    if (runs < 1) {
        runs = 1;
    }
    if (report_case >= 0) {
        check_copies = true;
        sup_coid = name_open(REPRIEVE_SUP_NAME, 0);
        if (sup_coid == -1) {
            fprintf(stderr, "reprieve-repro: name_open(%s) failed: %s\n", REPRIEVE_SUP_NAME, strerror(errno));
        }
    }
    int f = open(reqfile, O_RDONLY);
    if (f == -1) {
        perror(reqfile);
        return 1;
    }
    unsigned char req[MAX_REQ];
    long len = 0;
    ssize_t n = 0;
    while (len < (long)sizeof(req) && (n = read(f, req + len, sizeof(req) - (size_t)len)) > 0) {
        len += n;
    }
    /* A read error must not silently drive a truncated request, and an empty
     * request has nothing to re-prove: both are the caller's error, never a
     * verdict. */
    if (n < 0 || len == 0) {
        if (n < 0) {
            perror(reqfile);
        } else {
            fprintf(stderr, "reprieve-repro: %s: empty request\n", reqfile);
        }
        close(f);
        return 1;
    }
    close(f);

    /* one private device per trial, set in trial(); devname is filled there */

    int crashes = 0, undriven = 0;
    for (int i = 0; i < runs; i++) {
        int r = trial(req, len, timeout_ms, timeout_ms);
        if (r == 1) {
            crashes++;
        } else if (r != 0) {
            undriven++;
        }
    }

    const char *verdict;
    int verdict_code;
    if (crashes == runs) {
        verdict = "FATAL ALONE";
        verdict_code = REPRIEVE_VERDICT_FATAL_ALONE;
    } else if (undriven > 0) {
        /* At least one clean start could not run, so neither "reproduced" nor
         * "not reproduced" is honest: the case is left UNPROVEN. */
        verdict = "UNPROVEN";
        verdict_code = REPRIEVE_VERDICT_UNDRIVEN;
    } else if (crashes == 0) {
        verdict = "NOT REPRODUCED";
        verdict_code = REPRIEVE_VERDICT_NOT_REPRODUCED;
    } else {
        verdict = "STATE-DEPENDENT";
        verdict_code = REPRIEVE_VERDICT_STATE_DEPENDENT;
    }
    printf("verdict %s\n", verdict);
    printf("crashes %d/%d\n", crashes, runs);
    if (undriven > 0) {
        printf("undriven %d\n", undriven);
    }
    fflush(stdout);

    long minlen = len;
    if (do_min && verdict_code == REPRIEVE_VERDICT_FATAL_ALONE) {
        /* the verdict above did not touch the budget; the search may use it all */
        minlen = minimise(req, len, &budget);
        uint8_t digest[32];
        char hex[65];
        sha256(req, (size_t)minlen, digest);
        sha256_hex(digest, hex);
        printf("minimised %ld %s\n", minlen, hex);
        fflush(stdout);
        if (report_case < 0) {
            /* standalone: write the .min next to the request */
            char minpath[320];
            snprintf(minpath, sizeof(minpath), "%s.min", reqfile);
            int mf = open(minpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (mf == -1) {
                perror(minpath);
                return 1;
            }
            if (write(mf, req, (size_t)minlen) != minlen) {
                perror("write minimised");
                close(mf);
                return 1;
            }
            close(mf);
            printf("file %s\n", minpath);
            fflush(stdout);
        }
    }

    if (report_case >= 0) {
        /* Report the verdict back to reprieved, carrying the minimised bytes
         * when FATAL ALONE so the supervisor can arm on them. The supervisor
         * owns the spool and writes the record itself. */
        reprieve_reproved_msg_t m = {
            .type = REPRIEVE_MSG_REPROVED,
            .case_no = report_case,
            .verdict = verdict_code,
            .crashes = crashes,
            .runs = runs,
            .undriven = undriven,
            .len = (verdict_code == REPRIEVE_VERDICT_FATAL_ALONE && do_min) ? (uint32_t)minlen : 0,
        };
        int coid = sup_coid;
        if (coid == -1) {
            fprintf(stderr, "reprieve-repro: no channel to %s; verdict not reported\n", REPRIEVE_SUP_NAME);
        } else {
            iov_t siov[2];
            siov[0].iov_base = &m;
            siov[0].iov_len = sizeof(m);
            siov[1].iov_base = req;
            siov[1].iov_len = m.len;
            MsgSendv(coid, siov, m.len > 0 ? 2 : 1, NULL, 0);
            name_close(coid);
        }
    }
    return 0;
}
