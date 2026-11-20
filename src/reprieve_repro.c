/*
 * reprieve-repro - the item 3 re-proof engine.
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
 * Usage: reprieve-repro <exe> <request.bin> [-runs N] [-timeout MS] [-min] [-budget B]
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "reprieve.h"
#include "sha256.h"

#define MAX_REQ REPRIEVE_LEDGER_BYTES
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

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int usleep_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000};
    return nanosleep(&ts, NULL);
}

/* Is a waitpid status a death by one of the fault signals the rewind and the
 * crash path both treat as a kill? */
static bool is_fault(pid_t pid) {
    int st;
    if (waitpid(pid, &st, WNOHANG) <= 0) {
        return false;
    }
    if (WIFSIGNALED(st)) {
        int sig = WTERMSIG(st);
        return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE;
    }
    return false;
}

/* Spawn one copy of the binary mounting a private device. Returns its pid, or
 * -1 with errno. The copy is a bare vulnerable binary: no ledger, no door. */
static pid_t spawn_copy(void) {
    /* execvp searches PATH (e.g. /proc/boot:/system/bin), where the demon
     * binary does not live. Resolve a relative name against the working
     * directory once, so the copy is the same file the caller named. */
    static char exe_path[320];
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
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        /* The copy inherits no descriptors and mounts a private device, so a
         * crashing re-run can touch nothing but that path. It is not dropped
         * to nobody: mounting a /dev pathname needs a uid resmgr_attach will
         * serve (a confined security type for this copy is the separate secpol
         * lane, not this executable). */
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, 0);
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull > 2) {
                close(devnull);
            }
        }
        char arg_dev[80];
        snprintf(arg_dev, sizeof(arg_dev), "dev=%s", devname);
        char *argv[] = {exe_path, arg_dev, NULL};
        execv(exe_path, argv);
        _exit(127);
    }
    return pid;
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

/*
 * One clean-start trial: spawn a copy, wait for its device, write the request,
 * and wait up to timeout for the copy to die. Returns:
 *   1  the copy died by a fault signal (crashed)
 *   0  it survived (alive at timeout, or exited cleanly)
 *  -1  it could not be driven (spawn or device failure): not a crash
 */
static int trial(const unsigned char *req, long len, long timeout) {
    /* a fresh name per run: a copy that crashed leaves its /dev node behind,
     * and re-attaching the same name (or writing a stale node without a live
     * server) can hang the re-proof forever */
    snprintf(devname, sizeof(devname), "/dev/repro-%ld-%ld", (long)getpid(), trial_seq++);
    pid_t pid = spawn_copy();
    if (pid < 0) {
        return -1;
    }
    if (wait_for_device(1500) == -1) {
        kill_copy(pid);
        return -1;
    }
    int fd = open(devname, O_WRONLY);
    if (fd >= 0) {
        /* The write blocks for the copy's reply; a crash returns an error and
         * kills the copy, which is the outcome we count. Its errno is ignored:
         * the copy's fate is what matters. */
        (void)write(fd, req, (size_t)len);
        close(fd);
    }
    long end = now_ms() + timeout;
    while (now_ms() < end) {
        if (is_fault(pid)) {
            return 1;
        }
        usleep_ms(10);
    }
    if (is_fault(pid)) {
        return 1;
    }
    if (waitpid(pid, NULL, WNOHANG) == 0) {
        /* still alive when the budget ran out: it did not crash */
        kill_copy(pid);
        return 0;
    }
    return 0;
}

/* The minimisation predicate: does one clean-start run of this request crash?
 * Bounded by *budget, which the caller passes down and conserves. */
static int predicate(const unsigned char *req, long len, int *budget) {
    if (*budget <= 0) {
        return 0;
    }
    (*budget)--;
    return trial(req, len, PRED_TIMEOUT_MS) == 1;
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
            "usage: reprieve-repro <exe> <request.bin> [-runs N] [-timeout MS] [-min] [-budget B]\n");
}

int main(int argc, char **argv) {
    int runs = DEFAULT_RUNS;
    int budget = DEFAULT_BUDGET;
    bool do_min = false;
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
            timeout_ms = atol(argv[i] + 9);
        } else if (strncmp(argv[i], "-budget=", 8) == 0) {
            budget = atoi(argv[i] + 8);
        } else {
            print_usage();
            return 2;
        }
    }
    if (runs < 1) {
        runs = 1;
    }

    int f = open(reqfile, O_RDONLY);
    if (f == -1) {
        perror(reqfile);
        return 1;
    }
    unsigned char req[MAX_REQ];
    long len = 0;
    ssize_t n;
    while (len < (long)sizeof(req) && (n = read(f, req + len, sizeof(req) - (size_t)len)) > 0) {
        len += n;
    }
    close(f);

    /* one private device per trial, set in trial(); devname is filled there */

    int crashes = 0, undriven = 0;
    for (int i = 0; i < runs; i++) {
        int r = trial(req, len, timeout_ms);
        if (r == 1) {
            crashes++;
        } else if (r == -1) {
            undriven++;
        }
    }

    const char *verdict;
    if (crashes == runs) {
        verdict = "FATAL ALONE";
    } else if (crashes == 0) {
        verdict = "NOT REPRODUCED";
    } else {
        verdict = "STATE-DEPENDENT";
    }
    printf("verdict %s\n", verdict);
    printf("crashes %d/%d\n", crashes, runs);
    if (undriven > 0) {
        printf("undriven %d\n", undriven);
    }
    fflush(stdout);

    if (do_min && verdict[0] == 'F') {
        /* the verdict above did not touch the budget; the search may use it all */
        long minlen = minimise(req, len, &budget);
        uint8_t digest[32];
        char hex[65];
        sha256(req, (size_t)minlen, digest);
        sha256_hex(digest, hex);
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
        printf("minimised %ld %s\n", minlen, hex);
        printf("file %s\n", minpath);
        fflush(stdout);
    }
    return 0;
}
