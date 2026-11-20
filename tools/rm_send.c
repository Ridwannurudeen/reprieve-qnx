/*
 * Send one file to a resource manager as one request: a single write(), or a
 * single devctl() with -d. Prints the answer, "ok <bytes>" or "error <reason>",
 * and exits 0 or 1. A failure before the request is sent prints "noopen
 * <reason>" (the open was refused) or "nosend <reason>" and exits 2, as does a
 * usage error. With -x ms the request runs on a second thread and the process exits
 * that many milliseconds after starting it, answered or not (hit and run).
 * Usage: rm_send [-x ms] [-d dcmd] <path> <file>
 */
#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "reprieve.h"

static unsigned char buf[REPRIEVE_REQUEST_MAX];
static size_t n;
static int fd;
static int use_devctl;
static unsigned dcmd;
static int result = 1;

/* A whole number from 0 to max, decimal or 0x hex, or -1. */
static long long number(const char *s, unsigned long long max) {
    if (s[0] < '0' || s[0] > '9') {
        return -1;
    }
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno != 0 || *end != '\0' || v > max) {
        return -1;
    }
    return (long long)v;
}

static void *sender(void *arg) {
    (void)arg;
    if (use_devctl) {
        int r = devctl(fd, dcmd, buf, n, NULL);
        if (r == EOK) {
            printf("ok %zu\n", n);
            result = 0;
        } else {
            printf("error %s\n", strerror(r));
        }
    } else {
        ssize_t w = write(fd, buf, n);
        if (w == -1) {
            printf("error %s\n", strerror(errno));
        } else {
            printf("ok %zd\n", w);
            result = 0;
        }
    }
    fflush(stdout);
    return NULL;
}

int main(int argc, char **argv) {
    long exit_ms = -1;
    int opt, bad = 0;
    while ((opt = getopt(argc, argv, "x:d:")) != -1) {
        if (opt == 'x') {
            exit_ms = (long)number(optarg, 600000);
            bad |= exit_ms < 0;
        } else if (opt == 'd') {
            long long d = number(optarg, 0xffffffffu);
            bad |= d < 0;
            dcmd = (unsigned)d;
            use_devctl = 1;
        } else {
            bad = 1;
        }
    }
    if (bad || argc - optind != 2) {
        fprintf(stderr, "usage: rm_send [-x ms, up to 600000] [-d dcmd] <path> <file>\n");
        return 2;
    }
    FILE *f = fopen(argv[optind + 1], "rb");
    if (f == NULL) {
        perror(argv[optind + 1]);
        return 2;
    }
    n = fread(buf, 1, sizeof(buf), f);
    int more = fgetc(f) != EOF;
    fclose(f);
    if (more) {
        fprintf(stderr, "%s: larger than one request (%d bytes)\n", argv[optind + 1], REPRIEVE_REQUEST_MAX);
        return 2;
    }
    /* Failures before the request is sent have their own words, so no caller
     * takes them for the service's answer. */
    fd = open(argv[optind], O_WRONLY);
    if (fd == -1) {
        printf("noopen %s\n", strerror(errno));
        return 2;
    }
    pthread_t t;
    int r = pthread_create(&t, NULL, sender, NULL);
    if (r != EOK) {
        printf("nosend %s\n", strerror(r));
        return 2;
    }
    if (exit_ms < 0) {
        pthread_join(t, NULL);
        return result;
    }
    struct timespec ts = {.tv_sec = exit_ms / 1000, .tv_nsec = (exit_ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
    _exit(0);
}
