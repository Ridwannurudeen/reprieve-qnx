/*
 * Send one file to a resource manager as one request: a single write(), or a
 * single devctl() with -d. Prints "ok <bytes>" or "error <reason>" and exits
 * 0 or 1. With -x ms the request runs on a second thread and the process exits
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
#include <unistd.h>
#include "reprieve.h"

static unsigned char buf[REPRIEVE_REQUEST_MAX];
static size_t n;
static int fd;
static int use_devctl;
static unsigned dcmd;
static int result = 1;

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
            exit_ms = atol(optarg);
        } else if (opt == 'd') {
            dcmd = (unsigned)strtoul(optarg, NULL, 0);
            use_devctl = 1;
        } else {
            bad = 1;
        }
    }
    if (bad || argc - optind != 2) {
        fprintf(stderr, "usage: rm_send [-x ms] [-d dcmd] <path> <file>\n");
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
    fd = open(argv[optind], O_WRONLY);
    if (fd == -1) {
        printf("error %s\n", strerror(errno));
        return 1;
    }
    pthread_t t;
    int r = pthread_create(&t, NULL, sender, NULL);
    if (r != EOK) {
        printf("error %s\n", strerror(r));
        return 1;
    }
    if (exit_ms < 0) {
        pthread_join(t, NULL);
        return result;
    }
    usleep((useconds_t)exit_ms * 1000);
    _exit(0);
}
