/*
 * Demonstration client for the resource-manager victim: writes a tag file to
 * /dev/radio with plain POSIX open()/write(). libc turns the write into an
 * _IO_WRITE message. With a delay >= 0 a second thread does the write and the
 * process _exits that many microseconds later (hit and run); a negative delay
 * waits for the result, for at most RADIO_WRITE_TIMEOUT_S seconds (default 30):
 * a service that does not answer in that time gets one line, "no reply within
 * N s", and exit status 3, so the caller never waits for ever. With "devctl" as
 * argv[3], the tag goes through
 * devctl(RADIO_DCMD_PARSE_TAG) instead.
 * Usage: radio_rm_write <tagfile> <delay_us> [devctl]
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
#include "radio.h"
#include "reprieve.h"

static unsigned char buf[REPRIEVE_REQUEST_MAX + 1]; /* one byte over the service's limit, to try it */
static size_t n;
static int fd;
static int use_devctl;

/* Seconds to wait for the answer: RADIO_WRITE_TIMEOUT_S when it is a positive
 * number, else 30. */
static long reply_timeout_s(void) {
    const char *v = getenv("RADIO_WRITE_TIMEOUT_S");
    long s = v != NULL ? atol(v) : 0;
    return s > 0 ? s : 30;
}

static void *writer(void *arg) {
    (void)arg;
    if (use_devctl) {
        int r = devctl(fd, RADIO_DCMD_PARSE_TAG, buf, n, NULL);
        printf("radio_rm_write: devctl %s\n", r == EOK ? "ok" : strerror(r));
        return NULL;
    }
    ssize_t w = write(fd, buf, n);
    if (w == -1) {
        printf("radio_rm_write: write failed: %s\n", strerror(errno));
    } else {
        printf("radio_rm_write: wrote %zd bytes\n", w);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: radio_rm_write <tagfile> <delay_us>\n");
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) {
        perror(argv[1]);
        return 1;
    }
    n = fread(buf, 1, sizeof(buf), f);
    if (n == sizeof(buf) && fgetc(f) != EOF) {
        fprintf(stderr, "%s: larger than one request plus one byte\n", argv[1]);
        fclose(f);
        return 1;
    }
    fclose(f);
    long delay_us = atol(argv[2]);
    use_devctl = argc > 3 && strcmp(argv[3], "devctl") == 0;
    fd = open("/dev/radio", O_WRONLY);
    if (fd == -1) {
        perror("/dev/radio");
        return 1;
    }
    pthread_t t;
    int r = pthread_create(&t, NULL, writer, NULL);
    if (r != 0) {
        fprintf(stderr, "radio_rm_write: pthread_create failed: %s\n", strerror(r));
        return 1;
    }
    if (delay_us < 0) {
        /* Bounded: the join gives up after the timeout and the process leaves
         * without the answer. A process cannot finish leaving while its
         * request is still with a service that never takes it back, so the
         * caller's own bound (build/campaign_trials.sh's watchdog) is the last
         * one; this line says why the wait ended. */
        long timeout_s = reply_timeout_s();
        struct timespec deadline;
        if (clock_gettime(CLOCK_MONOTONIC, &deadline) == -1) {
            perror("radio_rm_write: clock_gettime failed");
            return 1;
        }
        deadline.tv_sec += timeout_s;
        r = pthread_timedjoin_monotonic(t, NULL, &deadline);
        if (r == ETIMEDOUT) {
            printf("radio_rm_write: no reply within %ld s\n", timeout_s);
            fflush(stdout);
            _exit(3);
        }
        if (r != 0) {
            fprintf(stderr, "radio_rm_write: join failed: %s\n", strerror(r));
            return 1;
        }
        return 0;
    }
    if (delay_us > 0) {
        usleep((useconds_t)delay_us);
    }
    _exit(0);
}
