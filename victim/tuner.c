/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 Ridwan Nurudeen
 *
 * Demonstration tuner, the untrusted sender: joins the tower's multicast group and
 * write()s each received tag to /dev/radio, so it stays REPLY-blocked while the
 * service parses it. EBADMSG is the service refusing the tag and is counted on its
 * own. Any other write error means the connection is gone (the service died): the
 * tuner reopens /dev/radio with backoff and goes on with the next tag; it never
 * resends the tag that was in flight. On SIGINT or SIGTERM it prints its counts:
 * every received tag is exactly one of ok, refused or error.
 * Usage: tuner [-g group] [-p port] [-I if_addr]
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_ERRNOS 16

static unsigned char buf[65536];
static volatile sig_atomic_t stop;
static unsigned received, ok, refused, errors, reconnects;
static struct {
    int err;
    unsigned count;
} by_errno[MAX_ERRNOS];

static void on_stop(int sig) {
    (void)sig;
    stop = 1;
}

static void count_error(int err) {
    errors++;
    for (int i = 0; i < MAX_ERRNOS; i++) {
        if (by_errno[i].err == err || by_errno[i].count == 0) {
            by_errno[i].err = err;
            by_errno[i].count++;
            return;
        }
    }
    /* more distinct errnos than slots: the total still counts it */
}

/* Open /dev/radio, retrying with a doubling backoff (20 ms up to 1 s) while the
 * service is down. Returns the fd, or -1 if asked to stop first. */
static int open_radio(void) {
    long backoff_ms = 20;
    for (;;) {
        int fd = open("/dev/radio", O_WRONLY);
        if (fd != -1) {
            return fd;
        }
        if (stop) {
            return -1;
        }
        struct timespec ts = {backoff_ms / 1000, (backoff_ms % 1000) * 1000000};
        nanosleep(&ts, NULL);
        if (backoff_ms < 1000) {
            backoff_ms *= 2;
        }
    }
}

int main(int argc, char **argv) {
    const char *group_addr = "239.255.10.1";
    const char *if_addr = "127.0.0.1";
    int port = 5010;
    int opt;
    while ((opt = getopt(argc, argv, "g:p:I:")) != -1) {
        switch (opt) {
        case 'g': group_addr = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'I': if_addr = optarg; break;
        default:
            fprintf(stderr, "usage: tuner [-g group] [-p port] [-I if_addr]\n");
            return 2;
        }
    }
    struct ip_mreq mreq;
    if (inet_aton(group_addr, &mreq.imr_multiaddr) == 0 || !IN_MULTICAST(ntohl(mreq.imr_multiaddr.s_addr)) ||
        inet_aton(if_addr, &mreq.imr_interface) == 0) {
        fprintf(stderr, "tuner: bad group %s or interface %s\n", group_addr, if_addr);
        return 2;
    }

    /* No SA_RESTART: a stop signal must break the blocking recv. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == -1) {
        perror("tuner: socket");
        return 1;
    }
    int on = 1;
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port = htons((uint16_t)port);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1 ||
        bind(s, (struct sockaddr *)&local, sizeof(local)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == -1) {
        perror("tuner: join group");
        return 1;
    }

    int fd = open_radio();
    if (fd != -1) {
        printf("tuner: uid %d, joined %s:%d via %s, /dev/radio open\n", (int)getuid(), group_addr, port, if_addr);
        fflush(stdout);
    }
    while (fd != -1 && !stop) {
        ssize_t n = recv(s, buf, sizeof(buf), 0);
        if (n == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("tuner: recv");
            return 1;
        }
        received++;
        if (write(fd, buf, (size_t)n) != -1) {
            ok++;
            printf("tuner: tag %u (%zd bytes): ok\n", received, n);
        } else if (errno == EBADMSG) {
            refused++;
            printf("tuner: tag %u (%zd bytes): REFUSED by the service\n", received, n);
        } else {
            int err = errno;
            count_error(err);
            printf("tuner: tag %u (%zd bytes): error %d (%s); reopening /dev/radio\n", received, n, err,
                   strerror(err));
            fflush(stdout);
            close(fd);
            fd = open_radio();
            if (fd != -1) {
                reconnects++;
                printf("tuner: /dev/radio reopened (reconnect %u)\n", reconnects);
            }
        }
        fflush(stdout);
    }
    if (fd != -1) {
        close(fd);
    }
    printf("TUNER received=%u ok=%u refused=%u errors=%u reconnects=%u\n", received, ok, refused, errors,
           reconnects);
    for (int i = 0; i < MAX_ERRNOS && by_errno[i].count > 0; i++) {
        printf("TUNER errno %d (%s): %u\n", by_errno[i].err, strerror(by_errno[i].err), by_errno[i].count);
    }
    return 0;
}
