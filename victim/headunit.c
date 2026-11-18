/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 Ridwan Nurudeen
 *
 * Demonstration head unit: a text-mode status screen and a second, trusted client
 * of /dev/radio. It keeps /dev/radio open and polls RADIO_DCMD_STATUS. When the
 * service dies its connection dies with it, so the head unit retries the open on
 * every poll and reports a new service pid as a restart: this is a restart and
 * a reconnect, not a connection that survived. It redraws only when something
 * changes; on a terminal it clears the screen first, otherwise it appends each
 * screen. Counts only. On SIGINT or SIGTERM it prints a summary line.
 * Usage: headunit [poll_ms]   (default 100)
 */
#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "radio.h"

static volatile sig_atomic_t stop;

static void on_stop(int sig) {
    (void)sig;
    stop = 1;
}

static void draw(int tty, const radio_status_t *st, int up, int down_err, unsigned restarts, int first_pid,
                 unsigned reconnects) {
    if (tty) {
        fputs("\033[H\033[2J", stdout);
    }
    printf("+------------------------- head unit --------------------------+\n");
    if (st->title[0] != '\0' || st->artist[0] != '\0') {
        printf("  now playing     : %s\n", st->title);
        printf("  artist          : %s\n", st->artist);
    } else {
        printf("  now playing     : (nothing yet)\n");
    }
    if (up) {
        printf("  radio service   : up, pid %d\n", (int)st->pid);
        printf("  clients still connected: %u\n", (unsigned)st->clients);
        printf("  tags parsed     : %u (by this service process)\n", (unsigned)st->parsed);
        if (st->refused > 0) {
            printf("  refused at door : %u (last: case %d)\n", (unsigned)st->refused, (int)st->refused_case);
        } else {
            printf("  refused at door : 0\n");
        }
        printf("  survived (rewound): %u (by this service process)\n", (unsigned)st->rewound);
    } else {
        printf("  radio service   : DOWN (%s), reconnecting\n", strerror(down_err));
    }
    if (restarts > 0) {
        printf("  service restarted: yes, %u time(s); first pid %d, now %d\n", restarts, first_pid,
               (int)st->pid);
    } else {
        printf("  service restarted: no\n");
    }
    printf("  head unit reconnects: %u\n", reconnects);
    printf("+--------------------------------------------------------------+\n");
    fflush(stdout);
}

int main(int argc, char **argv) {
    long poll_ms = argc > 1 ? atol(argv[1]) : 100;
    struct timespec poll = {poll_ms / 1000, (poll_ms % 1000) * 1000000};
    int tty = isatty(STDOUT_FILENO);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    radio_status_t st, shown;
    memset(&st, 0, sizeof(st));
    memset(&shown, 0, sizeof(shown));
    int fd = -1, up = 0, shown_up = -1, down_err = 0, first_pid = 0;
    unsigned restarts = 0, reconnects = 0, opens = 0;
    while (!stop) {
        if (fd == -1) {
            fd = open("/dev/radio", O_RDONLY);
            if (fd == -1) {
                down_err = errno;
                up = 0;
            } else if (opens++ > 0) {
                reconnects++;
            }
        }
        if (fd != -1) {
            radio_status_t now;
            int r = devctl(fd, RADIO_DCMD_STATUS, &now, sizeof(now), NULL);
            if (r == EOK) {
                if (first_pid == 0) {
                    first_pid = now.pid;
                } else if (now.pid != st.pid) {
                    restarts++;
                }
                st = now;
                up = 1;
            } else {
                /* the service is gone: keep its last title, drop the dead connection */
                down_err = r;
                up = 0;
                close(fd);
                fd = -1;
            }
        }
        if (up != shown_up || memcmp(&st, &shown, sizeof(st)) != 0) {
            draw(tty, &st, up, down_err, restarts, first_pid, reconnects);
            shown = st;
            shown_up = up;
        }
        nanosleep(&poll, NULL);
    }
    printf("HEADUNIT restarts=%u reconnects=%u up=%d pid=%d clients=%u parsed=%u refused=%u rewound=%u title=\"%s\"\n",
           restarts, reconnects, up, (int)st.pid, (unsigned)st.clients, (unsigned)st.parsed, (unsigned)st.refused,
           (unsigned)st.rewound, st.title);
    return 0;
}
