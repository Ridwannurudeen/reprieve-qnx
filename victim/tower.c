/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 Ridwan Nurudeen
 *
 * Demonstration broadcast tower: sends ID3v2.3 tags as UDP multicast datagrams,
 * one per interval, cycling a built-in playlist of good tags (title, artist,
 * year). The poison tag is read from a file and sent as-is, once after a set number
 * of good tags (-a), and again each time the tower gets SIGUSR1.
 * Usage: tower [-g group] [-p port] [-I if_addr] [-i interval_ms] [-n good_tags]
 *              [-x poison_file [-a after]] [-m burst]
 *   -n 0 (the default) plays forever; -I picks the sending interface by address.
 *   -m burst (with -x) sends exactly that many good tags, then waits for
 *   SIGUSR1: a burst after every poison, so a trial's tag counts are exact.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const struct song {
    const char *title;
    const char *artist;
    const char *year;
} playlist[] = {
    {"Night Drive", "Harbour Lights", "2017"},
    {"Coastline", "The Meridian Set", "2019"},
    {"Low Sun", "Ada Vale", "2021"},
    {"Signal Fire", "Northbound", "2016"},
    {"Glass City", "Kite Theory", "2022"},
};
#define PLAYLIST_LEN (sizeof(playlist) / sizeof(playlist[0]))

static unsigned char poison[65536]; /* one request: the service refuses anything larger */
static volatile sig_atomic_t poison_requested;
static sigset_t usr1_mask;

static void on_usr1(int sig) {
    (void)sig;
    poison_requested = 1;
}

/* Block until SIGUSR1 arrives and has set poison_requested. SIGUSR1 is blocked
 * while the flag is checked, so a signal that lands between the check and the
 * wait is not lost. */
static void wait_for_poison(void) {
    sigset_t old;
    sigprocmask(SIG_BLOCK, &usr1_mask, &old);
    while (!poison_requested) {
        sigsuspend(&old);
    }
    sigprocmask(SIG_SETMASK, &old, NULL);
}

/* An ID3v2.3 text frame: id, 4-byte big-endian size, 2 flag bytes, then the
 * ISO-8859-1 encoding byte and the text. */
static size_t put_text_frame(unsigned char *p, const char *id, const char *text) {
    size_t len = 1 + strlen(text);
    memcpy(p, id, 4);
    p[4] = (unsigned char)(len >> 24);
    p[5] = (unsigned char)(len >> 16);
    p[6] = (unsigned char)(len >> 8);
    p[7] = (unsigned char)len;
    p[8] = 0;
    p[9] = 0;
    p[10] = 0x00;
    memcpy(p + 11, text, len - 1);
    return 10 + len;
}

/* The tag header carries the frames' total size as a 28-bit syncsafe integer. */
static size_t make_tag(unsigned char *out, const struct song *s) {
    size_t n = 10;
    n += put_text_frame(out + n, "TIT2", s->title);
    n += put_text_frame(out + n, "TPE1", s->artist);
    n += put_text_frame(out + n, "TYER", s->year);
    size_t size = n - 10;
    memcpy(out, "ID3\x03\x00\x00", 6);
    out[6] = (unsigned char)((size >> 21) & 0x7f);
    out[7] = (unsigned char)((size >> 14) & 0x7f);
    out[8] = (unsigned char)((size >> 7) & 0x7f);
    out[9] = (unsigned char)(size & 0x7f);
    return n;
}

static int send_tag(int s, const struct sockaddr_in *group, const unsigned char *tag, size_t len) {
    if (sendto(s, tag, len, 0, (const struct sockaddr *)group, sizeof(*group)) == -1) {
        perror("tower: sendto");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *group_addr = "239.255.10.1";
    const char *if_addr = "127.0.0.1";
    int port = 5010;
    long interval_ms = 300;
    long good_max = 0;
    long poison_after = -1;
    long burst = 0;
    const char *poison_path = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "g:p:I:i:n:x:a:m:")) != -1) {
        switch (opt) {
        case 'g': group_addr = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'I': if_addr = optarg; break;
        case 'i': interval_ms = atol(optarg); break;
        case 'n': good_max = atol(optarg); break;
        case 'x': poison_path = optarg; break;
        case 'a': poison_after = atol(optarg); break;
        case 'm': burst = atol(optarg); break;
        default:
            fprintf(stderr, "usage: tower [-g group] [-p port] [-I if_addr] [-i interval_ms] "
                            "[-n good_tags] [-x poison_file [-a after]] [-m burst]\n");
            return 2;
        }
    }
    if (burst < 0 || (burst > 0 && poison_path == NULL)) {
        fprintf(stderr, "tower: -m needs -x and a positive count\n");
        return 2;
    }
    struct sockaddr_in group;
    memset(&group, 0, sizeof(group));
    group.sin_family = AF_INET;
    group.sin_port = htons((uint16_t)port);
    struct in_addr ifa;
    if (inet_aton(group_addr, &group.sin_addr) == 0 || !IN_MULTICAST(ntohl(group.sin_addr.s_addr)) ||
        inet_aton(if_addr, &ifa) == 0) {
        fprintf(stderr, "tower: bad group %s or interface %s\n", group_addr, if_addr);
        return 2;
    }

    size_t poison_len = 0;
    if (poison_path != NULL) {
        FILE *f = fopen(poison_path, "rb");
        if (f == NULL) {
            perror(poison_path);
            return 1;
        }
        poison_len = fread(poison, 1, sizeof(poison), f);
        if (poison_len == sizeof(poison) && fgetc(f) != EOF) {
            fprintf(stderr, "tower: %s is larger than one request\n", poison_path);
            fclose(f);
            return 1;
        }
        fclose(f);
        if (poison_len == 0) {
            fprintf(stderr, "tower: %s is empty\n", poison_path);
            return 1;
        }
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_usr1;
        sigaction(SIGUSR1, &sa, NULL);
        sigemptyset(&usr1_mask);
        sigaddset(&usr1_mask, SIGUSR1);
    }

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == -1) {
        perror("tower: socket");
        return 1;
    }
    /* TTL 1 keeps the broadcast on the local link; loopback delivers it to
     * receivers on this host, which is where the tuner runs in the demo. */
    unsigned char ttl = 1, loop = 1;
    if (setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &ifa, sizeof(ifa)) == -1) {
        perror("tower: setsockopt");
        return 1;
    }
    printf("tower: broadcasting on %s:%d via %s\n", group_addr, port, if_addr);
    fflush(stdout);

    struct timespec interval = {interval_ms / 1000, (interval_ms % 1000) * 1000000};
    unsigned char tag[512];
    long good = 0, poisoned = 0, since_poison = 0;
    int scheduled_done = poison_after < 0;
    for (;;) {
        if (poison_len > 0 && (poison_requested || (!scheduled_done && good == poison_after))) {
            if (!poison_requested) {
                scheduled_done = 1;
            }
            poison_requested = 0;
            if (send_tag(s, &group, poison, poison_len) == -1) {
                return 1;
            }
            poisoned++;
            since_poison = 0;
            printf("tower: POISON tag from %s (%zu bytes)\n", poison_path, poison_len);
        } else if (burst > 0 && since_poison >= burst) {
            /* the burst is out: nothing more goes on the wire until the next poison */
            fflush(stdout);
            wait_for_poison();
            continue;
        } else {
            if (good_max > 0 && good >= good_max) {
                break;
            }
            const struct song *song = &playlist[good % PLAYLIST_LEN];
            size_t len = make_tag(tag, song);
            if (send_tag(s, &group, tag, len) == -1) {
                return 1;
            }
            good++;
            since_poison++;
            printf("tower: good tag %ld: \"%s\" by %s (%zu bytes)\n", good, song->title, song->artist, len);
        }
        fflush(stdout);
        nanosleep(&interval, NULL);
    }
    printf("TOWER good=%ld poison=%ld\n", good, poisoned);
    return 0;
}
