/*
 * herd_forge - attacks on the Herd wire protocol (src/herd.h), for the fleet
 * trials. Each mode makes one transfer that a receiver must refuse, and prints
 * the receiver's answer as its last line: always the same word, RECEIVED, since
 * the answer says nothing about what happened. What the receiver thought of it
 * is in its own log.
 *
 * Usage: herd_forge <mode> <sender> <keyfile> <roster> <receiver>@<addr>[:port] <case file> [<other receiver>] [<seconds>]
 *   flip      sign and seal the case, then change one byte of the ciphertext
 *   replay    a whole transfer captured on one connection, sent again on a new one
 *   relay     a transfer sealed and signed for <other receiver>, sent to this one
 *   oversize  declare one byte more than a body may be
 *   truncate  declare the case's size, send half of it, close
 *   slow      open a channel, then say nothing more, for <seconds>
 * Unknown signers and impersonation need no tool: reprieve-herd send with a key
 * that is not in the receiver's roster.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "herd.h"

static unsigned char body[HERD_BODY_MAX];

static void usage(void) {
    fprintf(stderr, "usage: herd_forge flip|replay|relay|oversize|truncate|slow <sender> <keyfile> "
                    "<receiver>@<addr>[:port] <case file> [<other receiver>] [<seconds>]\n");
    exit(2);
}

static long deadline(void) {
    return herd_now_ms() + HERD_DEADLINE_S * 1000L;
}

/* "addr[:port]" split in place. */
static int split_addr(const char *s, char addr[16], int *port) {
    const char *colon = strchr(s, ':');
    size_t len = colon != NULL ? (size_t)(colon - s) : strlen(s);
    if (len == 0 || len > 15) {
        return -1;
    }
    memcpy(addr, s, len);
    addr[len] = '\0';
    *port = colon != NULL ? atoi(colon + 1) : HERD_PORT;
    return 0;
}

/* Read the answer line; the last thing every mode prints. */
static int answer(int fd) {
    char line[HERD_LINE_MAX];
    if (herd_read_line_by(fd, line, sizeof(line), deadline()) == -1) {
        printf("NO ANSWER %s\n", strerror(errno));
        return 2;
    }
    printf("%s\n", line);
    return 0;
}

/* The record as the receiver reads it: HERD-AUTH, the declared length, and the
 * sealed body; ct_off >= 0 changes that byte of the ciphertext first. */
static int send_record(int fd, EVP_PKEY *key, struct herd_chan *ch, size_t n, long ct_off) {
    char line[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1];
    unsigned char *ct = malloc(n + HERD_TAG_BYTES);
    unsigned char len[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8),
                            (unsigned char)n};
    if (ct == NULL || herd_sign_hello(key, ch->receiver, ch->sender, ch->nonce, ch->receiver_eph, ch->sender_eph,
                                      sig) == -1 ||
        herd_seal(ch->key, ch->iv, len, sizeof(len), body, n, ct) == -1) {
        free(ct);
        return -1;
    }
    if (ct_off >= 0 && (size_t)ct_off < n) {
        ct[ct_off] ^= 0x01;
    }
    int hl = snprintf(line, sizeof(line), "HERD-AUTH %s\n", sig);
    int ok = herd_write_all(fd, line, (size_t)hl) == 0 && herd_write_all(fd, len, sizeof(len)) == 0 &&
             herd_write_all(fd, ct, n + HERD_TAG_BYTES) == 0;
    free(ct);
    return ok ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 7 || argc > 9) {
        usage();
    }
    const char *mode = argv[1], *self = argv[2], *roster = argv[4];
    char peer_name[HERD_NAME_MAX + 1], addr[16];
    const char *at = strchr(argv[5], '@');
    if (at == NULL || at - argv[5] > HERD_NAME_MAX) {
        usage();
    }
    memcpy(peer_name, argv[5], (size_t)(at - argv[5]));
    peer_name[at - argv[5]] = '\0';
    int port;
    if (!herd_valid_name(peer_name) || split_addr(at + 1, addr, &port) == -1) {
        usage();
    }
    EVP_PKEY *key = herd_load_key(argv[3]);
    if (key == NULL) {
        perror(argv[3]);
        return 2;
    }
    FILE *f = fopen(argv[6], "rb");
    if (f == NULL) {
        perror(argv[6]);
        return 2;
    }
    size_t n = fread(body, 1, sizeof(body), f);
    fclose(f);
    if (n == 0) {
        fprintf(stderr, "herd_forge: %s is empty\n", argv[5]);
        return 2;
    }

    struct herd_chan ch;
    char why[HERD_LINE_MAX];
    int fd = herd_connect(addr, port);
    if (fd == -1) {
        printf("NO ANSWER connect: %s\n", strerror(errno));
        return 2;
    }
    if (herd_open(fd, deadline(), self, roster, peer_name, &ch, why, sizeof(why)) == -1) {
        printf("NO ANSWER %s\n", why);
        close(fd);
        return 2;
    }
    int r = 2;
    if (strcmp(mode, "flip") == 0) {
        r = send_record(fd, key, &ch, n, (long)n / 2) == -1 ? 2 : answer(fd);
    } else if (strcmp(mode, "replay") == 0) {
        /* a whole transfer on this connection, then its exact bytes on a new
         * one: the new greeting's nonce is not the one that was signed */
        char hello[HERD_LINE_MAX], auth[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1], line[HERD_LINE_MAX];
        char to[HERD_NAME_MAX + 1], nonce[HERD_NONCE_HEX + 1];
        unsigned char *ct = malloc(n + HERD_TAG_BYTES);
        unsigned char len[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8),
                                (unsigned char)n};
        int hl = snprintf(hello, sizeof(hello), "HERD-HELLO %s %s\n", self, ch.sender_eph);
        if (ct == NULL || herd_sign_hello(key, ch.receiver, ch.sender, ch.nonce, ch.receiver_eph, ch.sender_eph,
                                          sig) == -1 ||
            herd_seal(ch.key, ch.iv, len, sizeof(len), body, n, ct) == -1) {
            free(ct);
            return 2;
        }
        int al = snprintf(auth, sizeof(auth), "HERD-AUTH %s\n", sig);
        /* the first one is an honest transfer: auth and body, as a sender sends
         * them */
        if (herd_send_body(fd, deadline(), key, &ch, body, n, why, sizeof(why)) == -1) {
            printf("NO ANSWER send: %s\n", why);
            close(fd);
            free(ct);
            return 2;
        }
        printf("first: ");
        r = answer(fd);
        close(fd);
        fd = herd_connect(addr, port);
        if (fd == -1) {
            printf("NO ANSWER connect: %s\n", strerror(errno));
            free(ct);
            return 2;
        }
        if (herd_read_line_by(fd, line, sizeof(line), deadline()) == -1 ||
            herd_parse_greeting(line, to, nonce) == -1) {
            printf("NO ANSWER no greeting\n");
            close(fd);
            free(ct);
            return 2;
        }
        if (herd_write_all(fd, hello, (size_t)hl) == -1 || herd_write_all(fd, auth, (size_t)al) == -1 ||
            herd_write_all(fd, len, sizeof(len)) == -1 || herd_write_all(fd, ct, n + HERD_TAG_BYTES) == -1) {
            printf("NO ANSWER send: %s\n", strerror(errno));
            close(fd);
            free(ct);
            return 2;
        }
        /* the receiver's own hello and signature come back first: it answers
         * the stale transfer only once it has read it */
        if (herd_read_line_by(fd, line, sizeof(line), deadline()) == -1 ||
            herd_read_line_by(fd, line, sizeof(line), deadline()) == -1) {
            printf("NO ANSWER no answer\n");
            close(fd);
            free(ct);
            return 2;
        }
        r = answer(fd);
        free(ct);
    } else if (strcmp(mode, "relay") == 0) {
        if (argc != 8 || !herd_valid_name(argv[7])) {
            usage();
        }
        /* sign and seal for a vehicle this is not talking to */
        snprintf(ch.receiver, sizeof(ch.receiver), "%s", argv[7]);
        r = send_record(fd, key, &ch, n, -1) == -1 ? 2 : answer(fd);
    } else if (strcmp(mode, "oversize") == 0) {
        char line[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1];
        unsigned char len[4] = {(unsigned char)((HERD_BODY_MAX + 1) >> 24), (unsigned char)((HERD_BODY_MAX + 1) >> 16),
                                (unsigned char)((HERD_BODY_MAX + 1) >> 8), (unsigned char)(HERD_BODY_MAX + 1)};
        if (herd_sign_hello(key, ch.receiver, ch.sender, ch.nonce, ch.receiver_eph, ch.sender_eph, sig) == -1) {
            return 2;
        }
        int hl = snprintf(line, sizeof(line), "HERD-AUTH %s\n", sig);
        r = herd_write_all(fd, line, (size_t)hl) == -1 || herd_write_all(fd, len, sizeof(len)) == -1 ? 2 : answer(fd);
    } else if (strcmp(mode, "truncate") == 0) {
        char line[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1];
        unsigned char *ct = malloc(n + HERD_TAG_BYTES);
        unsigned char len[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8),
                                (unsigned char)n};
        if (ct == NULL || herd_sign_hello(key, ch.receiver, ch.sender, ch.nonce, ch.receiver_eph, ch.sender_eph,
                                          sig) == -1 ||
            herd_seal(ch.key, ch.iv, len, sizeof(len), body, n, ct) == -1) {
            free(ct);
            return 2;
        }
        int hl = snprintf(line, sizeof(line), "HERD-AUTH %s\n", sig);
        if (herd_write_all(fd, line, (size_t)hl) == -1 || herd_write_all(fd, len, sizeof(len)) == -1 ||
            herd_write_all(fd, ct, n / 2) == -1) {
            printf("NO ANSWER send: %s\n", strerror(errno));
            free(ct);
            return 2;
        }
        free(ct);
        shutdown(fd, SHUT_WR);
        r = answer(fd);
    } else if (strcmp(mode, "slow") == 0) {
        /* Say nothing more: the receiver holds this connection, and nothing
         * else. Started from a remote shell, so a hangup must not cut it short
         * and a signal must not end the wait early. */
        long secs = argc >= 8 ? atol(argv[7]) : 12;
        signal(SIGHUP, SIG_IGN);
        printf("SLOW holding a connection for %ld s\n", secs);
        fflush(stdout);
        struct timespec left = {secs, 0};
        while (nanosleep(&left, &left) == -1 && errno == EINTR) {
        }
        printf("SLOW done\n");
        close(fd);
        return 0;
    } else {
        usage();
    }
    close(fd);
    return r;
}
