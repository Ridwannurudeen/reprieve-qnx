/*
 * herd_forge - attacks on the Herd wire protocol (src/herd.h), for the fleet
 * trials. Each mode makes one transfer that a receiver must reject, and prints
 * the receiver's answer as its last line.
 *
 * Usage: herd_forge <mode> <sender> <keyfile> <receiver>@<addr>[:port] <case file> [<other receiver>]
 *   flip      sign the case, then change one byte of it on the way
 *   replay    a transfer captured on one connection, sent again on a new one
 *   relay     a transfer signed for <other receiver>, sent to this receiver
 *   oversize  declare 65537 bytes
 *   truncate  declare the case's size, send half of it, close
 * Unknown signers and impersonation need no tool: reprieve-herd send with a key
 * that is not in the receiver's roster.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "herd.h"

static unsigned char body[HERD_BODY_MAX];

static void usage(void) {
    fprintf(stderr, "usage: herd_forge flip|replay|relay|oversize|truncate <sender> <keyfile> "
                    "<receiver>@<addr>[:port] <case file> [<other receiver>]\n");
    exit(2);
}

/* Connect and read the greeting; returns the socket, or -1. */
static int open_transfer(const char *addr, int port, char to[HERD_NAME_MAX + 1], char nonce[HERD_NONCE_HEX + 1]) {
    int fd = herd_connect(addr, port);
    if (fd == -1) {
        printf("NO ANSWER connect: %s\n", strerror(errno));
        return -1;
    }
    char line[HERD_LINE_MAX];
    if (herd_read_line(fd, line, sizeof(line)) == -1 || herd_parse_greeting(line, to, nonce) == -1) {
        printf("NO ANSWER no greeting\n");
        close(fd);
        return -1;
    }
    return fd;
}

/* Send a header and n body bytes, then print the answer. */
static int finish(int fd, const char *header, const void *b, size_t n, const char *label) {
    if (herd_write_all(fd, header, strlen(header)) == -1 || herd_write_all(fd, b, n) == -1) {
        printf("%sNO ANSWER send: %s\n", label, strerror(errno));
        close(fd);
        return 2;
    }
    shutdown(fd, SHUT_WR);
    char answer[HERD_LINE_MAX];
    if (herd_read_line(fd, answer, sizeof(answer)) == -1) {
        printf("%sNO ANSWER %s\n", label, strerror(errno));
        close(fd);
        return 2;
    }
    printf("%s%s\n", label, answer);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 6 || argc > 7) {
        usage();
    }
    const char *mode = argv[1], *self = argv[2];
    char peer_name[HERD_NAME_MAX + 1], addr[16];
    const char *at = strchr(argv[4], '@');
    if (at == NULL || at - argv[4] > HERD_NAME_MAX) {
        usage();
    }
    memcpy(peer_name, argv[4], (size_t)(at - argv[4]));
    peer_name[at - argv[4]] = '\0';
    const char *colon = strchr(at + 1, ':');
    size_t alen = colon != NULL ? (size_t)(colon - at - 1) : strlen(at + 1);
    if (alen == 0 || alen > 15) {
        usage();
    }
    memcpy(addr, at + 1, alen);
    addr[alen] = '\0';
    int port = colon != NULL ? atoi(colon + 1) : HERD_PORT;
    EVP_PKEY *key = herd_load_key(argv[3]);
    if (key == NULL) {
        perror(argv[3]);
        return 2;
    }
    FILE *f = fopen(argv[5], "rb");
    if (f == NULL) {
        perror(argv[5]);
        return 2;
    }
    size_t n = fread(body, 1, sizeof(body), f);
    fclose(f);
    if (n == 0) {
        fprintf(stderr, "herd_forge: %s is empty\n", argv[5]);
        return 2;
    }

    char to[HERD_NAME_MAX + 1], nonce[HERD_NONCE_HEX + 1], sig[HERD_SIG_HEX + 1], header[HERD_LINE_MAX];
    int fd = open_transfer(addr, port, to, nonce);
    if (fd == -1) {
        return 2;
    }
    if (strcmp(mode, "flip") == 0) {
        if (herd_sign(key, to, nonce, self, body, n, sig) == -1) {
            return 2;
        }
        snprintf(header, sizeof(header), "%s %zu %s\n", self, n, sig);
        body[n / 2] ^= 0x01;
        return finish(fd, header, body, n, "");
    }
    if (strcmp(mode, "replay") == 0) {
        if (herd_sign(key, to, nonce, self, body, n, sig) == -1) {
            return 2;
        }
        snprintf(header, sizeof(header), "%s %zu %s\n", self, n, sig);
        finish(fd, header, body, n, "first: ");
        if ((fd = open_transfer(addr, port, to, nonce)) == -1) {
            return 2;
        }
        return finish(fd, header, body, n, "");
    }
    if (strcmp(mode, "relay") == 0) {
        if (argc != 7 || herd_sign(key, argv[6], nonce, self, body, n, sig) == -1) {
            usage();
        }
        snprintf(header, sizeof(header), "%s %zu %s\n", self, n, sig);
        return finish(fd, header, body, n, "");
    }
    if (strcmp(mode, "oversize") == 0) {
        memset(sig, '0', HERD_SIG_HEX);
        sig[HERD_SIG_HEX] = '\0';
        snprintf(header, sizeof(header), "%s %d %s\n", self, HERD_BODY_MAX + 1, sig);
        return finish(fd, header, body, 0, "");
    }
    if (strcmp(mode, "truncate") == 0) {
        if (herd_sign(key, to, nonce, self, body, n, sig) == -1) {
            return 2;
        }
        snprintf(header, sizeof(header), "%s %zu %s\n", self, n, sig);
        return finish(fd, header, body, n / 2, "");
    }
    usage();
}
