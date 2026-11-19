/*
 * herd_proxy - the on-path attacker the Herd's channel has to survive.
 *
 *   herd_proxy relay    <listen-addr:port> <target-addr:port> <capture-prefix>
 *   herd_proxy tamper   <listen-addr:port> <target-addr:port> <capture-prefix>
 *   herd_proxy impostor <listen-addr:port> <name> <keyfile>
 *
 * relay sits between a sending vehicle and a receiving one, copies the bytes
 * both ways, and keeps a copy of each direction in <capture-prefix>.up and
 * <capture-prefix>.down. What it copies is ciphertext: the channel is
 * ChaCha20-Poly1305 under a key only the two vehicles hold, so the case arrives
 * and the proxy learns nothing of it.
 *
 * tamper is relay with one byte of the first body ciphertext changed. The
 * receiver's tag check fails and nothing is imported.
 *
 * impostor greets as <name> and answers the handshake with its own key (which
 * may well be in the receiver's roster, under another name): the sending
 * vehicle refuses it and sends nothing, so the case never leaves the vehicle.
 * It prints how many bytes arrived after the hello; that must be none.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "herd.h"

static void usage(void) {
    fprintf(stderr, "usage: herd_proxy relay|tamper <listen-addr:port> <target-addr:port> <capture-prefix>\n"
                    "       herd_proxy impostor <listen-addr:port> <name> <keyfile>\n");
    exit(2);
}

static int split_addr(const char *s, char addr[16], int *port) {
    const char *colon = strchr(s, ':');
    size_t len = colon != NULL ? (size_t)(colon - s) : strlen(s);
    struct in_addr ia;
    if (len == 0 || len > 15) {
        return -1;
    }
    memcpy(addr, s, len);
    addr[len] = '\0';
    *port = colon != NULL ? atoi(colon + 1) : HERD_PORT;
    return inet_aton(addr, &ia) != 0 && *port > 0 && *port < 65536 ? 0 : -1;
}

/* Listen for one connection. */
static int listen_one(const char *where) {
    char addr[16];
    int port;
    if (split_addr(where, addr, &port) == -1) {
        return -1;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_aton(addr, &sa.sin_addr);
    int on = 1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == -1 || setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1 ||
        bind(s, (struct sockaddr *)&sa, sizeof(sa)) == -1 || listen(s, 4) == -1) {
        return -1;
    }
    int fd = accept(s, NULL, NULL);
    close(s);
    return fd;
}

static FILE *capture(const char *prefix, const char *side) {
    char path[256];
    snprintf(path, sizeof(path), "%s.%s", prefix, side);
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        perror(path);
    }
    return f;
}

/* Copy one direction, one byte at a time, so the tamper point is exact. */
static unsigned pump_byte(int from, int to, FILE *cap, int tamper, int *nl, int *skip, int *flipped) {
    unsigned char b;
    ssize_t r = read(from, &b, 1);
    if (r <= 0) {
        return 0;
    }
    if (tamper) {
        /* HERD-HELLO and HERD-AUTH are the two lines before the body: after the
         * second line end come the 4 length bytes, then the ciphertext */
        if (*nl < 2) {
            if (b == '\n') {
                (*nl)++;
            }
        } else if (*skip < 4) {
            (*skip)++;
        } else if (!*flipped) {
            b ^= 0x01;
            *flipped = 1;
        }
    }
    if (cap != NULL) {
        fputc(b, cap);
        fflush(cap);
    }
    if (write(to, &b, 1) != 1) {
        return 0;
    }
    return 1;
}

static int relay(const char *listen_at, const char *target, const char *prefix, int tamper) {
    char addr[16];
    int port;
    if (split_addr(target, addr, &port) == -1) {
        usage();
    }
    int cfd = listen_one(listen_at);
    if (cfd == -1) {
        perror("herd_proxy: listen");
        return 1;
    }
    int tfd = herd_connect(addr, port);
    if (tfd == -1) {
        printf("PROXY no target: %s\n", strerror(errno));
        close(cfd);
        return 1;
    }
    FILE *up = capture(prefix, "up"), *down = capture(prefix, "down");
    unsigned long upn = 0, downn = 0;
    int nl = 0, skip = 0, flipped = 0;
    int c_open = 1, t_open = 1;
    while (c_open || t_open) {
        struct pollfd p[2];
        int n = 0;
        if (c_open) {
            p[n].fd = cfd;
            p[n].events = POLLIN;
            n++;
        }
        if (t_open) {
            p[n].fd = tfd;
            p[n].events = POLLIN;
            n++;
        }
        if (poll(p, (nfds_t)n, HERD_DEADLINE_S * 1000) == 0) {
            printf("PROXY both sides quiet; stopping\n");
            break;
        }
        if (c_open && (p[0].revents & (POLLIN | POLLHUP))) {
            if (pump_byte(cfd, tfd, up, tamper, &nl, &skip, &flipped)) {
                upn++;
            } else {
                c_open = 0;
                shutdown(tfd, SHUT_WR);
            }
        }
        int ti = c_open ? 1 : 0;
        if (t_open && (p[ti].revents & (POLLIN | POLLHUP))) {
            if (!pump_byte(tfd, cfd, down, 0, NULL, NULL, NULL)) {
                t_open = 0;
                shutdown(cfd, SHUT_WR);
            } else {
                downn++;
            }
        }
    }
    if (up != NULL) {
        fclose(up);
    }
    if (down != NULL) {
        fclose(down);
    }
    close(cfd);
    close(tfd);
    printf("PROXY %s up=%lu down=%lu\n", tamper ? "tampered" : "relayed", upn, downn);
    return 0;
}

static int impostor(const char *listen_at, const char *name, const char *keyfile) {
    EVP_PKEY *key = herd_load_key(keyfile);
    if (key == NULL) {
        perror(keyfile);
        return 2;
    }
    int fd = listen_one(listen_at);
    if (fd == -1) {
        perror("herd_proxy: listen");
        return 1;
    }
    long deadline = herd_now_ms() + HERD_DEADLINE_S * 1000L;
    struct herd_chan ch;
    char err[HERD_LINE_MAX];
    if (herd_accept(fd, deadline, name, key, &ch, err, sizeof(err)) == -1) {
        printf("IMPOSTOR no handshake: %s\n", err);
        close(fd);
        return 1;
    }
    /* The client has seen our hello and our signature; it must have stopped
     * there. Nothing it sends now is a case. */
    char buf[HERD_LINE_MAX];
    int got = 0;
    if (herd_read_line_by(fd, buf, sizeof(buf), herd_now_ms() + 2000) != -1) {
        got = (int)strlen(buf) + 1;
    }
    printf("IMPOSTOR greeted as %s with its own key; the client sent %d byte(s) after the hello\n", name, got);
    close(fd);
    EVP_PKEY_free(key);
    return got == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        usage();
    }
    if (strcmp(argv[1], "relay") == 0 || strcmp(argv[1], "tamper") == 0) {
        if (argc != 5) {
            usage();
        }
        return relay(argv[2], argv[3], argv[4], strcmp(argv[1], "tamper") == 0);
    }
    if (strcmp(argv[1], "impostor") == 0) {
        if (argc != 5 || !herd_valid_name(argv[3])) {
            usage();
        }
        return impostor(argv[2], argv[3], argv[4]);
    }
    usage();
}
