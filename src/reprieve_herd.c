/*
 * reprieve-herd - cases travel between vehicles over the fleet segment.
 *
 *   reprieve-herd keygen <keyfile>      new Ed25519 key (mode 0600); prints the public key
 *   reprieve-herd pubkey <keyfile>      prints the public key of a key file
 *   reprieve-herd serve -n <self> -r <roster> [-l addr[:port]]
 *       accept case files from the peers in the roster and import each one
 *       through /dev/reprieve/import
 *   reprieve-herd share -n <self> -k <keyfile> [-i interval_ms] <name>@<addr>[:port]...
 *       push every case this vehicle recorded itself (origin: local) to each
 *       peer, until the peer gives an answer; re-pushed after a restart, which
 *       the peer answers "File exists"
 *   reprieve-herd send -n <self> -k <keyfile> <name>@<addr>[:port] <case file>
 *       push one file once and print the answer (exit 0 stored, 1 rejected,
 *       2 no answer)
 *
 * Push, one case per connection, protocol in herd.h. What a receiver accepts:
 * a transfer signed by a peer pinned in its roster (not itself), for this
 * receiver and this connection's nonce, of at most 65536 bytes, ending in the
 * case file's end line. Only then are the bytes written, unchanged, to
 * /dev/reprieve/import, and the import's own answer goes back to the sender.
 * This process never parses the case file: reprieve-cases does, strictly, and
 * reprieved re-checks and stores it IMPORTED, UNPROVEN, not armed. A signature
 * says which vehicle sent a case, not that the case is true.
 *
 * Imported cases are never re-shared: only the vehicle that saw the crash
 * vouches for it.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/rand.h>
#include "herd.h"

#define CASES_DIR "/dev/reprieve/cases"
#define IMPORT_PATH "/dev/reprieve/import"
#define MAX_PEERS 8
#define MAX_CASES 4096

static volatile sig_atomic_t stop;
static unsigned char body[HERD_BODY_MAX + 1]; /* one byte over, to see a file that is too big */

struct peer {
    char name[HERD_NAME_MAX + 1];
    char addr[16];
    int port;
    bool unreachable; /* reported once, until it answers again */
};

static void on_stop(int sig) {
    (void)sig;
    stop = 1;
}

static void usage(void) {
    fprintf(stderr, "usage: reprieve-herd keygen|pubkey <keyfile>\n"
                    "       reprieve-herd serve -n <self> -r <roster> [-l addr[:port]]\n"
                    "       reprieve-herd share -n <self> -k <keyfile> [-i interval_ms] <name>@<addr>[:port]...\n"
                    "       reprieve-herd send -n <self> -k <keyfile> <name>@<addr>[:port] <case file>\n");
    exit(2);
}

/* "addr[:port]" into its parts; the port defaults to HERD_PORT. */
static int parse_addr(const char *s, char addr[16], int *port) {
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

static int parse_peer(const char *s, struct peer *p) {
    const char *at = strchr(s, '@');
    if (at == NULL || at - s > HERD_NAME_MAX) {
        return -1;
    }
    memcpy(p->name, s, (size_t)(at - s));
    p->name[at - s] = '\0';
    p->unreachable = false;
    return herd_valid_name(p->name) ? parse_addr(at + 1, p->addr, &p->port) : -1;
}

static int print_pubkey(EVP_PKEY *k) {
    unsigned char pub[32];
    size_t len = sizeof(pub);
    char hex[65];
    if (EVP_PKEY_get_raw_public_key(k, pub, &len) != 1 || len != sizeof(pub)) {
        fprintf(stderr, "reprieve-herd: cannot derive the public key\n");
        return 1;
    }
    herd_hex(pub, sizeof(pub), hex);
    printf("%s\n", hex);
    return 0;
}

static int keygen(const char *path) {
    unsigned char seed[32];
    char hex[65];
    if (RAND_bytes(seed, sizeof(seed)) != 1) {
        fprintf(stderr, "reprieve-herd: no random bytes\n");
        return 1;
    }
    herd_hex(seed, sizeof(seed), hex);
    memset(seed, 0, sizeof(seed));
    int f = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (f == -1) {
        perror(path);
        return 1;
    }
    hex[64] = '\n';
    int w = herd_write_all(f, hex, sizeof(hex));
    memset(hex, 0, sizeof(hex));
    if (w == -1 || fsync(f) == -1 || close(f) == -1) {
        perror(path);
        unlink(path);
        return 1;
    }
    EVP_PKEY *k = herd_load_key(path);
    if (k == NULL) {
        perror(path);
        return 1;
    }
    int r = print_pubkey(k);
    EVP_PKEY_free(k);
    return r;
}

/* Push one case file to a peer. Returns 0 with the peer's answer in result
 * ("STORED" or "REJECTED <reason>"), or -1 with the reason it got none. */
static int push(const struct peer *p, const char *self, EVP_PKEY *key, const void *buf, size_t n, char *result,
                size_t rsz) {
    int fd = herd_connect(p->addr, p->port);
    if (fd == -1) {
        snprintf(result, rsz, "connect: %s", strerror(errno));
        return -1;
    }
    char line[HERD_LINE_MAX], to[HERD_NAME_MAX + 1], nonce[HERD_NONCE_HEX + 1], sig[HERD_SIG_HEX + 1];
    int r = -1;
    if (herd_read_line(fd, line, sizeof(line)) == -1) {
        snprintf(result, rsz, "greeting: %s", strerror(errno));
    } else if (herd_parse_greeting(line, to, nonce) == -1) {
        snprintf(result, rsz, "not a herd greeting");
    } else if (strcmp(to, p->name) != 0) {
        /* signing for another name would only make the transfer fail there */
        snprintf(result, rsz, "the peer says it is %s", to);
    } else if (herd_sign(key, to, nonce, self, buf, n, sig) == -1) {
        snprintf(result, rsz, "signing failed");
    } else {
        int hl = snprintf(line, sizeof(line), "%s %zu %s\n", self, n, sig);
        if (herd_write_all(fd, line, (size_t)hl) == -1 || herd_write_all(fd, buf, n) == -1) {
            snprintf(result, rsz, "send: %s", strerror(errno));
        } else if (herd_read_line(fd, result, rsz) == -1) {
            snprintf(result, rsz, "answer: %s", strerror(errno));
        } else {
            r = 0;
        }
    }
    close(fd);
    return r;
}

static ssize_t read_file(const char *path, void *buf, size_t max) {
    int f = open(path, O_RDONLY);
    if (f == -1) {
        return -1;
    }
    size_t total = 0;
    ssize_t n = 0;
    while (total < max && (n = read(f, (char *)buf + total, max - total)) > 0) {
        total += (size_t)n;
    }
    int saved = errno;
    close(f);
    if (n < 0) {
        errno = saved;
        return -1;
    }
    return (ssize_t)total;
}

static int send_one(const char *self, EVP_PKEY *key, const struct peer *p, const char *path) {
    ssize_t n = read_file(path, body, sizeof(body));
    if (n < 0) {
        perror(path);
        return 2;
    }
    if (n > HERD_BODY_MAX) {
        printf("NOT SENT %s is over %d bytes\n", path, HERD_BODY_MAX);
        return 2;
    }
    char result[HERD_LINE_MAX];
    if (push(p, self, key, body, (size_t)n, result, sizeof(result)) == -1) {
        printf("NO ANSWER %s\n", result);
        return 2;
    }
    printf("%s\n", result);
    return strcmp(result, "STORED") == 0 ? 0 : 1;
}

static int share(const char *self, EVP_PKEY *key, struct peer *peers, int npeers, long interval_ms) {
    static unsigned char settled[MAX_CASES]; /* bit i: peer i has answered for this case */
    unsigned all = (1u << npeers) - 1;
    unsigned stored = 0, rejected = 0, skipped = 0;
    struct timespec interval = {interval_ms / 1000, (interval_ms % 1000) * 1000000};
    printf("herd share: %s pushing local cases to %d peer(s)\n", self, npeers);
    while (!stop) {
        DIR *d = opendir(CASES_DIR);
        struct dirent *e;
        while (d != NULL && !stop && (e = readdir(d)) != NULL) {
            char *end;
            long c = strtol(e->d_name, &end, 10);
            if (*end != '\0' || c < 0 || c >= MAX_CASES || settled[c] == all) {
                continue;
            }
            char path[64];
            snprintf(path, sizeof(path), CASES_DIR "/%ld", c);
            ssize_t n = read_file(path, body, sizeof(body));
            if (n <= 0) {
                continue;
            }
            if ((size_t)n > HERD_BODY_MAX) {
                printf("herd: case %ld is over %d bytes; not shared\n", c, HERD_BODY_MAX);
                settled[c] = (unsigned char)all;
                continue;
            }
            /* only this vehicle's own cases; an import is not ours to vouch for */
            if (memmem(body, (size_t)n, "\norigin: local\n", 15) == NULL) {
                settled[c] = (unsigned char)all;
                skipped++;
                continue;
            }
            for (int i = 0; i < npeers; i++) {
                if (settled[c] & (1u << i)) {
                    continue;
                }
                char result[HERD_LINE_MAX];
                if (push(&peers[i], self, key, body, (size_t)n, result, sizeof(result)) == -1) {
                    if (!peers[i].unreachable) {
                        printf("herd: case %ld -> %s: no answer (%s); will retry\n", c, peers[i].name, result);
                        peers[i].unreachable = true;
                    }
                    continue;
                }
                peers[i].unreachable = false;
                settled[c] |= (unsigned char)(1u << i);
                if (strcmp(result, "STORED") == 0) {
                    stored++;
                } else {
                    rejected++;
                }
                printf("herd: case %ld -> %s: %s\n", c, peers[i].name, result);
            }
        }
        if (d != NULL) {
            closedir(d);
        }
        nanosleep(&interval, NULL);
    }
    printf("HERD-SHARE stored=%u rejected=%u not-local=%u\n", stored, rejected, skipped);
    return 0;
}

/* Bytes into the import node; its answer is the import's result. */
static void import_body(size_t n, char *result, size_t rsz) {
    int f = open(IMPORT_PATH, O_WRONLY);
    if (f == -1) {
        snprintf(result, rsz, "REJECTED %s: %s", IMPORT_PATH, strerror(errno));
        return;
    }
    ssize_t w = write(f, body, n);
    int saved = errno;
    close(f);
    if (w == (ssize_t)n) {
        snprintf(result, rsz, "STORED");
    } else if (w == -1) {
        snprintf(result, rsz, "REJECTED %s", strerror(saved));
    } else {
        snprintf(result, rsz, "REJECTED short write");
    }
}

/* One connection. Everything before the signature check is a fixed-size line
 * and a length; the body is only looked at once it verifies. */
static void serve_one(int fd, const char *self, const char *roster, const char *from_ip, unsigned *stored,
                      unsigned *rejected) {
    unsigned char raw[HERD_NONCE_HEX / 2];
    char nonce[HERD_NONCE_HEX + 1], line[HERD_LINE_MAX], result[HERD_LINE_MAX];
    if (herd_set_timeouts(fd) == -1 || RAND_bytes(raw, sizeof(raw)) != 1) {
        printf("herd: from %s: dropped: no socket timeouts or no random nonce\n", from_ip);
        (*rejected)++;
        return;
    }
    herd_hex(raw, sizeof(raw), nonce);
    int gl = snprintf(line, sizeof(line), "REPRIEVE-HERD 1 %s %s\n", self, nonce);
    if (herd_write_all(fd, line, (size_t)gl) == -1) {
        printf("herd: from %s: greeting not sent: %s\n", from_ip, strerror(errno));
        (*rejected)++;
        return;
    }
    EVP_PKEY *pub = NULL;
    char name[HERD_LINE_MAX] = "", sig[HERD_LINE_MAX];
    unsigned long n = 0;
    int consumed = 0;
    if (herd_read_line(fd, line, sizeof(line)) == -1) {
        snprintf(result, sizeof(result), "REJECTED header: %s", strerror(errno));
    } else if (sscanf(line, "%255s %lu %255s%n", name, &n, sig, &consumed) != 3 || line[consumed] != '\0' ||
               strlen(sig) != HERD_SIG_HEX || !herd_valid_name(name)) {
        snprintf(result, sizeof(result), "REJECTED malformed header");
    } else if (strcmp(name, self) == 0) {
        snprintf(result, sizeof(result), "REJECTED signed as this vehicle");
    } else if ((pub = herd_roster_key(roster, name)) == NULL) {
        snprintf(result, sizeof(result), "REJECTED unknown signer");
    } else if (n == 0 || n > HERD_BODY_MAX) {
        snprintf(result, sizeof(result), "REJECTED size %lu outside 1 to %d", n, HERD_BODY_MAX);
    } else if (herd_read_all(fd, body, n) == -1) {
        snprintf(result, sizeof(result), "REJECTED truncated: %s", strerror(errno));
    } else if (!herd_verify(pub, self, nonce, name, body, n, sig)) {
        snprintf(result, sizeof(result), "REJECTED bad signature");
    } else if (n < 4 || memcmp(body + n - 4, "end\n", 4) != 0) {
        snprintf(result, sizeof(result), "REJECTED no end line");
    } else {
        import_body(n, result, sizeof(result));
    }
    EVP_PKEY_free(pub);
    if (strcmp(result, "STORED") == 0) {
        (*stored)++;
    } else {
        (*rejected)++;
    }
    /* the name is only a claim until the signature has verified */
    printf("herd: from %s (%s): %s\n", herd_valid_name(name) ? name : "?", from_ip, result);
    size_t rl = strlen(result);
    result[rl] = '\n';
    if (herd_write_all(fd, result, rl + 1) == -1) {
        printf("herd: answer to %s not delivered: %s\n", from_ip, strerror(errno));
    }
}

static int serve(const char *self, const char *roster, const char *listen_at) {
    char addr[16] = "0.0.0.0";
    int port = HERD_PORT;
    if (listen_at != NULL && parse_addr(listen_at, addr, &port) == -1) {
        fprintf(stderr, "reprieve-herd: bad listen address %s\n", listen_at);
        return 2;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_aton(addr, &sa.sin_addr);
    int on = 1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == -1 || setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1 ||
        bind(s, (struct sockaddr *)&sa, sizeof(sa)) == -1 || listen(s, 8) == -1) {
        perror("reprieve-herd: listen");
        return 1;
    }
    printf("herd serve: %s listening on %s:%d\n", self, addr, port);
    unsigned conns = 0, stored = 0, rejected = 0;
    while (!stop) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int fd = accept(s, (struct sockaddr *)&peer, &plen);
        if (fd == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("reprieve-herd: accept");
            return 1;
        }
        conns++;
        serve_one(fd, self, roster, inet_ntoa(peer.sin_addr), &stored, &rejected);
        close(fd);
    }
    printf("HERD-SERVE connections=%u stored=%u rejected=%u\n", conns, stored, rejected);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        usage();
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "keygen") == 0 || strcmp(cmd, "pubkey") == 0) {
        if (argc != 3) {
            usage();
        }
        if (strcmp(cmd, "keygen") == 0) {
            return keygen(argv[2]);
        }
        EVP_PKEY *k = herd_load_key(argv[2]);
        if (k == NULL) {
            perror(argv[2]);
            return 1;
        }
        return print_pubkey(k);
    }
    const char *self = NULL, *keyfile = NULL, *roster = NULL, *listen_at = NULL;
    long interval_ms = 500;
    int opt;
    optind = 2;
    while ((opt = getopt(argc, argv, "n:k:r:l:i:")) != -1) {
        switch (opt) {
        case 'n': self = optarg; break;
        case 'k': keyfile = optarg; break;
        case 'r': roster = optarg; break;
        case 'l': listen_at = optarg; break;
        case 'i': interval_ms = atol(optarg); break;
        default: usage();
        }
    }
    if (self == NULL || !herd_valid_name(self)) {
        usage();
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop; /* no SA_RESTART: a stop must break accept() and the sleep */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if (strcmp(cmd, "serve") == 0) {
        if (roster == NULL || optind != argc) {
            usage();
        }
        return serve(self, roster, listen_at);
    }
    if (keyfile == NULL) {
        usage();
    }
    EVP_PKEY *key = herd_load_key(keyfile);
    if (key == NULL) {
        perror(keyfile);
        return 1;
    }
    struct peer peers[MAX_PEERS];
    if (strcmp(cmd, "send") == 0) {
        if (argc - optind != 2 || parse_peer(argv[optind], &peers[0]) == -1) {
            usage();
        }
        return send_one(self, key, &peers[0], argv[optind + 1]);
    }
    if (strcmp(cmd, "share") != 0 || optind == argc || argc - optind > MAX_PEERS || interval_ms <= 0) {
        usage();
    }
    int npeers = argc - optind;
    for (int i = 0; i < npeers; i++) {
        if (parse_peer(argv[optind + i], &peers[i]) == -1) {
            fprintf(stderr, "reprieve-herd: bad peer %s (want name@addr[:port])\n", argv[optind + i]);
            return 2;
        }
    }
    return share(self, key, peers, npeers, interval_ms);
}
