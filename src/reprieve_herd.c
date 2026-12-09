/*
 * reprieve-herd - cases travel between vehicles over the fleet segment.
 *
 *   reprieve-herd keygen <keyfile>      new Ed25519 key (mode 0600); prints the public key
 *   reprieve-herd pubkey <keyfile>      prints the public key of a key file
 *   reprieve-herd roster <roster>       prints each pinned entry as "<name> active|revoked <key>"
 *   reprieve-herd serve -n <self> -k <keyfile> -r <roster> [-l addr[:port]]
 *       accept case files from the peers in the roster, several connections at
 *       once up to a hard cap, and import each one through /dev/reprieve/import
 *   reprieve-herd share -n <self> -k <keyfile> -r <roster> [-i interval_ms] <name>@<addr>[:port]...
 *       push every case this vehicle recorded itself (origin: local) to each
 *       peer, until the peer's channel answered
 *   reprieve-herd send -n <self> -k <keyfile> -r <roster> <name>@<addr>[:port] <case file>
 *       push one file once and print the answer (exit 0 delivered, 2 no answer)
 *
 * Push, one case per connection, protocol in herd.h: an ephemeral X25519
 * exchange, a transcript both sides sign with their pinned Ed25519 keys, then
 * ChaCha20-Poly1305 over the case file. Each side proves which vehicle it is to
 * the other over this connection's nonce and both ephemeral keys, so a relay
 * holds neither key and cannot stand in for either; the sender refuses to send
 * the case until the receiver has authenticated itself.
 *
 * What a receiver accepts: a sender pinned in its roster (not itself, not a
 * revoked key) whose signature verifies over the transcript, a body of 1 to REPRIEVE_CASE_FILE_MAX bytes that decrypts and ends in the case file's end line. Only then are
 * the bytes written, unchanged, to /dev/reprieve/import.
 *
 * The answer on the wire is always the same line, RECEIVED. The import's own
 * verdict (`File exists`, `No such file or directory`, `Bad message`, ...) says
 * whether a case, or the binary that died, is known here, so it stays in this
 * vehicle's log and never goes back to the sender.
 *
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
#include <pthread.h>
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

/* The serving side: what every connection thread needs, and the tallies the
 * final line prints. */
static const char *serve_self, *serve_roster;
static EVP_PKEY *serve_key;
static pthread_mutex_t stats_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned conns, active, stored, rejected, busy;

struct peer {
    char name[HERD_NAME_MAX + 1];
    char addr[16];
    int port;
    bool unreachable; /* reported once, until it answers again */
};

struct conn {
    int fd;
    char ip[16];
};

static void on_stop(int sig) {
    (void)sig;
    stop = 1;
}

static void usage(void) {
    fprintf(stderr, "usage: reprieve-herd keygen|pubkey <keyfile>\n"
                    "       reprieve-herd roster <roster>\n"
                    "       reprieve-herd serve -n <self> -k <keyfile> -r <roster> [-l addr[:port]]\n"
                    "       reprieve-herd share -n <self> -k <keyfile> -r <roster> [-i interval_ms] <name>@<addr>[:port]...\n"
                    "       reprieve-herd send -n <self> -k <keyfile> -r <roster> <name>@<addr>[:port] <case file>\n");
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
    char hex[HERD_KEY_HEX + 1];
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
    char hex[HERD_KEY_HEX + 2];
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
    hex[HERD_KEY_HEX] = '\n';
    int w = herd_write_all(f, hex, HERD_KEY_HEX + 1);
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
 * (the uniform "RECEIVED"), or -1 with the reason it got none. */
static int push(const struct peer *p, const char *self, EVP_PKEY *key, const char *roster, const void *buf, size_t n,
                char *result, size_t rsz) {
    int fd = herd_connect(p->addr, p->port);
    if (fd == -1) {
        snprintf(result, rsz, "connect: %s", strerror(errno));
        return -1;
    }
    long deadline = herd_now_ms() + HERD_DEADLINE_S * 1000L;
    struct herd_chan ch;
    int r = -1;
    if (herd_open(fd, deadline, self, roster, p->name, &ch, result, rsz) == -1) {
        close(fd);
        return -1;
    }
    if (herd_send_body(fd, deadline, key, &ch, buf, n, result, rsz) == 0) {
        if (herd_read_line_by(fd, result, rsz, deadline) == -1) {
            snprintf(result, rsz, "answer: %s", strerror(errno));
        } else if (strcmp(result, "RECEIVED") != 0) {
            snprintf(result, rsz, "an answer this herd never sends");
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

static int send_one(const char *self, EVP_PKEY *key, const char *roster, const struct peer *p, const char *path) {
    unsigned char *buf = malloc(HERD_BODY_MAX + 1);
    if (buf == NULL) {
        fprintf(stderr, "reprieve-herd: no memory\n");
        return 2;
    }
    ssize_t n = read_file(path, buf, HERD_BODY_MAX + 1);
    if (n < 0) {
        perror(path);
        free(buf);
        return 2;
    }
    if (n > HERD_BODY_MAX) {
        printf("NOT SENT %s is over %d bytes\n", path, HERD_BODY_MAX);
        free(buf);
        return 2;
    }
    char result[HERD_LINE_MAX];
    int r = push(p, self, key, roster, buf, (size_t)n, result, sizeof(result));
    free(buf);
    if (r == -1) {
        printf("NO ANSWER %s\n", result);
        return 2;
    }
    printf("%s\n", result);
    return 0;
}

static int share(const char *self, EVP_PKEY *key, const char *roster, struct peer *peers, int npeers,
                 long interval_ms) {
    static unsigned char settled[MAX_CASES]; /* bit i: peer i has answered for this case */
    static unsigned char body[HERD_BODY_MAX + 1]; /* one byte over, to see a file that is too big */
    unsigned all = (1u << npeers) - 1;
    unsigned delivered = 0, unanswered = 0, skipped = 0;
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
                if (push(&peers[i], self, key, roster, body, (size_t)n, result, sizeof(result)) == -1) {
                    if (!peers[i].unreachable) {
                        printf("herd: case %ld -> %s: no answer (%s); will retry\n", c, peers[i].name, result);
                        peers[i].unreachable = true;
                    }
                    unanswered++;
                    continue;
                }
                peers[i].unreachable = false;
                settled[c] |= (unsigned char)(1u << i);
                delivered++;
                printf("herd: case %ld -> %s: %s\n", c, peers[i].name, result);
            }
        }
        if (d != NULL) {
            closedir(d);
        }
        nanosleep(&interval, NULL);
    }
    printf("HERD-SHARE delivered=%u unanswered=%u not-local=%u\n", delivered, unanswered, skipped);
    return 0;
}

/* Bytes into the import node; its answer stays here, in the log. */
static void import_body(const unsigned char *buf, size_t n, char *result, size_t rsz) {
    int f = open(IMPORT_PATH, O_WRONLY);
    if (f == -1) {
        snprintf(result, rsz, "REJECTED %s: %s", IMPORT_PATH, strerror(errno));
        return;
    }
    ssize_t w = write(f, buf, n);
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

/* One connection, on its own thread: the handshake, the case, the import, and
 * the one answer the wire gets. The precise outcome goes to this vehicle's log
 * only: it is the difference between `File exists` and `Bad message`, and a
 * peer may not learn it. */
static void *serve_conn(void *arg) {
    struct conn *c = arg;
    long deadline = herd_now_ms() + HERD_DEADLINE_S * 1000L;
    unsigned char *buf = malloc(HERD_BODY_MAX);
    struct herd_chan ch;
    char why[HERD_LINE_MAX + 64] = "", detail[HERD_LINE_MAX] = "";
    memset(&ch, 0, sizeof(ch));
    const char *reason = why;
    if (buf == NULL) {
        snprintf(why, sizeof(why), "REJECTED no memory");
    } else if (herd_accept(c->fd, deadline, serve_self, serve_key, &ch, detail, sizeof(detail)) == -1) {
        snprintf(why, sizeof(why), "REJECTED %s", detail);
    } else {
        size_t n = 0;
        if (herd_recv_body(c->fd, deadline, serve_roster, &ch, buf, &n, why, sizeof(why)) == 0) {
            if (n < 4 || memcmp(buf + n - 4, "end\n", 4) != 0 || (n > 4 && buf[n - 5] != '\n')) {
                snprintf(why, sizeof(why), "REJECTED no end line");
            } else {
                import_body(buf, n, why, sizeof(why));
            }
        }
    }
    pthread_mutex_lock(&stats_lock);
    if (strcmp(reason, "STORED") == 0) {
        stored++;
    } else {
        rejected++;
    }
    active--;
    pthread_mutex_unlock(&stats_lock);
    printf("herd: from %s as %s: %s\n", c->ip, herd_valid_name(ch.sender) ? ch.sender : "?", reason);
    if (herd_write_all(c->fd, "RECEIVED\n", 9) == -1) {
        printf("herd: the answer to %s did not go out: %s\n", c->ip, strerror(errno));
    }
    close(c->fd);
    free(buf);
    free(c);
    return NULL;
}

static int serve(const char *self, EVP_PKEY *key, const char *roster, const char *listen_at) {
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
        bind(s, (struct sockaddr *)&sa, sizeof(sa)) == -1 || listen(s, HERD_MAX_CONNS) == -1) {
        perror("reprieve-herd: listen");
        return 1;
    }
    serve_self = self;
    serve_roster = roster;
    serve_key = key;
    printf("herd serve: %s listening on %s:%d\n", self, addr, port);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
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
        struct conn *c = malloc(sizeof(*c));
        if (c == NULL) {
            close(fd);
            continue;
        }
        c->fd = fd;
        inet_ntop(AF_INET, &peer.sin_addr, c->ip, sizeof(c->ip));
        pthread_mutex_lock(&stats_lock);
        conns++;
        /* The cap is the fleet's: a peer that never finishes holds one slot,
         * not the fleet, and a flood cannot take more than the cap. */
        if (active >= HERD_MAX_CONNS) {
            busy++;
            pthread_mutex_unlock(&stats_lock);
            printf("herd: from %s: rejected at the cap of %d connections\n", c->ip, HERD_MAX_CONNS);
            close(fd);
            free(c);
            continue;
        }
        active++;
        pthread_mutex_unlock(&stats_lock);
        pthread_t t;
        if (pthread_create(&t, &attr, serve_conn, c) != 0) {
            pthread_mutex_lock(&stats_lock);
            active--;
            rejected++;
            pthread_mutex_unlock(&stats_lock);
            printf("herd: from %s: no thread for it\n", c->ip);
            close(fd);
            free(c);
        }
    }
    close(s);
    /* let the connections already in hand finish, but not forever */
    long until = herd_now_ms() + (HERD_DEADLINE_S + 1) * 1000L;
    for (;;) {
        pthread_mutex_lock(&stats_lock);
        unsigned left = active;
        pthread_mutex_unlock(&stats_lock);
        if (left == 0 || herd_now_ms() >= until) {
            break;
        }
        nanosleep(&(struct timespec){0, 20 * 1000000}, NULL);
    }
    printf("HERD-SERVE connections=%u stored=%u rejected=%u busy=%u\n", conns, stored, rejected, busy);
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
    if (strcmp(cmd, "roster") == 0) {
        if (argc != 3) {
            usage();
        }
        if (herd_roster_list(argv[2], stdout) == -1) {
            perror(argv[2]);
            return 1;
        }
        return 0;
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
    if (self == NULL || !herd_valid_name(self) || keyfile == NULL || roster == NULL) {
        usage();
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop; /* no SA_RESTART: a stop must break accept() and the sleep */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    EVP_PKEY *key = herd_load_key(keyfile);
    if (key == NULL) {
        perror(keyfile);
        return 1;
    }
    if (strcmp(cmd, "serve") == 0) {
        if (optind != argc) {
            usage();
        }
        return serve(self, key, roster, listen_at);
    }
    struct peer peers[MAX_PEERS];
    if (strcmp(cmd, "send") == 0) {
        if (argc - optind != 2 || parse_peer(argv[optind], &peers[0]) == -1) {
            usage();
        }
        return send_one(self, key, roster, &peers[0], argv[optind + 1]);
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
    return share(self, key, roster, peers, npeers, interval_ms);
}
