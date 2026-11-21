/*
 * reprieve-antidote - a case file that travels one way, from the operator to
 * every unit: one signed datagram, no handshake, no return path.
 *
 *   reprieve-antidote keygen <keyfile>     new operator key (mode 0600); prints the public key
 *   reprieve-antidote pubkey <keyfile>
 *   reprieve-antidote sign -n <operator> -k <keyfile> -q <sequence> -t <target sha256> <case file> <out>
 *       write the antidote for one case file: the operator vouches that it is
 *       for that executable, under that sequence number
 *   reprieve-antidote send [-g group] [-p port] [-I if_addr] <antidote>...
 *       each antidote as one datagram on the operator's multicast group
 *   reprieve-antidote receive -o <operators> -s <state> [-g group] [-p port] [-I if_addr]
 *       on a unit: take antidotes from the group until SIGTERM
 *   reprieve-antidote receive -o <operators> -s <state> --from <path>
 *       on a unit: the same bytes from a file, e.g. on a mounted image
 *       (exit 0 stored, 1 dropped or held back, 2 usage or I/O)
 *
 * The format is in antidote.h.
 *
 * What a unit accepts, in this order; anything else is dropped and logged:
 *   - at most ANTIDOTE_DGRAM_MAX bytes from the group (a file may carry any case
 *     up to REPRIEVE_CASE_FILE_MAX), in exactly the layout of antidote.h
 *   - an operator pinned in the operators file, whose active key verifies the
 *     signature (a revoked key that verifies is refused as revoked)
 *   - a sequence number above the last one this unit took from that operator
 *   - a case that ends in its end line and whose binary-sha256 line is the
 *     signed target, so a signature covers the executable the case names
 * Then the case goes, unchanged, to /dev/reprieve/import. This process never
 * parses the case file: reprieve-cases does, strictly, and reprieved re-checks
 * it and stores it IMPORTED, UNPROVEN, not armed. A signature says the operator
 * sent the case, not that it is true; arming waits on a re-proof on this unit
 * (item 3), which reprieved would apply to the stored import. Nothing here arms.
 *
 * The sequence moves only when the import has answered, stored or refused, and
 * is written (fsynced, then renamed into place) after that answer. An antidote
 * that cannot be handed over because /dev/reprieve/import is not there is held
 * back: the sequence stays, so the operator's next transmission still counts.
 * A unit takes a case only for an executable it has seen run; one that starts
 * that executable later needs the case again under a new sequence number.
 *
 * Every line about one antidote starts with two spaces and names its source.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/rand.h>
#include "antidote.h"
#include "herd.h"

#define IMPORT_PATH "/dev/reprieve/import"
#define OPERATORS_MAX 64 /* operators a unit keeps a sequence for */

static volatile sig_atomic_t stop;
static unsigned received, stored, dropped, held;

struct antidote {
    char op[HERD_NAME_MAX + 1];
    unsigned long long seq;
    char target[65];
    const unsigned char *body;  /* the case file */
    size_t body_n;
    size_t signed_n;            /* bytes the signature covers */
    const unsigned char *sig;
};

static void on_stop(int sig) {
    (void)sig;
    stop = 1;
}

static void usage(void) {
    fprintf(stderr, "usage: reprieve-antidote keygen|pubkey <keyfile>\n"
                    "       reprieve-antidote sign -n <operator> -k <keyfile> -q <sequence> -t <target sha256> <case file> <out>\n"
                    "       reprieve-antidote send [-g group] [-p port] [-I if_addr] <antidote>...\n"
                    "       reprieve-antidote receive -o <operators> -s <state> [-g group] [-p port] [-I if_addr]\n"
                    "       reprieve-antidote receive -o <operators> -s <state> --from <path>\n");
    exit(2);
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

static int print_pubkey(EVP_PKEY *k) {
    unsigned char pub[32];
    size_t len = sizeof(pub);
    char hex[HERD_KEY_HEX + 1];
    if (EVP_PKEY_get_raw_public_key(k, pub, &len) != 1 || len != sizeof(pub)) {
        fprintf(stderr, "reprieve-antidote: cannot derive the public key\n");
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
        fprintf(stderr, "reprieve-antidote: no random bytes\n");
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

/* Decimal, 1 to 18 digits, no leading zero, no sign: one spelling per number,
 * so the signed bytes and the number they mean cannot disagree. */
static int parse_seq(const char *s, size_t n, unsigned long long *out) {
    if (n == 0 || n > ANTIDOTE_SEQ_DIGITS || s[0] == '0') {
        return -1;
    }
    unsigned long long v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        v = v * 10 + (unsigned long long)(s[i] - '0');
    }
    *out = v;
    return 0;
}

static int lower_hex64(const char *s, size_t n) {
    if (n != 64) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

/* One header line "<key>: <value>\n" at *p; the value and its length out. */
static int header_line(const unsigned char **p, const unsigned char *end, const char *key, const char **v,
                       size_t *vn) {
    size_t kl = strlen(key);
    const unsigned char *nl = memchr(*p, '\n', (size_t)(end - *p));
    if (nl == NULL || (size_t)(nl - *p) < kl + 2 || memcmp(*p, key, kl) != 0 || (*p)[kl] != ':' ||
        (*p)[kl + 1] != ' ') {
        return -1;
    }
    *v = (const char *)*p + kl + 2;
    *vn = (size_t)(nl - *p) - kl - 2;
    *p = nl + 1;
    return 0;
}

/* The layout, strictly: the five lines in order, exactly case-bytes bytes of
 * case, exactly one signature, nothing after it. Says why in *why. */
static int parse_antidote(const unsigned char *b, size_t n, struct antidote *a, const char **why) {
    static const char magic[] = "REPRIEVE-ANTIDOTE 1\n";
    const unsigned char *p = b, *end = b + n;
    const char *v;
    size_t vn;
    *why = "malformed: not a version 1 antidote";
    if (n < sizeof(magic) - 1 || memcmp(b, magic, sizeof(magic) - 1) != 0) {
        return -1;
    }
    p += sizeof(magic) - 1;
    /* the header is short; look for its lines only in its first bytes */
    const unsigned char *head_end = n < ANTIDOTE_HEAD_MAX ? end : b + ANTIDOTE_HEAD_MAX;
    *why = "malformed: a bad operator line";
    if (header_line(&p, head_end, "operator", &v, &vn) == -1 || vn == 0 || vn > HERD_NAME_MAX) {
        return -1;
    }
    memcpy(a->op, v, vn);
    a->op[vn] = '\0';
    if (!herd_valid_name(a->op)) {
        return -1;
    }
    *why = "malformed: a bad sequence line";
    if (header_line(&p, head_end, "sequence", &v, &vn) == -1 || parse_seq(v, vn, &a->seq) == -1) {
        return -1;
    }
    *why = "malformed: a bad target-sha256 line";
    if (header_line(&p, head_end, "target-sha256", &v, &vn) == -1 || !lower_hex64(v, vn)) {
        return -1;
    }
    memcpy(a->target, v, 64);
    a->target[64] = '\0';
    unsigned long long body_n;
    *why = "malformed: a bad length line";
    if (header_line(&p, head_end, "case-bytes", &v, &vn) == -1 || parse_seq(v, vn, &body_n) == -1 ||
        body_n > REPRIEVE_CASE_FILE_MAX) {
        return -1;
    }
    size_t left = (size_t)(end - p);
    *why = "malformed: its size does not match the declared length and one signature";
    if (left < ANTIDOTE_SIG_BYTES || left - ANTIDOTE_SIG_BYTES != body_n) {
        return -1;
    }
    a->body = p;
    a->body_n = (size_t)body_n;
    a->signed_n = (size_t)(p - b) + a->body_n;
    a->sig = b + a->signed_n;
    return 0;
}

static int verify(EVP_PKEY *pub, const unsigned char *msg, size_t n, const unsigned char *sig) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestVerifyInit(c, NULL, NULL, NULL, pub) == 1 &&
             EVP_DigestVerify(c, sig, ANTIDOTE_SIG_BYTES, msg, n) == 1;
    EVP_MD_CTX_free(c);
    return ok;
}

/* The operators file, read as it is now: "<name> <public key hex> [active|revoked]"
 * per line, # starts a comment, and a line with any other shape is no entry. */
static enum herd_auth operator_auth(const char *path, const char *name, const unsigned char *msg, size_t n,
                                    const unsigned char *sig) {
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return HERD_AUTH_UNKNOWN;
    }
    char line[HERD_LINE_MAX];
    int known = 0, revoked_signed = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        line[strcspn(line, "\r\n#")] = '\0';
        char *save = NULL;
        char *nm = strtok_r(line, " \t", &save);
        char *k = strtok_r(NULL, " \t", &save);
        char *s = strtok_r(NULL, " \t", &save);
        unsigned char pub[32];
        if (nm == NULL || k == NULL || strtok_r(NULL, " \t", &save) != NULL || strcmp(nm, name) != 0 ||
            strlen(k) != HERD_KEY_HEX || herd_from_hex(k, pub, sizeof(pub)) == -1 ||
            (s != NULL && strcmp(s, "active") != 0 && strcmp(s, "revoked") != 0)) {
            continue;
        }
        known = 1;
        EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, sizeof(pub));
        int ok = key != NULL && verify(key, msg, n, sig);
        EVP_PKEY_free(key);
        if (ok && s != NULL && strcmp(s, "revoked") == 0) {
            revoked_signed = 1;
        } else if (ok) {
            fclose(f);
            return HERD_AUTH_OK;
        }
    }
    fclose(f);
    return revoked_signed ? HERD_AUTH_REVOKED : known ? HERD_AUTH_BAD_SIG : HERD_AUTH_UNKNOWN;
}

/* The state file: "<operator> <last sequence>" per line, one per operator. */
struct state {
    char op[OPERATORS_MAX][HERD_NAME_MAX + 1];
    unsigned long long seq[OPERATORS_MAX];
    int n;
};

static int load_state(const char *path, struct state *st) {
    st->n = 0;
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return errno == ENOENT ? 0 : -1;
    }
    char line[HERD_LINE_MAX];
    while (fgets(line, sizeof(line), f) != NULL) {
        char *save = NULL;
        line[strcspn(line, "\r\n")] = '\0';
        char *nm = strtok_r(line, " ", &save);
        char *q = strtok_r(NULL, " ", &save);
        unsigned long long v;
        if (nm == NULL || q == NULL || !herd_valid_name(nm) || parse_seq(q, strlen(q), &v) == -1 ||
            st->n == OPERATORS_MAX) {
            /* a state file this program did not write: trusting part of it could roll a sequence back */
            fclose(f);
            errno = EINVAL;
            return -1;
        }
        snprintf(st->op[st->n], sizeof(st->op[0]), "%s", nm);
        st->seq[st->n++] = v;
    }
    fclose(f);
    return 0;
}

static int save_state(const char *path, const struct state *st) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    int f = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (f == -1) {
        return -1;
    }
    char line[HERD_NAME_MAX + 32];
    for (int i = 0; i < st->n; i++) {
        int l = snprintf(line, sizeof(line), "%s %llu\n", st->op[i], st->seq[i]);
        if (herd_write_all(f, line, (size_t)l) == -1) {
            int saved = errno;
            close(f);
            errno = saved;
            return -1;
        }
    }
    if (fsync(f) == -1 || close(f) == -1) {
        return -1;
    }
    return rename(tmp, path);
}

/* The case, unchanged, into the import node. Returns 0 with the node's verdict
 * in *err (0 stored), or -1 when the node could not be reached at all. */
static int import_case(const unsigned char *body, size_t n, int *err) {
    int f = open(IMPORT_PATH, O_WRONLY);
    if (f == -1) {
        return -1;
    }
    ssize_t w = write(f, body, n);
    *err = w == (ssize_t)n ? 0 : w == -1 ? errno : EIO;
    close(f);
    return 0;
}

/* One antidote from src: every rule, the import, and the one log line. Returns
 * 1 stored, 0 dropped, -1 held back. */
static int take(const char *src, const unsigned char *b, size_t n, size_t max, const char *operators,
                const char *state_path) {
    struct antidote a;
    const char *why = NULL;
    char reason[HERD_LINE_MAX];
    received++;
    if (n > max) {
        snprintf(reason, sizeof(reason), "over %zu bytes", max);
        why = reason;
    } else if (parse_antidote(b, n, &a, &why) == 0) {
        why = NULL;
        enum herd_auth auth = operator_auth(operators, a.op, b, a.signed_n, a.sig);
        if (auth == HERD_AUTH_UNKNOWN) {
            snprintf(reason, sizeof(reason), "unknown operator %s", a.op);
            why = reason;
        } else if (auth == HERD_AUTH_REVOKED) {
            snprintf(reason, sizeof(reason), "revoked key for operator %s", a.op);
            why = reason;
        } else if (auth != HERD_AUTH_OK) {
            snprintf(reason, sizeof(reason), "forged signature for operator %s", a.op);
            why = reason;
        }
    }
    if (why != NULL) {
        printf("  antidote %s: dropped: %s\n", src, why);
        dropped++;
        return 0;
    }
    /* From here the operator signed these bytes; the sequence is read only now,
     * so a forgery cannot move it. */
    struct state st;
    if (load_state(state_path, &st) == -1) {
        printf("  antidote %s: held back: state %s: %s\n", src, state_path, strerror(errno));
        held++;
        return -1;
    }
    int slot = st.n;
    for (int i = 0; i < st.n; i++) {
        if (strcmp(st.op[i], a.op) == 0) {
            slot = i;
        }
    }
    if (slot < st.n && a.seq <= st.seq[slot]) {
        printf("  antidote %s: dropped: operator %s sequence %llu is not after %llu (replayed or older)\n", src,
               a.op, a.seq, st.seq[slot]);
        dropped++;
        return 0;
    }
    if (slot == OPERATORS_MAX) {
        printf("  antidote %s: held back: sequences for %d operators already kept\n", src, OPERATORS_MAX);
        held++;
        return -1;
    }
    char bound[100];
    int bl = snprintf(bound, sizeof(bound), "\nbinary-sha256: %s\n", a.target);
    int err = 0;
    if (a.body_n < 4 || memcmp(a.body + a.body_n - 4, "end\n", 4) != 0) {
        why = "the body has no end line";
    } else if (memmem(a.body, a.body_n, bound, (size_t)bl) == NULL) {
        why = "the body names another executable than the signed target";
    } else if (import_case(a.body, a.body_n, &err) == -1) {
        printf("  antidote %s: held back: %s: %s; operator %s stays at sequence %llu\n", src, IMPORT_PATH,
               strerror(errno), a.op, slot < st.n ? st.seq[slot] : 0ULL);
        held++;
        return -1;
    }
    /* signed and newer: whatever the case's fate, this sequence is used up */
    if (slot == st.n) {
        snprintf(st.op[st.n], sizeof(st.op[0]), "%s", a.op);
        st.n++;
    }
    st.seq[slot] = a.seq;
    if (save_state(state_path, &st) == -1) {
        printf("  antidote %s: state %s not saved: %s\n", src, state_path, strerror(errno));
    }
    if (why != NULL) {
        printf("  antidote %s: dropped: operator %s sequence %llu: %s\n", src, a.op, a.seq, why);
        dropped++;
        return 0;
    }
    if (err != 0) {
        printf("  antidote %s: dropped: operator %s sequence %llu: refused by the import: %s\n", src, a.op, a.seq,
               strerror(err));
        dropped++;
        return 0;
    }
    printf("  antidote %s: stored: operator %s sequence %llu target %.16s, IMPORTED, UNPROVEN, not armed\n", src,
           a.op, a.seq, a.target);
    stored++;
    return 1;
}

static void summary(void) {
    printf("  ANTIDOTE received=%u stored=%u dropped=%u held=%u\n", received, stored, dropped, held);
}

static int sign(const char *op, const char *keyfile, const char *seq_s, const char *target, const char *case_path,
                const char *out) {
    unsigned long long seq;
    if (!herd_valid_name(op) || parse_seq(seq_s, strlen(seq_s), &seq) == -1 || !lower_hex64(target, strlen(target))) {
        usage();
    }
    EVP_PKEY *key = herd_load_key(keyfile);
    if (key == NULL) {
        perror(keyfile);
        return 2;
    }
    unsigned char *b = malloc(ANTIDOTE_FILE_MAX + 1);
    if (b == NULL) {
        fprintf(stderr, "reprieve-antidote: no memory\n");
        return 2;
    }
    int hl = snprintf((char *)b, ANTIDOTE_HEAD_MAX, "REPRIEVE-ANTIDOTE 1\noperator: %s\nsequence: %llu\n"
                      "target-sha256: %s\ncase-bytes: ", op, seq, target);
    ssize_t cn = read_file(case_path, b + ANTIDOTE_HEAD_MAX, REPRIEVE_CASE_FILE_MAX + 1);
    if (cn < 0) {
        perror(case_path);
        return 2;
    }
    if (cn == 0 || cn > REPRIEVE_CASE_FILE_MAX) {
        fprintf(stderr, "reprieve-antidote: %s is not 1 to %d bytes\n", case_path, REPRIEVE_CASE_FILE_MAX);
        return 2;
    }
    hl += snprintf((char *)b + hl, ANTIDOTE_HEAD_MAX - (size_t)hl, "%zd\n", cn);
    memmove(b + hl, b + ANTIDOTE_HEAD_MAX, (size_t)cn);
    size_t n = (size_t)hl + (size_t)cn, siglen = ANTIDOTE_SIG_BYTES;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestSignInit(c, NULL, NULL, NULL, key) == 1 &&
             EVP_DigestSign(c, b + n, &siglen, b, n) == 1 && siglen == ANTIDOTE_SIG_BYTES;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(key);
    if (!ok) {
        fprintf(stderr, "reprieve-antidote: signing failed\n");
        return 2;
    }
    n += ANTIDOTE_SIG_BYTES;
    int f = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (f == -1 || herd_write_all(f, b, n) == -1 || close(f) == -1) {
        perror(out);
        return 2;
    }
    printf("SIGNED %s: operator %s sequence %llu, %zu bytes%s\n", out, op, seq, n,
           n > ANTIDOTE_DGRAM_MAX ? " (too large for one datagram; carry it as a file)" : "");
    free(b);
    return 0;
}

/* "group", "port" and "if_addr" into the group address and the interface. */
static int group_addr(const char *group, int port, const char *ifa_s, struct sockaddr_in *ga, struct in_addr *ifa) {
    memset(ga, 0, sizeof(*ga));
    ga->sin_family = AF_INET;
    ga->sin_port = htons((uint16_t)port);
    if (inet_aton(group, &ga->sin_addr) == 0 || !IN_MULTICAST(ntohl(ga->sin_addr.s_addr)) ||
        inet_aton(ifa_s, ifa) == 0 || port <= 0 || port >= 65536) {
        fprintf(stderr, "reprieve-antidote: bad group %s:%d or interface %s\n", group, port, ifa_s);
        return -1;
    }
    return 0;
}

static int send_all(const char *group, int port, const char *ifa_s, char **files, int nfiles) {
    struct sockaddr_in ga;
    struct in_addr ifa;
    if (group_addr(group, port, ifa_s, &ga, &ifa) == -1) {
        return 2;
    }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    /* TTL 1 keeps the transmission on the segment; loopback lets a receiver on
     * the sending host hear it, as on a single-guest trial. */
    unsigned char ttl = 1, loop = 1;
    if (s == -1 || setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &ifa, sizeof(ifa)) == -1) {
        perror("reprieve-antidote: socket");
        return 2;
    }
    static unsigned char b[ANTIDOTE_DGRAM_MAX + 1];
    int r = 0;
    for (int i = 0; i < nfiles; i++) {
        ssize_t n = read_file(files[i], b, sizeof(b));
        if (n < 0) {
            perror(files[i]);
            r = 2;
        } else if (n == 0 || n > ANTIDOTE_DGRAM_MAX) {
            printf("NOT SENT %s is not 1 to %d bytes\n", files[i], ANTIDOTE_DGRAM_MAX);
            r = 2;
        } else if (sendto(s, b, (size_t)n, 0, (struct sockaddr *)&ga, sizeof(ga)) != n) {
            printf("NOT SENT %s: %s\n", files[i], strerror(errno));
            r = 2;
        } else {
            printf("SENT %s %zd bytes to %s:%d\n", files[i], n, group, port);
        }
    }
    close(s);
    return r;
}

static int receive_group(const char *group, int port, const char *ifa_s, const char *operators, const char *state) {
    struct sockaddr_in ga, local;
    struct ip_mreq mreq;
    if (group_addr(group, port, ifa_s, &ga, &mreq.imr_interface) == -1) {
        return 2;
    }
    mreq.imr_multiaddr = ga.sin_addr;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port = ga.sin_port;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    int on = 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == -1 || setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1 ||
        bind(s, (struct sockaddr *)&local, sizeof(local)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == -1) {
        perror("reprieve-antidote: join group");
        return 2;
    }
    printf("  receiving antidotes: uid %d, joined %s:%d via %s\n", (int)getuid(), group, port, ifa_s);
    /* one byte over the limit, so a longer datagram is seen as too long, not cut */
    static unsigned char b[ANTIDOTE_DGRAM_MAX + 1];
    while (!stop) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(s, b, sizeof(b), 0, (struct sockaddr *)&from, &fl);
        if (n == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("reprieve-antidote: recvfrom");
            return 2;
        }
        char src[32];
        snprintf(src, sizeof(src), "from %s", inet_ntoa(from.sin_addr));
        take(src, b, (size_t)n, ANTIDOTE_DGRAM_MAX, operators, state);
    }
    close(s);
    summary();
    return 0;
}

static int receive_file(const char *path, const char *operators, const char *state) {
    unsigned char *b = malloc(ANTIDOTE_FILE_MAX + 1);
    if (b == NULL) {
        fprintf(stderr, "reprieve-antidote: no memory\n");
        return 2;
    }
    ssize_t n = read_file(path, b, ANTIDOTE_FILE_MAX + 1);
    if (n < 0) {
        perror(path);
        free(b);
        return 2;
    }
    char src[300];
    snprintf(src, sizeof(src), "file %s", path);
    int r = take(src, b, (size_t)n, ANTIDOTE_FILE_MAX, operators, state);
    free(b);
    summary();
    return r == 1 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
    }
    const char *cmd = argv[1];
    setvbuf(stdout, NULL, _IOLBF, 0);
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
    const char *op = NULL, *keyfile = NULL, *seq = NULL, *target = NULL, *operators = NULL, *state = NULL,
               *from = NULL, *group = ANTIDOTE_GROUP, *ifa = "127.0.0.1";
    int port = ANTIDOTE_PORT, opt;
    static const struct option longopts[] = {{"from", required_argument, NULL, 'f'}, {NULL, 0, NULL, 0}};
    optind = 2;
    while ((opt = getopt_long(argc, argv, "n:k:q:t:o:s:g:p:I:", longopts, NULL)) != -1) {
        switch (opt) {
        case 'n': op = optarg; break;
        case 'k': keyfile = optarg; break;
        case 'q': seq = optarg; break;
        case 't': target = optarg; break;
        case 'o': operators = optarg; break;
        case 's': state = optarg; break;
        case 'g': group = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'I': ifa = optarg; break;
        case 'f': from = optarg; break;
        default: usage();
        }
    }
    if (strcmp(cmd, "sign") == 0) {
        if (op == NULL || keyfile == NULL || seq == NULL || target == NULL || argc - optind != 2) {
            usage();
        }
        return sign(op, keyfile, seq, target, argv[optind], argv[optind + 1]);
    }
    if (strcmp(cmd, "send") == 0) {
        if (optind == argc) {
            usage();
        }
        return send_all(group, port, ifa, argv + optind, argc - optind);
    }
    if (strcmp(cmd, "receive") != 0 || operators == NULL || state == NULL || optind != argc) {
        usage();
    }
    if (from != NULL) {
        return receive_file(from, operators, state);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop; /* no SA_RESTART: a stop must break recvfrom() */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    return receive_group(group, port, ifa, operators, state);
}
