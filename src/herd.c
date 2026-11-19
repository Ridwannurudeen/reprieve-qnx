#include "herd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int herd_valid_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > HERD_NAME_MAX) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-')) {
            return 0;
        }
    }
    return 1;
}

void herd_hex(const unsigned char *b, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 0xf];
    }
    out[2 * n] = '\0';
}

static int nibble(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    return -1;
}

int herd_from_hex(const char *s, unsigned char *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int hi = nibble(s[2 * i]);
        int lo = hi < 0 ? -1 : nibble(s[2 * i + 1]);
        if (lo < 0) {
            return -1;
        }
        out[i] = (unsigned char)(hi << 4 | lo);
    }
    return s[2 * n] == '\0' ? 0 : -1;
}

EVP_PKEY *herd_load_key(const char *path) {
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return NULL;
    }
    char line[80];
    unsigned char seed[32];
    char *got = fgets(line, sizeof(line), f);
    fclose(f);
    if (got == NULL) {
        errno = EINVAL;
        return NULL;
    }
    line[strcspn(line, "\n")] = '\0';
    if (herd_from_hex(line, seed, sizeof(seed)) == -1) {
        errno = EINVAL;
        return NULL;
    }
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, sizeof(seed));
    memset(seed, 0, sizeof(seed));
    memset(line, 0, sizeof(line));
    if (k == NULL) {
        errno = EINVAL;
    }
    return k;
}

EVP_PKEY *herd_roster_key(const char *roster, const char *name) {
    FILE *f = fopen(roster, "r");
    if (f == NULL) {
        return NULL;
    }
    char line[HERD_LINE_MAX];
    EVP_PKEY *k = NULL;
    while (k == NULL && fgets(line, sizeof(line), f) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        char *sp = strchr(line, ' ');
        unsigned char pub[32];
        if (sp == NULL) {
            continue;
        }
        *sp = '\0';
        if (strcmp(line, name) == 0 && herd_from_hex(sp + 1, pub, sizeof(pub)) == 0) {
            k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, sizeof(pub));
        }
    }
    fclose(f);
    if (k == NULL) {
        errno = ENOENT;
    }
    return k;
}

/* The signed bytes: the context lines, then the case file. */
static unsigned char *signed_message(const char *to, const char *nonce, const char *from, const void *body, size_t n,
                                     size_t *len) {
    char head[HERD_LINE_MAX];
    int hl = snprintf(head, sizeof(head), "REPRIEVE-HERD 1\nto: %s\nnonce: %s\nfrom: %s\nbytes: %zu\n", to, nonce,
                      from, n);
    unsigned char *m = malloc((size_t)hl + n);
    if (m == NULL) {
        return NULL;
    }
    memcpy(m, head, (size_t)hl);
    memcpy(m + hl, body, n);
    *len = (size_t)hl + n;
    return m;
}

int herd_sign(EVP_PKEY *key, const char *to, const char *nonce, const char *from, const void *body, size_t n,
              char sig[HERD_SIG_HEX + 1]) {
    size_t mlen;
    unsigned char *m = signed_message(to, nonce, from, body, n, &mlen);
    if (m == NULL) {
        return -1;
    }
    unsigned char raw[64];
    size_t rawlen = sizeof(raw);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestSignInit(c, NULL, NULL, NULL, key) == 1 &&
             EVP_DigestSign(c, raw, &rawlen, m, mlen) == 1 && rawlen == sizeof(raw);
    EVP_MD_CTX_free(c);
    free(m);
    if (!ok) {
        errno = EINVAL;
        return -1;
    }
    herd_hex(raw, sizeof(raw), sig);
    return 0;
}

int herd_verify(EVP_PKEY *pub, const char *to, const char *nonce, const char *from, const void *body, size_t n,
                const char *sig) {
    unsigned char raw[64];
    if (herd_from_hex(sig, raw, sizeof(raw)) == -1) {
        return 0;
    }
    size_t mlen;
    unsigned char *m = signed_message(to, nonce, from, body, n, &mlen);
    if (m == NULL) {
        return 0;
    }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestVerifyInit(c, NULL, NULL, NULL, pub) == 1 &&
             EVP_DigestVerify(c, raw, sizeof(raw), m, mlen) == 1;
    EVP_MD_CTX_free(c);
    free(m);
    return ok;
}

int herd_set_timeouts(int fd) {
    struct timeval tv = {HERD_TIMEOUT_S, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == -1 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == -1) {
        return -1;
    }
    return 0;
}

int herd_connect(const char *addr, int port) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_aton(addr, &sa.sin_addr) == 0) {
        errno = EINVAL;
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        return -1;
    }
    if (herd_set_timeouts(fd) == -1 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == -1) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

int herd_read_line(int fd, char *buf, size_t cap) {
    size_t n = 0;
    for (;;) {
        char ch;
        ssize_t r = read(fd, &ch, 1);
        if (r == -1) {
            return -1;
        }
        if (r == 0) {
            errno = ECONNRESET;
            return -1;
        }
        if (ch == '\n') {
            buf[n] = '\0';
            return (int)n;
        }
        if (n == cap - 1) {
            errno = EMSGSIZE;
            return -1;
        }
        buf[n++] = ch;
    }
}

int herd_read_all(int fd, void *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = read(fd, (char *)buf + done, n - done);
        if (r == -1) {
            return -1;
        }
        if (r == 0) {
            errno = ECONNRESET;
            return -1;
        }
        done += (size_t)r;
    }
    return 0;
}

int herd_write_all(int fd, const void *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, (const char *)buf + done, n - done);
        if (w == -1) {
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

int herd_parse_greeting(const char *line, char name[HERD_NAME_MAX + 1], char nonce[HERD_NONCE_HEX + 1]) {
    static const char prefix[] = "REPRIEVE-HERD 1 ";
    if (strncmp(line, prefix, sizeof(prefix) - 1) != 0) {
        return -1;
    }
    const char *p = line + sizeof(prefix) - 1;
    const char *sp = strchr(p, ' ');
    unsigned char raw[HERD_NONCE_HEX / 2];
    if (sp == NULL || sp - p > HERD_NAME_MAX) {
        return -1;
    }
    memcpy(name, p, (size_t)(sp - p));
    name[sp - p] = '\0';
    if (!herd_valid_name(name) || herd_from_hex(sp + 1, raw, sizeof(raw)) == -1) {
        return -1;
    }
    memcpy(nonce, sp + 1, HERD_NONCE_HEX + 1);
    return 0;
}
