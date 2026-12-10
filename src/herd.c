#include "herd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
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

/* A reason that does not depend on the C library's wording: the fleet's logs
 * and its trials both read these. */
static const char *err_text(int e) {
    if (e == ETIMEDOUT) {
        return "the peer stalled";
    }
    if (e == ECONNRESET) {
        return "the peer closed";
    }
    if (e == EMSGSIZE) {
        return "the line was too long";
    }
    return strerror(e);
}

long herd_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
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
    line[strcspn(line, "\r\n")] = '\0';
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

/* The signed bytes: the transcript, which names both vehicles, this
 * connection's nonce and both ephemeral keys. */
static unsigned char *hello_message(const char *to, const char *from, const char *nonce, const char *receiver_eph,
                                    const char *sender_eph, size_t *len) {
    char head[HERD_LINE_MAX * 2];
    int hl = snprintf(head, sizeof(head),
                      "REPRIEVE-HERD 2\nto: %s\nfrom: %s\nnonce: %s\nreceiver-eph: %s\nsender-eph: %s\n", to, from,
                      nonce, receiver_eph, sender_eph);
    if (hl < 0 || (size_t)hl >= sizeof(head)) {
        errno = EMSGSIZE;
        return NULL;
    }
    unsigned char *m = malloc((size_t)hl);
    if (m == NULL) {
        return NULL;
    }
    memcpy(m, head, (size_t)hl);
    *len = (size_t)hl;
    return m;
}

int herd_sign_hello(EVP_PKEY *key, const char *to, const char *from, const char *nonce, const char *receiver_eph,
                    const char *sender_eph, char sig[HERD_SIG_HEX + 1]) {
    size_t mlen;
    unsigned char *m = hello_message(to, from, nonce, receiver_eph, sender_eph, &mlen);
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

int herd_verify_hello(EVP_PKEY *pub, const char *to, const char *from, const char *nonce, const char *receiver_eph,
                      const char *sender_eph, const char *sig) {
    unsigned char raw[64];
    if (herd_from_hex(sig, raw, sizeof(raw)) == -1) {
        return 0;
    }
    size_t mlen;
    unsigned char *m = hello_message(to, from, nonce, receiver_eph, sender_eph, &mlen);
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

char *herd_fgets_cut(char *buf, int size, FILE *f, int *cut) {
    int c, used = 0, overlong = 0, binary = 0, comment = 0;
    while ((c = fgetc(f)) != EOF && c != '\n') {
        if (c == 0) {
            binary = 1;
        }
        if (used < size - 1) {
            if (c == '#') {
                comment = 1;
            }
            buf[used++] = (char)c;
        } else {
            overlong = 1;
        }
    }
    buf[used] = '\0';
    if (cut != NULL) {
        *cut = binary ? HERD_LINE_BINARY : (overlong && !comment ? HERD_LINE_LONG : HERD_LINE_OK);
    }
    return c == EOF && used == 0 ? NULL : buf;
}

char *herd_fgets(char *buf, int size, FILE *f) {
    return herd_fgets_cut(buf, size, f, NULL);
}

/* One roster line: name, public key, and the status word if it is one we know.
 * A line with any other third word is not an entry: a typo must not enable a
 * key, and it must not silently disable a vehicle either, so the caller sees
 * only the entries it can trust and the operator sees the file they wrote. */
static int roster_line(char *line, char name[HERD_NAME_MAX + 1], unsigned char pub[32], int *revoked) {
    line[strcspn(line, "\r\n")] = '\0';
    char *hash = strchr(line, '#');
    if (hash != NULL) {
        *hash = '\0';
    }
    char *save = NULL;
    char *n = strtok_r(line, " \t", &save);
    char *k = strtok_r(NULL, " \t", &save);
    char *s = strtok_r(NULL, " \t", &save);
    if (n == NULL || k == NULL) {
        return 0;
    }
    if (strlen(n) > HERD_NAME_MAX || !herd_valid_name(n) || strlen(k) != HERD_KEY_HEX ||
        herd_from_hex(k, pub, 32) == -1) {
        return 0;
    }
    if (s != NULL && strcmp(s, "active") != 0 && strcmp(s, "revoked") != 0) {
        return 0;
    }
    if (strtok_r(NULL, " \t", &save) != NULL) {
        return 0;
    }
    strcpy(name, n);
    *revoked = s != NULL && strcmp(s, "revoked") == 0;
    return 1;
}

int herd_roster_auth(const char *roster, const char *name, const char *to, const char *from, const char *nonce,
                     const char *receiver_eph, const char *sender_eph, const char *sig) {
    FILE *f = fopen(roster, "r");
    if (f == NULL) {
        errno = ENOENT;
        return HERD_AUTH_UNKNOWN;
    }
    char line[HERD_LINE_MAX];
    int known = 0, revoked_signed = 0, active_signed = 0, cut, invalid = 0;
    while (herd_fgets_cut(line, sizeof(line), f, &cut) != NULL) {
        char entry[HERD_NAME_MAX + 1];
        unsigned char pub[32];
        int revoked;
        if (cut) {
            herd_roster_line_error("roster", cut);
            invalid = 1;
            continue;
        }
        if (!roster_line(line, entry, pub, &revoked) || strcmp(entry, name) != 0) {
            continue;
        }
        known = 1;
        EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, sizeof(pub));
        int ok = k != NULL && herd_verify_hello(k, to, from, nonce, receiver_eph, sender_eph, sig);
        EVP_PKEY_free(k);
        if (ok && revoked) {
            revoked_signed = 1;
        } else if (ok) {
            active_signed = 1;
        }
    }
    if (ferror(f)) {
        invalid = 1;
    }
    fclose(f);
    /* A revoked key that verifies is refused wherever its line is. Invalid text also fails closed. */
    return revoked_signed ? HERD_AUTH_REVOKED
           : invalid       ? HERD_AUTH_BAD_SIG
           : active_signed ? HERD_AUTH_OK
           : known         ? HERD_AUTH_BAD_SIG
                           : HERD_AUTH_UNKNOWN;
}

void herd_roster_line_error(const char *kind, int cut) {
    if (cut == HERD_LINE_BINARY) {
        fprintf(stderr, "reprieve: %s file contains a NUL byte\n", kind);
    } else {
        fprintf(stderr, "reprieve: %s entry line exceeds %d bytes\n", kind, HERD_LINE_MAX - 1);
    }
}

int herd_roster_list(const char *roster, FILE *out) {
    FILE *f = fopen(roster, "r");
    if (f == NULL) {
        return -1;
    }
    char line[HERD_LINE_MAX];
    int cut, invalid = 0;
    while (herd_fgets_cut(line, sizeof(line), f, &cut) != NULL) {
        char entry[HERD_NAME_MAX + 1], key[HERD_KEY_HEX + 1];
        unsigned char pub[32];
        int revoked;
        if (cut) {
            herd_roster_line_error("roster", cut);
            invalid = 1;
            continue;
        }
        if (!roster_line(line, entry, pub, &revoked)) {
            continue;
        }
        herd_hex(pub, sizeof(pub), key);
        fprintf(out, "%s %s %s\n", entry, revoked ? "revoked" : "active", key);
    }
    int err = ferror(f) ? EIO : (invalid ? EINVAL : 0);
    fclose(f);
    if (err != 0) {
        errno = err;
        return -1;
    }
    return 0;
}

EVP_PKEY *herd_eph_key(unsigned char pub[32]) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    size_t len = 32;
    if (c == NULL || EVP_PKEY_keygen_init(c) != 1 || EVP_PKEY_keygen(c, &k) != 1 ||
        EVP_PKEY_get_raw_public_key(k, pub, &len) != 1 || len != 32) {
        EVP_PKEY_free(k);
        k = NULL;
        errno = EINVAL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

int herd_derive(EVP_PKEY *mine, const unsigned char peer_pub[32], const char *receiver, const char *sender,
                const unsigned char *salt, size_t salt_n, unsigned char key[32], unsigned char iv[12]) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32);
    EVP_PKEY_CTX *c = peer != NULL ? EVP_PKEY_CTX_new(mine, NULL) : NULL;
    unsigned char secret[32];
    size_t slen = sizeof(secret);
    int ok = c != NULL && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1 &&
             EVP_PKEY_derive(c, secret, &slen) == 1 && slen == sizeof(secret);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);

    char info[2 * HERD_NAME_MAX + 24];
    int il = snprintf(info, sizeof(info), "REPRIEVE-HERD 2 %s %s", receiver, sender);
    EVP_KDF *hkdf = NULL;
    EVP_KDF_CTX *kc = NULL;
    unsigned char out[44];
    if (ok && il > 0 && (size_t)il < sizeof(info)) {
        hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
        kc = hkdf != NULL ? EVP_KDF_CTX_new(hkdf) : NULL;
        OSSL_PARAM params[5];
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret, sizeof(secret));
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_n);
        params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, (size_t)il);
        params[4] = OSSL_PARAM_construct_end();
        ok = kc != NULL && EVP_KDF_derive(kc, out, sizeof(out), params) == 1;
    } else {
        ok = 0;
    }
    EVP_KDF_CTX_free(kc);
    EVP_KDF_free(hkdf);
    memset(secret, 0, sizeof(secret));
    if (!ok) {
        errno = EINVAL;
        return -1;
    }
    memcpy(key, out, 32);
    memcpy(iv, out + 32, 12);
    memset(out, 0, sizeof(out));
    return 0;
}

int herd_seal(const unsigned char key[32], const unsigned char iv[12], const unsigned char *aad, size_t aad_n,
              const void *pt, size_t n, unsigned char *ct) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    int ok = c != NULL && EVP_EncryptInit_ex(c, EVP_chacha20_poly1305(), NULL, key, iv) == 1 &&
             (aad_n == 0 || EVP_EncryptUpdate(c, NULL, &l1, aad, (int)aad_n) == 1) &&
             EVP_EncryptUpdate(c, ct, &l1, pt, (int)n) == 1 && (size_t)l1 == n &&
             EVP_EncryptFinal_ex(c, ct + l1, &l2) == 1 && (size_t)(l1 + l2) == n &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, HERD_TAG_BYTES, ct + n) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) {
        errno = EINVAL;
    }
    return ok ? 0 : -1;
}

int herd_unseal(const unsigned char key[32], const unsigned char iv[12], const unsigned char *aad, size_t aad_n,
              const void *ct, size_t n, unsigned char *pt) {
    if (n < HERD_TAG_BYTES) {
        errno = EMSGSIZE;
        return -1;
    }
    size_t body = n - HERD_TAG_BYTES;
    unsigned char tag[HERD_TAG_BYTES];
    memcpy(tag, (const unsigned char *)ct + body, HERD_TAG_BYTES);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    int ok = c != NULL && EVP_DecryptInit_ex(c, EVP_chacha20_poly1305(), NULL, key, iv) == 1 &&
             (aad_n == 0 || EVP_DecryptUpdate(c, NULL, &l1, aad, (int)aad_n) == 1) &&
             EVP_DecryptUpdate(c, pt, &l1, ct, (int)body) == 1 && (size_t)l1 == body &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, HERD_TAG_BYTES, tag) == 1 &&
             EVP_DecryptFinal_ex(c, (unsigned char *)pt + l1, &l2) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) {
        errno = EBADMSG;
    }
    return ok ? 0 : -1;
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

/* Wait until fd is readable, for HERD_TIMEOUT_S (deadline < 0) or until the
 * monotonic deadline. Returns 0, or -1 with errno ETIMEDOUT. */
static int readable(int fd, long deadline_ms) {
    long wait = deadline_ms < 0 ? HERD_TIMEOUT_S * 1000L : deadline_ms - herd_now_ms();
    if (wait <= 0) {
        errno = ETIMEDOUT;
        return -1;
    }
    struct pollfd p = {fd, POLLIN, 0};
    int r = poll(&p, 1, (int)wait);
    if (r == 0) {
        errno = ETIMEDOUT;
        return -1;
    }
    if (r == -1) {
        return -1;
    }
    return 0;
}

static int read_line_until(int fd, char *buf, size_t cap, long deadline_ms) {
    size_t n = 0;
    for (;;) {
        if (readable(fd, deadline_ms) == -1) {
            return -1;
        }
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

int herd_read_line(int fd, char *buf, size_t cap) {
    return read_line_until(fd, buf, cap, -1);
}

int herd_read_line_by(int fd, char *buf, size_t cap, long deadline_ms) {
    return read_line_until(fd, buf, cap, deadline_ms);
}

static int read_all_until(int fd, void *buf, size_t n, long deadline_ms) {
    size_t done = 0;
    while (done < n) {
        if (readable(fd, deadline_ms) == -1) {
            return -1;
        }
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

int herd_read_all(int fd, void *buf, size_t n) {
    return read_all_until(fd, buf, n, -1);
}

int herd_read_all_by(int fd, void *buf, size_t n, long deadline_ms) {
    return read_all_until(fd, buf, n, deadline_ms);
}

static int write_all_until(int fd, const void *buf, size_t n, long deadline_ms) {
    size_t done = 0;
    while (done < n) {
        if (deadline_ms >= 0 && herd_now_ms() >= deadline_ms) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t w = write(fd, (const char *)buf + done, n - done);
        if (w == -1) {
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

int herd_write_all(int fd, const void *buf, size_t n) {
    return write_all_until(fd, buf, n, -1);
}

int herd_write_all_by(int fd, const void *buf, size_t n, long deadline_ms) {
    return write_all_until(fd, buf, n, deadline_ms);
}

int herd_parse_greeting(const char *line, char name[HERD_NAME_MAX + 1], char nonce[HERD_NONCE_HEX + 1]) {
    static const char prefix[] = "REPRIEVE-HERD 2 ";
    if (strncmp(line, prefix, sizeof(prefix) - 1) != 0) {
        return -1;
    }
    const char *p = line + sizeof(prefix) - 1;
    const char *sp = strchr(p, ' ');
    unsigned char raw[HERD_NONCE_BYTES];
    if (sp == NULL || sp - p > HERD_NAME_MAX) {
        return -1;
    }
    memcpy(name, p, (size_t)(sp - p));
    name[sp - p] = '\0';
    if (!herd_valid_name(name) || strlen(sp + 1) != HERD_NONCE_HEX ||
        herd_from_hex(sp + 1, raw, sizeof(raw)) == -1) {
        return -1;
    }
    memcpy(nonce, sp + 1, HERD_NONCE_HEX + 1);
    return 0;
}

int herd_parse_hello(const char *line, char name[HERD_NAME_MAX + 1], unsigned char pub[32]) {
    static const char prefix[] = "HERD-HELLO ";
    if (strncmp(line, prefix, sizeof(prefix) - 1) != 0) {
        return -1;
    }
    const char *p = line + sizeof(prefix) - 1;
    const char *sp = strchr(p, ' ');
    if (sp == NULL || sp - p > HERD_NAME_MAX || strlen(sp + 1) != HERD_KEY_HEX) {
        return -1;
    }
    memcpy(name, p, (size_t)(sp - p));
    name[sp - p] = '\0';
    return herd_valid_name(name) && herd_from_hex(sp + 1, pub, 32) == 0 ? 0 : -1;
}

int herd_parse_auth(const char *line, char sig[HERD_SIG_HEX + 1]) {
    static const char prefix[] = "HERD-AUTH ";
    if (strncmp(line, prefix, sizeof(prefix) - 1) != 0) {
        return -1;
    }
    const char *p = line + sizeof(prefix) - 1;
    if (strlen(p) != HERD_SIG_HEX) {
        return -1;
    }
    memcpy(sig, p, HERD_SIG_HEX + 1);
    return 0;
}

int herd_accept(int fd, long deadline_ms, const char *self, EVP_PKEY *key, struct herd_chan *ch, char *err,
                size_t esz) {
    unsigned char raw[HERD_NONCE_BYTES], salt[HERD_NONCE_BYTES], spub[32], rpub[32];
    char line[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1];
    memset(ch, 0, sizeof(*ch));
    snprintf(ch->receiver, sizeof(ch->receiver), "%s", self);
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        snprintf(err, esz, "no random nonce");
        return -1;
    }
    herd_hex(raw, sizeof(raw), ch->nonce);
    herd_from_hex(ch->nonce, salt, sizeof(salt));
    int gl = snprintf(line, sizeof(line), "REPRIEVE-HERD 2 %s %s\n", self, ch->nonce);
    EVP_PKEY *eph = NULL;
    int r = -1;
    if (herd_write_all_by(fd, line, (size_t)gl, deadline_ms) == -1) {
        snprintf(err, esz, "greeting: %s", err_text(errno));
    } else if (herd_read_line_by(fd, line, sizeof(line), deadline_ms) == -1) {
        snprintf(err, esz, "hello: %s", err_text(errno));
    } else if (herd_parse_hello(line, ch->sender, spub) == -1) {
        snprintf(err, esz, "not a herd hello");
    } else if ((eph = herd_eph_key(rpub)) == NULL) {
        snprintf(err, esz, "no ephemeral key");
    } else {
        herd_hex(rpub, sizeof(rpub), ch->receiver_eph);
        herd_hex(spub, sizeof(spub), ch->sender_eph);
        if (herd_derive(eph, spub, ch->receiver, ch->sender, salt, sizeof(salt), ch->key, ch->iv) == -1) {
            snprintf(err, esz, "key exchange failed");
        } else if (herd_sign_hello(key, ch->sender, ch->receiver, ch->nonce, ch->receiver_eph, ch->sender_eph,
                                   sig) == -1) {
            snprintf(err, esz, "cannot sign this handshake");
        } else {
            int hl = snprintf(line, sizeof(line), "HERD-HELLO %s %s\n", self, ch->receiver_eph);
            int al = snprintf(line + hl, sizeof(line) - (size_t)hl, "HERD-AUTH %s\n", sig);
            if (herd_write_all_by(fd, line, (size_t)(hl + al), deadline_ms) == -1) {
                snprintf(err, esz, "reply: %s", err_text(errno));
            } else {
                r = 0;
            }
        }
    }
    EVP_PKEY_free(eph);
    return r;
}

int herd_open(int fd, long deadline_ms, const char *self, const char *roster, const char *peer_name,
              struct herd_chan *ch, char *err, size_t esz) {
    unsigned char salt[HERD_NONCE_BYTES], spub[32], rpub[32];
    char line[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1];
    memset(ch, 0, sizeof(*ch));
    snprintf(ch->sender, sizeof(ch->sender), "%s", self);
    if (herd_read_line_by(fd, line, sizeof(line), deadline_ms) == -1) {
        snprintf(err, esz, "greeting: %s", err_text(errno));
        return -1;
    }
    if (herd_parse_greeting(line, ch->receiver, ch->nonce) == -1) {
        snprintf(err, esz, "not a herd greeting");
        return -1;
    }
    if (strcmp(ch->receiver, peer_name) != 0) {
        /* signing for another name would only make the transfer fail there */
        snprintf(err, esz, "the peer says it is %s", ch->receiver);
        return -1;
    }
    herd_from_hex(ch->nonce, salt, sizeof(salt));
    EVP_PKEY *eph = herd_eph_key(spub);
    if (eph == NULL) {
        snprintf(err, esz, "no ephemeral key");
        return -1;
    }
    herd_hex(spub, sizeof(spub), ch->sender_eph);
    int r = -1;
    int hl = snprintf(line, sizeof(line), "HERD-HELLO %s %s\n", self, ch->sender_eph);
    char peer[HERD_NAME_MAX + 1];
    if (herd_write_all_by(fd, line, (size_t)hl, deadline_ms) == -1) {
        snprintf(err, esz, "hello: %s", err_text(errno));
    } else if (herd_read_line_by(fd, line, sizeof(line), deadline_ms) == -1) {
        snprintf(err, esz, "hello answer: %s", err_text(errno));
    } else if (herd_parse_hello(line, peer, rpub) == -1 || strcmp(peer, peer_name) != 0) {
        snprintf(err, esz, "the peer answered as another vehicle");
    } else {
        herd_hex(rpub, sizeof(rpub), ch->receiver_eph);
        if (herd_derive(eph, rpub, ch->receiver, ch->sender, salt, sizeof(salt), ch->key, ch->iv) == -1) {
            snprintf(err, esz, "key exchange failed");
        } else if (herd_read_line_by(fd, line, sizeof(line), deadline_ms) == -1) {
            snprintf(err, esz, "the peer did not authenticate: %s", err_text(errno));
        } else if (herd_parse_auth(line, sig) == -1) {
            snprintf(err, esz, "the peer did not authenticate: no signature");
        } else {
            int a = herd_roster_auth(roster, peer_name, self, peer_name, ch->nonce, ch->receiver_eph, ch->sender_eph,
                                     sig);
            if (a == HERD_AUTH_OK) {
                r = 0;
            } else if (a == HERD_AUTH_REVOKED) {
                snprintf(err, esz, "the peer authenticated with a revoked key");
            } else if (a == HERD_AUTH_UNKNOWN) {
                snprintf(err, esz, "the peer's key is not in the roster");
            } else {
                snprintf(err, esz, "the peer did not authenticate: its signature does not verify");
            }
        }
    }
    EVP_PKEY_free(eph);
    return r;
}

int herd_send_body(int fd, long deadline_ms, EVP_PKEY *key, const struct herd_chan *ch, const void *body, size_t n,
                   char *err, size_t esz) {
    char line[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1];
    if (herd_sign_hello(key, ch->receiver, ch->sender, ch->nonce, ch->receiver_eph, ch->sender_eph, sig) == -1) {
        snprintf(err, esz, "cannot sign this transfer");
        return -1;
    }
    unsigned char *ct = malloc(n + HERD_TAG_BYTES);
    if (ct == NULL) {
        snprintf(err, esz, "no memory");
        return -1;
    }
    unsigned char len[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8),
                            (unsigned char)n};
    int hl = snprintf(line, sizeof(line), "HERD-AUTH %s\n", sig);
    int r = -1;
    if (herd_seal(ch->key, ch->iv, len, sizeof(len), body, n, ct) == -1) {
        snprintf(err, esz, "sealing the body failed");
    } else if (herd_write_all_by(fd, line, (size_t)hl, deadline_ms) == -1 ||
               herd_write_all_by(fd, len, sizeof(len), deadline_ms) == -1 ||
               herd_write_all_by(fd, ct, n + HERD_TAG_BYTES, deadline_ms) == -1) {
        snprintf(err, esz, "%s", err_text(errno));
    } else {
        r = 0;
    }
    free(ct);
    return r;
}

int herd_recv_body(int fd, long deadline_ms, const char *roster, const struct herd_chan *ch, unsigned char *body,
                   size_t *n, char *why, size_t wsz) {
    char line[HERD_LINE_MAX], sig[HERD_SIG_HEX + 1];
    if (herd_read_line_by(fd, line, sizeof(line), deadline_ms) == -1) {
        snprintf(why, wsz, "REJECTED %s", err_text(errno));
        return -1;
    }
    if (herd_parse_auth(line, sig) == -1) {
        snprintf(why, wsz, "REJECTED the sender did not authenticate");
        return -1;
    }
    /* the name is only a claim until the signature has verified */
    if (strcmp(ch->sender, ch->receiver) == 0) {
        snprintf(why, wsz, "REJECTED signed as this vehicle");
        return -1;
    }
    int a = herd_roster_auth(roster, ch->sender, ch->receiver, ch->sender, ch->nonce, ch->receiver_eph,
                             ch->sender_eph, sig);
    if (a == HERD_AUTH_REVOKED) {
        snprintf(why, wsz, "REJECTED revoked key");
        return -1;
    }
    if (a == HERD_AUTH_UNKNOWN) {
        snprintf(why, wsz, "REJECTED unknown signer");
        return -1;
    }
    if (a != HERD_AUTH_OK) {
        snprintf(why, wsz, "REJECTED bad signature");
        return -1;
    }
    unsigned char len[4];
    if (herd_read_all_by(fd, len, sizeof(len), deadline_ms) == -1) {
        snprintf(why, wsz, "REJECTED %s", err_text(errno));
        return -1;
    }
    size_t len_n = (size_t)len[0] << 24 | (size_t)len[1] << 16 | (size_t)len[2] << 8 | len[3];
    if (len_n == 0 || len_n > HERD_BODY_MAX) {
        snprintf(why, wsz, "REJECTED size %zu outside 1 to %d", len_n, HERD_BODY_MAX);
        return -1;
    }
    unsigned char *ct = malloc(len_n + HERD_TAG_BYTES);
    if (ct == NULL) {
        snprintf(why, wsz, "REJECTED no memory");
        return -1;
    }
    int r = -1;
    if (herd_read_all_by(fd, ct, len_n + HERD_TAG_BYTES, deadline_ms) == -1) {
        snprintf(why, wsz, "REJECTED %s", err_text(errno));
    } else if (herd_unseal(ch->key, ch->iv, len, sizeof(len), ct, len_n + HERD_TAG_BYTES, body) == -1) {
        snprintf(why, wsz, "REJECTED the body does not decrypt");
    } else {
        *n = len_n;
        r = 0;
    }
    free(ct);
    return r;
}
