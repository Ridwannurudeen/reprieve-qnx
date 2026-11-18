/*
 * SHA-256 (FIPS 180-4), in tree so the service library, the supervisor and the
 * case manager hash the same way without depending on a crypto library being
 * set up on the target.
 */
#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint64_t bytes;
    unsigned char block[64];
    size_t used;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t n);
void sha256_final(sha256_ctx *c, uint8_t out[32]);
void sha256(const void *data, size_t n, uint8_t out[32]);

/* Digests as text: 64 lowercase hex digits. sha256_from_hex accepts exactly
 * that (NUL-terminated) and returns 0, or -1 for anything else. */
void sha256_hex(const uint8_t d[32], char out[65]);
int sha256_from_hex(const char *s, uint8_t out[32]);

#endif
