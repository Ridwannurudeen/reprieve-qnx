/*
 * The Herd wire protocol, shared by reprieve-herd and the forging tool. One case
 * file per TCP connection on the fleet segment:
 *
 *   receiver: REPRIEVE-HERD 1 <receiver-name> <nonce>\n       nonce: 32 hex, fresh per connection
 *   sender:   <sender-name> <bytes> <signature>\n<bytes of case file>
 *   receiver: STORED\n  or  REJECTED <reason>\n
 *
 * The signature is Ed25519, by the sender's own key, over
 *   "REPRIEVE-HERD 1\nto: <receiver>\nnonce: <nonce>\nfrom: <sender>\nbytes: <n>\n" + case file
 * so it binds the case to one receiver and one connection: a captured transfer
 * replayed later, or relayed to another vehicle, does not verify. Receivers pin
 * each peer's public key in a roster file ("<name> <public key hex>" per line).
 */
#ifndef HERD_H
#define HERD_H

#include <stddef.h>
#include <openssl/evp.h>

#define HERD_PORT 5011
#define HERD_NAME_MAX 32
#define HERD_NONCE_HEX 32
#define HERD_SIG_HEX 128
#define HERD_BODY_MAX 65536 /* the case-file limit /dev/reprieve/import enforces */
#define HERD_LINE_MAX 256
#define HERD_TIMEOUT_S 5

/* A vehicle name: 1 to 32 of [a-z0-9-]. */
int herd_valid_name(const char *s);

/* Lowercase hex in and out. herd_from_hex accepts exactly 2*n hex digits. */
void herd_hex(const unsigned char *b, size_t n, char *out);
int herd_from_hex(const char *s, unsigned char *out, size_t n);

/* An Ed25519 private key from a key file (64 hex digits and a line end). */
EVP_PKEY *herd_load_key(const char *path);

/* The public key of name in a roster file, or NULL if it is not listed. */
EVP_PKEY *herd_roster_key(const char *roster, const char *name);

/* Sign or verify one transfer. sig is HERD_SIG_HEX hex digits. */
int herd_sign(EVP_PKEY *key, const char *to, const char *nonce, const char *from, const void *body, size_t n,
              char sig[HERD_SIG_HEX + 1]);
int herd_verify(EVP_PKEY *pub, const char *to, const char *nonce, const char *from, const void *body, size_t n,
                const char *sig);

/* A TCP connection to addr:port with HERD_TIMEOUT_S send and receive timeouts. */
int herd_connect(const char *addr, int port);
int herd_set_timeouts(int fd);

/* Read one line (without its line end) of at most cap-1 bytes. Returns its
 * length, or -1: errno EMSGSIZE when the line is too long, ECONNRESET when the
 * peer closed first. */
int herd_read_line(int fd, char *buf, size_t cap);
int herd_read_all(int fd, void *buf, size_t n);
int herd_write_all(int fd, const void *buf, size_t n);

/* Parse the receiver's greeting into its name and nonce. */
int herd_parse_greeting(const char *line, char name[HERD_NAME_MAX + 1], char nonce[HERD_NONCE_HEX + 1]);

#endif
