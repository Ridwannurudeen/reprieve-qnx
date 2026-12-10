/*
 * The Herd wire protocol, shared by reprieve-herd and its test tools. One case
 * file per TCP connection on the fleet segment, inside an authenticated,
 * encrypted channel:
 *
 *   receiver: REPRIEVE-HERD 2 <receiver-name> <nonce>\n      nonce: 16 bytes, 32 hex, fresh per connection
 *   sender:   HERD-HELLO <sender-name> <sender-ephemeral-public>\n
 *   receiver: HERD-HELLO <receiver-name> <receiver-ephemeral-public>\n
 *             HERD-AUTH <receiver-signature>\n
 *   sender:   (verifies the receiver's signature, and sends nothing if it fails)
 *             HERD-AUTH <sender-signature>\n
 *             <4-byte big-endian body length><that many bytes + 16 of ciphertext>
 *   receiver: RECEIVED\n                                 the one answer there is
 *
 * Both ephemeral keys are X25519; both signatures are Ed25519, by each side's
 * own pinned key, over the transcript
 *
 *   "REPRIEVE-HERD 2\nto: <to>\nfrom: <from>\nnonce: <nonce>\n"
 *   "receiver-eph: <hex>\nsender-eph: <hex>\n"
 *
 * so each side proves which vehicle it is to the other, over exactly this
 * connection's nonce, both ephemeral keys and the direction. The body is
 * ChaCha20-Poly1305 under an HKDF-SHA256 key built from the X25519 secret,
 * salted with the nonce and bound to both names; the 4-byte length is the
 * associated data. A relay can therefore carry the bytes and learn nothing,
 * cannot change one without the tag failing, and cannot put itself in the
 * middle: it holds neither vehicle's key, and a captured handshake does not
 * answer a fresh nonce.
 *
 * Receivers pin each peer's key in a roster file, one entry per line:
 *
 *   <name> <public key hex> [active|revoked]
 *
 * The roster is read for every transfer, so revoking a key or adding its
 * replacement is a file edit, not a code change. A revoked entry that still
 * signs correctly is refused as revoked; an entry with no key of its own
 * cannot be reached at all.
 */
#ifndef HERD_H
#define HERD_H

#include <stddef.h>
#include <stdio.h>
#include <openssl/evp.h>
#include "reprieve.h"

#define HERD_PORT 5011
#define HERD_NAME_MAX 32
#define HERD_NONCE_BYTES 16
#define HERD_NONCE_HEX (2 * HERD_NONCE_BYTES)
#define HERD_SIG_HEX 128
#define HERD_KEY_HEX 64          /* an Ed25519 or X25519 public key, hex */
#define HERD_BODY_MAX REPRIEVE_CASE_FILE_MAX /* the case-file limit /dev/reprieve/import enforces */
#define HERD_TAG_BYTES 16        /* ChaCha20-Poly1305 */
#define HERD_LINE_MAX 256
#define HERD_TIMEOUT_S 5         /* one read completes within this, or the peer is gone */
#define HERD_DEADLINE_S 6        /* one connection, however slowly the peer dribbles */
#define HERD_MAX_CONNS 8         /* the hard cap on connections served at once */

/* A vehicle name: 1 to 32 of [a-z0-9-]. */
int herd_valid_name(const char *s);

/* Lowercase hex in and out. herd_from_hex accepts exactly 2*n hex digits. */
void herd_hex(const unsigned char *b, size_t n, char *out);
int herd_from_hex(const char *s, unsigned char *out, size_t n);

/* An Ed25519 private key from a key file (64 hex digits and a line end). */
EVP_PKEY *herd_load_key(const char *path);

/* How a name's signature against the roster came out. */
enum herd_auth {
    HERD_AUTH_OK = 1,       /* a pinned, active key signed this transcript */
    HERD_AUTH_BAD_SIG = 0,  /* no pinned key signed it */
    HERD_AUTH_REVOKED = -1, /* the key that signed it is revoked */
    HERD_AUTH_UNKNOWN = -2  /* the name has no entry in the roster */
};

/* fgets that also consumes the rest of a line longer than the buffer, so the
 * tail of a long comment line is never read as a line of its own. */
char *herd_fgets(char *buf, int size, FILE *f);
/* Report binary input or a truncated non-comment entry via *cut, after consuming
 * the whole physical line. A long comment is allowed when '#' fits the buffer. */
enum { HERD_LINE_OK, HERD_LINE_LONG, HERD_LINE_BINARY };
char *herd_fgets_cut(char *buf, int size, FILE *f, int *cut);
void herd_roster_line_error(const char *kind, int cut);

/* Verify a handshake signature of name over (to, from, nonce, both ephemeral
 * keys) against the roster. Reads the roster file as it is now. A signer is refused
 * when any entry for that name whose key verifies is revoked, wherever its
 * line is, even if an active line for the same key comes first. */
int herd_roster_auth(const char *roster, const char *name, const char *to, const char *from, const char *nonce,
                     const char *receiver_eph, const char *sender_eph, const char *sig);

/* Print every roster entry as "<name> <status> <public key>"; -1 if the file
 * cannot be read. */
int herd_roster_list(const char *roster, FILE *out);

/* Sign or verify one handshake transcript. sig is HERD_SIG_HEX hex digits. */
int herd_sign_hello(EVP_PKEY *key, const char *to, const char *from, const char *nonce, const char *receiver_eph,
                    const char *sender_eph, char sig[HERD_SIG_HEX + 1]);
int herd_verify_hello(EVP_PKEY *pub, const char *to, const char *from, const char *nonce, const char *receiver_eph,
                      const char *sender_eph, const char *sig);

/* One connection's ephemeral X25519 key; its public key, 32 bytes, into pub. */
EVP_PKEY *herd_eph_key(unsigned char pub[32]);

/* The body key and IV: HKDF-SHA256 over the X25519 secret, salted with the
 * receiver's nonce and bound to both names. Sender to receiver only; the
 * answer carries nothing worth hiding. */
int herd_derive(EVP_PKEY *mine, const unsigned char peer_pub[32], const char *receiver, const char *sender,
                const unsigned char *salt, size_t salt_n, unsigned char key[32], unsigned char iv[12]);

/* ChaCha20-Poly1305 with aad_n bytes of associated data. ct holds n+16 bytes
 * after a seal; n to an open is the ciphertext length, tag included. */
int herd_seal(const unsigned char key[32], const unsigned char iv[12], const unsigned char *aad, size_t aad_n,
              const void *pt, size_t n, unsigned char *ct);
int herd_unseal(const unsigned char key[32], const unsigned char iv[12], const unsigned char *aad, size_t aad_n,
              const void *ct, size_t n, unsigned char *pt);

/* A TCP connection to addr:port with HERD_TIMEOUT_S send and receive timeouts. */
int herd_connect(const char *addr, int port);
int herd_set_timeouts(int fd);

/* Milliseconds on the monotonic clock. */
long herd_now_ms(void);

/* Read one line (without its line end) of at most cap-1 bytes. Returns its
 * length, or -1: errno EMSGSIZE when the line is too long, ECONNRESET when the
 * peer closed first, ETIMEDOUT when it stopped answering. The plain calls give
 * every read HERD_TIMEOUT_S; the _by calls give the whole transfer until the
 * monotonic deadline, so a peer that dribbles a byte at a time is still bounded. */
int herd_read_line(int fd, char *buf, size_t cap);
int herd_read_line_by(int fd, char *buf, size_t cap, long deadline_ms);
int herd_read_all(int fd, void *buf, size_t n);
int herd_read_all_by(int fd, void *buf, size_t n, long deadline_ms);
int herd_write_all(int fd, const void *buf, size_t n);
int herd_write_all_by(int fd, const void *buf, size_t n, long deadline_ms);

/* Parse the receiver's greeting into its name and nonce. */
int herd_parse_greeting(const char *line, char name[HERD_NAME_MAX + 1], char nonce[HERD_NONCE_HEX + 1]);

/* Parse "HERD-HELLO <name> <64 hex>" into its name and public key bytes. */
int herd_parse_hello(const char *line, char name[HERD_NAME_MAX + 1], unsigned char pub[32]);

/* Parse "HERD-AUTH <128 hex>". */
int herd_parse_auth(const char *line, char sig[HERD_SIG_HEX + 1]);

/* One transfer's channel: what both signatures cover, and the body key. */
struct herd_chan {
    char receiver[HERD_NAME_MAX + 1];
    char sender[HERD_NAME_MAX + 1];
    char nonce[HERD_NONCE_HEX + 1];
    char receiver_eph[HERD_KEY_HEX + 1];
    char sender_eph[HERD_KEY_HEX + 1];
    unsigned char key[32];
    unsigned char iv[12];
};

/* The receiver's half: send the greeting with a fresh nonce, read the sender's
 * hello, derive the body key, then send its own hello and its signature over
 * the transcript. This is the point at which the receiver says who it is; a
 * sender that does not trust the answer sends nothing. */
int herd_accept(int fd, long deadline_ms, const char *self, EVP_PKEY *key, struct herd_chan *ch, char *err,
                size_t esz);

/* The sender's half: read the greeting, send its hello, and verify the
 * receiver's signature against the roster before anything is sent. Fills in the
 * channel on success. */
int herd_open(int fd, long deadline_ms, const char *self, const char *roster, const char *peer_name,
              struct herd_chan *ch, char *err, size_t esz);

/* The sender's record: sign the transcript, send HERD-AUTH, then the sealed
 * body. */
int herd_send_body(int fd, long deadline_ms, EVP_PKEY *key, const struct herd_chan *ch, const void *body, size_t n,
                   char *err, size_t esz);

/* The receiver's record: read the sender's signature, check it against the
 * roster (the reason for a refusal goes in why), then read and open the body.
 * Returns 0 with *n set, or -1 with a complete "REJECTED <why>" in why. */
int herd_recv_body(int fd, long deadline_ms, const char *roster, const struct herd_chan *ch, unsigned char *body,
                   size_t *n, char *why, size_t wsz);

#endif
