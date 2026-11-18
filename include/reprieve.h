/*
 * Service-side library. A service gives Reprieve an array of ledger slots,
 * one per worker thread, and receives each request straight into its own slot.
 * reprieve_register() tells the supervisor where the slots are, by message: the
 * kernel stamps the sender's pid, so a process can only register its own memory.
 */
#ifndef REPRIEVE_H
#define REPRIEVE_H

#include <stddef.h>
#include <stdint.h>

#define REPRIEVE_LEDGER_MAGIC 0x52505256u /* "RPRV" */
#define REPRIEVE_LEDGER_BYTES 8192
#define REPRIEVE_MAX_SLOTS 64
#define REPRIEVE_MSG_REGISTER 0x5250      /* outside the _IO_* range */
#define REPRIEVE_SUP_NAME "reprieve_sup"

typedef struct {
    uint32_t magic;
    uint32_t len;  /* bytes of the request currently in data */
    uint32_t tid;  /* thread that owns this slot */
    uint32_t pad;
    unsigned char data[REPRIEVE_LEDGER_BYTES];
} reprieve_slot_t;

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_REGISTER */
    uint16_t nslots;
    uint32_t stride;
    uint64_t addr;
} reprieve_register_msg_t;

/*
 * Usage contract:
 *   - The service owns the slots array for its whole lifetime (static or heap).
 *   - For each request, the handling thread receives the request bytes straight
 *     into its slot's data[] and sets len to the byte count, before parsing. A
 *     request longer than REPRIEVE_LEDGER_BYTES is truncated to that size.
 *   - reprieve_claim() must run on the thread that will handle requests in that
 *     slot; the supervisor matches the faulting thread to its slot by tid.
 *   - reprieved must already be running: reprieve_register() fails if the
 *     supervisor name cannot be opened.
 */

/* Mark every slot and register the array with the supervisor by message, then
 * subscribe to the refusal table (see reprieve_door_check).
 * Returns 0, or -1 with errno set (EINVAL for bad arguments; the name_open or
 * MsgSend errno if the supervisor is unreachable; the subscription's errno if
 * the table could not be mapped). */
int reprieve_register(reprieve_slot_t *slots, unsigned nslots);

/* Bind slot index to the calling thread and return it, so requests on this
 * thread are received into it. Call once per handling thread after registering. */
reprieve_slot_t *reprieve_claim(reprieve_slot_t *slots, unsigned index);

/*
 * The door. reprieved keeps one refusal table in an anonymous shared-memory
 * object. A service subscribes by message and gets back a handle that only its
 * own pid can open, read-only, plus the SHA-256 of its own executable as the
 * supervisor hashed it. Entries are only ever appended: the supervisor fills an
 * entry, then publishes it by storing count with release order.
 */
#define REPRIEVE_MSG_IMPORT 0x5252 /* reprieve-cases -> reprieved: store a validated case */
#define REPRIEVE_MSG_DOOR 0x5253   /* subscribe to the refusal table */
#define REPRIEVE_DOOR_MAGIC 0x52504452u /* "RPDR" */
#define REPRIEVE_DOOR_VERSION 1
#define REPRIEVE_DOOR_MAX 256

typedef struct {
    uint32_t case_no;
    uint32_t len;
    uint64_t fnv;                /* FNV-1a 64 of the request, a cheap pre-filter */
    uint8_t request_sha256[32];  /* the exact recovered request */
    uint8_t binary_sha256[32];   /* the executable it killed */
} reprieve_door_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t capacity;
    uint32_t count;
    reprieve_door_entry_t entry[REPRIEVE_DOOR_MAX];
} reprieve_door_table_t;

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_DOOR */
    uint16_t pad;
} reprieve_door_msg_t;

typedef struct {
    uint64_t handle; /* shm_handle_t, read-only, bound to the subscriber's pid */
    uint8_t binary_sha256[32];
} reprieve_door_reply_t;

typedef struct {
    uint16_t type; /* REPRIEVE_MSG_IMPORT; the request bytes follow */
    uint16_t pad;
    uint32_t len;
    uint8_t request_sha256[32];
    uint8_t binary_sha256[32];
} reprieve_import_msg_t;

static inline uint64_t reprieve_fnv64(const void *p, size_t n) {
    const unsigned char *b = p;
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h = (h ^ b[i]) * 0x100000001b3ull;
    }
    return h;
}

/* Check one request against the refusal table before parsing it. Returns -1 to
 * admit the request, or the number of the case that refuses it. A request is
 * refused only when it is byte-identical to a recovered request that killed
 * this same executable (same SHA-256). The first call subscribes if
 * reprieve_register() has not; when the supervisor cannot be reached or the
 * table is not valid, every request is admitted, which is the crash-and-restart
 * behaviour a service has without Reprieve. */
long reprieve_door_check(const void *req, size_t len);

#endif
