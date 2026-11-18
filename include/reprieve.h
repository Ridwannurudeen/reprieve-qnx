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

/* Mark every slot and register the array with the supervisor by message.
 * Returns 0, or -1 with errno set (EINVAL for bad arguments; the name_open or
 * MsgSend errno if the supervisor is unreachable). */
int reprieve_register(reprieve_slot_t *slots, unsigned nslots);

/* Bind slot index to the calling thread and return it, so requests on this
 * thread are received into it. Call once per handling thread after registering. */
reprieve_slot_t *reprieve_claim(reprieve_slot_t *slots, unsigned index);

#endif
