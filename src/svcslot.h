/*
 * The supervisor's service table: one entry per process that registered ledger
 * slots or subscribed to the door. An entry is keyed by the process's pid *and*
 * its kernel start time, so a process that is later given a dead service's pid
 * (a pid the kernel can hand out again) is a different service and never
 * inherits the dead one's ledger or executable digest. An entry whose process
 * is gone is freed the next time the table is looked up, so a service that dies
 * by a signal, or exits without unregistering, costs no slot.
 */
#ifndef SVCSLOT_H
#define SVCSLOT_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#define SVC_SLOTS 64
#define SVC_BINARY 32

typedef struct {
    pid_t pid;             /* 0: the entry is free */
    uint64_t start_time;   /* the kernel's start time, ns */
    uint64_t addr;         /* the ledger slots, in the service's address space */
    uint64_t base_address; /* the executable's load base */
    uint32_t stride;
    uint16_t nslots;
    bool hashed;           /* binary holds the executable's digest */
    uint8_t binary[SVC_BINARY];
} reprieve_service_t;

/* Whether pid is still the process that was recorded with that start time. */
typedef bool (*svc_alive_fn)(pid_t pid, uint64_t start_time);

/* The entry for (pid, start_time), or NULL. An entry whose process is gone is
 * freed, so a look-up never returns a dead service's slot. */
reprieve_service_t *svc_find(reprieve_service_t *tab, unsigned n, pid_t pid, uint64_t start_time, svc_alive_fn alive);

/* The entry for (pid, start_time), or with create a free one, cleared and keyed
 * to this process. Entries of dead processes are freed to make room. NULL when
 * create is false and there is no entry, or when the table is full. */
reprieve_service_t *svc_acquire(reprieve_service_t *tab, unsigned n, pid_t pid, uint64_t start_time, bool create,
                                svc_alive_fn alive);

/* Entries that hold a live process. */
unsigned svc_used(reprieve_service_t *tab, unsigned n, svc_alive_fn alive);

#endif
