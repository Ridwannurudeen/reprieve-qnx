/*
 * Rewind self-check: a one-request resource manager that proves the restore
 * does what the trials on the victim cannot show. The victim's trigger is a
 * NULL read, which changes no memory, so its trials would pass even if the
 * snapshot were never restored. Here a request writes to .data, .bss and a heap
 * block allocated before the window, then faults; after the rewind the status
 * line must show the values the previous request left, not the ones this
 * request wrote.
 *
 * Not part of the demonstration: the trial runs it, the film never shows it.
 *
 * Usage: rewind_probe [budget]   (default 8; 0 runs the same service unrewound)
 *   write "c..."  leave stable at 7 (a good request)
 *   write "d..."  stable = 0xdeadbeef, heap[0..1] = 0xAA,0xBB, then fault
 *   write "e..."  stable = 0xfeedface, heap[2] = 0xCC, then fault
 *   write "s"     150 ms inside the window, then the door check: a request the
 *                 door check reaches after the retry interval, the case the
 *                 door's rate limiter must survive
 *   read          "PROBE pid=... stable=... heap0=... rewound=..."
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <unistd.h>
#include "reprieve.h"

static reprieve_slot_t ledger;
static volatile unsigned stable = 0x0badf00d;
static volatile unsigned char *heap;
static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t attr;

/* The stores are volatile and come before the faulting one, so they land in
 * memory before the fault and the restore has something to undo. */
static void fault(void) {
    *(volatile unsigned *)(uintptr_t)0 = 1;
}

static int probe_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes == 0 || nbytes > REPRIEVE_REQUEST_MAX) {
        return EINVAL;
    }
    ssize_t got = resmgr_msgget(ctp, ledger.data, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    ledger.len = (uint32_t)got;
    /* A handler that outlives the door's retry interval, still inside the
     * window: the door check below finds a refresh due and must not ask. */
    if (ledger.data[0] == 's') {
        usleep(150000);
    }
    if (reprieve_door_check(ledger.data, (size_t)got) != -1) {
        return EBADMSG;
    }
    switch (ledger.data[0]) {
    case 'c':
    case 's':
        stable = 7;
        break;
    case 'd':
        stable = 0xdeadbeef;
        heap[0] = 0xAA;
        heap[1] = 0xBB;
        fault();
        return EBADMSG; /* not reached */
    case 'e':
        stable = 0xfeedface;
        heap[2] = 0xCC;
        fault();
        return EBADMSG; /* not reached */
    default:
        return EINVAL;
    }
    _IO_SET_WRITE_NBYTES(ctp, got);
    return EOK;
}

/* The status is the evidence: every value here was written by the request that
 * faulted and must read as the window's start, not as the faulting request. */
static int probe_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    reprieve_rewind_stats_t rs;
    reprieve_rewind_stats(&rs);
    static char line[192];
    int n = snprintf(line, sizeof(line), "PROBE pid=%d stable=%08x heap0=%02x heap1=%02x heap2=%02x rewound=%u armed=%u\n",
                     getpid(), stable, heap[0], heap[1], heap[2], rs.rewound, rs.armed);
    iofunc_ocb_t *o = (iofunc_ocb_t *)ocb;
    size_t off = (size_t)o->offset < (size_t)n ? (size_t)o->offset : (size_t)n;
    o->offset += (off_t)((size_t)n - off);
    _IO_SET_READ_NBYTES(ctp, (size_t)n - off);
    return _RESMGR_PTR(ctp, line + off, (size_t)n - off);
}

int main(int argc, char **argv) {
    unsigned budget = argc > 1 ? (unsigned)atoi(argv[1]) : 8;
    /* Allocated before any window, so it is part of every snapshot. */
    heap = calloc(1, 256);
    if (heap == NULL) {
        perror("calloc");
        return 1;
    }
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("dispatch_create");
        return 1;
    }
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.write = probe_write;
    io_funcs.read = probe_read;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;
    if (resmgr_attach(dpp, &rattr, "/dev/rprobe", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach");
        return 1;
    }
    if (reprieve_register(&ledger, 1) == -1) {
        perror("reprieve_register");
        return 1;
    }
    reprieve_claim(&ledger, 0);
    if (budget > 0 && reprieve_rewind_enable(&ledger, budget, 0) == -1) {
        perror("reprieve_rewind_enable");
        return 1;
    }
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("dispatch_block");
            return 1;
        }
        reprieve_rewind_dispatch(ctp);
        /* The restart policy is the victim's. This process has to stay up so
         * the trial can read what the restore left behind. */
    }
}
