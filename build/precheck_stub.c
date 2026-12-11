/*
 * precheck_stub - a controllable service for the pre-admission check trials.
 * Not part of the product.
 *
 * A resource manager that checks the Reprieve door on every write, like the
 * radio service, and then acts on the request's first bytes:
 *   FAULT...  dies by SIGSEGV (a fault, so a case arms and the service turns
 *             cautious);
 *   HANG...   never answers (a hung parse);
 *   SLOW...   answers after one second;
 *   anything else is answered at once.
 * The trial engine starts a copy as "<exe> dev=<path> nodoor", as it does the
 * radio service, so the copy takes the same paths with no door.
 *
 * Usage: precheck_stub [dev=<path>] [nodoor]   (default /dev/radio, so the trials send
 * to it with radio_rm_write and launch it in the radio service's type)
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <time.h>
#include <unistd.h>
#include "reprieve.h"

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t attr;
static unsigned char request[REPRIEVE_REQUEST_MAX];
static int no_door;

static int stub_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes > sizeof(request) || nbytes > (size_t)ctp->msg_max_size) {
        return EMSGSIZE;
    }
    ssize_t got = resmgr_msgget(ctp, request, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    if (!no_door && reprieve_door_check(request, (size_t)got) != -1) {
        return EBADMSG;
    }
    if (got >= 5 && memcmp(request, "FAULT", 5) == 0) {
        volatile int *nullp = NULL;
        *nullp = 0;
    }
    if (got >= 4 && memcmp(request, "HANG", 4) == 0) {
        return _RESMGR_NOREPLY;
    }
    if (got >= 4 && memcmp(request, "SLOW", 4) == 0) {
        struct timespec ts = {1, 0};
        nanosleep(&ts, NULL);
    }
    _IO_SET_WRITE_NBYTES(ctp, got);
    return EOK;
}

int main(int argc, char **argv) {
    const char *mnt_path = "/dev/radio";
    for (int i = 1; i < argc; i++) {
        if (!reprieve_parse_arg(argv[i], &mnt_path, &no_door)) {
            fprintf(stderr, "usage: precheck_stub [dev=<path>] [nodoor]\n");
            return 2;
        }
    }
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("dispatch_create");
        return 1;
    }
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.write = stub_write;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = REPRIEVE_REQUEST_MAX;
    if (resmgr_attach(dpp, &rattr, mnt_path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach");
        return 1;
    }
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("dispatch_block");
            return 1;
        }
        dispatch_handler(ctp);
    }
}
