/*
 * repro_stub - a controllable clean-start copy for the re-proof trials.
 *
 * reprieve-repro spawns each copy as "<name> dev=<path> nodoor". This stub
 * mounts its private device at dev=<path>, answers the open, and then, in
 * place of a real parse:
 *   repro_hang    receives a write and never replies (a hung parse);
 *   repro_killed  receives a write and dies by SIGTERM, a non-fault signal,
 *                 before anything is parsed;
 *   repro_error   receives a write, answers EIO, and keeps serving (a copy that
 *                 survives a failed write).
 *   repro_abort   receives a write and calls abort(): it dies by SIGABRT, as a
 *                 failed assert() or an overrun deadline does.
 * They let the trials exercise the engine's write timeout, its
 * non-fault-death classification, and its reap of a copy that answered the
 * write with an error, without fabricating a hostile ID3 stream.
 *
 * Built from this one source: repro_hang plain, repro_killed with
 * -DREPRO_KILLED, repro_error with -DREPRO_ERROR, repro_abort with -DREPRO_ABORT.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <unistd.h>

#define REPRO_STUB_MSGMAX 65536

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t attr;

static unsigned char request[REPRO_STUB_MSGMAX];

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
    if (got <= 0) {
        return got < 0 ? errno : EOK;
    }
#ifdef REPRO_KILLED
    /* Die by a non-fault signal before any parse: the engine must count this
     * undriven, never a survive and never a crash. */
    kill(getpid(), SIGTERM);
    /* not reached */
#endif
#ifdef REPRO_ABORT
    /* Die by SIGABRT before any parse: a crash, as the supervisor counts it. */
    abort();
#endif
#ifdef REPRO_ERROR
    /* Answer the write with an error and keep serving: the engine must reap
     * this copy before its run ends (undriven), never leave it alive. Mark that
     * the write reached this stub (its stdio is closed by the engine), so the
     * row can tell a written, surviving copy from one that never mounted. */
    {
        int mfd = open("/tmp/repro_error.marker", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (mfd != -1) {
            static const char mark[] = "eio\n";
            (void)write(mfd, mark, sizeof(mark) - 1);
            close(mfd);
        }
    }
    return EIO;
#endif
    /* Hang: the bytes are received but no reply is ever sent, exactly as a
     * parse that loops forever. The engine's write must time out. */
    return _RESMGR_NOREPLY;
}

int main(int argc, char **argv) {
    const char *mnt_path = "/dev/repro/repro-stub";
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "dev=", 4) == 0) {
            mnt_path = argv[i] + 4;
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
    rattr.msg_max_size = REPRO_STUB_MSGMAX;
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
