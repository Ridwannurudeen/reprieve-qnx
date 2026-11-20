/* A subscriber whose first handle opens fail with resource exhaustion.
 * The same handle must be retried, so the supervisor logs one subscription,
 * not one per retry. The real QNX handle is opened after the injected failures. */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
#include "reprieve.h"

static reprieve_slot_t ledger;
static unsigned attempts;
static int opened;

int shm_open_handle(shm_handle_t handle, int flags) {
    static const int errors[] = {EAGAIN, EMFILE, ENFILE, ENOMEM};
    if (attempts++ < 60) {
        errno = errors[(attempts - 1) % 4];
        return -1;
    }
    int (*real_open)(shm_handle_t, int) = dlsym(RTLD_NEXT, "shm_open_handle");
    if (real_open == NULL) {
        abort();
    }
    int fd = real_open(handle, flags);
    if (fd != -1) {
        opened++;
    }
    return fd;
}

int main(void) {
    if (reprieve_register(&ledger, 1) == -1) {
        perror("reprieve_register");
        return 1;
    }
    for (unsigned i = 0; i < 65; i++) {
        usleep(120000);
        reprieve_door_tick();
    }
    printf("HANDLE pid=%d attempts=%u opened=%d\n", getpid(), attempts, opened);
    return opened == 1 ? 0 : 1;
}
