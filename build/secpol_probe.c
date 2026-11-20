/* Denial trials: only an actual EACCES or EPERM counts as a refusal. */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/introspection.h>
#include <sys/neutrino.h>
#include <sys/procmsg.h>
#include <sys/procmgr.h>
#include <unistd.h>

static int result(const char *operation, int err) {
    if (err == EACCES || err == EPERM) {
        printf("DENIED %s %s errno=%d\n", operation, err == EACCES ? "EACCES" : "EPERM", err);
        return 0;
    }
    if (err == 0) {
        printf("ALLOWED %s\n", operation);
        return 1;
    }
    fprintf(stderr, "ERROR %s errno=%d %s\n", operation, err, strerror(err));
    return 2;
}

static int setup_error(const char *operation) {
    fprintf(stderr, "ERROR %s errno=%d %s\n", operation, errno, strerror(errno));
    return 2;
}

static int probe_dumper(void) {
    int chid = ChannelCreate(0);
    if (chid == -1) {
        return setup_error("ChannelCreate");
    }
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        int status = setup_error("ConnectAttach");
        ChannelDestroy(chid);
        return status;
    }
    proc_coredump_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.i.type = _PROC_COREDUMP;
    msg.i.subtype = _PROC_COREDUMP_REGISTER_EVENT;
    SIGEV_PULSE_INIT(&msg.i.event, coid, -1, _PULSE_CODE_MINAVAIL, 0);
    SIGEV_MAKE_UPDATEABLE(&msg.i.event);
    if (MsgRegisterEvent(&msg.i.event, PROCMGR_COID) == -1) {
        int status = setup_error("MsgRegisterEvent");
        ConnectDetach(coid);
        ChannelDestroy(chid);
        return status;
    }
    int err = MsgSend(PROCMGR_COID, &msg, sizeof(msg), NULL, 0) == -1 ? errno : 0;
    MsgUnregisterEvent(&msg.i.event);
    ConnectDetach(coid);
    ChannelDestroy(chid);
    return result("dumper", err);
}

int main(int argc, char **argv) {
    debug_process_t info;
    int err = introspection_get_proc_info(getpid(), &info);
    if (err != 0) {
        fprintf(stderr, "ERROR proc_info errno=%d %s\n", err, strerror(err));
        return 2;
    }
    printf("TYPE pid=%d type=%u uid=%u\n", getpid(), info.type_id, info.uid);
    fflush(stdout);
    if (argc == 2 && strcmp(argv[1], "type") == 0) {
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "hold") == 0) {
        static volatile unsigned char fixture = 0x5a;
        printf("HOLD pid=%d address=0x%" PRIxPTR "\n", getpid(), (uintptr_t)&fixture);
        fflush(stdout);
        for (;;) {
            pause();
        }
    }
    if (argc == 4 && strcmp(argv[1], "open") == 0 && argv[2][0] == '/' &&
        (strcmp(argv[3], "r") == 0 || strcmp(argv[3], "w") == 0)) {
        int fd = open(argv[2], strcmp(argv[3], "r") == 0 ? O_RDONLY : O_WRONLY);
        int err = fd == -1 ? errno : 0;
        if (fd != -1) {
            close(fd);
        }
        return result("open", err);
    }
    if (argc == 4 && strcmp(argv[1], "memory") == 0) {
        char *end;
        errno = 0;
        unsigned long long pid = strtoull(argv[2], &end, 10);
        if (errno != 0 || argv[2][0] < '0' || argv[2][0] > '9' || *end != '\0' ||
            pid == 0 || pid > LLONG_MAX) {
            goto usage;
        }
        errno = 0;
        unsigned long long address = strtoull(argv[3], &end, 0);
        if (errno != 0 || argv[3][0] < '0' || argv[3][0] > '9' || *end != '\0' ||
            address == 0 || address > UINTPTR_MAX) {
            goto usage;
        }
        unsigned char byte;
        int n = introspection_read_process_memory((pid64_t)pid, (uintptr_t)address, &byte, sizeof(byte));
        if (n == 0) {
            fprintf(stderr, "ERROR memory returned no bytes\n");
            return 2;
        }
        return result("memory", n < 0 ? -n : 0);
    }
    if (argc == 2 && strcmp(argv[1], "dumper") == 0) {
        return probe_dumper();
    }
usage:
    fprintf(stderr, "usage: secpol_probe type | hold | open <absolute-path> <r|w> | memory <pid> <address> | dumper\n");
    return 2;
}
