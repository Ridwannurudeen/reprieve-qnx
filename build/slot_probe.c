/*
 * The supervisor's service table, exercised on the guest. A slot is handed to
 * the same process only while its pid carries the start time recorded with it;
 * the same pid with another start time is a different service and inherits
 * nothing; and the slot of a process that is gone is freed, not handed on.
 *
 * A literal pid reuse needs the kernel to hand a dead pid out again, which takes
 * a full generation of the pid counter (one per process started) - measured on
 * the guest as 2^19 of them. This probe therefore drives the same key with the
 * kernel's own start times and real processes, which is exactly what a reused
 * pid would present to the table.
 *
 * Not part of the demonstration: the hardening trial runs it.
 * Usage: slot_probe   (prints "SLOT <label> | PASS|FAIL"; exit status is the count)
 */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/introspection.h>
#include <sys/wait.h>
#include <unistd.h>
#include "svcslot.h"

static int fails;

static bool alive(pid_t pid, uint64_t start_time) {
    debug_process_t info;
    if (introspection_get_proc_info((pid64_t)pid, &info) != 0) {
        return false;
    }
    return (uint64_t)info.start_time == start_time;
}

static bool identity(pid_t pid, uint64_t *start_time) {
    debug_process_t info;
    if (introspection_get_proc_info((pid64_t)pid, &info) != 0) {
        return false;
    }
    *start_time = (uint64_t)info.start_time;
    return true;
}

static void check(const char *label, bool ok) {
    if (!ok) {
        fails++;
    }
    printf("SLOT %-58s | %s\n", label, ok ? "PASS" : "FAIL");
}

int main(void) {
    static reprieve_service_t tab[SVC_SLOTS];
    static const char digest[] = "binary-one";
    uint64_t self_start, child_start;

    if (!identity(getpid(), &self_start)) {
        perror("this process's start time");
        return 2;
    }
    pid_t child = fork();
    if (child == -1) {
        perror("fork");
        return 2;
    }
    if (child == 0) {
        sleep(30);
        _exit(0);
    }
    if (!identity(child, &child_start)) {
        perror("the child's start time");
        kill(child, SIGKILL);
        return 2;
    }

    reprieve_service_t *a = svc_acquire(tab, SVC_SLOTS, getpid(), self_start, true, alive);
    check("a process gets a slot", a != NULL);
    if (a != NULL) {
        a->hashed = true;
        memcpy(a->binary, digest, sizeof(digest) - 1);
        a->nslots = 1;
    }
    check("the same pid and start time is the same slot", svc_acquire(tab, SVC_SLOTS, getpid(), self_start, true, alive) == a);

    reprieve_service_t *other = svc_acquire(tab, SVC_SLOTS, getpid(), self_start + 1, true, alive);
    check("the same pid with another start time is a different service", other != NULL && other != a);
    check("  and it inherits neither digest nor ledger", other != NULL && !other->hashed && other->nslots == 0);

    reprieve_service_t *c = svc_acquire(tab, SVC_SLOTS, child, child_start, true, alive);
    check("a second process gets its own slot", c != NULL && c != a && c->pid == child && !c->hashed);
    if (c != NULL) {
        c->hashed = true;
    }

    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    reprieve_service_t *d = svc_acquire(tab, SVC_SLOTS, getpid(), self_start, true, alive);
    check("a dead service's slot is freed, not handed on", d == a);
    check("  the dead process has no entry", svc_find(tab, SVC_SLOTS, child, child_start, alive) == NULL);
    check("  the live service keeps its digest", a != NULL && a->hashed && memcmp(a->binary, digest, sizeof(digest) - 1) == 0);
    check("  one live service in the table", svc_used(tab, SVC_SLOTS, alive) == 1);

    printf("SLOT: %d failed\n", fails);
    return fails == 0 ? 0 : 1;
}
