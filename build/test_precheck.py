#!/usr/bin/env python3
"""Compile the pre-admission check (reprieved -A) against host doubles.

Two harnesses, each built from the production functions:
  supervisor  the queue, the trial engine's hand-off, the verdicts and every
              way a request is admitted unchecked (src/reprieved.c)
  door        when the service's door asks for a check and what it returns
              (src/reprieve.c)
"""

from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]

COMMON = r"""
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/types.h>
#define EOK 0
typedef int64_t rcvid_t;
typedef int64_t pid64_t;
typedef struct { void *iov_base; size_t iov_len; } iov_t;
#define SETIOV(iov, base, len) ((iov)->iov_base = (void *)(base), (iov)->iov_len = (len))
struct _msg_info { pid_t pid; long msglen; long srcmsglen; };
#define _PULSE_CODE_MINAVAIL 0
#include "reprieve.h"
#include "sha256.h"
static const char *test_name;
static int failed;
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", test_name, __LINE__, #condition); \
        failed = 1; \
    } \
} while (0)
"""

SUPERVISOR_DOUBLES = r"""
#include <limits.h>
#include "svcslot.h"
#define REPRIEVE_CASE_ID_MAX 999999
typedef struct { uid_t uid, euid; unsigned type_id; } debug_process_t;
static char req[REPRIEVE_REQUEST_MAX + 64];
static reprieve_door_table_t table;
static reprieve_door_table_t *door = &table;
static int log_fd;
static FILE *logf_;

/* Messages: each rcvid's request, and how it was answered. */
#define RCVIDS 64
static const unsigned char *payload[RCVIDS];
static size_t payload_len[RCVIDS];
static int answered[RCVIDS];   /* 0 not yet, 1 replied, 2 error */
static int32_t verdict[RCVIDS];
static int error_of[RCVIDS];
static bool read_fails[RCVIDS];
static long MsgRead(rcvid_t r, void *out, size_t len, size_t off) {
    if (read_fails[r] || off != sizeof(reprieve_precheck_msg_t) || len != payload_len[r]) {
        return -1;
    }
    memcpy(out, payload[r], len);
    return (long)len;
}
static int MsgReply(rcvid_t r, long status, const void *msg, size_t len) {
    (void)status;
    CHECK(answered[r] == 0 && len == sizeof(int32_t));
    answered[r] = 1;
    memcpy(&verdict[r], msg, sizeof(int32_t));
    return 0;
}
static int MsgError(rcvid_t r, int err) {
    CHECK(answered[r] == 0);
    answered[r] = 2;
    error_of[r] = err;
    return 0;
}
/* The engine's hand-off: the job header and the bytes it carries. */
static reprieve_trial_job_t handed;
static unsigned char handed_bytes[REPRIEVE_REQUEST_MAX];
static int handoffs;
static bool replyv_fails;
static int MsgReplyv(rcvid_t r, long status, const iov_t *iov, size_t parts) {
    (void)status;
    CHECK(parts == 2 && iov[0].iov_len == sizeof(handed));
    if (replyv_fails) {
        return -1;
    }
    answered[r] = 1;
    memcpy(&handed, iov[0].iov_base, sizeof(handed));
    memcpy(handed_bytes, iov[1].iov_base, iov[1].iov_len);
    CHECK(iov[1].iov_len == handed.len);
    handoffs++;
    return 0;
}
static int dprintf_count(const char *needle) {
    static char text[65536];
    ssize_t n = pread(log_fd, text, sizeof(text) - 1, 0);
    text[n > 0 ? n : 0] = '\0';
    int k = 0;
    for (const char *p = text; (p = strstr(p, needle)) != NULL; p++) {
        k++;
    }
    return k;
}

static reprieve_service_t svc;
static reprieve_service_t *service_of(pid_t pid) {
    return svc.pid == pid && pid != 0 ? &svc : NULL;
}
static uint8_t known_binary[32];
static int known_path(const uint8_t h[32], char *out, size_t outsz) {
    if (memcmp(h, known_binary, 32) != 0) {
        return -1;
    }
    snprintf(out, outsz, "%s", "/tmp/radio_rm");
    return 0;
}
static bool policy;
static bool policy_active(void) { return policy; }
static bool stale_uid;
static bool repro_uid_live(pid_t skip, bool (*in_range)(uid_t)) {
    CHECK(skip == 0 && in_range(REPRIEVE_TRIAL_UID) && in_range(1084) && !in_range(1017) && !in_range(1051) &&
          !in_range(1085));
    return stale_uid;
}
static pid_t next_spawn;
static int spawns;
static pid_t spawn_trial(void) { spawns++; return next_spawn; }
/* The backstop's timer and clock. */
static bool backstop_armed;
static int64_t backstop_left; /* what the timer was last set to run for, ns */
static int64_t fake_now;
static int64_t monotonic_ns(void) { return fake_now; }
#define timer_settime timer_settime_
static int timer_settime(timer_t t, int flags, const struct itimerspec *its, struct itimerspec *old) {
    (void)t; (void)flags; (void)old;
    backstop_armed = its->it_value.tv_sec != 0 || its->it_value.tv_nsec != 0;
    backstop_left = (int64_t)its->it_value.tv_sec * 1000000000 + its->it_value.tv_nsec;
    return 0;
}
static int introspection_get_process_name(pid64_t pid, char *out, size_t n) {
    (void)pid;
    snprintf(out, n, "radio_rm");
    return 0;
}
static int fsync_(int fd) { (void)fd; return 0; }
#define fsync fsync_
"""

RECORD_DOUBLE = r"""
/* record_case: what the verdict hands it, and the entry it arms. */
static int recorded;
static struct case_record last_rec;
static char last_route[32];
static long last_n;
static unsigned char last_bytes[REPRIEVE_REQUEST_MAX];
static bool arm_fails; /* the spool write fails: the case is recorded but not armed */
static void record_case(int c, struct case_record *rec, const char *route, long n, int fd) {
    (void)fd;
    recorded++;
    if (arm_fails) {
        return;
    }
    last_rec = *rec;
    snprintf(last_route, sizeof(last_route), "%s", route);
    last_n = n;
    memcpy(last_bytes, req, (size_t)n);
    reprieve_door_entry_t *e = &door->entry[door->count];
    e->case_no = (uint32_t)c;
    e->len = (uint32_t)n;
    e->fnv = reprieve_fnv64(req, (size_t)n);
    sha256(req, (size_t)n, e->request_sha256);
    memcpy(e->binary_sha256, rec->binary, 32);
    door->count++;
}
"""

SUPERVISOR_HARNESS = r"""
static const unsigned char POISON[] = "variant-01 bytes";
static const unsigned char POISON2[] = "variant-02 bytes";
static const unsigned char GOOD[] = "good bytes";
static const pid_t SVC_PID = 300, ENGINE = 400;

static void reset(const char *name) {
    test_name = name;
    memset(&table, 0, sizeof(table));
    table.flags = REPRIEVE_DOOR_PRECHECK;
    memset(answered, 0, sizeof(answered));
    memset(read_fails, 0, sizeof(read_fails));
    memset(payload, 0, sizeof(payload));
    memset(&handed, 0, sizeof(handed));
    handoffs = 0;
    replyv_fails = false;
    recorded = 0;
    spawns = 0;
    next_spawn = ENGINE;
    policy = false;
    stale_uid = false;
    backstop_armed = false;
    fake_now = 1000000000;
    trial_deadline = 0;
    trial_retry = false;
    trial_asked = false;
    trial_early = 0;
    arm_fails = false;
    precheck_on = true;
    nprecheck = 0;
    trial_pid = 0;
    trial_rcvid = 0;
    trial_job = 0;
    trial_stuck = false;
    memset(&svc, 0, sizeof(svc));
    svc.pid = SVC_PID;
    svc.hashed = true;
    sha256("executable", 10, svc.binary);
    memcpy(known_binary, svc.binary, 32);
    /* one case armed for this executable: the service is cautious */
    reprieve_door_entry_t *e = &table.entry[0];
    static const unsigned char first[] = "the first poison";
    e->case_no = 0;
    e->len = sizeof(first) - 1;
    e->fnv = reprieve_fnv64(first, e->len);
    sha256(first, e->len, e->request_sha256);
    memcpy(e->binary_sha256, svc.binary, 32);
    table.count = 1;
    if (logf_ != NULL) {
        fclose(logf_);
    }
    logf_ = tmpfile();
    log_fd = fileno(logf_);
}

/* The service at rcvid asks for a check of these bytes. */
static void ask(rcvid_t r, const unsigned char *b, size_t n) {
    payload[r] = b;
    payload_len[r] = n;
    reprieve_precheck_msg_t m = {.type = REPRIEVE_MSG_PRECHECK, .len = (uint32_t)n};
    struct _msg_info info = {.pid = SVC_PID, .msglen = sizeof(m), .srcmsglen = (long)(sizeof(m) + n)};
    precheck_ask(r, &info, &m);
}

/* The backstop's one-shot timer fires, and its pulse is received at t. */
static void pulse_at(int64_t t) {
    fake_now = t;
    backstop_armed = false;
    trial_expired();
}

/* A pulse from an earlier arming, received at t while the timer runs on. */
static void stale_pulse_at(int64_t t) {
    fake_now = t;
    trial_expired();
}

/* The engine asks for work, reporting outcome for job. */
static void engine_ask(rcvid_t r, uint32_t job, int outcome, int signo, int *c) {
    reprieve_trial_msg_t m = {.type = REPRIEVE_MSG_TRIAL, .job = job, .outcome = outcome, .signo = signo};
    struct _msg_info info = {.pid = ENGINE, .msglen = sizeof(m), .srcmsglen = sizeof(m)};
    trial_ask(r, &info, &m, c);
}

static int report(void) {
    printf("precheck supervisor: %s | %s\n", test_name, failed ? "FAIL" : "PASS");
    int f = failed;
    failed = 0;
    return f;
}

int main(void) {
    int bad = 0, c = 5;

    reset("off: the door is told ENOSYS and admits; an engine's ask gets ENOSYS as before");
    precheck_on = false;
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 2 && error_of[1] == ENOSYS && spawns == 0);
    trial_pid = ENGINE;
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    CHECK(answered[50] == 2 && error_of[50] == ENOSYS);
    bad += report();

    reset("a length that is not the message's is refused");
    {
        payload[1] = POISON;
        payload_len[1] = sizeof(POISON) - 1;
        reprieve_precheck_msg_t m = {.type = REPRIEVE_MSG_PRECHECK, .len = 5};
        struct _msg_info info = {.pid = SVC_PID, .msglen = sizeof(m), .srcmsglen = (long)sizeof(m) + 6};
        precheck_ask(1, &info, &m);
        CHECK(answered[1] == 2 && error_of[1] == EINVAL && nprecheck == 0);
    }
    bad += report();

    reset("not cautious: no case for this executable, admitted with no check");
    table.entry[0].binary_sha256[0] ^= 1;
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 1 && verdict[1] == -1 && spawns == 0 && nprecheck == 0);
    CHECK(dprintf_count("admitted unchecked") == 0);
    bad += report();

    reset("a disarmed entry does not make the service cautious");
    table.entry[0].len = 0;
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 1 && verdict[1] == -1 && spawns == 0);
    bad += report();

    reset("an unsubscribed sender is admitted with no check");
    svc.hashed = false;
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 1 && verdict[1] == -1 && spawns == 0);
    bad += report();

    reset("faulted: recorded, armed and declined with its case number");
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 0 && spawns == 1 && trial_pid == ENGINE && nprecheck == 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    CHECK(handoffs == 1 && handed.len == sizeof(POISON) - 1 && strcmp(handed.exe, "/tmp/radio_rm") == 0);
    CHECK(memcmp(handed_bytes, POISON, sizeof(POISON) - 1) == 0 && handed.job != 0 && backstop_armed);
    CHECK(answered[1] == 0 && trial_job == handed.job && nprecheck == 0);
    memset(req, 0x55, sizeof(req)); /* whatever reuses req meanwhile */
    engine_ask(51, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(recorded == 1 && strcmp(last_route, "precheck") == 0 && last_n == (long)sizeof(POISON) - 1);
    CHECK(memcmp(last_bytes, POISON, sizeof(POISON) - 1) == 0);
    CHECK(strcmp(last_rec.outcome, "declined") == 0 && strcmp(last_rec.status, "LOCAL, TRIAL FAULTED") == 0);
    CHECK(strcmp(last_rec.origin, "local") == 0 && last_rec.signo == 11 && last_rec.pid == SVC_PID);
    CHECK(last_rec.hashed && memcmp(last_rec.binary, svc.binary, 32) == 0);
    CHECK(answered[1] == 1 && verdict[1] == 5 && c == 6 && !backstop_armed && trial_job == 0);
    CHECK(trial_rcvid == 51 && answered[51] == 0);
    CHECK(dprintf_count("request declined: a trial copy faulted (signal 11)") == 1);
    bad += report();

    reset("answered: admitted, and nothing recorded");
    ask(1, GOOD, sizeof(GOOD) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_ANSWERED, 0, &c);
    CHECK(answered[1] == 1 && verdict[1] == -1 && recorded == 0);
    CHECK(dprintf_count("trial copy answered; admitted") == 1 && dprintf_count("admitted unchecked") == 0);
    bad += report();

    reset("hung twice: recorded as hung, with no signal, and declined");
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_HUNG, 9, &c);
    CHECK(recorded == 0 && answered[1] == 0 && handoffs == 2 && backstop_armed);
    CHECK(memcmp(handed_bytes, POISON, sizeof(POISON) - 1) == 0);
    CHECK(dprintf_count("trying a second copy") == 1);
    engine_ask(52, handed.job, REPRIEVE_TRIAL_HUNG, 9, &c);
    CHECK(recorded == 1 && strcmp(last_rec.status, "LOCAL, TRIAL HUNG") == 0 && last_rec.signo == 0);
    CHECK(answered[1] == 1 && verdict[1] == 6 && c == 7 && handoffs == 2);
    bad += report();

    reset("P2-5 hung once, then answered: admitted, nothing recorded");
    ask(1, GOOD, sizeof(GOOD) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_HUNG, 9, &c);
    engine_ask(52, handed.job, REPRIEVE_TRIAL_ANSWERED, 0, &c);
    CHECK(answered[1] == 1 && verdict[1] == -1 && recorded == 0 && handoffs == 2);
    bad += report();

    reset("P2-5 hung once, then faulted: declined as faulted");
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_HUNG, 9, &c);
    engine_ask(52, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(recorded == 1 && strcmp(last_rec.status, "LOCAL, TRIAL FAULTED") == 0 && answered[1] == 1 &&
          verdict[1] >= 0);
    bad += report();

    reset("undriven: admitted unchecked, nothing recorded");
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_UNDRIVEN, 0, &c);
    CHECK(answered[1] == 1 && verdict[1] == -1 && recorded == 0);
    CHECK(dprintf_count("admitted unchecked: the trial copy could not be driven") == 1);
    bad += report();

    reset("one at a time, in order; the second waits for the first verdict");
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON2, sizeof(POISON2) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    CHECK(handoffs == 1 && memcmp(handed_bytes, POISON, sizeof(POISON) - 1) == 0 && nprecheck == 1);
    uint32_t first_job = handed.job;
    engine_ask(51, first_job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(handoffs == 2 && memcmp(handed_bytes, POISON2, sizeof(POISON2) - 1) == 0 && handed.job != first_job);
    CHECK(answered[1] == 1 && answered[2] == 0 && spawns == 1);
    bad += report();

    reset("bytes armed while waiting: answered with that case, no trial");
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    int c_before = c;
    engine_ask(51, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(answered[1] == 1 && verdict[1] == c_before);
    CHECK(answered[2] == 1 && verdict[2] == c_before && handoffs == 1 && recorded == 1);
    CHECK(dprintf_count("with no trial") == 1);
    bad += report();

    reset("queue full: admitted unchecked");
    for (rcvid_t r = 1; r <= PRECHECK_MAX + 1; r++) {
        ask(r, POISON, sizeof(POISON) - 1);
    }
    CHECK(nprecheck == PRECHECK_MAX && answered[PRECHECK_MAX + 1] == 1 && verdict[PRECHECK_MAX + 1] == -1);
    CHECK(dprintf_count("admitted unchecked: the check queue is full") == 1);
    bad += report();

    reset("engine cannot start: admitted unchecked");
    next_spawn = -1;
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 1 && verdict[1] == -1 && trial_pid == 0);
    CHECK(dprintf_count("admitted unchecked: the trial engine could not start") == 1);
    bad += report();

    reset("a trial uid still alive on an enforcing image: no engine, admitted unchecked");
    policy = true;
    stale_uid = true;
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 1 && verdict[1] == -1 && spawns == 0);
    CHECK(dprintf_count("a trial uid (1052-1084) is still alive") == 1);
    bad += report();

    reset("no known path: admitted unchecked");
    memset(known_binary, 0, 32);
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    CHECK(answered[1] == 1 && verdict[1] == -1 && handoffs == 0 && trial_rcvid == 50);
    bad += report();

    reset("a request that cannot be read: admitted unchecked");
    read_fails[1] = true;
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    CHECK(answered[1] == 1 && verdict[1] == -1 && handoffs == 0);
    bad += report();

    reset("the hand-off fails: admitted unchecked, the next request waits for a new ask");
    replyv_fails = true;
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON2, sizeof(POISON2) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    CHECK(answered[1] == 1 && verdict[1] == -1 && answered[2] == 0 && trial_rcvid == 0 && trial_job == 0);
    bad += report();

    reset("engine ends during the check: admitted unchecked; the next check starts a new one");
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON2, sizeof(POISON2) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    next_spawn = ENGINE + 1;
    trial_died(ENGINE);
    CHECK(answered[1] == 1 && verdict[1] == -1 && backstop_armed); /* request 2 waits */
    CHECK(dprintf_count("admitted unchecked: the trial engine ended during the check") == 1);
    CHECK(spawns == 2 && trial_pid == ENGINE + 1 && answered[2] == 0);
    trial_died(ENGINE); /* an old pid changes nothing */
    CHECK(trial_pid == ENGINE + 1);
    bad += report();

    reset("only the engine may ask; an outcome for another job is not used");
    ask(1, POISON, sizeof(POISON) - 1);
    {
        reprieve_trial_msg_t m = {.type = REPRIEVE_MSG_TRIAL, .outcome = REPRIEVE_TRIAL_NONE};
        struct _msg_info info = {.pid = SVC_PID, .msglen = sizeof(m), .srcmsglen = sizeof(m)};
        trial_ask(60, &info, &m, &c);
        CHECK(answered[60] == 2 && error_of[60] == EPERM && handoffs == 0);
    }
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    pulse_at(trial_deadline);
    CHECK(answered[1] == 1 && verdict[1] == -1 && trial_stuck);
    ask(2, POISON2, sizeof(POISON2) - 1);
    CHECK(answered[2] == 1 && verdict[2] == -1 && handoffs == 1);
    CHECK(dprintf_count("has not answered within its bound") == 1);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(recorded == 0 && !trial_stuck && trial_rcvid == 51);
    CHECK(dprintf_count("reported after its bound; not used") == 1);
    bad += report();

    reset("unblock: a queued service and the idle engine are let go with EINTR");
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON2, sizeof(POISON2) - 1);
    precheck_unblock(2);
    CHECK(answered[2] == 2 && error_of[2] == EINTR && nprecheck == 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_ANSWERED, 0, &c);
    precheck_unblock(51);
    CHECK(answered[51] == 2 && error_of[51] == EINTR && trial_rcvid == 0);
    precheck_unblock(1); /* already answered: nothing to do */
    CHECK(answered[1] == 1);
    bad += report();

    reset("P1-1 the backstop runs from the moment a request is queued");
    ask(1, POISON, sizeof(POISON) - 1);
    CHECK(answered[1] == 0 && trial_pid == ENGINE && backstop_armed && trial_deadline != 0);
    bad += report();

    reset("P1-1 probe: engines that end before they ask; the request is answered, no respawn loop");
    ask(1, POISON, sizeof(POISON) - 1);
    for (int i = 0; i < 5; i++) {
        trial_died(trial_pid != 0 ? trial_pid : ENGINE);
    }
    CHECK(spawns == 1 && answered[1] == 1 && verdict[1] == -1 && !backstop_armed && nprecheck == 0);
    CHECK(dprintf_count("admitted unchecked: the trial engine ended before it asked for work") == 1);
    bad += report();

    reset("P1-1 respawn bound: after 3 early ends in a row no engine is started");
    for (rcvid_t r = 1; r <= 3; r++) {
        ask(r, POISON, sizeof(POISON) - 1);
        trial_died(ENGINE);
        CHECK(answered[r] == 1 && verdict[r] == -1);
    }
    ask(4, POISON, sizeof(POISON) - 1);
    CHECK(spawns == 3 && answered[4] == 1 && verdict[4] == -1 && trial_pid == 0);
    CHECK(dprintf_count("3 times in a row; not restarted") == 1);
    bad += report();

    reset("P1-1 an engine that asks resets the bound");
    for (rcvid_t r = 1; r <= 2; r++) {
        ask(r, POISON, sizeof(POISON) - 1);
        trial_died(ENGINE);
    }
    ask(3, GOOD, sizeof(GOOD) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_ANSWERED, 0, &c);
    CHECK(trial_early == 0 && answered[3] == 1 && verdict[3] == -1);
    bad += report();

    reset("P1-1 an engine alive that never asks: the backstop admits the queue unchecked");
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON2, sizeof(POISON2) - 1);
    pulse_at(trial_deadline);
    CHECK(answered[1] == 1 && verdict[1] == -1 && answered[2] == 1 && verdict[2] == -1 && trial_stuck);
    CHECK(dprintf_count("has not asked for work within its bound") == 1 && !backstop_armed);
    bad += report();

    reset("P2-1 probe: a stale backstop pulse does not admit the next job");
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON2, sizeof(POISON2) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    {
        int64_t first_deadline = trial_deadline;
        fake_now = first_deadline; /* the timer fires, its pulse is queued behind the verdict */
        engine_ask(51, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
        CHECK(handoffs == 2 && trial_deadline > first_deadline);
        stale_pulse_at(first_deadline);
    }
    CHECK(answered[2] == 0 && !trial_stuck && trial_job == handed.job && backstop_armed);
    engine_ask(52, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(recorded == 2 && answered[2] == 1 && verdict[2] >= 0);
    pulse_at(fake_now + 100); /* a pulse after the backstop stopped */
    CHECK(!trial_stuck && dprintf_count("admitted unchecked") == 0);
    bad += report();

    reset("P2-2 an unblocked waiting service is logged as admitted unchecked");
    ask(1, POISON, sizeof(POISON) - 1);
    precheck_unblock(1);
    CHECK(answered[1] == 2 && error_of[1] == EINTR && nprecheck == 0 && !backstop_armed);
    CHECK(dprintf_count("admitted unchecked: the service asked to be unblocked") == 1);
    bad += report();

    reset("P2-3 a case that did not arm: admitted, not refused with its number");
    arm_fails = true;
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(recorded == 1 && answered[1] == 1 && verdict[1] == -1);
    CHECK(dprintf_count("did not arm; admitted") == 1);
    bad += report();

    reset("P2-3 declined cases leave room in the table for live faults");
    table.count = PRECHECK_TABLE_ROOM;
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    {
        int c_before = c;
        engine_ask(51, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
        CHECK(recorded == 0 && c == c_before && answered[1] == 1 && verdict[1] == -1);
    }
    CHECK(dprintf_count("the room for declined cases in the refusal table is used") == 1);
    CHECK(PRECHECK_TABLE_ROOM < REPRIEVE_DOOR_MAX);
    bad += report();

    reset("P2-4 a dead service's waiting request is dropped unanswered");
    ask(1, POISON, sizeof(POISON) - 1);
    ask(2, POISON2, sizeof(POISON2) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    precheck_forget(SVC_PID);
    CHECK(nprecheck == 0 && answered[2] == 0 && trial_cur.rcvid == 0);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_FAULTED, 11, &c);
    CHECK(recorded == 1 && answered[1] == 0 && handoffs == 1);
    CHECK(dprintf_count("ended while its 16 bytes waited; dropped") == 1 && dprintf_count("admitted unchecked") == 0);
    bad += report();

    reset("P2-4 a dead service waiting for its second copy is dropped");
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    trial_job = 0; /* the first copy hung: as trial_verdict leaves it */
    trial_cur.hung_once = true;
    trial_retry = true;
    precheck_forget(SVC_PID);
    CHECK(!trial_retry && answered[1] == 0 && !backstop_armed);
    bad += report();

    reset("VERDICT2 P3-1 a pulse before the deadline sets the timer again for the time left");
    ask(1, POISON, sizeof(POISON) - 1);
    {
        int64_t deadline = trial_deadline;
        pulse_at(deadline - 250000000);
        CHECK(answered[1] == 0 && backstop_armed && backstop_left == 250000000 && trial_deadline == deadline);
        pulse_at(deadline);
        CHECK(answered[1] == 1 && verdict[1] == -1 && trial_stuck);
    }
    bad += report();

    reset("VERDICT2 P3-2 a gone service's hung request: no second copy, dropped, not admitted");
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    precheck_forget(SVC_PID);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_HUNG, 9, &c);
    CHECK(handoffs == 1 && !trial_retry && recorded == 0 && answered[1] == 0 && trial_job == 0);
    CHECK(dprintf_count("trial copy stopped answering; dropped (the service has gone)") == 1);
    CHECK(dprintf_count("admitted unchecked") == 0 && dprintf_count("trying a second copy") == 0);
    bad += report();

    reset("VERDICT2 P3-2 a gone service's request: logged dropped when undriven, expired or the engine ends");
    ask(1, POISON, sizeof(POISON) - 1);
    engine_ask(50, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    precheck_forget(SVC_PID);
    engine_ask(51, handed.job, REPRIEVE_TRIAL_UNDRIVEN, 0, &c);
    ask(2, POISON2, sizeof(POISON2) - 1);
    CHECK(handoffs == 2);
    precheck_forget(SVC_PID);
    pulse_at(trial_deadline);
    ask(3, GOOD, sizeof(GOOD) - 1);
    CHECK(answered[3] == 1); /* the engine is silent: admitted unchecked, and logged so */
    engine_ask(52, 0, REPRIEVE_TRIAL_NONE, 0, &c);
    ask(4, POISON, sizeof(POISON) - 1);
    CHECK(handoffs == 3);
    precheck_forget(SVC_PID);
    trial_died(ENGINE);
    CHECK(answered[1] == 0 && answered[2] == 0 && answered[4] == 0);
    CHECK(dprintf_count("dropped (the service has gone): the trial copy could not be driven") == 1);
    CHECK(dprintf_count("dropped (the service has gone): no outcome within the bound") == 1);
    CHECK(dprintf_count("dropped (the service has gone): the trial engine ended during the check") == 1);
    CHECK(dprintf_count("admitted unchecked") == 1);
    bad += report();

    printf("== precheck supervisor tests: %s\n", bad ? "FAIL" : "PASS");
    return bad != 0;
}
"""

DOOR_DOUBLES = r"""
static const reprieve_door_table_t *door;
static pthread_rwlock_t door_lock = PTHREAD_RWLOCK_INITIALIZER;
static uint8_t door_binary[32];
static int64_t door_next_try = INT64_MAX;
static int64_t now_ns(void) { return 0; }
void reprieve_door_tick(void) {}
static bool window_open;
int reprieve_rewind_window_open(void) { return window_open; }
static __thread bool deadline_armed;
static int opens, closes, sends;
static bool open_fails, send_fails;
static int32_t reply_with;
static unsigned char sent[256];
static size_t sent_len;
static int name_open(const char *name, int flags) {
    (void)flags;
    CHECK(strcmp(name, REPRIEVE_SUP_NAME) == 0);
    opens++;
    return open_fails ? -1 : 9;
}
static int name_close(int coid) { CHECK(coid == 9); closes++; return 0; }
static long MsgSendv(int coid, const iov_t *s, size_t sparts, const iov_t *r, size_t rparts) {
    CHECK(coid == 9 && sparts == 2 && rparts == 1 && r[0].iov_len == sizeof(int32_t));
    sends++;
    sent_len = 0;
    for (size_t i = 0; i < sparts; i++) {
        memcpy(sent + sent_len, s[i].iov_base, s[i].iov_len);
        sent_len += s[i].iov_len;
    }
    if (send_fails) {
        return -1;
    }
    memcpy(r[0].iov_base, &reply_with, sizeof(reply_with));
    return 0;
}
"""

DOOR_HARNESS = r"""
static reprieve_door_table_t t;
static const unsigned char ARMED[] = "the armed poison";
static const unsigned char OTHER[] = "a one-byte copy!"; /* same length as ARMED */

static void reset(const char *name, bool flag) {
    test_name = name;
    memset(&t, 0, sizeof(t));
    t.flags = flag ? REPRIEVE_DOOR_PRECHECK : 0;
    sha256("executable", 10, door_binary);
    reprieve_door_entry_t *e = &t.entry[0];
    e->case_no = 3;
    e->len = sizeof(ARMED) - 1;
    e->fnv = reprieve_fnv64(ARMED, e->len);
    sha256(ARMED, e->len, e->request_sha256);
    memcpy(e->binary_sha256, door_binary, 32);
    t.count = 1;
    door = &t;
    opens = closes = sends = 0;
    open_fails = send_fails = window_open = deadline_armed = false;
    reply_with = -1;
}

static int report(void) {
    printf("precheck door: %s | %s\n", test_name, failed ? "FAIL" : "PASS");
    int f = failed;
    failed = 0;
    return f;
}

int main(void) {
    int bad = 0;
    const size_t n = sizeof(OTHER) - 1;

    reset("an armed request is refused with no check", true);
    CHECK(reprieve_door_check(ARMED, sizeof(ARMED) - 1) == 3 && sends == 0);
    bad += report();

    reset("option off: a request no entry refuses is admitted with no check", false);
    CHECK(reprieve_door_check(OTHER, n) == -1 && opens == 0);
    bad += report();

    reset("cautious: the request is sent whole and the verdict returned", true);
    reply_with = 7;
    CHECK(reprieve_door_check(OTHER, n) == 7 && sends == 1 && closes == 1);
    {
        reprieve_precheck_msg_t m;
        memcpy(&m, sent, sizeof(m));
        CHECK(m.type == REPRIEVE_MSG_PRECHECK && m.len == n && sent_len == sizeof(m) + n);
        CHECK(memcmp(sent + sizeof(m), OTHER, n) == 0);
    }
    bad += report();

    reset("cautious, a different length: still checked", true);
    reply_with = -1;
    CHECK(reprieve_door_check(OTHER, n - 3) == -1 && sends == 1);
    bad += report();

    reset("not cautious: only another executable has a case", true);
    t.entry[0].binary_sha256[5] ^= 1;
    CHECK(reprieve_door_check(OTHER, n) == -1 && opens == 0);
    bad += report();

    reset("not cautious: the only entry was disarmed", true);
    t.entry[0].len = 0;
    CHECK(reprieve_door_check(OTHER, n) == -1 && opens == 0);
    bad += report();

    reset("inside a rewind window: no check", true);
    window_open = true;
    CHECK(reprieve_door_check(OTHER, n) == -1 && opens == 0);
    bad += report();

    reset("P2-2 a thread under a per-request deadline never waits on the check", true);
    deadline_armed = true;
    CHECK(reprieve_door_check(OTHER, n) == -1 && opens == 0);
    CHECK(reprieve_door_check(ARMED, sizeof(ARMED) - 1) == 3);
    bad += report();

    reset("supervisor unreachable or the send fails: admitted", true);
    open_fails = true;
    CHECK(reprieve_door_check(OTHER, n) == -1 && sends == 0);
    open_fails = false;
    send_fails = true;
    reply_with = 4;
    CHECK(reprieve_door_check(OTHER, n) == -1 && sends == 1 && closes == 1);
    bad += report();

    reset("an empty request is never sent", true);
    CHECK(reprieve_door_check(OTHER, 0) == -1 && opens == 0);
    bad += report();

    reset("no table mapped: admitted with no check", true);
    door = NULL;
    CHECK(reprieve_door_check(OTHER, n) == -1 && opens == 0);
    bad += report();

    printf("== precheck door tests: %s\n", bad ? "FAIL" : "PASS");
    return bad != 0;
}
"""


def function(source, name):
    match = re.search(rf"(?m)^(static )?[^\n(]*\b{re.escape(name)}\(", source)
    if match is None:
        raise ValueError(f"Missing production function: {name}")
    end = source.index("\n}", match.start()) + 2
    return source[match.start() : end]


def block(source, start, end):
    i = source.index(start)
    return source[i : source.index(end, i) + len(end)]


def build_and_run(scratch, name, text):
    harness = scratch / f"{name}.c"
    harness.write_text(text)
    executable = scratch / name
    subprocess.run(
        [
            "cc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-function",
            "-I",
            str(scratch),
            "-I",
            str(ROOT / "include"),
            "-I",
            str(ROOT / "src"),
            str(harness),
            str(ROOT / "src/sha256.c"),
            "-o",
            str(executable),
            "-lpthread",
        ],
        check=True,
    )
    result = subprocess.run([str(executable)], capture_output=True, text=True)
    print(result.stdout + result.stderr, end="")
    return result.returncode == 0


def main():
    sup = (ROOT / "src/reprieved.c").read_text()
    lib = (ROOT / "src/reprieve.c").read_text()
    record = block(sup, "struct case_record {", "\n};") + "\n"
    state = block(sup, "#define PRECHECK_MAX", "static timer_t trial_timer;") + "\n"
    supervisor = "\n\n".join(
        function(sup, name)
        for name in (
            "uid_in_trial_range",
            "cautious",
            "door_refuses",
            "precheck_answer",
            "admit_unchecked",
            "remove_precheck",
            "peek_next",
            "take_next",
            "trial_backstop",
            "precheck_next",
            "precheck_ask",
            "trial_verdict",
            "trial_ask",
            "trial_expired",
            "trial_died",
            "precheck_unblock",
            "precheck_forget",
        )
    )
    door = "\n\n".join(
        function(lib, name) for name in ("door_precheck", "reprieve_door_check")
    )
    ok = True
    with tempfile.TemporaryDirectory(prefix=".precheck-", dir=ROOT / "build") as temp:
        scratch = Path(temp)
        (scratch / "sys").mkdir()
        (scratch / "sys/dispatch.h").write_text(
            "typedef struct dispatch_context dispatch_context_t;\n"
        )
        ok &= build_and_run(
            scratch,
            "supervisor",
            COMMON
            + SUPERVISOR_DOUBLES
            + record
            + RECORD_DOUBLE
            + state
            + supervisor
            + SUPERVISOR_HARNESS,
        )
        ok &= build_and_run(
            scratch, "door", COMMON + DOOR_DOUBLES + door + DOOR_HARNESS
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
