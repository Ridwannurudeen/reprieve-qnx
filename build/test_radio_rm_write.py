#!/usr/bin/env python3
"""Run the complete request client with host pthread and device doubles."""

from pathlib import Path
import os
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]

HARNESS = r"""
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/neutrino.h>
#include <unistd.h>

static int test_open(const char *, int, ...);
static ssize_t test_write(int, const void *, size_t);
static int test_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static int test_join(pthread_t, void **);
static int test_timedjoin(pthread_t, void **, const struct timespec *);
static int test_clock(clockid_t, struct timespec *);
static int test_timeout(clockid_t, unsigned, const void *, const uint64_t *, uint64_t *);
static void test_exit(int) __attribute__((noreturn));
static int test_sleep(useconds_t);

#define open test_open
#define write test_write
#define pthread_create test_create
#define pthread_join test_join
#define pthread_timedjoin_monotonic test_timedjoin
#define clock_gettime test_clock
#define TimerTimeout test_timeout
#define _exit test_exit
#define usleep test_sleep
#define main request_main
#include "radio_rm_write.c"
#undef main

static const char *test_case;
static int created;

#define REQUIRE(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "harness failure: %s\n", #condition); \
        exit(99); \
    } \
} while (0)

static int test_open(const char *path, int flags, ...) {
    REQUIRE(strcmp(path, "/dev/radio") == 0 && flags == O_WRONLY);
    return 42;
}

static ssize_t test_write(int descriptor, const void *data, size_t count) {
    REQUIRE(descriptor == 42 && count == 3 && memcmp(data, "tag", 3) == 0);
    puts("test: device write");
    return (ssize_t)count;
}

int devctl(int descriptor, int command, void *data, size_t count, int *info) {
    REQUIRE(descriptor == 42 && command == RADIO_DCMD_PARSE_TAG && info == NULL);
    REQUIRE(count == 3 && memcmp(data, "tag", 3) == 0);
    puts("test: device devctl");
    return EOK;
}

static int test_create(pthread_t *thread, const pthread_attr_t *attr,
                       void *(*start)(void *), void *arg) {
    REQUIRE(attr == NULL && arg == NULL);
    puts("test: create");
    if (strcmp(test_case, "create_error") == 0) {
        return EAGAIN;
    }
    *thread = (pthread_t)7;
    created = 1;
    start(arg);
    return 0;
}

static int join_result(pthread_t thread, void **result) {
    REQUIRE(created && thread == (pthread_t)7 && result == NULL);
    if (strcmp(test_case, "timeout") == 0) return ETIMEDOUT;
    if (strcmp(test_case, "join_invalid") == 0) return EINVAL;
    if (strcmp(test_case, "join_missing") == 0) return ESRCH;
    if (strcmp(test_case, "join_deadlock") == 0) return EDEADLK;
    return 0;
}

static int test_join(pthread_t thread, void **result) {
    puts("test: join");
    if (!created) return ESRCH;
    return join_result(thread, result);
}

static int test_timedjoin(pthread_t thread, void **result, const struct timespec *end) {
    const char *configured = getenv("RADIO_WRITE_TIMEOUT_S");
    long seconds = configured ? atol(configured) : 0;
    if (seconds <= 0) seconds = 30;
    REQUIRE(end->tv_sec == 100 + seconds && end->tv_nsec == 123456789);
    puts("test: timed join");
    return join_result(thread, result);
}

static int test_clock(clockid_t clock, struct timespec *now) {
    REQUIRE(clock == CLOCK_MONOTONIC);
    puts("test: monotonic clock");
    if (strcmp(test_case, "clock_error") == 0) {
        errno = EIO;
        return -1;
    }
    now->tv_sec = 100;
    now->tv_nsec = 123456789;
    return 0;
}

static int test_timeout(clockid_t clock, unsigned flags, const void *event,
                        const uint64_t *limit, uint64_t *remaining) {
    REQUIRE(clock == CLOCK_MONOTONIC && flags == _NTO_TIMEOUT_JOIN);
    REQUIRE(event == NULL && limit != NULL && remaining == NULL);
    puts("test: timeout setup");
    return 0;
}

static void test_exit(int status) { exit(status); }

static int test_sleep(useconds_t delay) {
    REQUIRE(delay == 100);
    puts("test: delay");
    return 0;
}

int main(int argc, char **argv) {
    REQUIRE(argc == 5);
    test_case = argv[1];
    char *args[] = {argv[0], argv[2], argv[3], argv[4], NULL};
    return request_main(strcmp(argv[4], "devctl") == 0 ? 4 : 3, args);
}
"""


def main():
    cases = (
        ("create_error", "-1", "write", None, 1, "pthread_create failed:", False),
        ("create_error", "100", "write", None, 1, "pthread_create failed:", False),
        ("join_invalid", "-1", "write", None, 1, "join failed:", True),
        ("join_missing", "-1", "write", None, 1, "join failed:", True),
        ("join_deadlock", "-1", "write", None, 1, "join failed:", True),
        ("timeout", "-1", "write", None, 3, "no reply within 30 s", True),
        ("timeout", "-1", "devctl", "4", 3, "no reply within 4 s", True),
        ("success", "-1", "write", None, 0, "wrote 3 bytes", True),
        ("success", "-1", "devctl", "0", 0, "devctl ok", True),
        ("success", "-1", "write", "-2", 0, "wrote 3 bytes", True),
        ("success", "-1", "write", "invalid", 0, "wrote 3 bytes", True),
        ("clock_error", "-1", "write", None, 1, "clock_gettime failed:", False),
        ("success", "100", "write", None, 0, "test: delay", False),
        ("success", "0", "devctl", None, 0, "devctl ok", False),
    )
    failures = 0
    with tempfile.TemporaryDirectory(prefix=".radio-write-", dir=ROOT / "build") as temp:
        scratch = Path(temp)
        (scratch / "sys").mkdir()
        (scratch / "devctl.h").write_text(
            "#ifndef HOST_DEVCTL_H\n#define HOST_DEVCTL_H\n#include <stddef.h>\n"
            "#define EOK 0\n#define _DCMD_MISC 1\n"
            "#define __DIOT(group, number, type) (number)\n"
            "#define __DIOF(group, number, type) (number)\n"
            "int devctl(int, int, void *, size_t, int *);\n#endif\n"
        )
        (scratch / "sys/dispatch.h").write_text("typedef struct dispatch_context dispatch_context_t;\n")
        (scratch / "sys/neutrino.h").write_text("#define _NTO_TIMEOUT_JOIN 1\n")
        harness = scratch / "request.c"
        harness.write_text(HARNESS)
        executable = scratch / "request"
        subprocess.run(
            ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
             "-I", str(scratch), "-I", str(ROOT / "include"), "-I", str(ROOT / "victim"),
             str(harness), "-o", str(executable)], check=True,
        )
        tag = scratch / "tag"
        tag.write_bytes(b"tag")
        for number, (name, delay, method, configured, status, message, joined) in enumerate(cases, 1):
            env = dict(os.environ)
            env.pop("RADIO_WRITE_TIMEOUT_S", None)
            if configured is not None:
                env["RADIO_WRITE_TIMEOUT_S"] = configured
            result = subprocess.run(
                [str(executable), name, str(tag), delay, method], env=env,
                capture_output=True, text=True, timeout=5,
            )
            output = result.stdout + result.stderr
            passed = (result.returncode == status and message in output
                      and ("test: timed join" in output) == joined
                      and "test: join\n" not in output)
            failures += not passed
            print(f"request client {number}: {name}, {delay}, {method}, timeout={configured} | "
                  f"{'PASS' if passed else 'FAIL'}")
            if not passed:
                print(f"expected exit {status}, got {result.returncode}; output:\n{output}", end="")
    print(f"== request client tests: {len(cases) - failures} passed, {failures} failed")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
