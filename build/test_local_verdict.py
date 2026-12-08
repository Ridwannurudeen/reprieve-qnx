#!/usr/bin/env python3
"""Compile the supervisor's local verdict path against host message/I/O doubles."""

from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]

PREAMBLE = r"""
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "reprieve.h"
#include "sha256.h"

#define EOK 0
typedef int rcvid_t;
struct _msg_info { int pid; long srcmsglen; };
static char req[REPRIEVE_REQUEST_MAX + 64];
static unsigned char minbuf[REPRIEVE_REQUEST_MAX];
static reprieve_door_table_t table, before;
static reprieve_door_table_t *door = &table;
static int log_fd;
static const char *test_name;
static const unsigned char *payload;
static size_t payload_len;
static bool fail_meta;
static unsigned writes;
static char initial_meta[4096], saved_meta[4096];

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", test_name, __LINE__, #condition); \
        exit(1); \
    } \
} while (0)

static long MsgRead(rcvid_t rcvid, void *out, size_t len, size_t offset) {
    CHECK(rcvid == 7 && len == payload_len && offset == sizeof(reprieve_reproved_msg_t));
    memcpy(out, payload, len);
    return (long)len;
}

static int read_meta(int c, char *out, size_t size) {
    CHECK(c == 42 && strlen(initial_meta) < size);
    memcpy(out, initial_meta, strlen(initial_meta) + 1);
    return 0;
}

static int write_atomic(const char *name, const char *data, size_t len) {
    CHECK(memcmp(door, &before, sizeof(before)) == 0);
    if (strcmp(name, "case-42.bin.min") == 0) {
        CHECK(writes == 0 && len == payload_len && memcmp(data, payload, len) == 0);
        writes++;
        return 0;
    }
    CHECK(strcmp(name, "case-42.meta") == 0 && writes == 1 && len < sizeof(saved_meta));
    writes++;
    if (fail_meta) {
        errno = EIO;
        return -1;
    }
    memcpy(saved_meta, data, len);
    saved_meta[len] = '\0';
    return 0;
}
"""

HARNESS = r"""
int main(int argc, char **argv) {
    if (argc != 7) {
        return 2;
    }
    test_name = argv[1];
    bool room = atoi(argv[2]) != 0;
    int match_case = atoi(argv[3]);
    const char *mutation = argv[4];
    fail_meta = atoi(argv[5]) != 0;
    const char *expected = argv[6];
    static const unsigned char full[] = "prefix-fatal\0bytes-suffix";
    static const unsigned char reduced[] = "fatal\0bytes";
    payload = match_case == 42 ? full : reduced;
    payload_len = match_case == 42 ? sizeof(full) - 1 : sizeof(reduced) - 1;
    struct repro_pending rp = {.case_no = 42, .bytes = sizeof(full) - 1, .local = true};
    sha256("executable", 10, rp.binary);
    sha256(full, sizeof(full) - 1, rp.request);
    uint8_t min_sha[32];
    sha256(payload, payload_len, min_sha);
    door->count = room ? REPRIEVE_DOOR_MAX - 1 : REPRIEVE_DOOR_MAX;
    for (unsigned i = 0; i < door->count; i++) {
        door->entry[i].case_no = i + 100;
        door->entry[i].len = 1;
    }
    reprieve_door_entry_t *full_entry = &door->entry[0];
    full_entry->case_no = 42;
    full_entry->len = sizeof(full) - 1;
    full_entry->fnv = reprieve_fnv64(full, sizeof(full) - 1);
    memcpy(full_entry->binary_sha256, rp.binary, 32);
    memcpy(full_entry->request_sha256, rp.request, 32);
    if (match_case == 42) {
        /* The entry this case owns; each mutation breaks one field of it. */
        reprieve_door_entry_t *entry = full_entry;
        if (strcmp(mutation, "inactive") == 0) {
            entry->len = 0;
        } else if (strcmp(mutation, "length") == 0) {
            entry->len++;
        } else if (strcmp(mutation, "binary") == 0) {
            entry->binary_sha256[31] ^= 1;
        } else if (strcmp(mutation, "fnv") == 0) {
            entry->fnv ^= 1;
        } else if (strcmp(mutation, "sha") == 0) {
            entry->request_sha256[31] ^= 1;
        }
    } else if (match_case != 0) {
        /* An entry owned by another case matches the bytes but does not count. */
        reprieve_door_entry_t *entry = &door->entry[door->count - 1];
        entry->case_no = (uint32_t)match_case;
        entry->len = (uint32_t)payload_len;
        entry->fnv = reprieve_fnv64(payload, payload_len);
        memcpy(entry->binary_sha256, rp.binary, 32);
        memcpy(entry->request_sha256, min_sha, 32);
    }
    before = *door;
    size_t meta_len = (size_t)snprintf(initial_meta, sizeof(initial_meta),
             "reprieve-meta: 1\ncase: 42\norigin: local\nstatus: LOCAL, UNPROVEN\n"
             "%sroute: ledger\nsender-pid: unknown\nrequest-bytes: %ld\n",
             strcmp(mutation, "no_arming") == 0 ? "armed: yes\n" : "armed: yes\narming: capture\n", rp.bytes);
    if (strcmp(mutation, "repeat_status") == 0) {
        while (meta_len + 10 < 4000) {
            meta_len += (size_t)snprintf(initial_meta + meta_len, sizeof(initial_meta) - meta_len, "status: x\n");
        }
    }
    FILE *log = tmpfile();
    CHECK(log != NULL);
    log_fd = fileno(log);
    reprieve_reproved_msg_t msg = {
        .case_no = 42, .verdict = REPRIEVE_VERDICT_FATAL_ALONE,
        .crashes = 3, .runs = 3, .len = (uint32_t)payload_len
    };
    struct _msg_info info = {0};
    info.srcmsglen = (long)(sizeof(msg) + msg.len) + (strcmp(mutation, "srclen") == 0 ? 1 : 0);
    int rc = reproved_local_case(7, &info, &msg, &rp, msg.verdict);
    if (strcmp(expected, "einval_srclen") == 0) {
        CHECK(rc == EINVAL && writes == 0 && saved_meta[0] == '\0');
        CHECK(memcmp(door, &before, sizeof(before)) == 0);
        CHECK(fclose(log) == 0);
        return 0;
    }
    if (strcmp(expected, "einval_meta") == 0 || strcmp(expected, "eoverflow_meta") == 0) {
        CHECK(rc == (expected[0] == 'e' && expected[1] == 'i' ? EINVAL : EOVERFLOW));
        CHECK(writes == 1 && saved_meta[0] == '\0');
        CHECK(memcmp(door, &before, sizeof(before)) == 0);
        CHECK(fclose(log) == 0);
        return 0;
    }
    CHECK(writes == 2);
    if (strcmp(expected, "error") == 0) {
        CHECK(rc == EIO && saved_meta[0] == '\0');
        CHECK(memcmp(door, &before, sizeof(before)) == 0);
    } else {
        CHECK(rc == EOK);
        CHECK(strstr(saved_meta, "status: LOCAL, PROVEN\n") != NULL);
        CHECK(strstr(saved_meta, "armed: yes\n") != NULL);
        CHECK(strstr(saved_meta, "route: ledger\nsender-pid: unknown\n") != NULL);
        char hex[65], binding[160];
        sha256_hex(min_sha, hex);
        snprintf(binding, sizeof(binding), "minimised-bytes: %zu\nminimised-sha256: %s\n", payload_len, hex);
        CHECK(strstr(saved_meta, binding) != NULL);
        CHECK(fseek(log, 0, SEEK_SET) == 0);
        char logged[1024];
        size_t n = fread(logged, 1, sizeof(logged) - 1, log);
        logged[n] = '\0';
        if (strcmp(expected, "new") == 0) {
            CHECK(door->count == before.count + 1);
            CHECK(memcmp(door->entry, before.entry, before.count * sizeof(before.entry[0])) == 0);
            const reprieve_door_entry_t *added = &door->entry[before.count];
            CHECK(added->case_no == 42 && added->len == payload_len);
            CHECK(added->fnv == reprieve_fnv64(payload, payload_len));
            CHECK(memcmp(added->binary_sha256, rp.binary, 32) == 0);
            CHECK(memcmp(added->request_sha256, min_sha, 32) == 0);
            CHECK(strstr(saved_meta, "the door refuses the request and its minimised form") != NULL);
            if (match_case == 99) {
                door_disarm(99);
                CHECK(door->entry[before.count - 1].len == 0);
                CHECK(added->len == payload_len);
            }
        } else {
            CHECK(memcmp(door, &before, sizeof(before)) == 0);
            if (strcmp(expected, "existing") == 0) {
                CHECK(strstr(saved_meta, "already refused by an existing entry") != NULL);
                CHECK(strstr(logged, "already refused by an existing entry") != NULL);
                CHECK(strstr(saved_meta, "not armed") == NULL);
                CHECK(strstr(logged, "not armed") == NULL);
            } else {
                CHECK(strcmp(expected, "unavailable") == 0);
                CHECK(strstr(saved_meta, "refusal table is full, so its minimised form is not armed") != NULL);
                CHECK(strstr(logged, "minimised form not armed (table full)") != NULL);
            }
        }
    }
    CHECK(fclose(log) == 0);
    return 0;
}
"""


def production_function(source, name):
    match = re.search(rf"(?m)^static [^\n]*\b{re.escape(name)}\(", source)
    if match is None:
        raise ValueError(f"Missing production function: {name}")
    end = source.index("\n}", match.start()) + 2
    return source[match.start() : end]


def main():
    source = (ROOT / "src/reprieved.c").read_text()
    pending_start = source.index("struct repro_pending {")
    pending_end = source.index("\n}", pending_start) + 2
    pending = source[pending_start:pending_end] + ";\n"
    meta_max = re.search(r"(?m)^#define META_MAX .+$", source).group(0)
    functions = "\n\n".join(
        production_function(source, name)
        for name in (
            "out_add",
            "door_arm",
            "door_disarm",
            "local_verdict_meta",
            "reproved_local_case",
        )
    )
    cases = (
        ("full_identical_request", 0, 42, "none", 0, "existing"),
        ("full_other_case_match", 0, 99, "none", 0, "unavailable"),
        ("full_inactive_entry", 0, 42, "inactive", 0, "unavailable"),
        ("full_wrong_length", 0, 42, "length", 0, "unavailable"),
        ("full_wrong_binary", 0, 42, "binary", 0, "unavailable"),
        ("full_wrong_fnv", 0, 42, "fnv", 0, "unavailable"),
        ("full_wrong_sha", 0, 42, "sha", 0, "unavailable"),
        ("full_no_match", 0, 0, "none", 0, "unavailable"),
        ("room_new_entry", 1, 0, "none", 0, "new"),
        ("room_identical_request", 1, 42, "none", 0, "existing"),
        ("room_other_case_ownership", 1, 99, "none", 0, "new"),
        ("metadata_failure_with_room", 1, 0, "none", 1, "error"),
        ("metadata_failure_full_match", 0, 42, "none", 1, "error"),
        ("message_length_mismatch", 1, 0, "srclen", 0, "einval_srclen"),
        ("record_without_arming_line", 1, 0, "no_arming", 0, "einval_meta"),
        ("record_that_cannot_fit", 1, 0, "repeat_status", 0, "eoverflow_meta"),
    )
    failures = 0
    with tempfile.TemporaryDirectory(
        prefix=".local-verdict-", dir=ROOT / "build"
    ) as temp:
        scratch = Path(temp)
        (scratch / "sys").mkdir()
        (scratch / "sys/dispatch.h").write_text(
            "typedef struct dispatch_context dispatch_context_t;\n"
        )
        harness = scratch / "local_verdict.c"
        harness.write_text(PREAMBLE + meta_max + "\n" + pending + functions + HARNESS)
        executable = scratch / "local_verdict"
        subprocess.run(
            [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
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
            ],
            check=True,
        )
        for number, case in enumerate(cases, 1):
            result = subprocess.run(
                [str(executable), *(str(value) for value in case)],
                capture_output=True,
                text=True,
            )
            passed = result.returncode == 0
            failures += not passed
            print(f"local verdict {number}: {case[0]} | {'PASS' if passed else 'FAIL'}")
            if not passed:
                print(result.stdout + result.stderr, end="")
    print(f"== local verdict tests: {len(cases) - failures} passed, {failures} failed")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
