/* Standalone host test; compile with cc -std=c11 -Isrc build/test_case_id.c. */
#include <stdio.h>
#include "case_id.h"

int main(void)
{
    static const struct {
        const char *name;
        const char *suffix;
        int expected;
    } files[] = {
        {"case-0.meta", ".meta", 0},
        {"case-57.meta", ".meta", 57},
        {"case-999999999.meta", ".meta", REPRIEVE_CASE_ID_MAX},
        {"case-999999999.bin", ".bin", REPRIEVE_CASE_ID_MAX},
        {"case-1000000000.meta", ".meta", -1},
        {"case-999999999999999999999.meta", ".meta", -1},
        {"case-057.meta", ".meta", -1},
        {"case-+57.meta", ".meta", -1},
        {"case--57.meta", ".meta", -1},
        {"case- 57.meta", ".meta", -1},
        {"case-57.meta.bak", ".meta", -1},
        {"case-57.bin.min", ".bin", -1},
        {"case-57.bin", ".meta", -1},
        {"case-.meta", ".meta", -1},
        {"case-", ".meta", -1},
        {"case", ".meta", -1},
        {"notes.txt", ".meta", -1},
        {"", ".meta", -1},
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(*files); ++i) {
        int got = reprieve_parse_case_filename(files[i].name, files[i].suffix);
        if (got != files[i].expected) {
            fprintf(stderr, "%s: got %d, expected %d\n", files[i].name, got, files[i].expected);
            return 1;
        }
    }
    if (reprieve_parse_case_id("57", "") != 57 ||
        reprieve_parse_case_id("057", "") != -1 ||
        reprieve_parse_case_id("57.meta", "") != -1 ||
        reprieve_parse_case_id("57/extra", "") != -1) {
        fprintf(stderr, "case path ID did not match canonical decimal format\n");
        return 1;
    }
    puts("PASS: case ID filename and resource path grammar");
    return 0;
}
