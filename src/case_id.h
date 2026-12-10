#ifndef REPRIEVE_CASE_ID_H
#define REPRIEVE_CASE_ID_H

#include <string.h>

/* Match the case manager's public decimal path format. The sentinel after
 * the last valid ID still fits in int on the supported targets. */
#define REPRIEVE_CASE_ID_MAX 999999999

/* Parse canonical decimal digits followed by exactly suffix; return -1 for
 * non-case names. The pre-multiply check also bounds the number of digits. */
static inline int reprieve_parse_case_id(const char *digits, const char *suffix)
{
    if (*digits < '0' || *digits > '9' ||
        (*digits == '0' && digits[1] >= '0' && digits[1] <= '9')) {
        return -1;
    }
    int id = 0;
    do {
        int digit = *digits++ - '0';
        if (id > (REPRIEVE_CASE_ID_MAX - digit) / 10) {
            return -1;
        }
        id = id * 10 + digit;
    } while (*digits >= '0' && *digits <= '9');
    return strcmp(digits, suffix) == 0 ? id : -1;
}

static inline int reprieve_parse_case_filename(const char *name, const char *suffix)
{
    return strncmp(name, "case-", 5) == 0 ? reprieve_parse_case_id(name + 5, suffix) : -1;
}

#endif
