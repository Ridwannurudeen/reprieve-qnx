/*
 * antidote_forge - antidotes a unit must drop, made from one genuine antidote
 * (src/antidote.h), and the padding and raw sending the antidote trials need.
 *
 * Usage: antidote_forge <mode> <antidote> <out>
 *   signature  the last byte of the signature changed
 *   case       the first byte of the case changed; the signature left as it was
 *   sequence   the sequence raised to 999999999999999999; the signature left as it was
 *   short      the last byte cut off
 *   long       one byte added after the signature
 *   version    the format line says version 2
 *   oversize   the antidote, then filler, to one byte over ANTIDOTE_DGRAM_MAX
 * antidote_forge pad <case file> <bytes> <out>
 *   the case file with note lines before its end line, exactly <bytes> long, so
 *   a trial can sign an antidote of an exact size
 * antidote_forge send <file>
 *   the file as one datagram on the operator's group via 127.0.0.1, whatever its
 *   size: reprieve-antidote send refuses one over the limit, an attacker need not
 * antidote_forge sup-import
 *   connect to the supervisor's name and ask it to store a case directly, as only
 *   its own case manager may; prints the supervisor's answer
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/socket.h>
#include <unistd.h>
#include "antidote.h"

static unsigned char in[ANTIDOTE_FILE_MAX + 1];
static unsigned char out[ANTIDOTE_FILE_MAX + 64];

static void usage(void) {
    fprintf(stderr, "usage: antidote_forge signature|case|sequence|short|long|version|oversize <antidote> <out>\n"
                    "       antidote_forge pad <case file> <bytes> <out>\n"
                    "       antidote_forge send <file>\n"
                    "       antidote_forge sup-import\n");
    exit(2);
}

static size_t load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        perror(path);
        exit(2);
    }
    size_t n = fread(in, 1, sizeof(in), f);
    fclose(f);
    if (n == 0 || n == sizeof(in)) {
        fprintf(stderr, "antidote_forge: %s is empty or too large\n", path);
        exit(2);
    }
    return n;
}

static int save(const char *path, const unsigned char *b, size_t n) {
    FILE *f = fopen(path, "wb");
    if (f == NULL || fwrite(b, 1, n, f) != n || fclose(f) != 0) {
        perror(path);
        return 2;
    }
    printf("FORGED %s %zu bytes\n", path, n);
    return 0;
}

/* Offset of the first byte after the line that starts with prefix. */
static size_t after_line(const unsigned char *b, size_t n, const char *prefix) {
    const unsigned char *p = memmem(b, n, prefix, strlen(prefix));
    const unsigned char *nl = p == NULL ? NULL : memchr(p, '\n', (size_t)(b + n - p));
    if (nl == NULL) {
        fprintf(stderr, "antidote_forge: no %s line\n", prefix);
        exit(2);
    }
    return (size_t)(nl + 1 - b);
}

static int pad(const char *case_path, long want, const char *path) {
    size_t n = load(case_path);
    if (n < 4 || memcmp(in + n - 4, "end\n", 4) != 0 || want < (long)n || want > (long)sizeof(out)) {
        fprintf(stderr, "antidote_forge: cannot pad %s to %ld bytes\n", case_path, want);
        return 2;
    }
    size_t need = (size_t)want - n, o = n - 4;
    memcpy(out, in, o);
    for (int i = 1; need > 0; i++) {
        char head[16];
        size_t hl = (size_t)snprintf(head, sizeof(head), "note-%d: ", i);
        /* a case line is at most 320 bytes and a value at least one; leave a
         * remainder long enough to be a line of its own */
        size_t line = need <= 320 ? need : 300;
        if (line < hl + 2) {
            fprintf(stderr, "antidote_forge: %zu bytes is too few for a note line\n", line);
            return 2;
        }
        memcpy(out + o, head, hl);
        memset(out + o + hl, 'x', line - hl - 1);
        out[o + line - 1] = '\n';
        o += line;
        need -= line;
    }
    memcpy(out + o, "end\n", 4);
    return save(path, out, o + 4);
}

static int send_raw(const char *path) {
    size_t n = load(path);
    struct sockaddr_in ga;
    struct in_addr ifa;
    memset(&ga, 0, sizeof(ga));
    ga.sin_family = AF_INET;
    ga.sin_port = htons(ANTIDOTE_PORT);
    inet_aton(ANTIDOTE_GROUP, &ga.sin_addr);
    inet_aton("127.0.0.1", &ifa);
    unsigned char ttl = 1, loop = 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == -1 || setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) == -1 ||
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &ifa, sizeof(ifa)) == -1 ||
        sendto(s, in, n, 0, (struct sockaddr *)&ga, sizeof(ga)) != (ssize_t)n) {
        perror("antidote_forge: send");
        return 2;
    }
    close(s);
    printf("SENT RAW %s %zu bytes\n", path, n);
    return 0;
}

/* An import message straight to the supervisor, from a process that is not its
 * case manager. */
static int sup_import(void) {
    int coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (coid == -1) {
        printf("SUP-IMPORT pid=%d not connected errno=%d\n", (int)getpid(), errno);
        return 1;
    }
    reprieve_import_msg_t im;
    memset(&im, 0, sizeof(im));
    im.type = REPRIEVE_MSG_IMPORT;
    int32_t num;
    if (MsgSend(coid, &im, sizeof(im), &num, sizeof(num)) == -1) {
        printf("SUP-IMPORT refused %s\n", errno == EPERM ? "EPERM" : "by another errno");
    } else {
        printf("SUP-IMPORT accepted\n");
    }
    name_close(coid);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "sup-import") == 0) {
        return sup_import();
    }
    if (argc == 3 && strcmp(argv[1], "send") == 0) {
        return send_raw(argv[2]);
    }
    if (argc == 5 && strcmp(argv[1], "pad") == 0) {
        return pad(argv[2], atol(argv[3]), argv[4]);
    }
    if (argc != 4) {
        usage();
    }
    const char *mode = argv[1];
    size_t n = load(argv[2]);
    memcpy(out, in, n);
    if (strcmp(mode, "signature") == 0) {
        out[n - 1] ^= 0x01;
    } else if (strcmp(mode, "case") == 0) {
        out[after_line(in, n, "case-bytes: ")] ^= 0x01;
    } else if (strcmp(mode, "sequence") == 0) {
        size_t start = after_line(in, n, "operator: "), end = after_line(in, n, "sequence: ");
        int l = sprintf((char *)out + start, "sequence: 999999999999999999\n");
        memcpy(out + start + (size_t)l, in + end, n - end);
        n = n - (end - start) + (size_t)l;
    } else if (strcmp(mode, "short") == 0) {
        n--;
    } else if (strcmp(mode, "long") == 0) {
        out[n++] = 'x';
    } else if (strcmp(mode, "version") == 0) {
        out[strlen("REPRIEVE-ANTIDOTE ")] = '2';
    } else if (strcmp(mode, "oversize") == 0) {
        if (n > ANTIDOTE_DGRAM_MAX) {
            usage();
        }
        memset(out + n, 'x', ANTIDOTE_DGRAM_MAX + 1 - n);
        n = ANTIDOTE_DGRAM_MAX + 1;
    } else {
        usage();
    }
    return save(argv[3], out, n);
}
