/*
 * reprieve-cases - the case-file resource manager. reprieved starts it.
 *
 *   /dev/reprieve/cases/      one entry per case record in the spool
 *   /dev/reprieve/cases/<n>   read-only: case n as a self-describing case file,
 *                             generated from the spool at open(), so a reader
 *                             sees one consistent snapshot
 *   /dev/reprieve/import      write-only, owner/group: write one case file to
 *                             import it; the write() that delivers its "end"
 *                             line returns the result, so cat and cp report it
 *
 * Export is reading a case file; import is writing one. The untrusted text is
 * parsed here, in a process without the dumper slot, and the supervisor is
 * handed only the decoded request and two digests to re-check. This process
 * exits when the supervisor goes away.
 *
 * Case file, format version 1 (ASCII, LF line ends):
 *   REPRIEVE-CASE 1
 *   key: value            the case record's lines; key in [a-z0-9-], each once
 *   request:
 *    xx xx .. xx          the request, 16 bytes a line, the last line 1 to 16
 *   end
 * Import requires binary-sha256, request-bytes, request-sha256 and the request
 * block, and checks length and digest. Every other value, status and armed
 * included, is display text: the supervisor decides an import's status itself.
 *
 * Usage: reprieve-cases <spool_dir>
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <unistd.h>
#include "reprieve.h"
#include "sha256.h"

#define CASE_LINE_MAX 320
#define CASE_KEYS_MAX 64
#define META_MAX 4096
#define META_TAG "reprieve-meta: 1\n"

struct ocb {
    iofunc_ocb_t hdr;
    iofunc_attr_t attr; /* per open: the directory or one case file */
    char *buf;          /* the case file text, or the import bytes so far */
    size_t len;
    int *cases;         /* the directory's case numbers, taken at open */
    size_t ncases;
};

static char spool_dir[256];
static int log_fd = -1;
static int sup_coid = -1;
static resmgr_connect_funcs_t cases_connect, import_connect;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t cases_attr, import_attr;

/* One whole line per write, so lines from reprieved and from here never mix. */
static void log_line(const char *fmt, ...) {
    char line[400];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(line) - 1) {
        n = (int)sizeof(line) - 1;
        line[n - 1] = '\n';
    }
    write(log_fd, line, (size_t)n);
}

static ssize_t read_file(const char *path, void *buf, size_t max) {
    int f = open(path, O_RDONLY);
    if (f == -1) {
        return -1;
    }
    size_t total = 0;
    ssize_t n;
    while (total < max && (n = read(f, (char *)buf + total, max - total)) > 0) {
        total += (size_t)n;
    }
    int saved = errno;
    close(f);
    if (n < 0) {
        errno = saved;
        return -1;
    }
    return (ssize_t)total;
}

/* A case number as a path name: decimal, no leading zeros, nine digits at most. */
static int parse_case_name(const char *s) {
    size_t len = strlen(s);
    if (len == 0 || len > 9 || (s[0] == '0' && len > 1)) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
    }
    return atoi(s);
}

static int cmp_int(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

/* Every case number with a record (case-N.meta) in the spool, ascending. */
static int list_cases(int **out, size_t *count) {
    DIR *d = opendir(spool_dir);
    if (d == NULL) {
        return errno;
    }
    int *v = NULL;
    size_t n = 0, cap = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        int num, end = 0;
        if (sscanf(e->d_name, "case-%d.meta%n", &num, &end) != 1 || end == 0 || e->d_name[end] != '\0') {
            continue;
        }
        if (n == cap) {
            cap = cap == 0 ? 16 : cap * 2;
            int *grown = realloc(v, cap * sizeof(*v));
            if (grown == NULL) {
                free(v);
                closedir(d);
                return ENOMEM;
            }
            v = grown;
        }
        v[n++] = num;
    }
    closedir(d);
    qsort(v, n, sizeof(*v), cmp_int);
    *out = v;
    *count = n;
    return EOK;
}

/* Case c as a case file: the format line, the record's lines after its own
 * format tag, the request as a hex block (absent when it was lost), "end". */
static int build_case_file(int c, char **out, size_t *outlen) {
    char path[320], meta[META_MAX];
    snprintf(path, sizeof(path), "%s/case-%d.meta", spool_dir, c);
    ssize_t mn = read_file(path, meta, sizeof(meta) - 1);
    if (mn < 0) {
        return errno;
    }
    meta[mn] = '\0';
    size_t taglen = strlen(META_TAG);
    if (strncmp(meta, META_TAG, taglen) != 0 || meta[mn - 1] != '\n') {
        return EINVAL;
    }
    unsigned char request[REPRIEVE_REQUEST_MAX];
    snprintf(path, sizeof(path), "%s/case-%d.bin", spool_dir, c);
    ssize_t bn = read_file(path, request, sizeof(request));
    if (bn < 0) {
        if (errno != ENOENT) {
            return errno;
        }
        bn = 0;
    }
    size_t cap = 32 + (size_t)mn + (size_t)bn * 3 + (size_t)bn / 16;
    char *b = malloc(cap);
    if (b == NULL) {
        return ENOMEM;
    }
    size_t n = (size_t)sprintf(b, "REPRIEVE-CASE 1\n");
    memcpy(b + n, meta + taglen, (size_t)mn - taglen);
    n += (size_t)mn - taglen;
    if (bn > 0) {
        n += (size_t)sprintf(b + n, "request:\n");
        for (ssize_t i = 0; i < bn; i++) {
            n += (size_t)sprintf(b + n, " %02x", request[i]);
            if (i % 16 == 15 || i == bn - 1) {
                b[n++] = '\n';
            }
        }
    }
    n += (size_t)sprintf(b + n, "end\n");
    *out = b;
    *outlen = n;
    return EOK;
}

static int hexval(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    return -1;
}

struct parsed {
    unsigned char request[REPRIEVE_REQUEST_MAX];
    size_t reqlen;
    uint8_t request_sha[32];
    uint8_t binary_sha[32];
};

/* Copy a value of exactly 64 characters out and decode it as a digest. */
static int digest_value(const char *v, size_t vlen, uint8_t out[32]) {
    char hex[65];
    if (vlen != 64) {
        return -1;
    }
    memcpy(hex, v, 64);
    hex[64] = '\0';
    return sha256_from_hex(hex, out);
}

/* Validate one case file strictly and decode its request. Returns EOK, or an
 * errno with *why saying which rule failed. */
static int parse_case_file(const char *text, size_t len, struct parsed *p, const char **why) {
    for (size_t i = 0; i < len; i++) {
        if (text[i] != '\n' && (text[i] < 0x20 || text[i] > 0x7e)) {
            *why = "a byte that is not printable ASCII";
            return EINVAL;
        }
    }
    const char *keys[CASE_KEYS_MAX];
    size_t keylens[CASE_KEYS_MAX];
    int nkeys = 0;
    const char *bytes_v = NULL, *req_v = NULL, *bin_v = NULL;
    size_t bytes_len = 0, req_len = 0, bin_len = 0;
    bool in_block = false, block_seen = false, short_line = false, ended = false;
    p->reqlen = 0;
    size_t lineno = 0;
    const char *line = text;
    while (line < text + len) {
        const char *eol = memchr(line, '\n', (size_t)(text + len - line));
        if (eol == NULL) {
            *why = "the last line has no line end";
            return EINVAL;
        }
        size_t ll = (size_t)(eol - line);
        if (ll > CASE_LINE_MAX) {
            *why = "a line longer than 320 bytes";
            return EINVAL;
        }
        if (ended) {
            *why = "text after the end line";
            return EINVAL;
        }
        if (lineno++ == 0) {
            if (ll != 15 || memcmp(line, "REPRIEVE-CASE 1", 15) != 0) {
                *why = "the first line is not REPRIEVE-CASE 1";
                return EINVAL;
            }
        } else if (line[0] == ' ') {
            /* a hex block line: " xx" repeated 1 to 16 times; only the last
             * line of a block may be short */
            size_t k = ll / 3;
            if (!in_block || short_line || ll % 3 != 0 || k == 0 || k > 16) {
                *why = "a malformed request block";
                return EINVAL;
            }
            if (p->reqlen + k > sizeof(p->request)) {
                *why = "a request longer than 65536 bytes";
                return EINVAL;
            }
            for (size_t j = 0; j < k; j++) {
                int hi = hexval(line[3 * j + 1]), lo = hexval(line[3 * j + 2]);
                if (line[3 * j] != ' ' || hi < 0 || lo < 0) {
                    *why = "a malformed request block";
                    return EINVAL;
                }
                p->request[p->reqlen++] = (unsigned char)(hi << 4 | lo);
            }
            short_line = k < 16;
        } else {
            in_block = false;
            if (ll == 3 && memcmp(line, "end", 3) == 0) {
                ended = true;
            } else if (ll == 8 && memcmp(line, "request:", 8) == 0) {
                if (block_seen) {
                    *why = "two request blocks";
                    return EINVAL;
                }
                in_block = block_seen = true;
            } else {
                size_t kl = 0;
                while (kl < ll && ((line[kl] >= 'a' && line[kl] <= 'z') || (line[kl] >= '0' && line[kl] <= '9') ||
                                   line[kl] == '-')) {
                    kl++;
                }
                if (kl == 0 || ll < kl + 3 || line[kl] != ':' || line[kl + 1] != ' ') {
                    *why = "a line that is not key: value";
                    return EINVAL;
                }
                for (int i = 0; i < nkeys; i++) {
                    if (keylens[i] == kl && memcmp(keys[i], line, kl) == 0) {
                        *why = "a key given twice";
                        return EINVAL;
                    }
                }
                if (nkeys == CASE_KEYS_MAX) {
                    *why = "more than 64 keys";
                    return EINVAL;
                }
                keys[nkeys] = line;
                keylens[nkeys++] = kl;
                const char *v = line + kl + 2;
                size_t vl = ll - kl - 2;
                if (kl == 13 && memcmp(line, "request-bytes", 13) == 0) {
                    bytes_v = v;
                    bytes_len = vl;
                } else if (kl == 14 && memcmp(line, "request-sha256", 14) == 0) {
                    req_v = v;
                    req_len = vl;
                } else if (kl == 13 && memcmp(line, "binary-sha256", 13) == 0) {
                    bin_v = v;
                    bin_len = vl;
                }
            }
        }
        line = eol + 1;
    }
    if (!ended) {
        *why = "no end line";
        return EINVAL;
    }
    if (bytes_v == NULL || req_v == NULL || bin_v == NULL || !block_seen) {
        *why = "a required field is missing (binary-sha256, request-bytes, request-sha256, request)";
        return EINVAL;
    }
    long declared = 0;
    for (size_t i = 0; i < bytes_len; i++) {
        if (bytes_v[i] < '0' || bytes_v[i] > '9' || (i == 0 && bytes_v[i] == '0') || i >= 5) {
            *why = "request-bytes is not a number from 1 to 65536";
            return EINVAL;
        }
        declared = declared * 10 + (bytes_v[i] - '0');
    }
    if (declared < 1 || declared > REPRIEVE_REQUEST_MAX) {
        *why = "request-bytes is not a number from 1 to 65536";
        return EINVAL;
    }
    if ((size_t)declared != p->reqlen) {
        *why = "request-bytes does not match the request block";
        return EINVAL;
    }
    if (digest_value(req_v, req_len, p->request_sha) == -1 || digest_value(bin_v, bin_len, p->binary_sha) == -1) {
        *why = "a digest that is not 64 lowercase hex digits";
        return EINVAL;
    }
    uint8_t got[32];
    sha256(p->request, p->reqlen, got);
    if (memcmp(got, p->request_sha, 32) != 0) {
        *why = "request digest mismatch";
        return EBADMSG;
    }
    return EOK;
}

/* Validate a complete case file and hand it to the supervisor, which re-checks
 * it, decides whether the binary is known here, and stores it unarmed. */
static int import_case_file(const char *text, size_t len) {
    static struct parsed p;
    const char *why = NULL;
    int err = parse_case_file(text, len, &p, &why);
    if (err != EOK) {
        log_line("  import rejected: %s\n", why);
        return err;
    }
    reprieve_import_msg_t im = {.type = REPRIEVE_MSG_IMPORT, .len = (uint32_t)p.reqlen};
    memcpy(im.request_sha256, p.request_sha, 32);
    memcpy(im.binary_sha256, p.binary_sha, 32);
    iov_t siov[2], riov;
    int32_t num;
    SETIOV(&siov[0], &im, sizeof(im));
    SETIOV(&siov[1], p.request, p.reqlen);
    SETIOV(&riov, &num, sizeof(num));
    if (MsgSendv(sup_coid, siov, 2, &riov, 1) == -1) {
        return errno;
    }
    return EOK;
}

static bool ends_with_end_line(const char *b, size_t len) {
    return len >= 4 && memcmp(b + len - 4, "end\n", 4) == 0 && (len == 4 || b[len - 5] == '\n');
}

static void free_ocb(struct ocb *o) {
    free(o->buf);
    free(o->cases);
    free(o);
}

static int cases_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra) {
    if (msg->connect.ioflag & _IO_FLAG_WR) {
        return EROFS;
    }
    struct ocb *o = calloc(1, sizeof(*o));
    if (o == NULL) {
        return ENOMEM;
    }
    int err;
    if (msg->connect.path[0] == '\0') {
        iofunc_attr_init(&o->attr, S_IFDIR | 0555, NULL, NULL);
        o->attr.inode = 1;
        err = list_cases(&o->cases, &o->ncases);
    } else {
        int c = parse_case_name(msg->connect.path);
        iofunc_attr_init(&o->attr, S_IFREG | 0444, NULL, NULL);
        err = c < 0 ? ENOENT : build_case_file(c, &o->buf, &o->len);
        o->attr.inode = (ino_t)c + 2;
        o->attr.nbytes = (off_t)o->len;
    }
    /* a fresh attr has no links, and iofunc_open treats that as removed */
    o->attr.nlink = 1;
    if (err == EOK) {
        err = iofunc_open(ctp, msg, &o->attr, NULL, NULL);
    }
    if (err == EOK) {
        err = iofunc_ocb_attach(ctp, msg, &o->hdr, &o->attr, NULL);
    }
    if (err != EOK) {
        free_ocb(o);
    }
    return err;
}

static int import_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra) {
    if (msg->connect.ioflag & _IO_FLAG_RD) {
        return EACCES;
    }
    struct ocb *o = calloc(1, sizeof(*o));
    if (o == NULL) {
        return ENOMEM;
    }
    int err = iofunc_open(ctp, msg, &import_attr, NULL, NULL);
    if (err == EOK) {
        err = iofunc_ocb_attach(ctp, msg, &o->hdr, &import_attr, NULL);
    }
    if (err != EOK) {
        free_ocb(o);
    }
    return err;
}

static int io_close(resmgr_context_t *ctp, void *reserved, RESMGR_OCB_T *ocb) {
    struct ocb *o = ocb;
    if (o->hdr.attr == &import_attr && o->len > 0) {
        log_line("  import rejected: the case file ended without its end line\n");
    }
    iofunc_ocb_detach(ctp, &o->hdr);
    free_ocb(o);
    return EOK;
}

/* A directory read returns whole dirents, resuming at the entry index kept in
 * the OCB offset; a case file read returns its bytes from the offset. */
static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    struct ocb *o = ocb;
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    /* readdir() sends _IO_XTYPE_READDIR; a plain read of the directory is no type */
    unsigned xtype = msg->i.xtype & _IO_XTYPE_MASK;
    if (xtype != _IO_XTYPE_NONE && !(S_ISDIR(o->attr.mode) && xtype == _IO_XTYPE_READDIR)) {
        return ENOSYS;
    }
    size_t want = _IO_READ_GET_NBYTES(msg);
    if (S_ISDIR(o->attr.mode)) {
        char out[1024];
        size_t used = 0, max = want < sizeof(out) ? want : sizeof(out);
        while ((size_t)o->hdr.offset < o->ncases) {
            char name[16];
            int namelen = snprintf(name, sizeof(name), "%d", o->cases[o->hdr.offset]);
            size_t rec = (offsetof(struct dirent, d_name) + (size_t)namelen + 1 + 7) & ~(size_t)7;
            if (used + rec > max) {
                break;
            }
            struct dirent *d = (struct dirent *)(out + used);
            memset(d, 0, rec);
            d->d_ino = (ino_t)o->cases[o->hdr.offset] + 2;
            d->d_offset = o->hdr.offset;
            d->d_reclen = (int16_t)rec;
            d->d_namelen = (int16_t)namelen;
            memcpy(d->d_name, name, (size_t)namelen + 1);
            used += rec;
            o->hdr.offset++;
        }
        _IO_SET_READ_NBYTES(ctp, used);
        return _RESMGR_PTR(ctp, out, used);
    }
    size_t off = (size_t)o->hdr.offset < o->len ? (size_t)o->hdr.offset : o->len;
    size_t n = o->len - off < want ? o->len - off : want;
    o->hdr.offset += (off_t)n;
    _IO_SET_READ_NBYTES(ctp, n);
    return _RESMGR_PTR(ctp, o->buf + off, n);
}

/* Import: collect the written bytes; when they end with the end line, the
 * file is complete and this write returns the import's result. */
static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    struct ocb *o = ocb;
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if (o->hdr.attr != &import_attr) {
        return EROFS;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (o->len + nbytes > REPRIEVE_CASE_FILE_MAX) {
        o->len = 0;
        log_line("  import rejected: a case file over %d bytes\n", REPRIEVE_CASE_FILE_MAX);
        return EFBIG;
    }
    if (o->buf == NULL && (o->buf = malloc(REPRIEVE_CASE_FILE_MAX)) == NULL) {
        return ENOMEM;
    }
    ssize_t got = resmgr_msgget(ctp, o->buf + o->len, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    o->len += (size_t)got;
    _IO_SET_WRITE_NBYTES(ctp, got);
    if (!ends_with_end_line(o->buf, o->len)) {
        return EOK;
    }
    int err = import_case_file(o->buf, o->len);
    o->len = 0;
    return err;
}

/* The supervisor is gone: stop serving so the next one can start a fresh copy. */
static int sup_gone(message_context_t *ctp, int code, unsigned flags, void *handle) {
    if (ctp->msg->pulse.value.sival_int == sup_coid) {
        exit(0);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: reprieve-cases <spool_dir>\n");
        return 2;
    }
    snprintf(spool_dir, sizeof(spool_dir), "%s", argv[1]);
    char logpath[320];
    snprintf(logpath, sizeof(logpath), "%s/reprieved.log", spool_dir);
    log_fd = open(logpath, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (log_fd == -1) {
        perror(logpath);
        return 1;
    }
    sup_coid = name_open(REPRIEVE_SUP_NAME, 0);
    if (sup_coid == -1) {
        perror("name_open " REPRIEVE_SUP_NAME);
        return 1;
    }
    /* _NTO_CHF_COID_DISCONNECT: a pulse when the supervisor dies */
    int chid = ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK | _NTO_CHF_COID_DISCONNECT);
    if (chid == -1) {
        perror("ChannelCreate");
        return 1;
    }
    dispatch_t *dpp = dispatch_create_channel(chid, 0);
    if (dpp == NULL) {
        perror("dispatch_create_channel");
        return 1;
    }
    if (pulse_attach(dpp, 0, _PULSE_CODE_COIDDEATH, sup_gone, NULL) == -1) {
        perror("pulse_attach");
        return 1;
    }
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &import_connect, _RESMGR_IO_NFUNCS, &io_funcs);
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cases_connect, _RESMGR_IO_NFUNCS, &io_funcs);
    cases_connect.open = cases_open;
    import_connect.open = import_open;
    io_funcs.read = io_read;
    io_funcs.write = io_write;
    io_funcs.close_ocb = io_close;
    iofunc_attr_init(&cases_attr, S_IFDIR | 0555, NULL, NULL);
    /* The Herd runs as its own uid, in the importer's group. It needs this
     * endpoint, never the supervisor's spool filesystem channel. */
    iofunc_attr_init(&import_attr, S_IFREG | 0220, NULL, NULL);
    import_attr.nlink = 1;
    if (resmgr_attach(dpp, NULL, "/dev/reprieve/cases", _FTYPE_ANY, _RESMGR_FLAG_DIR, &cases_connect, &io_funcs,
                      &cases_attr) == -1 ||
        resmgr_attach(dpp, NULL, "/dev/reprieve/import", _FTYPE_ANY, 0, &import_connect, &io_funcs,
                      &import_attr) == -1) {
        perror("resmgr_attach /dev/reprieve");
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
