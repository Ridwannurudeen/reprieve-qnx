/*
 * Demonstration victim for the resource-manager case: /dev/radio, a standard QNX resource
 * manager (dispatch + iofunc). Each write() is an ID3v2 tag; the io_write handler
 * fetches the payload and parses it with libid3tag 0.15.1b; RADIO_DCMD_PARSE_TAG
 * does the same through devctl().
 * With "ledger" as argv[1], the payload is fetched straight into a
 * Reprieve ledger slot registered with the supervisor by message (libreprieve).
 * RADIO_DCMD_STATUS reports the pid, open connections, tags parsed, door refusals,
 * rewinds and the last title/artist, for the head unit.
 * Single-threaded dispatch loop.
 *
 * Usage: radio_rm [ledger] [rewind[=budget]] [ucontext] [ackfirst] [nodoor] [dev=<path>] [store=<path>] [coincide]
 *   rewind    survive a fatal request in the same process (libreprieve rewind,
 *             needs ledger): the sender gets EBADMSG, clients stay connected, and
 *             the service exits cleanly for its launcher to restart once no
 *             client holds a connection. budget (default 3) bounds the rewinds.
 *   ucontext  leave the fault handler by rewriting its saved context instead of
 *             siglongjmp.
 *   ackfirst  answer each write() before parsing it, as a service that
 *             acknowledges early does; the reply closes the rewind window, so a
 *             fault in the parse crashes as without rewind.
 *   nodoor    do not consult the Reprieve door. Only the re-proof copy
 *             (reprieve-repro) passes this, so it reaches the bare parse path
 *             and never subscribes a second entry for the binary.
 *   store=    persist each admitted tag to <path> before the parse, and re-read
 *             it at start-up (the stored-poison boot-loop demo).
 *   coincide  fault on each admitted request regardless of its bytes, so a
 *             clean re-proof copy of the same bytes does not reproduce.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/stat.h>
#include <unistd.h>
#include <id3tag.h>
#include "radio.h"
#include "reprieve.h"

static reprieve_slot_t ledger;

#define REWIND_BUDGET 3
#define STORE_TMP_LEN 320 /* room for store= path + ".tmp" + NUL */

static unsigned char plain[REPRIEVE_REQUEST_MAX];
static int use_ledger;
static int no_door; /* the re-proof copy opts out of the door explicitly */
static int ack_first;
static const char *mnt_path = "/dev/radio";
static const char *store_path; /* store=<path>: persist each parsed tag before the parse */
static int coincide; /* a planted coincidence: fault on a request regardless of bytes */

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t io_funcs;
static iofunc_attr_t attr;
static radio_status_t report;

/* Copy the first string of a text frame (TIT2, TPE1) as Latin-1; out stays as
 * it is when the tag has no such frame. */
static void copy_text_frame(struct id3_tag const *tag, char const *id, char *out, size_t outsz) {
    struct id3_frame const *frame = id3_tag_findframe(tag, id, 0);
    if (frame == NULL) {
        return;
    }
    id3_ucs4_t const *text = id3_field_getstrings(id3_frame_field(frame, 1), 0);
    if (text == NULL) {
        return;
    }
    id3_latin1_t *latin1 = id3_ucs4_latin1duplicate(text);
    if (latin1 == NULL) {
        return;
    }
    snprintf(out, outsz, "%s", (char *)latin1);
    free(latin1);
}

/* Runs only after a tag parsed: a request that kills the parser never gets here.
 * Title and artist are cleared first so both always describe the same tag. */
static void note_tag(struct id3_tag const *tag) {
    report.parsed++;
    report.title[0] = '\0';
    report.artist[0] = '\0';
    copy_text_frame(tag, ID3_FRAME_TITLE, report.title, sizeof(report.title));
    copy_text_frame(tag, ID3_FRAME_ARTIST, report.artist, sizeof(report.artist));
}

/* Persist a tag to store_path, atomically (write a dot-name, fsync, rename),
 * so a poison that kills the parse is on disk for a restarted service to
 * re-read. Nothing is written when store= was not given. */
static void store_tag(const void *buf, size_t len) {
    if (store_path == NULL) {
        return;
    }
    char tmp[STORE_TMP_LEN];
    snprintf(tmp, sizeof(tmp), "%s.tmp", store_path);
    int f = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (f == -1) {
        return;
    }
    size_t done = 0;
    int ok = 1;
    while (done < len) {
        ssize_t w = write(f, (const char *)buf + done, len - done);
        if (w <= 0) {
            ok = 0;
            break;
        }
        done += (size_t)w;
    }
    if (ok && fsync(f) == -1) {
        ok = 0;
    }
    if (close(f) == -1 && ok) {
        ok = 0;
    }
    if (!ok) {
        unlink(tmp);
        return;
    }
    rename(tmp, store_path);
}

static int radio_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    unsigned char *buf = use_ledger ? ledger.data : plain;
    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    /* The resmgr's receive buffer is sized to REPRIEVE_REQUEST_MAX, and so is
     * the ledger: a longer request is refused whole rather than parsed cut short. */
    if (nbytes > REPRIEVE_REQUEST_MAX || nbytes > ctp->msg_max_size) {
        return EMSGSIZE;
    }
    ssize_t got = resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    if (use_ledger) {
        ledger.len = (uint32_t)got;
    }
    /* The door is checked by default; only the re-proof copy, which must reach
     * the real parse path and leak no service entry, opts out with "nodoor". */
    long refusing = no_door ? -1 : reprieve_door_check(buf, (size_t)got);
    if (refusing != -1) {
        report.refused++;
        report.refused_case = (int32_t)refusing;
        return EBADMSG;
    }
    /* store=: persist the tag before it is parsed, so a request that kills the
     * parse is the one a restarted service reads back. This runs only after the
     * door has admitted the request (a refused write returns above), so the
     * stored bytes are always ones the door let through. */
    store_tag(buf, (size_t)got);
    if (coincide) {
        /* A planted coincidence: fault on this request regardless of its bytes,
         * as a state-dependent crash would. A clean re-proof copy (no coincide)
         * parses the same bytes and survives, so reprieved -P disarms it. */
        volatile int *nullp = NULL;
        *nullp = 0;
    }
    if (ack_first) {
        /* A failed reply means the writer has gone; the tag is parsed either way. */
        MsgReply(ctp->rcvid, got, NULL, 0);
    }
    struct id3_tag *tag = id3_tag_parse(buf, (id3_length_t)got);
    if (tag != NULL) {
        note_tag(tag);
        id3_tag_delete(tag);
    }
    if (ack_first) {
        return _RESMGR_NOREPLY;
    }
    _IO_SET_WRITE_NBYTES(ctp, got);
    return EOK;
}

/* devctl(fd, RADIO_DCMD_PARSE_TAG, tag, len, NULL): the same parse, via devctl.
 * devctl(fd, RADIO_DCMD_STATUS, &st, sizeof(st), NULL): the service status. */
static int radio_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    if (msg->i.dcmd == RADIO_DCMD_STATUS) {
        /* attr.count is the OCB count iofunc keeps on open and close: one per
         * open connection to /dev/radio */
        report.clients = attr.count;
        reprieve_rewind_stats_t rs;
        reprieve_rewind_stats(&rs);
        report.rewound = rs.rewound;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = sizeof(report);
        memcpy(_DEVCTL_DATA(msg->o), &report, sizeof(report));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(report));
    }
    if (msg->i.dcmd != RADIO_DCMD_PARSE_TAG) {
        return iofunc_devctl_default(ctp, msg, ocb);
    }
    unsigned char *buf = use_ledger ? ledger.data : plain;
    size_t nbytes = msg->i.nbytes;
    if (nbytes > REPRIEVE_REQUEST_MAX || nbytes > ctp->msg_max_size) {
        return EMSGSIZE;
    }
    ssize_t got = resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    if (use_ledger) {
        ledger.len = (uint32_t)got;
    }
    /* The door is checked by default; only the re-proof copy opts out ("nodoor"). */
    long refusing = no_door ? -1 : reprieve_door_check(buf, (size_t)got);
    if (refusing != -1) {
        report.refused++;
        report.refused_case = (int32_t)refusing;
        return EBADMSG;
    }
    struct id3_tag *tag = id3_tag_parse(buf, (id3_length_t)got);
    if (tag != NULL) {
        note_tag(tag);
        id3_tag_delete(tag);
    }
    memset(&msg->o, 0, sizeof(msg->o));
    return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
}

int main(int argc, char **argv) {
    unsigned rewind_budget = 0, rewind_flags = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "ledger") == 0) {
            use_ledger = 1;
        } else if (strcmp(argv[i], "rewind") == 0) {
            rewind_budget = REWIND_BUDGET;
        } else if (strncmp(argv[i], "rewind=", 7) == 0) {
            rewind_budget = (unsigned)atoi(argv[i] + 7);
        } else if (strcmp(argv[i], "ucontext") == 0) {
            rewind_flags |= REPRIEVE_REWIND_UCONTEXT;
        } else if (strcmp(argv[i], "ackfirst") == 0) {
            ack_first = 1;
        } else if (strcmp(argv[i], "nodoor") == 0) {
            no_door = 1;
        } else if (strncmp(argv[i], "dev=", 4) == 0) {
            mnt_path = argv[i] + 4;
        } else if (strncmp(argv[i], "store=", 6) == 0) {
            store_path = argv[i] + 6;
            /* The dot-name used for the atomic write appends ".tmp": a path
             * that would overflow that buffer is refused rather than truncated,
             * so the temp file always lands next to the real store path. */
            if (strlen(store_path) + sizeof(".tmp") > STORE_TMP_LEN) {
                fprintf(stderr, "radio_rm: store= path is too long (max %u characters)\n",
                        (unsigned)(STORE_TMP_LEN - sizeof(".tmp")));
                return 2;
            }
        } else if (strcmp(argv[i], "coincide") == 0) {
            coincide = 1;
        } else {
            fprintf(stderr, "usage: radio_rm [ledger] [rewind[=budget]] [ucontext] [ackfirst] [nodoor] [dev=<path>] [store=<path>] [coincide]\n");
            return 2;
        }
    }
    if (rewind_budget > 0 && !use_ledger) {
        fprintf(stderr, "radio_rm: rewind needs ledger\n");
        return 2;
    }
    report.pid = getpid();
    report.refused_case = -1;
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("dispatch_create");
        return 1;
    }
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.write = radio_write;
    io_funcs.devctl = radio_devctl;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    /* the resource manager's receive buffer, and so the largest request it
     * accepts whole; the handlers enforce the same bound */
    rattr.msg_max_size = REPRIEVE_REQUEST_MAX;
    if (resmgr_attach(dpp, &rattr, mnt_path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach");
        return 1;
    }
    /* the dispatch context is the service's largest long-lived allocation, and
     * it is made before rewind sizes its snapshot, so the store covers it */
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (use_ledger) {
        if (reprieve_register(&ledger, 1) == -1) {
            perror("reprieve_register");
            return 1;
        }
        reprieve_claim(&ledger, 0);
        if (rewind_budget > 0 && reprieve_rewind_enable(&ledger, rewind_budget, rewind_flags) == -1) {
            perror("reprieve_rewind_enable");
            return 1;
        }
    }
    /* store=<path>: a request persisted by an earlier crash is re-read into the
     * slot and parsed again, so a stored poison either loops (no Reprieve, or
     * the door admits it) or is refused at the door (the case is armed) and the
     * service stays up. */
    if (store_path != NULL) {
        int sf = open(store_path, O_RDONLY);
        if (sf != -1) {
            struct stat st;
            if (fstat(sf, &st) == 0 && st.st_size > REPRIEVE_REQUEST_MAX) {
                /* A store file larger than one ledger slot would be read cut
                 * short, so it is refused and left on disk rather than half a
                 * request being offered to the door or parsed. */
                fprintf(stderr, "radio_rm: store= file is %lld bytes, over the %d-byte request limit; not re-read\n",
                        (long long)st.st_size, REPRIEVE_REQUEST_MAX);
            } else {
                ssize_t sg = read(sf, ledger.data, REPRIEVE_REQUEST_MAX);
                if (sg > 0 && (size_t)sg <= REPRIEVE_REQUEST_MAX) {
                    ledger.len = (uint32_t)sg;
                    long refusing = no_door ? -1 : reprieve_door_check(ledger.data, (size_t)sg);
                    if (refusing == -1) {
                        /* Only a request the door admits is parsed here: the same
                         * boot loop as without Reprieve when nothing is armed. */
                        struct id3_tag *tag = id3_tag_parse(ledger.data, (id3_length_t)sg);
                        if (tag != NULL) {
                            id3_tag_delete(tag);
                        }
                    }
                }
            }
            close(sf);
        }
        /* The stored request is no longer in flight: do not offer it to a later
         * fault on this thread. */
        ledger.len = 0;
    }
    for (;;) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("dispatch_block");
            return 1;
        }
        reprieve_rewind_dispatch(ctp);
        /* After a rewind, restart cleanly once no client holds a connection
         * (attr.count counts open OCBs), or at once when the case could not be
         * recorded. The launcher starts a new process, with a fresh layout. */
        int due = reprieve_rewind_restart_due();
        if (due == REPRIEVE_RESTART_NOW || (due == REPRIEVE_RESTART_IDLE && attr.count == 0)) {
            reprieve_rewind_stats_t rs;
            reprieve_rewind_stats(&rs);
            printf("radio_rm: clean restart (%s) after %u rewind(s); windows armed %u, closed by output %u "
                   "(by a mapping change %u), unarmed %u, budget left %u, unrecorded %u, snapshot %u bytes\n",
                   due == REPRIEVE_RESTART_NOW ? "now" : "idle", rs.rewound, rs.armed, rs.closed,
                   rs.closed_mapping, rs.unarmed, rs.budget_left, rs.report_failed, rs.snapshot_bytes);
            if (reprieve_unregister() == -1) {
                perror("reprieve_unregister");
            }
            return 0;
        }
    }
}
