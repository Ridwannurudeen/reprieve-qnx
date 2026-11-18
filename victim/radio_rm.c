/*
 * Demonstration victim for the resource-manager case: /dev/radio, a standard QNX resource
 * manager (dispatch + iofunc). Each write() is an ID3v2 tag; the io_write handler
 * fetches the payload and parses it with libid3tag 0.15.1b; RADIO_DCMD_PARSE_TAG
 * does the same through devctl().
 * With "ledger" as argv[1], the payload is fetched straight into a
 * Reprieve ledger slot registered with the supervisor by message (libreprieve).
 * RADIO_DCMD_STATUS reports the pid, open connections, tags parsed, door refusals
 * and the last title/artist, for the head unit.
 * Single-threaded dispatch loop.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <unistd.h>
#include <id3tag.h>
#include "radio.h"
#include "reprieve.h"

static reprieve_slot_t ledger;

static unsigned char plain[8192];
static int use_ledger;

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
    if (nbytes > sizeof(plain)) {
        nbytes = sizeof(plain);
    }
    ssize_t got = resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    if (use_ledger) {
        ledger.len = (uint32_t)got;
    }
    long refusing = reprieve_door_check(buf, (size_t)got);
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
    if (nbytes > sizeof(plain)) {
        nbytes = sizeof(plain);
    }
    ssize_t got = resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    if (use_ledger) {
        ledger.len = (uint32_t)got;
    }
    long refusing = reprieve_door_check(buf, (size_t)got);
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
    use_ledger = argc > 1 && strcmp(argv[1], "ledger") == 0;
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
    rattr.msg_max_size = 2048;
    if (resmgr_attach(dpp, &rattr, "/dev/radio", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach");
        return 1;
    }
    if (use_ledger) {
        if (reprieve_register(&ledger, 1) == -1) {
            perror("reprieve_register");
            return 1;
        }
        reprieve_claim(&ledger, 0);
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
