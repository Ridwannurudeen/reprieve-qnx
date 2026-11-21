/*
 * The antidote: one case file that travels one way, from the operator to every
 * unit, as a single signed datagram on the operator's own multicast group, or
 * as the same bytes in a file. No handshake, no return path. Shared by
 * reprieve-antidote and its trial tool.
 *
 * Version 1, every byte signed except the signature itself:
 *   REPRIEVE-ANTIDOTE 1\n
 *   operator: <name>\n           1 to 32 of [a-z0-9-]
 *   sequence: <n>\n              decimal, 1 to 18 digits, no leading zero
 *   target-sha256: <64 hex>\n    the executable the case is for
 *   case-bytes: <n>\n            the length of the case file that follows
 *   <n bytes: one case file, REPRIEVE-CASE 1 .. end\n>
 *   <64 bytes: the operator's Ed25519 signature over every byte above>
 * The first line is signed too, so no Herd transcript (REPRIEVE-HERD 2) can
 * ever verify as an antidote. Operator keys are pinned in their own file,
 * "<name> <public key hex> [active|revoked]" per line, never in the vehicles'
 * roster: a vehicle key cannot sign an antidote.
 */
#ifndef ANTIDOTE_H
#define ANTIDOTE_H

#include "reprieve.h"

#define ANTIDOTE_GROUP "239.255.20.1" /* the operator's group, not any station's */
#define ANTIDOTE_PORT 5020
#define ANTIDOTE_SIG_BYTES 64
#define ANTIDOTE_HEAD_MAX 256   /* the five header lines, at their longest */
#define ANTIDOTE_DGRAM_MAX 8192 /* one datagram: under every UDP send and receive limit on the unit */
#define ANTIDOTE_FILE_MAX (ANTIDOTE_HEAD_MAX + REPRIEVE_CASE_FILE_MAX + ANTIDOTE_SIG_BYTES)
#define ANTIDOTE_SEQ_DIGITS 18

#endif
