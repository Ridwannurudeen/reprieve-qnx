/* The /dev/radio devctl commands. PARSE_TAG sends a raw ID3v2 tag to the device;
 * STATUS reads the service's status back for the head unit. */
#ifndef RADIO_H
#define RADIO_H

#include <devctl.h>
#include <stdint.h>

typedef struct {
    int32_t pid;          /* the service process */
    uint32_t clients;     /* open connections to /dev/radio, the caller's included */
    uint32_t parsed;      /* tags parsed by this process */
    uint32_t refused;     /* requests refused at the door by this process */
    int32_t refused_case; /* case that refused the last one, -1 if none yet */
    uint32_t rewound;     /* fatal requests this process survived by rewinding */
    char title[64];       /* TIT2 of the last parsed tag, empty if it had none */
    char artist[64];      /* TPE1 of the last parsed tag, empty if it had none */
} radio_status_t;

#define RADIO_DCMD_PARSE_TAG __DIOT(_DCMD_MISC, 0x52, char)
#define RADIO_DCMD_STATUS    __DIOF(_DCMD_MISC, 0x53, radio_status_t)

#endif
