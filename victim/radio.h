/* The /dev/radio devctl command. The data is a raw ID3v2 tag, sent to the device. */
#ifndef RADIO_H
#define RADIO_H

#include <devctl.h>

#define RADIO_DCMD_PARSE_TAG __DIOT(_DCMD_MISC, 0x52, char)

#endif
