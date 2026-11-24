#include "frame.h"

#include <stdio.h>
#include <string.h>

/*
 * 802.11 management frame layout (no HT control):
 *   0  frame control (2)   byte0: subtype<<4 | type<<2 | version
 *                          byte1: flags, 0x40 = Protected Frame
 *   2  duration (2)
 *   4  addr1 / destination (6)
 *  10  addr2 / source (6)
 *  16  addr3 / BSSID (6)
 *  22  sequence control (2)  sequence number = value >> 4
 *  24  body: reason code (2) for deauth/disassoc, unless protected
 */
#define HDR_LEN 24

/*
 * Longest plausible deauth/disassoc, including FCS. Unprotected is about 30 bytes;
 * CCMP-protected unicast about 46; BIP-protected broadcast up to about 56. The
 * margin allows for vendor elements. Anything longer is a misread data frame.
 */
#define MAX_DEAUTH_LEN 128

bool hd_parse_deauth(const uint8_t *p, uint32_t len, hd_frame_t *out)
{
    if (p == NULL || out == NULL || len < HDR_LEN || len > MAX_DEAUTH_LEN) {
        return false;
    }
    uint8_t version = p[0] & 0x3;
    uint8_t type = (p[0] >> 2) & 0x3;
    uint8_t sub  = (p[0] >> 4) & 0xF;
    if (version != 0 || type != 0 || (sub != HD_SUB_DEAUTH && sub != HD_SUB_DISASSOC)) {
        return false;
    }
    /* Management frames never set To DS / From DS (0x03) or More Fragments (0x04). */
    if ((p[1] & 0x07) != 0) {
        return false;
    }
    /* A sender address is never a group (multicast/broadcast) address. */
    if (p[10] & 0x01) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->sub  = sub;
    out->prot = (p[1] & 0x40) != 0;
    memcpy(out->dst,   p + 4,  6);
    memcpy(out->src,   p + 10, 6);
    memcpy(out->bssid, p + 16, 6);
    out->seq = (uint16_t)((p[22] | (p[23] << 8)) >> 4);

    if (out->prot) {
        /*
         * A protected (PMF) deauth/disassoc is encrypted with CCMP or GCMP, so the
         * body must start with an 8-byte CCMP/GCMP header: PN0 PN1 reserved(0)
         * keyid-octet(Ext IV bit 0x20 set, low 5 bits 0) PN2..PN5. Frames that set
         * the Protected bit without a valid header are misread traffic.
         */
        if (len < HDR_LEN + 8 + 2) {
            return false;
        }
        const uint8_t *body = p + HDR_LEN;
        if (body[2] != 0 || (body[3] & 0x20) == 0 || (body[3] & 0x1F) != 0) {
            return false;
        }
        out->reason = -1; /* encrypted, so unreadable */
    } else {
        if (len < HDR_LEN + 2) {
            return false;
        }
        out->reason = p[24] | (p[25] << 8);
        if (out->reason == 0) {
            return false; /* reason 0 is reserved; never sent by real devices */
        }
    }
    return true;
}

const char *hd_sub_name(uint8_t sub)
{
    return sub == HD_SUB_DEAUTH ? "deauth" : "disassoc";
}

void hd_mac_str(const uint8_t m[6], char *buf)
{
    snprintf(buf, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}
