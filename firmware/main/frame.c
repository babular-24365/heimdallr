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

/*
 * Beacon / probe response body: timestamp (8), interval (2), capability (2),
 * then information elements (id, len, data). The radio's length includes the
 * 4-byte FCS, which is not an element.
 */
#define SUB_BEACON      0x08
#define SUB_PROBE_RESP  0x05
#define IE_START        (HDR_LEN + 12)
#define CAP_PRIVACY     0x0010

/* RSN AKM suite types (00-0F-AC:n). */
#define AKM_ENT  ((1u << 1) | (1u << 3) | (1u << 5) | (1u << 11) | (1u << 12) | (1u << 13))
#define AKM_PSK  ((1u << 2) | (1u << 4) | (1u << 6))
#define AKM_SAE  ((1u << 8) | (1u << 9) | (1u << 24) | (1u << 25))
#define AKM_OWE  (1u << 18)

#define AKM_FT   ((1u << 3) | (1u << 4) | (1u << 9))   /* 802.11r: FT-802.1X, FT-PSK, FT-SAE */
#define CIPHER_TKIP 2

static const uint8_t RSN_OUI[3] = {0x00, 0x0F, 0xAC};
static const uint8_t WPA_OUI[4] = {0x00, 0x50, 0xF2, 0x01};
static const uint8_t WPS_OUI[4] = {0x00, 0x50, 0xF2, 0x04};
static const uint8_t MS_OUI[3]  = {0x00, 0x50, 0xF2};

/* Cipher suites from the start of an RSN element body or a WPA1 element body
 * (after its 4-byte OUI+type): version (2), group cipher (4), pairwise count +
 * list. TKIP anywhere means it's still allowed. */
static bool has_tkip(const uint8_t *d, uint8_t n, const uint8_t oui[3])
{
    uint32_t i = 2;
    if (n < i + 4) return false;
    if (memcmp(d + i, oui, 3) == 0 && d[i + 3] == CIPHER_TKIP) return true;
    i += 4;
    if (n < i + 2) return false;
    uint32_t pc = d[i] | (d[i + 1] << 8);
    i += 2;
    for (uint32_t k = 0; k < pc && i + 4 <= n; k++, i += 4) {
        if (memcmp(d + i, oui, 3) == 0 && d[i + 3] == CIPHER_TKIP) return true;
    }
    return false;
}

/* WPS element attributes (type 2, length 2, big-endian). */
static void parse_wps(const uint8_t *d, uint8_t n, hd_beacon_t *out)
{
    if (out->wps == 0) out->wps = 1;
    for (uint32_t i = 4; i + 4 <= n;) {
        uint16_t type = (uint16_t)((d[i] << 8) | d[i + 1]);
        uint16_t alen = (uint16_t)((d[i + 2] << 8) | d[i + 3]);
        if (i + 4 + alen > n) break;
        if (type == 0x1041 && alen >= 1 && d[i + 4]) out->wps = 2;          /* Selected Registrar */
        if (type == 0x1057 && alen >= 1 && d[i + 4]) out->wps_locked = true; /* AP Setup Locked */
        i += 4 + alen;
    }
}

static void parse_rsn(const uint8_t *d, uint8_t n, uint32_t *akm, uint8_t *pmf)
{
    /* version (2), group cipher (4), pairwise count + list, AKM count + list, capabilities (2) */
    uint32_t i = 2 + 4;
    if (n < i + 2) return;
    uint32_t pc = d[i] | (d[i + 1] << 8);
    i += 2 + 4 * pc;
    if (n < i + 2) return;
    uint32_t ac = d[i] | (d[i + 1] << 8);
    i += 2;
    for (uint32_t k = 0; k < ac && i + 4 <= n; k++, i += 4) {
        if (memcmp(d + i, RSN_OUI, 3) == 0 && d[i + 3] < 32) {
            *akm |= 1u << d[i + 3];
        }
    }
    if (n >= i + 2) {
        uint8_t caps = d[i];
        *pmf = (caps & 0x40) ? 2 : (caps & 0x80) ? 1 : 0;   /* MFPR bit 6, MFPC bit 7 */
    }
}

bool hd_parse_beacon(const uint8_t *p, uint32_t len, hd_beacon_t *out)
{
    if (p == NULL || out == NULL || len < IE_START + 4) {
        return false;
    }
    uint8_t sub = (p[0] >> 4) & 0xF;
    if ((p[0] & 0x0F) != 0 || (sub != SUB_BEACON && sub != SUB_PROBE_RESP)) {
        return false; /* version 0, type 0 (management) only */
    }
    if ((p[1] & 0x47) != 0 || (p[16] & 0x01)) {
        return false; /* no DS/fragment/protected bits; BSSID is never a group address */
    }

    memset(out, 0, sizeof(*out));
    memcpy(out->bssid, p + 16, 6);
    out->probe = sub == SUB_PROBE_RESP;
    uint16_t cap = p[HDR_LEN + 10] | (p[HDR_LEN + 11] << 8);
    bool privacy = (cap & CAP_PRIVACY) != 0;
    bool rsn = false, wpa1 = false, have_ssid = false;
    uint32_t akm = 0;
    uint8_t ds_ch = 0, ht_ch = 0;

    uint32_t end = len - 4; /* drop the FCS */
    for (uint32_t i = IE_START; i + 2 <= end;) {
        uint8_t id = p[i], n = p[i + 1];
        const uint8_t *d = p + i + 2;
        if (i + 2 + n > end) {
            break; /* truncated element: stop, keep what we have */
        }
        switch (id) {
        case 0: /* SSID */
            if (!have_ssid && n <= 32) {
                have_ssid = true;
                memcpy(out->ssid, d, n);
                out->ssid[n] = '\0';
                out->ssid_len = n;
                bool all_zero = true;
                for (uint8_t k = 0; k < n; k++) {
                    if (d[k] != 0) all_zero = false;
                }
                out->hidden = n == 0 || all_zero;
                if (out->hidden) out->ssid_len = 0;
            }
            break;
        case 3: /* DS Parameter Set: current channel (2.4 GHz) */
            if (n >= 1) ds_ch = d[0];
            break;
        case 61: /* HT Operation: primary channel */
            if (n >= 1) ht_ch = d[0];
            break;
        case 48: /* RSN */
            rsn = true;
            parse_rsn(d, n, &akm, &out->pmf);
            if (has_tkip(d, n, RSN_OUI)) out->tkip = true;
            break;
        case 37: /* Channel Switch Announcement: mode, new channel, count */
            if (n >= 3 && d[1]) { out->csa_to = d[1]; out->csa_count = d[2]; }
            break;
        case 60: /* Extended Channel Switch Announcement: mode, class, new channel, count */
            if (n >= 4 && d[2]) { out->csa_to = d[2]; out->csa_count = d[3]; }
            break;
        case 221: /* vendor: Microsoft WPA1, WPS */
            if (n >= 4 && memcmp(d, WPA_OUI, 4) == 0) {
                wpa1 = true;
                if (has_tkip(d + 4, n - 4, MS_OUI)) out->tkip = true;
            } else if (n >= 4 && memcmp(d, WPS_OUI, 4) == 0) {
                parse_wps(d, n, out);
            }
            break;
        default:
            break;
        }
        i += 2 + n;
    }
    if (!have_ssid) {
        return false; /* every beacon carries an SSID element */
    }
    out->ch = ds_ch ? ds_ch : ht_ch;
    out->ft = (akm & AKM_FT) != 0;

    if (rsn) {
        if (akm & AKM_ENT)                         out->sec = HD_SEC_ENTERPRISE;
        else if ((akm & AKM_SAE) && (akm & AKM_PSK)) out->sec = HD_SEC_WPA2_WPA3;
        else if (akm & AKM_SAE)                    out->sec = HD_SEC_WPA3;
        else if (akm & AKM_PSK)                    out->sec = HD_SEC_WPA2;
        else if (akm & AKM_OWE)                    out->sec = HD_SEC_OWE;
        else                                       out->sec = HD_SEC_OTHER;
    } else if (privacy) {
        out->sec = wpa1 ? HD_SEC_WPA : HD_SEC_WEP;
    } else {
        out->sec = HD_SEC_OPEN;
    }
    return true;
}

bool hd_beacon_csa(const uint8_t *p, uint32_t len, uint8_t *to, uint8_t *count)
{
    if (p == NULL || len < IE_START + 4 || (p[0] != 0x80 && p[0] != 0x50)) {
        return false;
    }
    uint32_t end = len - 4;
    for (uint32_t i = IE_START; i + 2 <= end;) {
        uint8_t id = p[i], n = p[i + 1];
        const uint8_t *d = p + i + 2;
        if (i + 2 + n > end) break;
        if (id == 37 && n >= 3 && d[1]) { *to = d[1]; *count = d[2]; return true; }
        if (id == 60 && n >= 4 && d[2]) { *to = d[2]; *count = d[3]; return true; }
        i += 2 + n;
    }
    return false;
}

#define SUB_ACTION     0x0D
#define CAT_SPECTRUM   0
#define CAT_PUBLIC     4
#define ACT_CSA        4   /* spectrum management: Channel Switch Announcement */
#define ACT_ECSA       4   /* public: Extended Channel Switch Announcement */

bool hd_parse_csa_action(const uint8_t *p, uint32_t len, hd_beacon_t *out)
{
    if (p == NULL || out == NULL || len < HDR_LEN + 2 + 4 + 4) {
        return false;
    }
    uint8_t sub = (p[0] >> 4) & 0xF;
    if ((p[0] & 0x0F) != 0 || sub != SUB_ACTION || (p[1] & 0x47) != 0 || (p[10] & 0x01)) {
        return false; /* management action frame, unprotected, from a single sender */
    }
    const uint8_t *b = p + HDR_LEN;
    uint32_t n = len - 4 - HDR_LEN;
    uint8_t to = 0, count = 0;
    if (b[0] == CAT_SPECTRUM && b[1] == ACT_CSA && n >= 2 + 5 && b[2] == 37 && b[3] >= 3) {
        to = b[5];            /* element 37: mode, new channel, count */
        count = b[6];
    } else if (b[0] == CAT_PUBLIC && b[1] == ACT_ECSA && n >= 2 + 4) {
        to = b[4];            /* mode, operating class, new channel, count */
        count = b[5];
    }
    if (to == 0) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    memcpy(out->bssid, p + 10, 6);   /* the sender: the AP announcing (or pretending to) */
    out->csa_to = to;
    out->csa_count = count;
    out->csa_action = true;
    return true;
}

#define SUB_AUTH 0x0B
#define SUB_ASSOC_REQ_    0x00
#define SUB_REASSOC_REQ_  0x02

bool hd_parse_join(const uint8_t *p, uint32_t len, uint8_t bssid[6], uint8_t sender[6])
{
    if (p == NULL || len < HDR_LEN + 4) {
        return false;
    }
    uint8_t sub = (p[0] >> 4) & 0xF;
    if ((p[0] & 0x0F) != 0 || (sub != SUB_AUTH && sub != SUB_ASSOC_REQ_ && sub != SUB_REASSOC_REQ_)) {
        return false;
    }
    if ((p[1] & 0x43) != 0 || (p[4] & 0x01) || (p[10] & 0x01)) {
        return false; /* no DS/fragment bits; unicast to the AP, from a single sender */
    }
    /* addr1 = the AP, addr2 = the sender, addr3 = BSSID. The AP's own replies
     * (authentication from the AP back to the device) have addr2 == BSSID. */
    if (memcmp(p + 4, p + 16, 6) != 0 || memcmp(p + 10, p + 16, 6) == 0) {
        return false;
    }
    memcpy(bssid, p + 16, 6);
    memcpy(sender, p + 10, 6);
    return true;
}

/* Key management a device chose (or an AP offers) -> hd_sec_t. */
static uint8_t sec_from_akm(uint32_t akm)
{
    if (akm & AKM_ENT)                           return HD_SEC_ENTERPRISE;
    if ((akm & AKM_SAE) && (akm & AKM_PSK))      return HD_SEC_WPA2_WPA3;
    if (akm & AKM_SAE)                           return HD_SEC_WPA3;
    if (akm & AKM_PSK)                           return HD_SEC_WPA2;
    if (akm & AKM_OWE)                           return HD_SEC_OWE;
    return HD_SEC_OTHER;
}

/*
 * Association request body: capability (2), listen interval (2), elements.
 * Reassociation request adds the current AP address (6) before the elements.
 */
#define SUB_ASSOC_REQ    0x00
#define SUB_REASSOC_REQ  0x02

bool hd_parse_assoc(const uint8_t *p, uint32_t len, hd_sta_t *out)
{
    if (p == NULL || out == NULL || len < HDR_LEN + 4 + 4) {
        return false;
    }
    uint8_t sub = (p[0] >> 4) & 0xF;
    if ((p[0] & 0x0F) != 0 || (sub != SUB_ASSOC_REQ && sub != SUB_REASSOC_REQ)) {
        return false;
    }
    if ((p[1] & 0x47) != 0 || (p[10] & 0x01) || (p[16] & 0x01)) {
        return false; /* no DS/fragment/protected bits; no group sender or BSSID */
    }
    memset(out, 0, sizeof(*out));
    out->reassoc = sub == SUB_REASSOC_REQ;
    memcpy(out->mac, p + 10, 6);
    memcpy(out->bssid, p + 16, 6);

    uint32_t i = HDR_LEN + 4 + (out->reassoc ? 6 : 0);
    uint32_t end = len - 4; /* drop the FCS */
    bool have_ssid = false, wpa1 = false;
    uint32_t akm = 0;
    for (; i + 2 <= end;) {
        uint8_t id = p[i], n = p[i + 1];
        const uint8_t *d = p + i + 2;
        if (i + 2 + n > end) {
            break;
        }
        if (id == 0 && !have_ssid && n <= 32) {
            have_ssid = true;
            memcpy(out->ssid, d, n);
            out->ssid[n] = '\0';
            out->ssid_len = n;
        } else if (id == 48) {
            out->rsn = true;
            parse_rsn(d, n, &akm, &out->pmf);
        } else if (id == 221 && n >= 4 && memcmp(d, WPA_OUI, 4) == 0) {
            wpa1 = true;
        }
        i += 2 + n;
    }
    if (!have_ssid) {
        return false; /* every (re)association request names the network */
    }
    out->sec = out->rsn ? sec_from_akm(akm) : (wpa1 ? HD_SEC_WPA : HD_SEC_OPEN);
    return true;
}

void hd_json_escape(const char *in, uint8_t n, char *out, size_t size)
{
    size_t j = 0;
    for (uint8_t i = 0; i < n && j + 7 < size; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c < 0x20 || c == 0x7F) {
            j += snprintf(out + j, size - j, "\\u%04x", c);
        } else {
            out[j++] = (char)c; /* bytes >= 0x80 pass through (UTF-8) */
        }
    }
    out[j] = '\0';
}

const char *hd_sec_name(uint8_t sec)
{
    static const char *names[] = {"open", "wep", "wpa", "wpa2", "wpa2/wpa3", "wpa3", "enterprise", "owe", "other"};
    return sec < sizeof(names) / sizeof(names[0]) ? names[sec] : "other";
}

const char *hd_sub_name(uint8_t sub)
{
    return sub == HD_SUB_DEAUTH ? "deauth" : "disassoc";
}

void hd_mac_str(const uint8_t m[6], char *buf)
{
    snprintf(buf, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}
