#pragma once

#include <stdbool.h>
#include <stdint.h>

#define HD_SUB_DISASSOC 0x0A
#define HD_SUB_DEAUTH   0x0C

/* One captured deauthentication or disassociation frame. */
typedef struct {
    uint8_t  sub;         /* HD_SUB_DEAUTH or HD_SUB_DISASSOC */
    uint8_t  dst[6];      /* addr1 */
    uint8_t  src[6];      /* addr2 */
    uint8_t  bssid[6];    /* addr3 */
    uint16_t seq;         /* 12-bit sequence number */
    int32_t  reason;      /* reason code, or -1 when the frame is protected (PMF) */
    bool     prot;        /* Protected Frame bit set (802.11w / PMF) */
    int8_t   rssi;        /* dBm */
    uint8_t  ch;          /* channel the radio was tuned to */
    uint16_t len;         /* frame length reported by the radio (sig_len) */
    uint8_t  raw_len;     /* bytes saved in raw[] (debug mode only, else 0) */
    uint8_t  raw[64];     /* start of the frame as received (debug mode only) */
} hd_frame_t;

#define HD_RAW_MAX 64

/*
 * Parses an 802.11 frame. Returns true and fills `out` (except rssi and ch)
 * when it is a deauthentication or disassociation frame.
 */
bool hd_parse_deauth(const uint8_t *payload, uint32_t len, hd_frame_t *out);

/* "deauth" or "disassoc". */
const char *hd_sub_name(uint8_t sub);

/* Formats a MAC as "aa:bb:cc:dd:ee:ff" into buf (at least 18 bytes). */
void hd_mac_str(const uint8_t mac[6], char *buf);
