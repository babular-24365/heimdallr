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

/* Security an AP advertises in its beacons. */
typedef enum {
    HD_SEC_OPEN = 0,
    HD_SEC_WEP,
    HD_SEC_WPA,         /* WPA1 only */
    HD_SEC_WPA2,        /* RSN with PSK */
    HD_SEC_WPA2_WPA3,   /* RSN with PSK and SAE (transition mode) */
    HD_SEC_WPA3,        /* RSN with SAE only */
    HD_SEC_ENTERPRISE,  /* RSN with 802.1X */
    HD_SEC_OWE,         /* Enhanced Open */
    HD_SEC_OTHER,       /* RSN with another key management */
} hd_sec_t;

/* What a beacon or probe response says about one AP radio (BSSID). */
typedef struct {
    uint8_t bssid[6];
    char    ssid[33];     /* raw bytes, NUL-terminated; may be UTF-8 */
    uint8_t ssid_len;
    bool    hidden;       /* SSID blank or zeroed in this frame */
    bool    probe;        /* from a probe response rather than a beacon */
    uint8_t ch;           /* from the DS Parameter or HT Operation element, else the tuned channel */
    int8_t  rssi;
    uint8_t sec;          /* hd_sec_t */
    uint8_t pmf;          /* 0 = no PMF, 1 = PMF capable, 2 = PMF required */
} hd_beacon_t;

/*
 * Parses a beacon or probe response. Returns true and fills `out` (except rssi,
 * and ch when the frame carries no channel element) when it is one.
 */
bool hd_parse_beacon(const uint8_t *payload, uint32_t len, hd_beacon_t *out);

/* "open", "wpa2", "wpa3", ... */
const char *hd_sec_name(uint8_t sec);

/* "deauth" or "disassoc". */
const char *hd_sub_name(uint8_t sub);

/* Formats a MAC as "aa:bb:cc:dd:ee:ff" into buf (at least 18 bytes). */
void hd_mac_str(const uint8_t mac[6], char *buf);
