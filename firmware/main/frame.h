#pragma once

#include <stdbool.h>
#include <stddef.h>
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
    uint8_t wps;          /* 0 off, 1 on, 2 on and accepting a device now (Selected Registrar) */
    bool    wps_locked;   /* WPS AP Setup Locked */
    bool    tkip;         /* TKIP allowed (pairwise or group cipher) */
    bool    ft;           /* 802.11r fast roaming (FT key management) */
    uint8_t csa_to;       /* channel switch announced: the new channel, else 0 */
    uint8_t csa_count;    /* beacons until the switch (0 = now or unknown) */
    bool    csa_action;   /* from an action frame: only bssid, ch, rssi and csa_* are set */
} hd_beacon_t;

/*
 * Parses a beacon or probe response. Returns true and fills `out` (except rssi,
 * and ch when the frame carries no channel element) when it is one.
 */
bool hd_parse_beacon(const uint8_t *payload, uint32_t len, hd_beacon_t *out);

/* "open", "wpa2", "wpa3", ... */
const char *hd_sec_name(uint8_t sec);

/*
 * A beacon or probe response that announces a channel switch (elements 37 or
 * 60): fills *to and *count and returns true. Cheap: only walks the elements.
 */
bool hd_beacon_csa(const uint8_t *payload, uint32_t len, uint8_t *to, uint8_t *count);

/*
 * A channel switch announced in an action frame (spectrum management or public
 * extended channel switch). Fills `out` (bssid = sender, csa_*, csa_action) and
 * returns true.
 */
bool hd_parse_csa_action(const uint8_t *payload, uint32_t len, hd_beacon_t *out);

/*
 * An authentication or (re)association request from a device to an AP: fills
 * the AP's address and the sender's and returns true. For join-flood counting.
 */
bool hd_parse_join(const uint8_t *payload, uint32_t len, uint8_t bssid[6], uint8_t sender[6]);

/* What a device says about itself when it joins or roams (association request). */
typedef struct {
    uint8_t mac[6];       /* the joining device (addr2) */
    uint8_t bssid[6];     /* the AP radio it's joining (addr3) */
    char    ssid[33];
    uint8_t ssid_len;
    bool    reassoc;      /* reassociation (roam) rather than a first join */
    bool    rsn;          /* the device offered RSN (WPA2/WPA3) */
    uint8_t pmf;          /* the device's own PMF support: 0 none, 1 capable, 2 required */
    uint8_t sec;          /* hd_sec_t from the key management the device chose */
    int8_t  rssi;
    uint8_t ch;
} hd_sta_t;

/*
 * Parses an association or reassociation request. Returns true and fills `out`
 * (except rssi and ch) when it is one.
 */
bool hd_parse_assoc(const uint8_t *payload, uint32_t len, hd_sta_t *out);

/* Writes raw bytes as a JSON string body: escapes quotes, backslashes and control bytes. */
void hd_json_escape(const char *in, uint8_t n, char *out, size_t size);

/* "deauth" or "disassoc". */
const char *hd_sub_name(uint8_t sub);

/* Formats a MAC as "aa:bb:cc:dd:ee:ff" into buf (at least 18 bytes). */
void hd_mac_str(const uint8_t mac[6], char *buf);
