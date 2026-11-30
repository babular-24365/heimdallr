#include "ap.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "esp_timer.h"
#include "frame.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "report.h"

#define QUEUE_LEN     64
#define RECENT_SLOTS  64          /* callback-side rate-limit cache */
#define RECENT_MS     5000        /* pass on each BSSID at most this often */
#define REFRESH_MS    (10 * 60 * 1000)
#define GONE_MS       20000       /* silent this long ...                                      */
#define GONE_LISTEN_MS 3000       /* ... while the radio listened on its channel this long: gone */
#define GONE_CHECK_MS 1000        /* how often to look for gone radios */
#define MAX_CH        200         /* channel numbers up to 177 on 5 GHz */
#define GONE_MIN_RSSI (-80)       /* weaker radios miss beacons at the edge of range: never "gone" */
#define GONE_MIN_N    3           /* nor radios with fewer beacons than this in their baseline */
#define NAMES_MAX     8           /* Karma: distinct network names kept per radio ...        */
#define NAMES_WINDOW_MS 60000     /* ... over this window                                     */
#define KARMA_NAMES   3           /* a radio answering as this many names is reported         */
#define KARMA_EVERY_MS 60000      /* at most once a minute per radio                          */
#define NEW_WINDOW_MS 60000       /* beacon flood: radios first heard per minute              */
#define FLOOD_NEW     30          /* above this many in a minute, new radios with random      */
                                  /* addresses are counted but not stored or printed          */
#define BEACON_TU_MS  102         /* one beacon interval, for the announced switch time       */
#define CSA_STAYED_MS 10000       /* still beaconing on the old channel this long after: fake */
#define CSA_FORGET_MS 120000
#define CSA_EVERY_MS  5000        /* repeat a csa line at most this often per radio           */

typedef struct {
    hd_beacon_t b;
    uint32_t    last_ms;    /* last heard */
    uint32_t    sent_ms;    /* last printed */
    uint32_t    listen_at;  /* s_listen[ch] when last heard */
    int32_t     rssi_avg16; /* signal baseline: running average, dBm x16 */
    int32_t     rssi_dev16; /* running mean absolute deviation, dB x16 */
    uint16_t    rssi_n;     /* samples in the baseline */
    bool        gone;       /* reported gone; "back" when heard again */
    bool        used;
    uint32_t    names[NAMES_MAX]; /* Karma: hashes of the names heard from this radio */
    uint8_t     n_names;
    uint32_t    names_since;
    uint32_t    karma_ms;   /* last karma line */
    uint8_t     csa_to;     /* channel switch announced: to this channel ... */
    uint8_t     csa_from;   /* ... from this one */
    uint32_t    csa_switch_ms; /* when the switch was due */
    uint32_t    csa_ms;     /* last csa line */
} ap_entry_t;

static QueueHandle_t s_q;
static ap_entry_t s_table[HD_AP_MAX];
static atomic_uint s_count;
static atomic_bool s_dump;

/* Milliseconds the radio has listened on each channel, written by the hopper
 * only (aligned 32-bit stores), read by the report task. A radio is only
 * called gone if the sensor actually listened on its channel meanwhile, so
 * a channel it isn't visiting (focus elsewhere) never makes radios "gone". */
static volatile uint32_t s_listen[MAX_CH];
static uint32_t s_gone_check_ms;

void hd_ap_listened(uint8_t ch, uint32_t ms)
{
    if (ch < MAX_CH) {
        s_listen[ch] += ms;
    }
}

/* Only the Wi-Fi task touches this, so it needs no lock. */
static struct {
    uint8_t  bssid[6];
    uint32_t ms;
    uint32_t name;          /* hash of the last name passed on (0 = none) */
} s_recent[RECENT_SLOTS];

/* Beacon flood: radios first heard in the current and the last full minute.
 * Written by the report task, read by the heartbeat. */
static uint32_t s_new_start;
static uint32_t s_new_cur, s_new_rand_cur;
static atomic_uint s_new_last, s_new_rand_last;

void hd_ap_new_counts(uint32_t *n, uint32_t *rand)
{
    *n = atomic_load(&s_new_last);
    *rand = atomic_load(&s_new_rand_last);
}

/* FNV-1a over the name bytes; 0 is kept for "no name". */
static uint32_t name_hash(const uint8_t *s, uint8_t n)
{
    uint32_t h = 2166136261u;
    for (uint8_t i = 0; i < n; i++) {
        h = (h ^ s[i]) * 16777619u;
    }
    return h ? h : 1;
}

/* The SSID element comes first in beacons and probe responses: cheap to read
 * before the rate limit. 0 for a blank or zeroed (hidden) name. */
static uint32_t quick_name(const uint8_t *p, uint32_t len)
{
    uint32_t i = 24 + 12;
    if (len < i + 2 + 4 || p[i] != 0 || p[i + 1] > 32 || i + 2 + p[i + 1] > len - 4) {
        return 0;
    }
    uint8_t n = p[i + 1];
    bool blank = true;
    for (uint8_t k = 0; k < n; k++) {
        if (p[i + 2 + k]) blank = false;
    }
    return blank ? 0 : name_hash(p + i + 2, n);
}

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void hd_ap_init(void)
{
    s_q = xQueueCreate(QUEUE_LEN, sizeof(hd_beacon_t));
}

void hd_ap_request_dump(void)
{
    atomic_store(&s_dump, true);
}

uint32_t hd_ap_count(void)
{
    return atomic_load(&s_count);
}

void hd_ap_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t tuned_ch)
{
    if (s_q == NULL || len < 40) {
        return;
    }
    hd_beacon_t b;
    if (p[0] == 0xD0) {            /* action frame: only a channel switch announcement matters */
        if (hd_parse_csa_action(p, len, &b)) {
            b.rssi = rssi;
            b.ch = tuned_ch;
            xQueueSend(s_q, &b, 0);
        }
        return;
    }
    if (p[0] != 0x80 && p[0] != 0x50) {
        return; /* not a beacon (0x80) or probe response (0x50) */
    }
    /* Rate limit per BSSID before doing any parsing, except for a different
     * name from the same radio (Karma) or a channel switch announcement. */
    uint32_t now = now_ms();
    const uint8_t *bssid = p + 16;
    uint32_t name = quick_name(p, len);
    int oldest = 0;
    for (int i = 0; i < RECENT_SLOTS; i++) {
        if (memcmp(s_recent[i].bssid, bssid, 6) == 0) {
            uint8_t to, count;
            bool new_name = name != 0 && s_recent[i].name != 0 && name != s_recent[i].name;
            if (now - s_recent[i].ms < RECENT_MS && !new_name && !hd_beacon_csa(p, len, &to, &count)) {
                return;
            }
            oldest = i;
            break;
        }
        if (s_recent[i].ms < s_recent[oldest].ms) {
            oldest = i;
        }
    }
    if (!hd_parse_beacon(p, len, &b)) {
        return;
    }
    memcpy(s_recent[oldest].bssid, bssid, 6);
    s_recent[oldest].ms = now ? now : 1;
    if (name) {
        s_recent[oldest].name = name;
    }
    b.rssi = rssi;
    if (b.ch == 0) {
        b.ch = tuned_ch;
    }
    xQueueSend(s_q, &b, 0); /* full queue: drop; the radio will be heard again */
}

static int32_t rssi_avg(const ap_entry_t *e)
{
    return e->rssi_avg16 < 0 ? (e->rssi_avg16 - 8) / 16 : (e->rssi_avg16 + 8) / 16;
}

/* `down_ms` > 0 only for why "back": how long the radio was silent. */
static void print_ap(const ap_entry_t *e, const char *why, uint32_t down_ms)
{
    char bssid[18], ssid[33 * 6 + 1], line[560], extra[40] = "", base[56];
    uint32_t now = now_ms();
    hd_mac_str(e->b.bssid, bssid);
    hd_json_escape(e->b.ssid, e->b.ssid_len, ssid, sizeof(ssid));
    if (down_ms) {
        snprintf(extra, sizeof(extra), ",\"down_ms\":%lu", (unsigned long)down_ms);
    }
    if (e->rssi_n) {
        snprintf(base, sizeof(base), "\"rssi_avg\":%ld,\"rssi_dev\":%ld,\"rssi_n\":%u",
                 (long)rssi_avg(e), (long)((e->rssi_dev16 + 8) / 16), (unsigned)e->rssi_n);
    } else {
        snprintf(base, sizeof(base), "\"rssi_avg\":null,\"rssi_dev\":null,\"rssi_n\":0");
    }
    snprintf(line, sizeof(line),
             "{\"t\":\"ap\",\"bssid\":\"%s\",\"ssid\":\"%s\",\"hidden\":%s,\"ch\":%u,\"rssi\":%d,%s,"
             "\"sec\":\"%s\",\"pmf\":%u,\"wps\":%u,\"wps_locked\":%s,\"tkip\":%s,\"ft\":%s,"
             "\"why\":\"%s\",\"age_ms\":%lu%s,\"up_ms\":%lu}",
             bssid, ssid, e->b.hidden ? "true" : "false", e->b.ch, e->b.rssi, base,
             hd_sec_name(e->b.sec), e->b.pmf, e->b.wps, e->b.wps_locked ? "true" : "false",
             e->b.tkip ? "true" : "false", e->b.ft ? "true" : "false", why,
             (unsigned long)(now - e->last_ms), extra, (unsigned long)now);
    hd_out_line(line);
}

/* Signal baseline: running average and mean absolute deviation of the
 * radio's own beacons (one sample every few seconds; about the last minute
 * counts most). A deauth "from" this radio far outside it came from elsewhere. */
static void baseline_add(ap_entry_t *e, int8_t rssi)
{
    int32_t x = (int32_t)rssi * 16;
    if (e->rssi_n == 0) {
        e->rssi_avg16 = x;
        e->rssi_dev16 = 0;
    } else {
        int32_t d = x - e->rssi_avg16;
        e->rssi_avg16 += d / 8;
        e->rssi_dev16 += ((d < 0 ? -d : d) - e->rssi_dev16) / 8;
    }
    if (e->rssi_n < 65535) {
        e->rssi_n++;
    }
}

static void print_karma(const ap_entry_t *e)
{
    char bssid[18], line[160];
    hd_mac_str(e->b.bssid, bssid);
    snprintf(line, sizeof(line), "{\"t\":\"karma\",\"bssid\":\"%s\",\"ch\":%u,\"names\":%u,\"rssi\":%d,\"secs\":%u}",
             bssid, e->b.ch, e->n_names, e->b.rssi, NAMES_WINDOW_MS / 1000);
    hd_out_line(line);
}

/* Karma: the distinct names this radio used in the last minute (a real
 * radio has one). Returns how many. */
static uint8_t note_name(ap_entry_t *e, const hd_beacon_t *b, uint32_t now)
{
    if (b->ssid_len == 0) {
        return e->n_names;     /* a hidden network's blank name doesn't count */
    }
    if (now - e->names_since >= NAMES_WINDOW_MS) {
        e->n_names = 0;
        e->names_since = now;
    }
    uint32_t h = name_hash((const uint8_t *)b->ssid, b->ssid_len);
    for (uint8_t i = 0; i < e->n_names; i++) {
        if (e->names[i] == h) {
            return e->n_names;
        }
    }
    if (e->n_names < NAMES_MAX) {
        e->names[e->n_names++] = h;
    }
    if (e->n_names >= KARMA_NAMES && now - e->karma_ms >= KARMA_EVERY_MS) {
        e->karma_ms = now;
        print_karma(e);
    }
    return e->n_names;
}

/* stayed: the radio kept beaconing on the old channel after the announced switch. */
static void print_csa(const hd_beacon_t *b, const ap_entry_t *e, uint8_t from, bool stayed, uint32_t after_ms)
{
    char bssid[18], ssid[33 * 6 + 1] = "", line[400];
    hd_mac_str(b->bssid, bssid);
    if (e != NULL) {
        hd_json_escape(e->b.ssid, e->b.ssid_len, ssid, sizeof(ssid));
    }
    if (stayed) {
        snprintf(line, sizeof(line), "{\"t\":\"csa\",\"bssid\":\"%s\",\"ssid\":\"%s\",\"ch\":%u,\"to\":%u,"
                 "\"stayed\":true,\"after_ms\":%lu,\"rssi\":%d}",
                 bssid, ssid, from, e ? e->csa_to : 0, (unsigned long)after_ms, b->rssi);
    } else {
        snprintf(line, sizeof(line), "{\"t\":\"csa\",\"bssid\":\"%s\",\"ssid\":\"%s\",\"ch\":%u,\"to\":%u,"
                 "\"count\":%u,\"src\":\"%s\",\"rssi\":%d,\"stayed\":false}",
                 bssid, ssid, from, b->csa_to, b->csa_count, b->csa_action ? "action" : "beacon", b->rssi);
    }
    hd_out_line(line);
}

/* A channel switch announcement heard from (or "from") this radio. */
static void note_csa(ap_entry_t *e, const hd_beacon_t *b, uint32_t now)
{
    uint8_t from = e && e->b.ch ? e->b.ch : b->ch;
    if (e == NULL) {
        print_csa(b, NULL, from, false, 0);   /* an unknown radio: report it anyway */
        return;
    }
    if (e->csa_to != b->csa_to || now - e->csa_ms >= CSA_EVERY_MS) {
        print_csa(b, e, from, false, 0);
        e->csa_ms = now;
    }
    if (e->csa_to != b->csa_to) {
        e->csa_from = from;
    }
    e->csa_to = b->csa_to;
    e->csa_switch_ms = now + (uint32_t)b->csa_count * BEACON_TU_MS;
}

/* After an announcement: did the radio move, or is it still on the old channel? */
static void check_csa(ap_entry_t *e, const hd_beacon_t *b, uint32_t now)
{
    if (e->csa_to == 0 || b->probe) {
        return;
    }
    if (b->ch == e->csa_to || (int32_t)(now - e->csa_switch_ms) >= CSA_FORGET_MS) {
        e->csa_to = 0;          /* it moved as announced, or it's old news */
    } else if (b->ch == e->csa_from && (int32_t)(now - e->csa_switch_ms) >= CSA_STAYED_MS) {
        print_csa(b, e, e->csa_from, true, now - e->csa_switch_ms);
        e->csa_to = 0;
    }
}

/* Beacon flood: count radios heard for the first time per minute, and how
 * many of them have a random (locally administered) address. */
static bool count_new(const hd_beacon_t *b, uint32_t now)
{
    if (now - s_new_start >= NEW_WINDOW_MS) {
        atomic_store(&s_new_last, s_new_cur);
        atomic_store(&s_new_rand_last, s_new_rand_cur);
        s_new_cur = s_new_rand_cur = 0;
        s_new_start = now;
    }
    bool random = (b->bssid[0] & 0x02) != 0;
    s_new_cur++;
    if (random) {
        s_new_rand_cur++;
    }
    /* In a flood, keep fakes out of the table (and the bridge's AP list). */
    return !(random && s_new_cur > FLOOD_NEW);
}

static void update(const hd_beacon_t *b)
{
    uint32_t now = now_ms();
    ap_entry_t *e = NULL, *lru = NULL;
    for (int i = 0; i < HD_AP_MAX; i++) {
        ap_entry_t *t = &s_table[i];
        if (t->used && memcmp(t->b.bssid, b->bssid, 6) == 0) {
            e = t;
            break;
        }
        if (lru == NULL || !t->used || (lru->used && t->last_ms < lru->last_ms)) {
            lru = t;
        }
    }

    if (b->csa_action) {
        note_csa(e, b, now);       /* an action frame says nothing else about the radio */
        return;
    }

    if (e == NULL) {
        if (!count_new(b, now)) {
            if (b->csa_to) note_csa(NULL, b, now);
            return;
        }
        e = lru; /* a free slot, else the radio heard longest ago */
        if (!e->used) {
            atomic_fetch_add(&s_count, 1);
        }
        memset(e, 0, sizeof(*e));
        e->b = *b;
        e->b.csa_to = e->b.csa_count = 0;
        e->used = true;
        e->last_ms = e->sent_ms = now;
        e->listen_at = b->ch < MAX_CH ? s_listen[b->ch] : 0;
        if (!b->probe && !b->csa_to) {
            baseline_add(e, b->rssi);
        }
        note_name(e, b, now);
        print_ap(e, "new", 0);
        if (b->csa_to) {
            note_csa(e, b, now);
        }
        return;
    }

    uint8_t names = note_name(e, b, now);
    if (b->csa_to) {
        note_csa(e, b, now);
    } else {
        check_csa(e, b, now);
    }

    if (e->gone) {                 /* heard again after being reported gone */
        uint32_t down = now - e->last_ms;
        e->gone = false;
        e->b.rssi = b->rssi;
        e->last_ms = now;
        print_ap(e, "back", down ? down : 1);
    }

    bool changed = false;
    /* A radio using several names (Karma) keeps its first one: the karma line reports the rest. */
    if (b->ssid_len > 0 && names <= 1 &&
        (b->ssid_len != e->b.ssid_len || memcmp(b->ssid, e->b.ssid, b->ssid_len) != 0)) {
        memcpy(e->b.ssid, b->ssid, sizeof(e->b.ssid));
        e->b.ssid_len = b->ssid_len;
        changed = true; /* includes a hidden network's name revealed by a probe response */
    }
    if (!b->probe && b->hidden != e->b.hidden) {
        e->b.hidden = b->hidden; /* only beacons say whether the SSID is hidden */
        changed = true;
    }
    if (b->ch != e->b.ch || b->sec != e->b.sec || b->pmf != e->b.pmf || b->wps != e->b.wps ||
        b->wps_locked != e->b.wps_locked || b->tkip != e->b.tkip || b->ft != e->b.ft) {
        e->b.ch = b->ch;
        e->b.sec = b->sec;
        e->b.pmf = b->pmf;
        e->b.wps = b->wps;
        e->b.wps_locked = b->wps_locked;
        e->b.tkip = b->tkip;
        e->b.ft = b->ft;
        changed = true;
    }
    e->b.rssi = b->rssi;
    if (!b->probe && !b->csa_to) {
        baseline_add(e, b->rssi);  /* beacons only: probe responses vary with the asker; */
    }                              /* announcements may be forged by someone else */
    e->last_ms = now;
    e->listen_at = e->b.ch < MAX_CH ? s_listen[e->b.ch] : 0;
    if (changed || now - e->sent_ms >= REFRESH_MS) {
        e->sent_ms = now;
        print_ap(e, changed ? "changed" : "refresh", 0);
    }
}

/* Radios that stopped beaconing: silent for GONE_MS while the sensor listened
 * on their channel for GONE_LISTEN_MS (beacons come every ~100 ms). Printed
 * once as "gone"; the next time one is heard it's printed as "back". */
static void check_gone(void)
{
    uint32_t now = now_ms();
    if (now - s_gone_check_ms < GONE_CHECK_MS) {
        return;
    }
    s_gone_check_ms = now;
    for (int i = 0; i < HD_AP_MAX; i++) {
        ap_entry_t *e = &s_table[i];
        if (!e->used || e->gone || e->b.ch >= MAX_CH || e->rssi_n < GONE_MIN_N || rssi_avg(e) < GONE_MIN_RSSI) {
            continue;
        }
        if (e->b.ssid_len >= 7 && memcmp(e->b.ssid, "DIRECT-", 7) == 0) {
            continue;   /* Wi-Fi Direct groups (printers, TVs) beacon irregularly by design */
        }
        if (now - e->last_ms >= GONE_MS && s_listen[e->b.ch] - e->listen_at >= GONE_LISTEN_MS) {
            e->gone = true;
            print_ap(e, "gone", 0);
        }
    }
}

void hd_ap_poll(void)
{
    hd_beacon_t b;
    while (s_q != NULL && xQueueReceive(s_q, &b, 0) == pdTRUE) {
        update(&b);
    }
    if (atomic_exchange(&s_dump, false)) {
        for (int i = 0; i < HD_AP_MAX; i++) {
            if (s_table[i].used) {
                print_ap(&s_table[i], s_table[i].gone ? "dump_gone" : "dump", 0);
                vTaskDelay(pdMS_TO_TICKS(2)); /* let the USB buffer drain */
            }
        }
        hd_out_line("{\"t\":\"aps_end\"}");
    }
    check_gone();
}
