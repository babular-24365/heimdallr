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
} s_recent[RECENT_SLOTS];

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
    if (s_q == NULL || len < 40 || (p[0] != 0x80 && p[0] != 0x50)) {
        return; /* not a beacon (0x80) or probe response (0x50) */
    }
    /* Rate limit per BSSID before doing any parsing. */
    uint32_t now = now_ms();
    const uint8_t *bssid = p + 16;
    int oldest = 0;
    for (int i = 0; i < RECENT_SLOTS; i++) {
        if (memcmp(s_recent[i].bssid, bssid, 6) == 0) {
            if (now - s_recent[i].ms < RECENT_MS) {
                return;
            }
            oldest = i;
            break;
        }
        if (s_recent[i].ms < s_recent[oldest].ms) {
            oldest = i;
        }
    }
    hd_beacon_t b;
    if (!hd_parse_beacon(p, len, &b)) {
        return;
    }
    memcpy(s_recent[oldest].bssid, bssid, 6);
    s_recent[oldest].ms = now ? now : 1;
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
    char bssid[18], ssid[33 * 6 + 1], line[480], extra[40] = "", base[56];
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
             "\"sec\":\"%s\",\"pmf\":%u,\"why\":\"%s\",\"age_ms\":%lu%s,\"up_ms\":%lu}",
             bssid, ssid, e->b.hidden ? "true" : "false", e->b.ch, e->b.rssi, base,
             hd_sec_name(e->b.sec), e->b.pmf, why, (unsigned long)(now - e->last_ms), extra,
             (unsigned long)now);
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

    if (e == NULL) {
        e = lru; /* a free slot, else the radio heard longest ago */
        if (!e->used) {
            atomic_fetch_add(&s_count, 1);
        }
        e->b = *b;
        e->used = true;
        e->gone = false;
        e->rssi_n = 0;
        e->last_ms = e->sent_ms = now;
        e->listen_at = b->ch < MAX_CH ? s_listen[b->ch] : 0;
        if (!b->probe) {
            baseline_add(e, b->rssi);
        }
        print_ap(e, "new", 0);
        return;
    }

    if (e->gone) {                 /* heard again after being reported gone */
        uint32_t down = now - e->last_ms;
        e->gone = false;
        e->b.rssi = b->rssi;
        e->last_ms = now;
        print_ap(e, "back", down ? down : 1);
    }

    bool changed = false;
    if (b->ssid_len > 0 && (b->ssid_len != e->b.ssid_len || memcmp(b->ssid, e->b.ssid, b->ssid_len) != 0)) {
        memcpy(e->b.ssid, b->ssid, sizeof(e->b.ssid));
        e->b.ssid_len = b->ssid_len;
        changed = true; /* includes a hidden network's name revealed by a probe response */
    }
    if (!b->probe && b->hidden != e->b.hidden) {
        e->b.hidden = b->hidden; /* only beacons say whether the SSID is hidden */
        changed = true;
    }
    if (b->ch != e->b.ch || b->sec != e->b.sec || b->pmf != e->b.pmf) {
        e->b.ch = b->ch;
        e->b.sec = b->sec;
        e->b.pmf = b->pmf;
        changed = true;
    }
    e->b.rssi = b->rssi;
    if (!b->probe) {
        baseline_add(e, b->rssi);  /* beacons only: probe responses vary with the asker */
    }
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
