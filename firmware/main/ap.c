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

typedef struct {
    hd_beacon_t b;
    uint32_t    last_ms;   /* last heard */
    uint32_t    sent_ms;   /* last printed */
    bool        used;
} ap_entry_t;

static QueueHandle_t s_q;
static ap_entry_t s_table[HD_AP_MAX];
static atomic_uint s_count;
static atomic_bool s_dump;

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

/* JSON string body for raw SSID bytes: escapes quotes, backslashes and control bytes. */
static void json_escape(const char *in, uint8_t n, char *out, size_t size)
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

static void print_ap(const ap_entry_t *e, const char *why)
{
    char bssid[18], ssid[33 * 6 + 1], line[400];
    hd_mac_str(e->b.bssid, bssid);
    json_escape(e->b.ssid, e->b.ssid_len, ssid, sizeof(ssid));
    snprintf(line, sizeof(line),
             "{\"t\":\"ap\",\"bssid\":\"%s\",\"ssid\":\"%s\",\"hidden\":%s,\"ch\":%u,\"rssi\":%d,"
             "\"sec\":\"%s\",\"pmf\":%u,\"why\":\"%s\",\"up_ms\":%lu}",
             bssid, ssid, e->b.hidden ? "true" : "false", e->b.ch, e->b.rssi, hd_sec_name(e->b.sec),
             e->b.pmf, why, (unsigned long)now_ms());
    hd_out_line(line);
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
        e->last_ms = e->sent_ms = now;
        print_ap(e, "new");
        return;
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
    e->last_ms = now;
    if (changed || now - e->sent_ms >= REFRESH_MS) {
        e->sent_ms = now;
        print_ap(e, changed ? "changed" : "refresh");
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
                print_ap(&s_table[i], "dump");
                vTaskDelay(pdMS_TO_TICKS(2)); /* let the USB buffer drain */
            }
        }
        hd_out_line("{\"t\":\"aps_end\"}");
    }
}
