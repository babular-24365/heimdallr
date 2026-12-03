#include "capture.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "eap.h"
#include "esp_timer.h"
#include "focus.h"
#include "frame.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "report.h"

#define CAP_QUEUE     128
#define CAP_SECS_MIN  3
#define CAP_SECS_MAX  120
#define CAP_ID_LEN    25     /* up to 24 characters */
#define RATE_MAX      400    /* lines a second */
#define RATE_BEACONS  300    /* beacons stop being sent above this many lines a second */
#define BEACON_SLOTS  64     /* radios tracked for the one-beacon-a-second limit */
#define MAX_CH        178

typedef struct {
    uint8_t  sub;
    uint8_t  ch;
    int8_t   rssi;
    uint8_t  prot;
    int32_t  reason;        /* -1 = none */
    uint16_t n;             /* beacons this line stands for */
    uint32_t ms;
    uint8_t  a1[6], a2[6], a3[6];
    uint8_t  has_ssid;
    uint8_t  sec;
    uint8_t  ssid_len;
    char     ssid[32];
} cap_ev_t;

typedef struct {
    uint8_t  bssid[6];
    uint32_t last_ms;
    uint16_t held;          /* beacons not sent since the last line */
    bool     used;
} beacon_slot_t;

static QueueHandle_t s_q;
static atomic_bool   s_active;
static atomic_bool   s_stop;
static atomic_bool   s_busy;       /* from the start until the fdone line is printed */
static atomic_uint   s_gen;        /* bumped at each start, so the callback resets its tables */
static atomic_uint   s_dropped;
static uint8_t       s_pin;        /* pinned channel, 0 = plan */
static atomic_bool   s_probes;     /* deep capture with the leak check on: probe requests too */
static uint32_t      s_start_ms;
static uint32_t      s_secs;
static char          s_id[CAP_ID_LEN];

/* Owned by the sniffer callback. */
static uint32_t      s_cb_gen = UINT32_MAX;
static uint32_t      s_win_ms;
static uint32_t      s_win_n;
static beacon_slot_t s_slots[BEACON_SLOTS];

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static bool wanted(uint8_t sub)
{
    return sub == 0 || sub == 2 || sub == 5 || sub == 8 || sub == HD_SUB_DISASSOC || sub == 11 ||
           sub == HD_SUB_DEAUTH || (sub == 4 && atomic_load(&s_probes));
}

/* One beacon per radio per second: true if this one should be sent; *n = beacons it stands for. */
static bool beacon_due(const uint8_t bssid[6], uint32_t now, uint16_t *n)
{
    beacon_slot_t *free_slot = NULL, *oldest = NULL;
    for (int i = 0; i < BEACON_SLOTS; i++) {
        beacon_slot_t *s = &s_slots[i];
        if (!s->used) {
            if (!free_slot) {
                free_slot = s;
            }
            continue;
        }
        if (memcmp(s->bssid, bssid, 6) == 0) {
            if (now - s->last_ms < 1000) {
                if (s->held < UINT16_MAX) {
                    s->held++;
                }
                return false;
            }
            *n = (uint16_t)(s->held + 1);
            s->held = 0;
            s->last_ms = now;
            return true;
        }
        if (!oldest || (int32_t)(s->last_ms - oldest->last_ms) < 0) {
            oldest = s;
        }
    }
    beacon_slot_t *s = free_slot ? free_slot : oldest;
    memcpy(s->bssid, bssid, 6);
    s->last_ms = now;
    s->held = 0;
    s->used = true;
    *n = 1;
    return true;
}

void hd_capture_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t ch)
{
    if (!atomic_load(&s_active) || len < 24) {
        return;
    }
    uint8_t fc0 = p[0];
    if (((fc0 >> 2) & 3) != 0) {
        return; /* not a management frame */
    }
    uint8_t sub = fc0 >> 4;
    if (!wanted(sub) || (s_pin && ch != s_pin)) {
        return;
    }

    uint32_t gen = atomic_load(&s_gen);
    uint32_t now = now_ms();
    if (gen != s_cb_gen) {
        s_cb_gen = gen;
        memset(s_slots, 0, sizeof(s_slots));
        s_win_ms = now;
        s_win_n = 0;
    }
    if (now - s_win_ms >= 1000) {
        s_win_ms = now;
        s_win_n = 0;
    }

    uint16_t n = 1;
    if (sub == 4 && (len < 26 || p[24] != 0 || p[25] == 0)) {
        return;   /* wildcard probe request */
    }
    if (sub == 8 && !beacon_due(p + 16, now, &n)) {
        return; /* counted into the next line for this radio, not dropped */
    }
    if (s_win_n >= RATE_MAX || (sub == 8 && s_win_n >= RATE_BEACONS)) {
        atomic_fetch_add(&s_dropped, n);
        return;
    }

    cap_ev_t e;
    memset(&e, 0, sizeof(e));
    e.sub = sub;
    e.ch = ch;
    e.rssi = rssi;
    e.prot = (p[1] & 0x40) ? 1 : 0;
    e.reason = -1;
    e.n = n;
    e.ms = now - s_start_ms;
    memcpy(e.a1, p + 4, 6);
    memcpy(e.a2, p + 10, 6);
    memcpy(e.a3, p + 16, 6);
    if ((sub == HD_SUB_DEAUTH || sub == HD_SUB_DISASSOC) && !e.prot && len >= 26) {
        e.reason = p[24] | (p[25] << 8);
    }
    if (sub == 8 || sub == 5) {
        hd_beacon_t b;
        if (hd_parse_beacon(p, len, &b)) {
            e.has_ssid = 1;
            e.sec = b.sec;
            e.ssid_len = b.hidden ? 0 : (b.ssid_len > 32 ? 32 : b.ssid_len);
            memcpy(e.ssid, b.ssid, e.ssid_len);
        }
    } else if (sub == 4) {
        uint8_t sta[6];
        char ssid[33];
        if (!hd_parse_probe_req(p, len, sta, ssid, &e.ssid_len)) {
            return;   /* a wildcard probe names no network: nothing to learn from it */
        }
        e.has_ssid = 2;   /* a name, no security */
        memcpy(e.ssid, ssid, e.ssid_len);
    }
    if (xQueueSend(s_q, &e, 0) != pdTRUE) {
        atomic_fetch_add(&s_dropped, n);
        return;
    }
    s_win_n++;
}

static void print_ev(const cap_ev_t *e)
{
    char a1[18], a2[18], a3[18], extra[260] = "", line[400];
    hd_mac_str(e->a1, a1);
    hd_mac_str(e->a2, a2);
    hd_mac_str(e->a3, a3);
    int k = 0;
    if (e->prot) {
        k += snprintf(extra + k, sizeof(extra) - k, ",\"p\":1");
    }
    if (e->reason >= 0) {
        k += snprintf(extra + k, sizeof(extra) - k, ",\"rc\":%ld", (long)e->reason);
    }
    if (e->n > 1) {
        k += snprintf(extra + k, sizeof(extra) - k, ",\"n\":%u", e->n);
    }
    if (e->has_ssid) {
        char ssid[32 * 6 + 1];
        hd_json_escape(e->ssid, e->ssid_len, ssid, sizeof(ssid));
        if (e->has_ssid == 2) {
            snprintf(extra + k, sizeof(extra) - k, ",\"ss\":\"%s\"", ssid);
        } else {
            snprintf(extra + k, sizeof(extra) - k, ",\"ss\":\"%s\",\"sec\":\"%s\"", ssid, hd_sec_name(e->sec));
        }
    }
    snprintf(line, sizeof(line), "{\"t\":\"f\",\"k\":%u,\"s\":\"%s\",\"d\":\"%s\",\"b\":\"%s\",\"ch\":%u,\"r\":%d,\"ms\":%lu%s}",
             e->sub, a2, a1, a3, e->ch, e->rssi, (unsigned long)e->ms, extra);
    hd_out_line(line);
}

static void finish(const char *why, uint32_t lines, const bool *heard)
{
    if (s_pin && hd_focus_channel() == s_pin) {
        hd_focus_stop("capture");
    }
    char line[400];
    int n = snprintf(line, sizeof(line),
                     "{\"t\":\"fdone\",\"id\":\"%s\",\"lines\":%lu,\"dropped\":%u,\"secs\":%lu,\"ch\":%u,\"why\":\"%s\",\"chs\":[",
                     s_id, (unsigned long)lines, atomic_load(&s_dropped), (unsigned long)s_secs, s_pin, why);
    bool first = true;
    for (int c = 1; c < MAX_CH && n < (int)sizeof(line) - 8; c++) {
        if (heard[c]) {
            n += snprintf(line + n, sizeof(line) - n, "%s%d", first ? "" : ",", c);
            first = false;
        }
    }
    snprintf(line + n, sizeof(line) - n, "]}");
    hd_out_line(line);
}

static void capture_task(void *arg)
{
    static bool heard[MAX_CH];
    uint32_t lines = 0;
    bool running = false;
    for (;;) {
        if (!atomic_load(&s_active)) {
            running = false;
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (!running) {
            running = true;
            lines = 0;
            memset(heard, 0, sizeof(heard));
        }
        cap_ev_t e;
        if (xQueueReceive(s_q, &e, pdMS_TO_TICKS(50)) == pdTRUE) {
            print_ev(&e);
            lines++;
            if (e.ch < MAX_CH) {
                heard[e.ch] = true;
            }
        }
        bool off = atomic_load(&s_stop);
        if (off || now_ms() - s_start_ms >= s_secs * 1000) {
            atomic_store(&s_active, false); /* the callback stops queueing */
            /* Frames already queued belong to the window: print them first. */
            cap_ev_t peek;
            for (UBaseType_t i = 0, m = uxQueueMessagesWaiting(s_q); i < m; i++) {
                if (xQueueReceive(s_q, &peek, 0) != pdTRUE) {
                    break;
                }
                print_ev(&peek);
                lines++;
                if (peek.ch < MAX_CH) {
                    heard[peek.ch] = true;
                }
            }
            finish(off ? "off" : "done", lines, heard);
            atomic_store(&s_stop, false);
            atomic_store(&s_busy, false); /* only now may a new capture start */
            running = false;
        }
    }
}

void hd_capture_init(void)
{
    s_q = xQueueCreate(CAP_QUEUE, sizeof(cap_ev_t));
    xTaskCreate(capture_task, "hd_cap", 4096, NULL, 4, NULL);
}

static bool valid_id(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= CAP_ID_LEN) {
        return false;
    }
    for (; *s; s++) {
        char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

void hd_capture_cmd(const cJSON *root)
{
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "off"))) {
        if (atomic_load(&s_active)) {
            atomic_store(&s_stop, true);
        }
        return;
    }
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(root, "id");
    if (!cJSON_IsString(id) || !valid_id(id->valuestring)) {
        hd_report_err("capture: id must be 1-24 letters, digits, - or _");
        return;
    }
    const cJSON *s = cJSON_GetObjectItemCaseSensitive(root, "s");
    if (!cJSON_IsNumber(s) || s->valueint < CAP_SECS_MIN || s->valueint > CAP_SECS_MAX) {
        hd_report_err("capture: s must be 3-120");
        return;
    }
    const cJSON *ch = cJSON_GetObjectItemCaseSensitive(root, "ch");
    int pin = 0;
    if (ch != NULL) {
        if (!cJSON_IsNumber(ch) || ch->valueint < 0 || ch->valueint > 255 ||
            (ch->valueint != 0 && !hd_channel_supported((uint8_t)ch->valueint))) {
            hd_report_err("capture: ch must be 0 or a channel this chip supports");
            return;
        }
        pin = ch->valueint;
    }
    /* Busy from here until the fdone line is printed. That also covers the
     * moment after a window ends: a new capture then would mislabel the old
     * one's fdone line. */
    bool idle = false;
    if (!atomic_compare_exchange_strong(&s_busy, &idle, true)) {
        hd_report_err("capture: one is already running");
        return;
    }

    strlcpy(s_id, id->valuestring, sizeof(s_id));
    hd_config_t cfg;
    hd_config_get(&cfg);
    bool deep = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "deep"));
    atomic_store(&s_probes, deep && cfg.pnl);
    s_secs = (uint32_t)s->valueint;
    s_pin = (uint8_t)pin;
    atomic_store(&s_dropped, 0);
    xQueueReset(s_q);
    char line[160];
    snprintf(line, sizeof(line), "{\"t\":\"fstart\",\"id\":\"%s\",\"s\":%lu,\"ch\":%u,\"deep\":%s,\"eapol\":%s,\"probes\":%s}",
             s_id, (unsigned long)s_secs, s_pin, deep ? "true" : "false", cfg.eapol ? "true" : "false",
             atomic_load(&s_probes) ? "true" : "false");
    hd_out_line(line);
    if (pin) {
        hd_focus_start(s_pin, s_secs, "capture", 0); /* the hopper stays on it for the window */
    }
    s_start_ms = now_ms();
    atomic_fetch_add(&s_gen, 1);
    atomic_store(&s_active, true);
}
