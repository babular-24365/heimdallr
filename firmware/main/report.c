#include "report.h"
#include "eap.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "ap.h"
#include "config.h"
#include "driver/usb_serial_jtag.h"
#include "focus.h"
#include "join.h"
#include "esp_app_desc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "sta.h"

#define QUEUE_LEN 256
#define AGG_SLOTS 32
#define LINE_LEN  384

typedef struct {
    hd_frame_t f;         /* first frame seen; key fields + first seq */
    uint32_t   count;
    int8_t     rssi_min;
    int8_t     rssi_max;
    int8_t     rssi_last;
    uint16_t   seq_last;
} agg_t;

static QueueHandle_t s_q;
static SemaphoreHandle_t s_out;
static agg_t s_agg[AGG_SLOTS];
static int s_n_agg;

static atomic_uint s_frames;    /* deauth/disassoc frames captured */
static atomic_uint s_dropped;   /* frames lost because the queue was full */
static atomic_uint s_lines;     /* df lines printed */
static atomic_uint s_out_drop;  /* lines not sent because no host was reading */
static atomic_uchar s_ch;
static atomic_bool s_debug;
static atomic_uint s_mgmt;      /* all management frames received cleanly */
static atomic_uint s_sweeps;    /* sweep visits to channels outside the plan */
static bool s_usb_ok;

void hd_report_count_mgmt(void)
{
    atomic_fetch_add(&s_mgmt, 1);
}

void hd_report_count_sweep(void)
{
    atomic_fetch_add(&s_sweeps, 1);
}

uint32_t hd_report_mgmt_count(void)
{
    return atomic_load(&s_mgmt);
}

void hd_report_set_debug(bool on)
{
    atomic_store(&s_debug, on);
}

bool hd_report_debug(void)
{
    return atomic_load(&s_debug);
}

/* How long a line may wait for space in the USB transmit buffer. */
#define OUT_TIMEOUT pdMS_TO_TICKS(20)

static uint32_t uptime_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/*
 * Writes go straight to the USB driver with a short timeout. If no program on
 * the host is reading the port, the transmit buffer fills up and lines are
 * dropped (and counted) instead of blocking the firmware. A line cut short this
 * way is terminated so the next line starts cleanly; readers should skip any
 * line that is not valid JSON.
 */
void hd_out_line(const char *line)
{
    xSemaphoreTake(s_out, portMAX_DELAY);
    if (!s_usb_ok) {
        fputs(line, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    } else {
        size_t len = strlen(line);
        int n = usb_serial_jtag_write_bytes(line, len, OUT_TIMEOUT);
        if (n == (int)len) {
            usb_serial_jtag_write_bytes("\n", 1, OUT_TIMEOUT);
        } else {
            if (n > 0) {
                usb_serial_jtag_write_bytes("\n", 1, 0);
            }
            atomic_fetch_add(&s_out_drop, 1);
        }
    }
    xSemaphoreGive(s_out);
}

void hd_report_set_channel(uint8_t ch)
{
    atomic_store(&s_ch, ch);
}

uint8_t hd_report_channel(void)
{
    return atomic_load(&s_ch);
}

void hd_report_init(void)
{
    s_q = xQueueCreate(QUEUE_LEN, sizeof(hd_frame_t));
    s_out = xSemaphoreCreateMutex();

    usb_serial_jtag_driver_config_t cfg = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    cfg.rx_buffer_size = 1024;
    cfg.tx_buffer_size = 4096;
    s_usb_ok = usb_serial_jtag_driver_install(&cfg) == ESP_OK;
}

bool hd_report_usb_ok(void)
{
    return s_usb_ok;
}

void hd_report_submit(const hd_frame_t *f)
{
    atomic_fetch_add(&s_frames, 1);
    if (xQueueSend(s_q, f, 0) != pdTRUE) {
        atomic_fetch_add(&s_dropped, 1);
    }
}

void hd_report_hello(void)
{
    hd_config_t c;
    hd_config_get(&c);
    char line[LINE_LEN];
    snprintf(line, sizeof(line),
             "{\"t\":\"hello\",\"fw\":\"heimdallr\",\"ver\":\"%s\",\"chip\":\"%s\",\"node\":\"%s\",\"up_ms\":%lu}",
             esp_app_get_description()->version, CONFIG_IDF_TARGET, c.node, (unsigned long)uptime_ms());
    hd_out_line(line);
}

void hd_report_cfg(void)
{
    hd_config_t c;
    hd_config_get(&c);
    char line[LINE_LEN];
    int n = snprintf(line, sizeof(line),
                     "{\"t\":\"cfg\",\"node\":\"%s\",\"dwell_ms\":%u,\"focus_frames\":%u,\"focus_secs\":%u,"
                     "\"sweep_s\":%u,\"capture\":true,\"deep\":true,\"eapol\":%s,\"pnl\":%s,\"channels\":[",
                     c.node, c.dwell_ms, c.focus_frames, c.focus_secs, c.sweep_s, c.eapol ? "true" : "false",
                     c.pnl ? "true" : "false");
    for (int i = 0; i < c.n_channels && n < (int)sizeof(line) - 8; i++) {
        n += snprintf(line + n, sizeof(line) - n, "%s%u", i ? "," : "", c.channels[i]);
    }
    snprintf(line + n, sizeof(line) - n, "]}");
    hd_out_line(line);
}

void hd_report_err(const char *msg)
{
    char safe[160];
    size_t j = 0;
    /* Keep the message JSON-safe: drop quotes, backslashes and control characters. */
    for (size_t i = 0; msg[i] && j < sizeof(safe) - 1; i++) {
        char ch = msg[i];
        if (ch != '"' && ch != '\\' && (unsigned char)ch >= 0x20) {
            safe[j++] = ch;
        }
    }
    safe[j] = '\0';
    char line[LINE_LEN];
    snprintf(line, sizeof(line), "{\"t\":\"err\",\"msg\":\"%s\"}", safe);
    hd_out_line(line);
}

static bool same_key(const hd_frame_t *a, const hd_frame_t *b)
{
    return a->sub == b->sub && a->reason == b->reason && a->prot == b->prot && a->ch == b->ch &&
           memcmp(a->src, b->src, 6) == 0 && memcmp(a->dst, b->dst, 6) == 0 &&
           memcmp(a->bssid, b->bssid, 6) == 0;
}

static void print_agg(const agg_t *a)
{
    char src[18], dst[18], bssid[18], reason[12];
    hd_mac_str(a->f.src, src);
    hd_mac_str(a->f.dst, dst);
    hd_mac_str(a->f.bssid, bssid);
    if (a->f.reason >= 0) {
        snprintf(reason, sizeof(reason), "%ld", (long)a->f.reason);
    } else {
        strcpy(reason, "null");
    }
    char line[LINE_LEN + 2 * HD_RAW_MAX + 16];
    int n = snprintf(line, sizeof(line),
             "{\"t\":\"df\",\"sub\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\",\"bssid\":\"%s\",\"reason\":%s,"
             "\"prot\":%s,\"rssi\":%d,\"rssi_min\":%d,\"rssi_max\":%d,\"ch\":%u,\"seq\":%u,\"seq_last\":%u,"
             "\"count\":%lu,\"len\":%u,\"up_ms\":%lu",
             hd_sub_name(a->f.sub), src, dst, bssid, reason, a->f.prot ? "true" : "false", a->rssi_last,
             a->rssi_min, a->rssi_max, a->f.ch, a->f.seq, a->seq_last, (unsigned long)a->count, a->f.len,
             (unsigned long)uptime_ms());
    if (a->f.raw_len > 0 && n > 0 && n < (int)sizeof(line)) {
        n += snprintf(line + n, sizeof(line) - n, ",\"raw\":\"");
        for (int i = 0; i < a->f.raw_len && n < (int)sizeof(line) - 4; i++) {
            n += snprintf(line + n, sizeof(line) - n, "%02x", a->f.raw[i]);
        }
        n += snprintf(line + n, sizeof(line) - n, "\"");
    }
    if (n > 0 && n < (int)sizeof(line) - 1) {
        snprintf(line + n, sizeof(line) - n, "}");
    }
    hd_out_line(line);
    atomic_fetch_add(&s_lines, 1);
}

static void flush_agg(void)
{
    for (int i = 0; i < s_n_agg; i++) {
        print_agg(&s_agg[i]);
    }
    s_n_agg = 0;
}

static void add_frame(const hd_frame_t *f)
{
    for (int i = 0; i < s_n_agg; i++) {
        agg_t *a = &s_agg[i];
        if (same_key(&a->f, f)) {
            a->count++;
            a->rssi_last = f->rssi;
            if (f->rssi < a->rssi_min) a->rssi_min = f->rssi;
            if (f->rssi > a->rssi_max) a->rssi_max = f->rssi;
            a->seq_last = f->seq;
            return;
        }
    }
    if (s_n_agg == AGG_SLOTS) {
        flush_agg(); /* table full (e.g. a flood with many targets): report early */
    }
    agg_t *a = &s_agg[s_n_agg++];
    a->f = *f;
    a->count = 1;
    a->rssi_min = a->rssi_max = a->rssi_last = f->rssi;
    a->seq_last = f->seq;
}

static void print_heartbeat(void)
{
    hd_config_t c;
    hd_config_get(&c);
    uint32_t new_aps, new_rand, data, eap, eap_drop, probes;
    hd_ap_new_counts(&new_aps, &new_rand);
    hd_eap_counts(&data, &eap, &eap_drop, &probes);
    char line[LINE_LEN + 224];
    snprintf(line, sizeof(line),
             "{\"t\":\"hb\",\"node\":\"%s\",\"up_ms\":%lu,\"mgmt\":%u,\"frames\":%u,\"dropped\":%u,\"lines\":%u,"
             "\"out_dropped\":%u,\"ch\":%u,\"n_channels\":%u,\"focus_ch\":%u,\"sweep_s\":%u,\"sweeps\":%u,"
             "\"aps\":%lu,\"new_aps\":%lu,\"new_aps_rand\":%lu,\"joins\":%lu,\"heap\":%lu,"
             "\"data\":%lu,\"eap\":%lu,\"eap_dropped\":%lu,\"probes\":%lu}",
             c.node, (unsigned long)uptime_ms(), atomic_load(&s_mgmt), atomic_load(&s_frames),
             atomic_load(&s_dropped),
             atomic_load(&s_lines), atomic_load(&s_out_drop), atomic_load(&s_ch), c.n_channels,
             hd_focus_channel(), c.sweep_s, atomic_load(&s_sweeps), (unsigned long)hd_ap_count(),
             (unsigned long)new_aps, (unsigned long)new_rand, (unsigned long)hd_sta_count(),
             (unsigned long)xPortGetFreeHeapSize(), (unsigned long)data, (unsigned long)eap,
             (unsigned long)eap_drop, (unsigned long)probes);
    hd_out_line(line);
}

static void report_task(void *arg)
{
    const TickType_t window = pdMS_TO_TICKS(CONFIG_HEIMDALLR_AGG_WINDOW_MS);
    const TickType_t hb_every = pdMS_TO_TICKS(CONFIG_HEIMDALLR_HEARTBEAT_S * 1000);
    TickType_t window_end = xTaskGetTickCount() + window;
    TickType_t next_hb = xTaskGetTickCount() + hb_every;

    for (;;) {
        TickType_t now = xTaskGetTickCount();
        TickType_t wait = (int32_t)(window_end - now) > 0 ? window_end - now : 0;
        hd_frame_t f;
        if (xQueueReceive(s_q, &f, wait) == pdTRUE) {
            add_frame(&f);
            hd_focus_note(&f);
        }
        hd_ap_poll();
        hd_join_poll();
        hd_sta_poll();
        hd_eap_poll();
        now = xTaskGetTickCount();
        if ((int32_t)(now - window_end) >= 0) {
            flush_agg();
            window_end = now + window;
        }
        if ((int32_t)(now - next_hb) >= 0) {
            print_heartbeat();
            next_hb = now + hb_every;
        }
    }
}

void hd_report_start(void)
{
    xTaskCreate(report_task, "hd_report", 4096, NULL, 5, NULL);
}
