#include "sta.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "esp_timer.h"
#include "frame.h"
#include "join.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "report.h"

#define QUEUE_LEN    32
#define RECENT_SLOTS 32
#define RECENT_MS    10000      /* report each device at most this often */

static QueueHandle_t s_q;
static atomic_uint s_count;

/* Only the Wi-Fi task touches this, so it needs no lock. */
static struct {
    uint8_t  mac[6];
    uint32_t ms;
} s_recent[RECENT_SLOTS];

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void hd_sta_init(void)
{
    s_q = xQueueCreate(QUEUE_LEN, sizeof(hd_sta_t));
}

uint32_t hd_sta_count(void)
{
    return atomic_load(&s_count);
}

void hd_sta_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t tuned_ch)
{
    if (s_q == NULL || len < 32 || (p[0] != 0x00 && p[0] != 0x20)) {
        return; /* not an association (0x00) or reassociation (0x20) request */
    }
    uint32_t now = now_ms();
    const uint8_t *mac = p + 10;
    int oldest = 0;
    for (int i = 0; i < RECENT_SLOTS; i++) {
        if (memcmp(s_recent[i].mac, mac, 6) == 0) {
            if (now - s_recent[i].ms < RECENT_MS) {
                return; /* a device retrying its join: once is enough */
            }
            oldest = i;
            break;
        }
        if (s_recent[i].ms < s_recent[oldest].ms) {
            oldest = i;
        }
    }
    hd_sta_t s;
    if (!hd_parse_assoc(p, len, &s)) {
        return;
    }
    memcpy(s_recent[oldest].mac, mac, 6);
    s_recent[oldest].ms = now ? now : 1;
    s.rssi = rssi;
    s.ch = tuned_ch;
    xQueueSend(s_q, &s, 0); /* full queue: drop; the device will join again */
}

void hd_sta_poll(void)
{
    hd_sta_t s;
    while (s_q != NULL && xQueueReceive(s_q, &s, 0) == pdTRUE) {
        if (hd_join_flooding(s.bssid)) {
            continue; /* made-up devices in a join flood: the joins line reports them */
        }
        char mac[18], bssid[18], ssid[33 * 6 + 1], line[400];
        hd_mac_str(s.mac, mac);
        hd_mac_str(s.bssid, bssid);
        hd_json_escape(s.ssid, s.ssid_len, ssid, sizeof(ssid));
        snprintf(line, sizeof(line),
                 "{\"t\":\"sta\",\"sub\":\"%s\",\"mac\":\"%s\",\"bssid\":\"%s\",\"ssid\":\"%s\",\"rsn\":%s,"
                 "\"pmf\":%u,\"sec\":\"%s\",\"rssi\":%d,\"ch\":%u,\"up_ms\":%lu}",
                 s.reassoc ? "reassoc" : "assoc", mac, bssid, ssid, s.rsn ? "true" : "false", s.pmf,
                 hd_sec_name(s.sec), s.rssi, s.ch, (unsigned long)now_ms());
        hd_out_line(line);
        atomic_fetch_add(&s_count, 1);
    }
}
