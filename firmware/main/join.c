#include "join.h"

#include <stdio.h>
#include <string.h>

#include "esp_timer.h"
#include "frame.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "report.h"

#define QUEUE_LEN     64
#define SLOTS         8          /* APs counted at once */
#define SENDERS_MAX   32         /* distinct senders tracked per AP */
#define WINDOW_MS     10000
#define JOIN_FRAMES   50         /* requests in the window ...              */
#define JOIN_SENDERS  20         /* ... from at least this many devices     */
#define REPORT_MS     60000      /* at most one joins line a minute per AP  */
#define FLOOD_HOLD_MS 60000      /* sta lines held back this long after     */

typedef struct {
    uint8_t bssid[6];
    uint8_t sender[6];
    int8_t  rssi;
    uint8_t ch;
} join_ev_t;

typedef struct {
    uint8_t  bssid[6];
    bool     used;
    uint8_t  ch;
    int8_t   rssi;
    uint32_t start;              /* window start */
    uint32_t last;               /* last request */
    uint16_t frames;
    uint8_t  n_senders;
    uint8_t  n_random;
    uint32_t senders[SENDERS_MAX];
    uint32_t reported;           /* last joins line, 0 = never */
    uint32_t flood_until;
} slot_t;

static QueueHandle_t s_q;
static slot_t s_slots[SLOTS];

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void hd_join_init(void)
{
    s_q = xQueueCreate(QUEUE_LEN, sizeof(join_ev_t));
}

void hd_join_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t tuned_ch)
{
    if (s_q == NULL || len < 28 || (p[0] != 0xB0 && p[0] != 0x00 && p[0] != 0x20)) {
        return; /* not an authentication (0xB0), association (0x00) or reassociation (0x20) request */
    }
    join_ev_t ev;
    if (!hd_parse_join(p, len, ev.bssid, ev.sender)) {
        return;
    }
    ev.rssi = rssi;
    ev.ch = tuned_ch;
    xQueueSend(s_q, &ev, 0); /* full queue in a flood: drop; the count still gets there */
}

static uint32_t mac_hash(const uint8_t m[6])
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) {
        h = (h ^ m[i]) * 16777619u;
    }
    return h;
}

static slot_t *find_slot(const uint8_t bssid[6], uint32_t now)
{
    slot_t *free_slot = NULL, *oldest = NULL;
    for (int i = 0; i < SLOTS; i++) {
        slot_t *s = &s_slots[i];
        if (s->used && memcmp(s->bssid, bssid, 6) == 0) {
            return s;
        }
        if (!s->used && free_slot == NULL) {
            free_slot = s;
        }
        if (s->used && (int32_t)(now - s->flood_until) >= 0 && (oldest == NULL || s->last < oldest->last)) {
            oldest = s;   /* reuse the quietest AP that isn't being flooded */
        }
    }
    slot_t *s = free_slot ? free_slot : oldest;
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
        memcpy(s->bssid, bssid, 6);
        s->used = true;
        s->start = now;
    }
    return s;
}

static void count(const join_ev_t *ev, uint32_t now)
{
    slot_t *s = find_slot(ev->bssid, now);
    if (s == NULL) {
        return;
    }
    if (now - s->start >= WINDOW_MS) {
        s->start = now;
        s->frames = 0;
        s->n_senders = s->n_random = 0;
    }
    s->last = now;
    s->ch = ev->ch;
    s->rssi = ev->rssi;
    if (s->frames < 65535) {
        s->frames++;
    }
    uint32_t h = mac_hash(ev->sender);
    bool seen = false;
    for (uint8_t i = 0; i < s->n_senders; i++) {
        if (s->senders[i] == h) {
            seen = true;
            break;
        }
    }
    if (!seen && s->n_senders < SENDERS_MAX) {
        s->senders[s->n_senders++] = h;
        if (ev->sender[0] & 0x02) {
            s->n_random++;
        }
    }
    if (s->frames >= JOIN_FRAMES && s->n_senders >= JOIN_SENDERS) {
        s->flood_until = now + FLOOD_HOLD_MS;
        if (s->reported == 0 || now - s->reported >= REPORT_MS) {
            s->reported = now ? now : 1;
            char bssid[18], line[200];
            hd_mac_str(s->bssid, bssid);
            snprintf(line, sizeof(line),
                     "{\"t\":\"joins\",\"bssid\":\"%s\",\"ch\":%u,\"frames\":%u,\"senders\":%u,\"random\":%u,"
                     "\"rssi\":%d,\"secs\":%u}",
                     bssid, s->ch, s->frames, s->n_senders, s->n_random, s->rssi, WINDOW_MS / 1000);
            hd_out_line(line);
        }
    }
}

void hd_join_poll(void)
{
    join_ev_t ev;
    uint32_t now = now_ms();
    while (s_q != NULL && xQueueReceive(s_q, &ev, 0) == pdTRUE) {
        count(&ev, now);
    }
}

bool hd_join_flooding(const uint8_t bssid[6])
{
    uint32_t now = now_ms();
    for (int i = 0; i < SLOTS; i++) {
        const slot_t *s = &s_slots[i];
        if (s->used && memcmp(s->bssid, bssid, 6) == 0) {
            return s->flood_until != 0 && (int32_t)(now - s->flood_until) < 0;
        }
    }
    return false;
}
