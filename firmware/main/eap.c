#include "eap.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "esp_timer.h"
#include "frame.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "report.h"

#define EAP_QUEUE    96       /* a busy morning's burst of joins: 17 bytes each, 1.6 KB */
#define EAP_RATE     60       /* eap lines a second: room for a burst of joins, still bounded under a flood */
#define EAP_MAX_LEN  400      /* EAPOL-Key frames are short; bulk data is skipped at this check */
#define PNL_MAX      32       /* devices the bridge asked about */
#define PROBE_QUEUE  16
#define PROBE_SLOTS  64       /* device+name pairs remembered for the once-a-minute limit */
#define PROBE_HOLD_MS 60000

typedef struct {
    uint8_t msg;
    uint8_t pmkid;
    uint8_t to_ap;
    uint8_t ch;
    int8_t  rssi;
    uint8_t sta[6], bssid[6];
} eap_ev_t;

typedef struct {
    uint8_t sta[6];
    uint8_t ch;
    int8_t  rssi;
    uint8_t ssid_len;
    char    ssid[32];
} probe_ev_t;

static QueueHandle_t s_q, s_pq;
static atomic_uint s_data, s_eap, s_eap_drop, s_probes;

/* Owned by the sniffer callback. */
static uint32_t s_win_ms, s_win_n;
static uint32_t s_probe_slot[PROBE_SLOTS];      /* hash of device+name */
static uint32_t s_probe_at[PROBE_SLOTS];

/* The devices whose probe requests are summarized; swapped whole under a lock. */
static portMUX_TYPE s_pnl_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t s_pnl[PNL_MAX][6];
static uint8_t s_pnl_n;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static uint32_t uptime_ms(void)
{
    return now_ms();
}

void hd_eap_init(void)
{
    s_q = xQueueCreate(EAP_QUEUE, sizeof(eap_ev_t));
    s_pq = xQueueCreate(PROBE_QUEUE, sizeof(probe_ev_t));
}

bool hd_parse_eapol(const uint8_t *p, uint32_t len, uint8_t *msg, bool *pmkid, uint8_t sta[6],
                    uint8_t bssid[6], bool *to_ap)
{
    if (len < 24) {
        return false;
    }
    uint8_t fc0 = p[0], fc1 = p[1];
    if (((fc0 >> 2) & 3) != 2 || (fc1 & 0x40)) {
        return false;                       /* not data, or encrypted */
    }
    uint8_t sub = fc0 >> 4;
    if ((sub & 0x04) != 0) {
        return false;                       /* null / QoS null: no payload */
    }
    bool tods = fc1 & 0x01, fromds = fc1 & 0x02;
    uint32_t h = 24;
    if (tods && fromds) {
        h += 6;                             /* 4-address (WDS / mesh) */
    }
    if (sub & 0x08) {
        h += 2;                             /* QoS control */
    }
    if (fc1 & 0x80) {
        h += 4;                             /* HT control (order bit on QoS data) */
    }
    /* LLC/SNAP + ethertype 0x888E, EAPOL header (4), Key Descriptor up to Key Information (3) */
    if (len < h + 8 + 4 + 3) {
        return false;
    }
    const uint8_t *s = p + h;
    if (s[0] != 0xAA || s[1] != 0xAA || s[2] != 0x03 || s[3] || s[4] || s[5] || s[6] != 0x88 || s[7] != 0x8E) {
        return false;
    }
    const uint8_t *e = s + 8;
    if (e[1] != 3) {
        return false;                       /* EAPOL type 3 = EAPOL-Key */
    }
    const uint8_t *k = e + 4;
    uint32_t klen = len - (uint32_t)(k - p);
    uint16_t info = (uint16_t)((k[1] << 8) | k[2]);
    bool mic = info & 0x0100, secure = info & 0x0200, ack = info & 0x0080;
    uint8_t m = 0;
    if (ack && !mic) {
        m = 1;
    } else if (mic && !ack && !secure) {
        m = 2;
    } else if (ack && mic && secure) {
        m = 3;
    } else if (mic && !ack && secure) {
        m = 4;
    }
    bool has_pmkid = false;
    if (m == 1 && klen >= 95) {
        uint32_t kdl = (uint32_t)((k[93] << 8) | k[94]);
        const uint8_t *kd = k + 95;
        uint32_t avail = klen - 95;
        if (kdl > avail) {
            kdl = avail;
        }
        for (uint32_t i = 0; i + 6 <= kdl;) {
            if (kd[i] == 0xDD && kd[i + 2] == 0x00 && kd[i + 3] == 0x0F && kd[i + 4] == 0xAC && kd[i + 5] == 0x04) {
                has_pmkid = true;           /* PMKID KDE: noted, never copied */
                break;
            }
            i += 2u + kd[i + 1];
        }
    }
    const uint8_t *a1 = p + 4, *a2 = p + 10, *a3 = p + 16;
    if (tods && !fromds) {                  /* device -> AP */
        memcpy(bssid, a1, 6);
        memcpy(sta, a2, 6);
        *to_ap = true;
    } else if (fromds && !tods) {           /* AP -> device */
        memcpy(bssid, a2, 6);
        memcpy(sta, a1, 6);
        *to_ap = false;
    } else {                                /* ad hoc / WDS: best effort */
        memcpy(bssid, a3, 6);
        memcpy(sta, a2, 6);
        *to_ap = false;
    }
    *msg = m;
    *pmkid = has_pmkid;
    return true;
}

void hd_eap_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t ch)
{
    atomic_fetch_add(&s_data, 1);
    if (s_q == NULL || len < 24 || len > EAP_MAX_LEN || (p[1] & 0x40)) {
        return;                             /* encrypted or long: not a handshake frame */
    }
    eap_ev_t ev;
    bool pmkid, to_ap;
    if (!hd_parse_eapol(p, len, &ev.msg, &pmkid, ev.sta, ev.bssid, &to_ap)) {
        return;
    }
    atomic_fetch_add(&s_eap, 1);
    uint32_t now = now_ms();
    if (now - s_win_ms >= 1000) {
        s_win_ms = now;
        s_win_n = 0;
    }
    if (s_win_n >= EAP_RATE) {
        atomic_fetch_add(&s_eap_drop, 1);
        return;
    }
    ev.pmkid = pmkid;
    ev.to_ap = to_ap;
    ev.rssi = rssi;
    ev.ch = ch;
    if (xQueueSend(s_q, &ev, 0) != pdTRUE) {
        atomic_fetch_add(&s_eap_drop, 1);
        return;
    }
    s_win_n++;
}

bool hd_parse_probe_req(const uint8_t *p, uint32_t len, uint8_t sta[6], char ssid[33], uint8_t *ssid_len)
{
    if (len < 26 || p[0] != 0x40 || p[24] != 0 || p[25] == 0 || p[25] > 32 || 26u + p[25] > len) {
        return false;                       /* not a probe request, or no network name (wildcard) */
    }
    memcpy(sta, p + 10, 6);
    *ssid_len = p[25];
    memcpy(ssid, p + 26, p[25]);
    ssid[p[25]] = '\0';
    return true;
}

static uint32_t pair_hash(const uint8_t sta[6], const char *ssid, uint8_t n)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) {
        h = (h ^ sta[i]) * 16777619u;
    }
    for (uint8_t i = 0; i < n; i++) {
        h = (h ^ (uint8_t)ssid[i]) * 16777619u;
    }
    return h ? h : 1;
}

void hd_eap_probe_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t ch)
{
    if (s_pq == NULL || len < 26 || p[0] != 0x40 || s_pnl_n == 0) {
        return;
    }
    probe_ev_t ev;
    char ssid[33];
    if (!hd_parse_probe_req(p, len, ev.sta, ssid, &ev.ssid_len)) {
        return;
    }
    bool listed = false;
    portENTER_CRITICAL(&s_pnl_mux);
    for (uint8_t i = 0; i < s_pnl_n; i++) {
        if (memcmp(s_pnl[i], ev.sta, 6) == 0) {
            listed = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_pnl_mux);
    if (!listed) {
        return;                             /* not one of the owner's devices: never leaves the sensor */
    }
    uint32_t now = now_ms(), h = pair_hash(ev.sta, ssid, ev.ssid_len);
    int free_i = -1, old_i = 0;
    for (int i = 0; i < PROBE_SLOTS; i++) {
        if (s_probe_slot[i] == h) {
            if (now - s_probe_at[i] < PROBE_HOLD_MS) {
                return;                     /* this device asked for this name in the last minute */
            }
            free_i = i;
            break;
        }
        if (s_probe_slot[i] == 0 && free_i < 0) {
            free_i = i;
        }
        if (s_probe_at[i] < s_probe_at[old_i]) {
            old_i = i;
        }
    }
    int slot = free_i >= 0 ? free_i : old_i;
    s_probe_slot[slot] = h;
    s_probe_at[slot] = now;
    memcpy(ev.ssid, ssid, ev.ssid_len);
    ev.ch = ch;
    ev.rssi = rssi;
    if (xQueueSend(s_pq, &ev, 0) == pdTRUE) {
        atomic_fetch_add(&s_probes, 1);
    }
}

void hd_eap_poll(void)
{
    eap_ev_t ev;
    while (s_q != NULL && xQueueReceive(s_q, &ev, 0) == pdTRUE) {
        char sta[18], bssid[18], line[200];
        hd_mac_str(ev.sta, sta);
        hd_mac_str(ev.bssid, bssid);
        snprintf(line, sizeof(line),
                 "{\"t\":\"eap\",\"msg\":%u,\"pmkid\":%s,\"sta\":\"%s\",\"bssid\":\"%s\",\"to_ap\":%s,\"ch\":%u,"
                 "\"rssi\":%d,\"up_ms\":%lu}",
                 ev.msg, ev.pmkid ? "true" : "false", sta, bssid, ev.to_ap ? "true" : "false", ev.ch, ev.rssi,
                 (unsigned long)uptime_ms());
        hd_out_line(line);
    }
    probe_ev_t pe;
    while (s_pq != NULL && xQueueReceive(s_pq, &pe, 0) == pdTRUE) {
        char sta[18], ss[32 * 6 + 1], line[320];
        hd_mac_str(pe.sta, sta);
        hd_json_escape(pe.ssid, pe.ssid_len, ss, sizeof(ss));
        snprintf(line, sizeof(line), "{\"t\":\"probe\",\"sta\":\"%s\",\"ss\":\"%s\",\"ch\":%u,\"rssi\":%d,\"up_ms\":%lu}",
                 sta, ss, pe.ch, pe.rssi, (unsigned long)uptime_ms());
        hd_out_line(line);
    }
}

static bool parse_mac(const char *s, uint8_t out[6])
{
    unsigned v[6];
    if (s == NULL || strlen(s) != 17 ||
        sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; i++) {
        out[i] = (uint8_t)v[i];
    }
    return true;
}

void hd_eap_pnl_cmd(const cJSON *root)
{
    const cJSON *macs = cJSON_GetObjectItemCaseSensitive(root, "macs");
    if (!cJSON_IsArray(macs)) {
        hd_report_err("pnl: macs must be an array");
        return;
    }
    uint8_t list[PNL_MAX][6];
    uint8_t n = 0;
    const cJSON *it;
    cJSON_ArrayForEach(it, macs) {
        if (n == PNL_MAX) {
            break;                          /* the bridge sends its most active devices first */
        }
        if (!cJSON_IsString(it) || !parse_mac(it->valuestring, list[n])) {
            hd_report_err("pnl: each mac must be aa:bb:cc:dd:ee:ff");
            return;
        }
        n++;
    }
    hd_config_t c;
    hd_config_get(&c);
    portENTER_CRITICAL(&s_pnl_mux);
    memcpy(s_pnl, list, sizeof(list));
    s_pnl_n = c.pnl ? n : 0;                /* leak check off: the list stays empty */
    portEXIT_CRITICAL(&s_pnl_mux);
    char line[64];
    snprintf(line, sizeof(line), "{\"t\":\"pnl\",\"devices\":%u}", c.pnl ? n : 0);
    hd_out_line(line);
}

void hd_eap_pnl_clear(void)
{
    portENTER_CRITICAL(&s_pnl_mux);
    s_pnl_n = 0;
    portEXIT_CRITICAL(&s_pnl_mux);
}

void hd_eap_counts(uint32_t *data, uint32_t *eap, uint32_t *eap_dropped, uint32_t *probes)
{
    *data = atomic_load(&s_data);
    *eap = atomic_load(&s_eap);
    *eap_dropped = atomic_load(&s_eap_drop);
    *probes = atomic_load(&s_probes);
}
