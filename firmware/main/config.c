#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"

#define NVS_NS "heimdallr"

static hd_config_t s_cfg;
static SemaphoreHandle_t s_lock;
static volatile uint32_t s_gen;

bool hd_channel_supported(uint8_t ch)
{
    if (ch >= 1 && ch <= 14) {
        return true;
    }
#if SOC_WIFI_SUPPORT_5G
    if (ch >= 32 && ch <= 177) {
        return true;
    }
#endif
    return false;
}

static void parse_channel_list(const char *s, hd_config_t *c)
{
    c->n_channels = 0;
    while (*s && c->n_channels < HD_MAX_CHANNELS) {
        char *end;
        long v = strtol(s, &end, 10);
        if (end == s) {
            s++;
            continue;
        }
        if (v > 0 && v < 256 && hd_channel_supported((uint8_t)v)) {
            c->channels[c->n_channels++] = (uint8_t)v;
        }
        s = end;
    }
}

static void load_defaults(hd_config_t *c)
{
    memset(c, 0, sizeof(*c));
    parse_channel_list(CONFIG_HEIMDALLR_CHANNELS, c);
    if (c->n_channels == 0) {
        c->channels[0] = 6;
        c->n_channels = 1;
    }
    c->dwell_ms = CONFIG_HEIMDALLR_DWELL_MS;
    c->focus_frames = CONFIG_HEIMDALLR_FOCUS_FRAMES;
    c->focus_secs = CONFIG_HEIMDALLR_FOCUS_SECS;
    c->sweep_s = CONFIG_HEIMDALLR_SWEEP_S;
    c->eapol = true;
    c->pnl = false;

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(c->node, sizeof(c->node), "heimdallr-%02x%02x%02x", mac[3], mac[4], mac[5]);
}

static void save(const hd_config_t *c)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    nvs_set_blob(h, "ch", c->channels, c->n_channels);
    nvs_set_u16(h, "dwell", c->dwell_ms);
    nvs_set_str(h, "node", c->node);
    nvs_set_u16(h, "ffr", c->focus_frames);
    nvs_set_u16(h, "fsec", c->focus_secs);
    nvs_set_u16(h, "swp", c->sweep_s);
    nvs_set_u8(h, "eap", c->eapol ? 1 : 0);
    nvs_set_u8(h, "pnl", c->pnl ? 1 : 0);
    nvs_commit(h);
    nvs_close(h);
}

void hd_config_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    load_defaults(&s_cfg);

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return; /* nothing saved yet */
    }
    uint8_t ch[HD_MAX_CHANNELS];
    size_t n = sizeof(ch);
    if (nvs_get_blob(h, "ch", ch, &n) == ESP_OK && n > 0) {
        uint8_t kept = 0;
        for (size_t i = 0; i < n; i++) {
            if (hd_channel_supported(ch[i])) {
                s_cfg.channels[kept++] = ch[i];
            }
        }
        if (kept > 0) {
            s_cfg.n_channels = kept;
        }
    }
    uint16_t dwell;
    if (nvs_get_u16(h, "dwell", &dwell) == ESP_OK && dwell >= 50 && dwell <= 10000) {
        s_cfg.dwell_ms = dwell;
    }
    size_t len = sizeof(s_cfg.node);
    char node[HD_NODE_LEN];
    if (nvs_get_str(h, "node", node, &len) == ESP_OK && node[0] != '\0') {
        strlcpy(s_cfg.node, node, sizeof(s_cfg.node));
    }
    uint16_t v;
    if (nvs_get_u16(h, "ffr", &v) == ESP_OK) {
        s_cfg.focus_frames = v;
    }
    if (nvs_get_u16(h, "fsec", &v) == ESP_OK && v >= HD_FOCUS_SECS_MIN && v <= HD_FOCUS_SECS_MAX) {
        s_cfg.focus_secs = v;
    }
    if (nvs_get_u16(h, "swp", &v) == ESP_OK && (v == 0 || (v >= HD_SWEEP_S_MIN && v <= HD_SWEEP_S_MAX))) {
        s_cfg.sweep_s = v;
    }
    uint8_t b;
    if (nvs_get_u8(h, "eap", &b) == ESP_OK) {
        s_cfg.eapol = b != 0;
    }
    if (nvs_get_u8(h, "pnl", &b) == ESP_OK) {
        s_cfg.pnl = b != 0;
    }
    nvs_close(h);
}

void hd_config_get(hd_config_t *out)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *out = s_cfg;
    xSemaphoreGive(s_lock);
}

esp_err_t hd_config_set(const hd_config_t *in, char *err, size_t err_len)
{
    if (in->n_channels == 0 || in->n_channels > HD_MAX_CHANNELS) {
        snprintf(err, err_len, "channels: need 1-%d entries", HD_MAX_CHANNELS);
        return ESP_ERR_INVALID_ARG;
    }
    for (int i = 0; i < in->n_channels; i++) {
        if (!hd_channel_supported(in->channels[i])) {
            snprintf(err, err_len, "channel %u not supported on this chip", in->channels[i]);
            return ESP_ERR_INVALID_ARG;
        }
    }
    if (in->dwell_ms < 50 || in->dwell_ms > 10000) {
        snprintf(err, err_len, "dwell_ms: must be 50-10000");
        return ESP_ERR_INVALID_ARG;
    }
    if (in->node[0] == '\0') {
        snprintf(err, err_len, "node: must not be empty");
        return ESP_ERR_INVALID_ARG;
    }
    if (in->focus_secs < HD_FOCUS_SECS_MIN || in->focus_secs > HD_FOCUS_SECS_MAX) {
        snprintf(err, err_len, "focus_secs: must be %d-%d", HD_FOCUS_SECS_MIN, HD_FOCUS_SECS_MAX);
        return ESP_ERR_INVALID_ARG;
    }
    if (in->sweep_s != 0 && (in->sweep_s < HD_SWEEP_S_MIN || in->sweep_s > HD_SWEEP_S_MAX)) {
        snprintf(err, err_len, "sweep_s: must be 0 (off) or %d-%d", HD_SWEEP_S_MIN, HD_SWEEP_S_MAX);
        return ESP_ERR_INVALID_ARG;
    }

    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_cfg = *in;
    s_cfg.node[HD_NODE_LEN - 1] = '\0';
    save(&s_cfg);
    s_gen++;
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

void hd_config_reset(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_all(h);
        nvs_commit(h);
        nvs_close(h);
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    load_defaults(&s_cfg);
    s_gen++;
    xSemaphoreGive(s_lock);
}

uint32_t hd_config_generation(void)
{
    return s_gen;
}
