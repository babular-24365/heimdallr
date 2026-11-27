/*
 * Heimdallr: passive Wi-Fi deauthentication / disassociation sensor.
 *
 * Listens in promiscuous mode (receive only, never transmits), picks out
 * deauth and disassoc frames, and prints one JSON object per line over USB.
 */
#include <stdio.h>
#include <string.h>

#include "ap.h"
#include "cmd.h"
#include "config.h"
#include "esp_event.h"
#include "esp_wifi.h"
#include "focus.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "frame.h"
#include "led.h"
#include "nvs_flash.h"
#include "report.h"
#include "sta.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"

static void sniff_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (type != WIFI_PKT_MGMT) {
        return;
    }
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    if (pkt->rx_ctrl.rx_state != 0) {
        return; /* the radio flagged this frame as received with errors */
    }
    hd_report_count_mgmt();
    hd_ap_sniff(pkt->payload, pkt->rx_ctrl.sig_len, (int8_t)pkt->rx_ctrl.rssi, hd_report_channel());
    hd_sta_sniff(pkt->payload, pkt->rx_ctrl.sig_len, (int8_t)pkt->rx_ctrl.rssi, hd_report_channel());
    hd_frame_t f;
    if (!hd_parse_deauth(pkt->payload, pkt->rx_ctrl.sig_len, &f)) {
        return;
    }
    f.rssi = (int8_t)pkt->rx_ctrl.rssi;
    f.ch = hd_report_channel(); /* the channel we tuned to; works on both bands */
    f.len = (uint16_t)pkt->rx_ctrl.sig_len;
    if (hd_report_debug()) {
        f.raw_len = (uint8_t)(f.len < HD_RAW_MAX ? f.len : HD_RAW_MAX);
        memcpy(f.raw, pkt->payload, f.raw_len);
    }
    hd_report_submit(&f);
}

static esp_err_t tune(uint8_t ch)
{
    esp_err_t err = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    if (err == ESP_OK) {
        hd_report_set_channel(ch);
    } else {
        char msg[80];
        snprintf(msg, sizeof(msg), "channel %u rejected (%s)", ch, esp_err_to_name(err));
        hd_report_err(msg);
    }
    return err;
}

#define POLL_MS 50 /* how often the hopper checks for a focus or settings change */

static void hop_task(void *arg)
{
    hd_config_t c;
    uint32_t gen = hd_config_generation() + 1; /* force a first load */
    uint8_t bad[HD_MAX_CHANNELS] = {0};        /* channels the radio rejected */
    int i = 0;

    for (;;) {
        if (gen != hd_config_generation()) {
            gen = hd_config_generation();
            hd_config_get(&c);
            memset(bad, 0, sizeof(bad));
            i = 0;
        }

        /* A focus (auto or manual) overrides the channel plan until it ends. */
        uint8_t fch = hd_focus_channel();
        if (fch != 0) {
            if (hd_report_channel() != fch && tune(fch) != ESP_OK) {
                hd_focus_stop("rejected");
            }
            vTaskDelay(pdMS_TO_TICKS(POLL_MS));
            hd_ap_listened(hd_report_channel(), POLL_MS);
            continue;
        }

        if (!bad[i] && hd_report_channel() != c.channels[i]) {
            if (tune(c.channels[i]) != ESP_OK) {
                bad[i] = 1; /* skip it from now on */
            }
        }

        if (c.n_channels == 1 && !bad[0]) {
            /* Locked to one channel: wait for a settings change or a manual focus. */
            while (gen == hd_config_generation() && hd_focus_channel() == 0) {
                vTaskDelay(pdMS_TO_TICKS(POLL_MS * 4));
                hd_ap_listened(hd_report_channel(), POLL_MS * 4);
            }
            continue;
        }

        if (!bad[i]) {
            /* Dwell, but react quickly if a focus starts or the settings change. */
            for (uint32_t waited = 0; waited < c.dwell_ms; waited += POLL_MS) {
                uint32_t step = c.dwell_ms - waited < POLL_MS ? c.dwell_ms - waited : POLL_MS;
                vTaskDelay(pdMS_TO_TICKS(step));
                hd_ap_listened(hd_report_channel(), step);
                if (gen != hd_config_generation() || hd_focus_channel() != 0) {
                    break;
                }
            }
        } else {
            vTaskDelay(pdMS_TO_TICKS(20)); /* rejected channel: move on without spinning */
        }
        if (gen == hd_config_generation()) {
            i = (i + 1) % c.n_channels;
        }
    }
}

static void wifi_start_sniffer(void)
{
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));

    esp_err_t err = esp_wifi_set_country_code(CONFIG_HEIMDALLR_COUNTRY, false);
    if (err != ESP_OK) {
        hd_report_err("country code rejected; using the chip default");
    }

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL));
    ESP_ERROR_CHECK(esp_wifi_start());

#if SOC_WIFI_SUPPORT_5G
    err = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
    if (err != ESP_OK) {
        char msg[80];
        snprintf(msg, sizeof(msg), "dual-band mode failed (%s); 5 GHz channels may be rejected",
                 esp_err_to_name(err));
        hd_report_err(msg);
    }
#endif

    wifi_promiscuous_filter_t filter = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filter));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(sniff_cb));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
}

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    hd_report_init();
    hd_ap_init();
    hd_sta_init();
    hd_config_init();
    hd_cmd_start();

    hd_report_hello();
    hd_report_cfg();

    wifi_start_sniffer();
    hd_report_start();
    xTaskCreate(hop_task, "hd_hop", 3072, NULL, 6, NULL);
    hd_led_start(); /* only once the sniffer is running, so a pulsing LED means "online" */
}
