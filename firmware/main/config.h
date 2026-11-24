#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#define HD_MAX_CHANNELS 48
#define HD_NODE_LEN     24

typedef struct {
    uint8_t  channels[HD_MAX_CHANNELS];
    uint8_t  n_channels;
    uint16_t dwell_ms;
    char     node[HD_NODE_LEN];
} hd_config_t;

/* Loads saved settings from NVS, falling back to Kconfig defaults. */
void hd_config_init(void);

/* Copies the current settings (thread-safe). */
void hd_config_get(hd_config_t *out);

/* Validates, applies and saves new settings. On error, writes a message to err. */
esp_err_t hd_config_set(const hd_config_t *in, char *err, size_t err_len);

/* Erases saved settings and returns to defaults. */
void hd_config_reset(void);

/* Bumped on every change, so the channel hopper can pick up new settings. */
uint32_t hd_config_generation(void);

/* True if this chip can tune to the channel (5 GHz only on chips that support it). */
bool hd_channel_supported(uint8_t ch);
