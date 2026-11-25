#pragma once

#include <stdint.h>

/*
 * Join requests: what each device says about itself when it joins or roams to
 * an AP (association / reassociation request). The key fact is the device's own
 * PMF support, which tells whether it would still connect if the network
 * required PMF ("PMF readiness").
 *
 *   {"t":"sta","sub":"assoc|reassoc","mac":"aa:bb:cc:dd:ee:ff","bssid":"...",
 *    "ssid":"Office","rsn":true,"pmf":1,"sec":"wpa2","rssi":-61,"ch":36,"up_ms":123}
 *
 * pmf: 0 not supported, 1 supported, 2 required by the device. rsn false means
 * the device joined without WPA2/WPA3 (open or old WPA), where PMF doesn't apply.
 * Each device is reported at most once every few seconds. A device only shows up
 * when it joins or roams while the node is listening on that channel.
 */

void hd_sta_init(void);

/* From the Wi-Fi callback: cheap filter, rate limit and queue. Never blocks. */
void hd_sta_sniff(const uint8_t *payload, uint32_t len, int8_t rssi, uint8_t tuned_ch);

/* From the report task: print queued join requests. */
void hd_sta_poll(void);

/* Join requests printed since boot. */
uint32_t hd_sta_count(void);
