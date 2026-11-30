#pragma once

#include <stdbool.h>
#include <stdint.h>

/*
 * Join floods: tools that flood an AP with authentication or association
 * requests from made-up devices, filling its client table so real devices
 * can't join. Counts those requests per AP over 10 s:
 *
 *   {"t":"joins","bssid":"aa:bb:cc:dd:ee:ff","ch":6,"frames":312,"senders":32,
 *    "random":30,"rssi":-48,"secs":10}
 *
 * printed when an AP gets at least JOIN_FRAMES requests from at least
 * JOIN_SENDERS different devices in 10 s, at most once a minute per AP.
 * senders stops counting at 32. While an AP is being flooded, its join
 * requests aren't printed as "sta" lines, so made-up devices don't fill the
 * bridge's device list.
 */

void hd_join_init(void);

/* From the Wi-Fi callback: cheap filter and queue. Never blocks. */
void hd_join_sniff(const uint8_t *payload, uint32_t len, int8_t rssi, uint8_t tuned_ch);

/* From the report task: count queued requests and print floods. */
void hd_join_poll(void);

/* From the report task: true while this AP is being flooded (and a minute after). */
bool hd_join_flooding(const uint8_t bssid[6]);
