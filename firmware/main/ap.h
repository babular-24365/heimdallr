#pragma once

#include <stdint.h>

/*
 * AP learning: names each AP radio (BSSID) from its beacons, so a bridge can
 * label deauth senders and BSSIDs with no configuration.
 *
 * The sniffer callback hands every management frame to hd_ap_sniff(), which
 * ignores everything but beacons and probe responses and passes on at most one
 * frame per BSSID every few seconds. The report task keeps a table of up to
 * HD_AP_MAX radios and prints a line when a radio is first heard, when its
 * name, channel or security changes, and every 10 minutes as a refresh:
 *
 *   {"t":"ap","bssid":"aa:bb:cc:dd:ee:ff","ssid":"Office","hidden":false,"ch":36,
 *    "rssi":-58,"sec":"wpa2","pmf":1,"why":"new|changed|refresh|dump","up_ms":123}
 *
 * pmf: 0 none, 1 capable, 2 required. A hidden network's name is kept once a
 * probe response reveals it. {"cmd":"aps"} prints the whole table (why "dump").
 */

#define HD_AP_MAX 128

void hd_ap_init(void);

/* From the Wi-Fi callback: cheap filter, rate limit and queue. Never blocks. */
void hd_ap_sniff(const uint8_t *payload, uint32_t len, int8_t rssi, uint8_t tuned_ch);

/* From the report task: drain the queue, update the table, print lines. */
void hd_ap_poll(void);

/* From any task: ask the report task to print the whole table. */
void hd_ap_request_dump(void);

/* Radios in the table. */
uint32_t hd_ap_count(void);
