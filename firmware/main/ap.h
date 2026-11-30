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
 * name, channel or security changes, every 10 minutes as a refresh, when it
 * stops beaconing ("gone") and when it's heard again ("back"):
 *
 *   {"t":"ap","bssid":"aa:bb:cc:dd:ee:ff","ssid":"Office","hidden":false,"ch":36,
 *    "rssi":-58,"rssi_avg":-57,"rssi_dev":2,"rssi_n":40,"sec":"wpa2","pmf":1,
 *    "wps":0,"wps_locked":false,"tkip":false,"ft":false,
 *    "why":"new|changed|refresh|gone|back|dump|dump_gone","age_ms":4100,
 *    "down_ms":74000,"up_ms":123}
 *
 * pmf: 0 none, 1 capable, 2 required. wps: 0 off, 1 on, 2 on and accepting a
 * device right now (someone pressed the button). tkip: TKIP still allowed.
 * ft: 802.11r fast roaming.
 *
 * Also printed:
 *   {"t":"karma","bssid":…,"ch":6,"names":4,"rssi":-60,"secs":60}
 *       one radio used this many different network names within a minute (a
 *       real radio uses one); at most once a minute per radio. The names
 *       aren't printed. Its ap line keeps the first name.
 *   {"t":"csa","bssid":…,"ssid":…,"ch":36,"to":100,"count":5,"src":"beacon|action","rssi":-55,"stayed":false}
 *       a channel switch announcement from (or claiming to be from) a radio
 *   {"t":"csa",…,"stayed":true,"after_ms":12000}
 *       the radio was still beaconing on the old channel this long after the
 *       announced switch: the announcement was fake
 * In a beacon flood (more than 30 radios first heard in a minute), new radios
 * with random addresses are counted but not stored or printed; the heartbeat's
 * new_aps / new_aps_rand give the counts for the last full minute. A hidden network's name is kept once a
 * probe response reveals it. {"cmd":"aps"} prints the whole table (why "dump",
 * or "dump_gone" for a radio reported gone).
 *
 * age_ms: how long ago the radio was last heard. rssi_avg / rssi_dev / rssi_n:
 * the signal baseline from its own beacons (running average and mean absolute
 * deviation in dB, over rssi_n samples; about the last minute counts most).
 * gone: silent for 20 s while the sensor listened on its channel for 3 s; a
 * radio on a channel the sensor isn't visiting is never called gone, nor one
 * weaker than -80 dBm or with fewer than 3 beacons in its baseline (radios at
 * the edge of range miss beacons), nor a Wi-Fi Direct group ("DIRECT-..."),
 * whose beacons come and go by design. rssi_avg / rssi_dev are null until the
 * first beacon (a radio first heard through a probe response).
 * down_ms (why "back" only): how long it was silent.
 */

#define HD_AP_MAX 128

void hd_ap_init(void);

/* From the channel hopper: the radio listened on `ch` for `ms`. */
void hd_ap_listened(uint8_t ch, uint32_t ms);

/* From the Wi-Fi callback: cheap filter, rate limit and queue. Never blocks. */
void hd_ap_sniff(const uint8_t *payload, uint32_t len, int8_t rssi, uint8_t tuned_ch);

/* From the report task: drain the queue, update the table, print lines. */
void hd_ap_poll(void);

/* From any task: ask the report task to print the whole table. */
void hd_ap_request_dump(void);

/* Radios in the table. */
uint32_t hd_ap_count(void);

/* Radios first heard in the last full minute, and how many had random addresses. */
void hd_ap_new_counts(uint32_t *n, uint32_t *rand);
