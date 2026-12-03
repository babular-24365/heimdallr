#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "cJSON.h"

/*
 * Handshakes and saved-network names, for the bridge's PMKID / handshake
 * capture / saved-network leak checks and for Wi-Fi Defense's deep scan.
 *
 * EAPOL (config "eapol", on by default): every unencrypted EAPOL-Key frame of
 * a 4-way handshake becomes a SUMMARY line. Nothing crackable ever leaves the
 * sensor: no nonces, MIC, replay counter, key data or PMKID value.
 *
 *   {"t":"eap","msg":1,"pmkid":true,"sta":"<device>","bssid":"<AP>","to_ap":false,
 *    "ch":11,"rssi":-61,"up_ms":123456}
 *
 *   msg: 1-4, from the Key Information bits (0 = not a 4-way message, e.g.
 *   a group key update). pmkid: message 1 carries a PMKID element (yes/no).
 *   At most 20 lines a second; the rest are counted as "eap_dropped" in hb.
 *
 * Probe requests (config "pnl", OFF by default): only when the owner turned
 * the saved-network leak check on.
 *  - Outside captures: probe requests naming a network, from the devices the
 *    bridge listed with {"cmd":"pnl","macs":[...]} (up to 32; not saved, the
 *    bridge sends the list again after a restart). Each device+name at most
 *    once a minute:
 *      {"t":"probe","sta":"<device>","ss":"<name>","ch":6,"rssi":-58,"up_ms":...}
 *  - In a capture started with "deep":true, every probe request naming a
 *    network becomes a capture line (k 4), see capture.h.
 */

void hd_eap_init(void);

/* From the Wi-Fi callback for every clean data frame. Cheap; never blocks. */
void hd_eap_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t ch);

/* From the Wi-Fi callback for every clean management frame (probe requests). */
void hd_eap_probe_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t ch);

/* From the report task: print queued lines. */
void hd_eap_poll(void);

/* {"cmd":"pnl","macs":["aa:bb:..",...]} */
void hd_eap_pnl_cmd(const cJSON *root);

/* Forget the device list (the leak check was turned off). */
void hd_eap_pnl_clear(void);

/* Re-applies the sniffer's frame filter after a settings change (in main.c):
 * data frames are only received while "eapol" is on. */
void hd_sniffer_apply(void);

/* Heartbeat counters. */
void hd_eap_counts(uint32_t *data, uint32_t *eap, uint32_t *eap_dropped, uint32_t *probes);

/*
 * Pure parser, shared with tests: an unencrypted data frame (802.11 header
 * first) carrying an EAPOL-Key frame. Fills msg (0-4), pmkid, sta, bssid and
 * to_ap, and returns true; false for anything else.
 */
bool hd_parse_eapol(const uint8_t *p, uint32_t len, uint8_t *msg, bool *pmkid, uint8_t sta[6],
                    uint8_t bssid[6], bool *to_ap);

/* A probe request naming a network: fills the device and the name (0-32 bytes). */
bool hd_parse_probe_req(const uint8_t *p, uint32_t len, uint8_t sta[6], char ssid[33], uint8_t *ssid_len);
