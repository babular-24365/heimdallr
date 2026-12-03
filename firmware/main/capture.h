#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "cJSON.h"

/*
 * Capture: for a window of seconds, print one short line per management frame
 * of interest, for Ragnar's Wi-Fi Defense tab (it uses the sensor in place of a
 * USB monitor adapter). The sensor keeps doing its own work meanwhile.
 *
 * {"cmd":"capture","s":15,"ch":0,"id":"abc123"}   ch 0 = keep the channel plan
 * {"cmd":"capture",...,"deep":true}               also probe requests naming a network (k 4, with
 *                                                  "ss"), only when the leak check ("pnl") is on.
 *                                                  Handshakes come as eap lines (eap.h) meanwhile.
 * {"cmd":"capture","off":true}                     end the current capture now
 *
 * {"t":"fstart","id":"abc123","s":15,"ch":0,"deep":false,"eapol":true,"probes":false}
 * {"t":"f","k":12,"s":"<sender>","d":"<receiver>","b":"<bssid>","ch":6,"r":-61,"ms":1234,"p":1,"rc":7}
 *     k: management subtype (0 assoc req, 2 reassoc req, 5 probe response,
 *        8 beacon, 10 disassoc, 11 auth, 12 deauth); p: protected frame;
 *     rc: reason code (deauth/disassoc, unprotected only); ms: since the start.
 *     Beacons and probe responses add "ss" (network name) and "sec"; beacons
 *     are limited to one per radio per second, and "n" says how many beacons
 *     the line stands for.
 * {"t":"fdone","id":"abc123","lines":N,"dropped":D,"secs":15,"ch":0,"chs":[1,6,11],"why":"done|off"}
 *
 * At most 400 lines a second; beacons are dropped first (from 300 a second).
 * Dropped frames are counted in "dropped".
 */

void hd_capture_init(void);

/* Handles {"cmd":"capture",...}. */
void hd_capture_cmd(const cJSON *root);

/* Called from the sniffer callback for every clean management frame. Cheap when no capture runs. */
void hd_capture_sniff(const uint8_t *p, uint32_t len, int8_t rssi, uint8_t ch);
