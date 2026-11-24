#pragma once

/*
 * Reads newline-delimited JSON commands from the USB serial port:
 *   {"cmd":"hello"}                     -> hello line
 *   {"cmd":"get"}                       -> cfg line
 *   {"cmd":"set","channels":[1,6,36],"dwell_ms":250,"node":"c5-lobby"}
 *                                       -> saves, then cfg line (any field optional)
 *   {"cmd":"reset"}                     -> back to defaults, then cfg line
 */
void hd_cmd_start(void);
