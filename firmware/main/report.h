#pragma once

#include <stdint.h>

#include "frame.h"

#include <stdbool.h>

/* Creates the frame queue and output lock and installs the USB driver. Call first. */
void hd_report_init(void);

/* True if the USB serial driver is installed (needed for reading commands). */
bool hd_report_usb_ok(void);

/* Starts the task that aggregates frames and prints df/hb lines. */
void hd_report_start(void);

/*
 * Queues a frame from the Wi-Fi sniffer callback. Never blocks; counts a drop
 * if the queue is full.
 */
void hd_report_submit(const hd_frame_t *f);

/* Writes one complete line to the serial output (thread-safe). Adds the newline. */
void hd_out_line(const char *line);

/* Prints {"t":"hello",...}. */
void hd_report_hello(void);

/* Prints the current settings as {"t":"cfg",...}. */
void hd_report_cfg(void);

/* Prints {"t":"err","msg":...}. */
void hd_report_err(const char *msg);

/* Counts every management frame received cleanly (beacons, probes, ...): a radio health check. */
void hd_report_count_mgmt(void);
uint32_t hd_report_mgmt_count(void);

/* Counts sweep visits to channels outside the plan (heartbeat "sweeps"). */
void hd_report_count_sweep(void);

/* Debug mode adds the raw frame bytes to df lines. Not saved; off after reboot. */
void hd_report_set_debug(bool on);
bool hd_report_debug(void);

/* Channel the radio is currently tuned to (set by the hopper). */
void hd_report_set_channel(uint8_t ch);
uint8_t hd_report_channel(void);
