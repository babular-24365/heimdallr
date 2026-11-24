#pragma once

/*
 * Status LED, driven with PWM so it fades rather than blinks:
 *   - Online and hearing Wi-Fi traffic: a "lub-dub" heartbeat about once a second.
 *   - Online but no management frames for 15 s: one slow, dim pulse every 3 s
 *     (the radio is running but hears nothing on its channels).
 *   - Off: firmware not running (or the LED is disabled in menuconfig).
 */
void hd_led_start(void);
