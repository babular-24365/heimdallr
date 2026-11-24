#include "led.h"

#include <stdint.h>

#include "driver/ledc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "report.h"
#include "sdkconfig.h"

#define LED_RES      LEDC_TIMER_10_BIT
#define LED_MAX_DUTY ((1 << 10) - 1)
#define STEP_MS      10
#define QUIET_MS     15000 /* no management frames for this long = "hearing nothing" */

/*
 * Brightness (0-1000) at time t (ms) within one cycle.
 * Active heartbeat, 1000 ms cycle: a strong beat, a short gap, a softer beat, rest.
 */
static int heartbeat_level(uint32_t t)
{
    if (t < 90)  return (int)(t * 1000 / 90);                  /* lub: rise */
    if (t < 220) return (int)((220 - t) * 1000 / 130);         /* lub: fall */
    if (t < 300) return 0;
    if (t < 370) return (int)((t - 300) * 550 / 70);           /* dub: rise to 55% */
    if (t < 500) return (int)((500 - t) * 550 / 130);          /* dub: fall */
    return 0;
}

/* Quiet: one slow, soft pulse in a 3000 ms cycle. */
static int quiet_level(uint32_t t)
{
    if (t < 600)  return (int)(t * 250 / 600);
    if (t < 1200) return (int)((1200 - t) * 250 / 600);
    return 0;
}

static void set_level(int level)
{
    /* Square the level for a perceptually even fade, then scale to the peak setting. */
    uint32_t duty = (uint32_t)level * (uint32_t)level / 1000; /* 0..1000 */
    duty = duty * CONFIG_HEIMDALLR_LED_MAX_PCT / 100;
    duty = duty * LED_MAX_DUTY / 1000;
    ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0, duty);
    ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0);
}

static void led_task(void *arg)
{
    uint32_t last_mgmt = hd_report_mgmt_count();
    int64_t last_heard_ms = esp_timer_get_time() / 1000;
    uint32_t t = 0;
    bool quiet = false;

    for (;;) {
        int64_t now_ms = esp_timer_get_time() / 1000;
        uint32_t mgmt = hd_report_mgmt_count();
        if (mgmt != last_mgmt) {
            last_mgmt = mgmt;
            last_heard_ms = now_ms;
        }

        uint32_t period = quiet ? 3000 : 1000;
        if (t >= period) {
            /* Switch pattern only at a cycle boundary, so a pulse is never cut off. */
            quiet = (now_ms - last_heard_ms) > QUIET_MS;
            t = 0;
        }
        set_level(quiet ? quiet_level(t) : heartbeat_level(t));

        vTaskDelay(pdMS_TO_TICKS(STEP_MS));
        t += STEP_MS;
    }
}

void hd_led_start(void)
{
#if CONFIG_HEIMDALLR_LED_GPIO >= 0
    ledc_timer_config_t timer = {
        .speed_mode = LEDC_LOW_SPEED_MODE,
        .duty_resolution = LED_RES,
        .timer_num = LEDC_TIMER_0,
        .freq_hz = 5000,
        .clk_cfg = LEDC_AUTO_CLK,
    };
    ledc_channel_config_t ch = {
        .gpio_num = CONFIG_HEIMDALLR_LED_GPIO,
        .speed_mode = LEDC_LOW_SPEED_MODE,
        .channel = LEDC_CHANNEL_0,
        .timer_sel = LEDC_TIMER_0,
        .duty = 0,
        .hpoint = 0,
#if CONFIG_HEIMDALLR_LED_ACTIVE_LOW
        .flags.output_invert = 1,
#endif
    };
    if (ledc_timer_config(&timer) != ESP_OK || ledc_channel_config(&ch) != ESP_OK) {
        hd_report_err("status LED setup failed");
        return;
    }
    xTaskCreate(led_task, "hd_led", 2048, NULL, 2, NULL);
#endif
}
