#include "focus.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "report.h"

#define WINDOW_MS   10000
#define MAX_CH      178   /* channel numbers 0..177 */

static SemaphoreHandle_t s_lock;
static bool     s_active;
static uint8_t  s_ch;
static uint32_t s_until_ms;

/* Owned by the report task (the only caller of hd_focus_note). */
static uint16_t s_counts[MAX_CH];
static uint32_t s_window_start;
static uint32_t s_cfg_gen = UINT32_MAX;
static uint8_t  s_n_channels;
static bool     s_in_plan[MAX_CH];   /* channels in the plan: only they can start an auto focus */
static uint16_t s_focus_frames;
static uint16_t s_focus_secs;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void ensure_lock(void)
{
    /* Created on first use; the first callers run before any concurrency matters. */
    if (s_lock == NULL) {
        s_lock = xSemaphoreCreateMutex();
    }
}

static void emit_on(uint8_t ch, const char *why, uint32_t frames, uint32_t secs)
{
    char line[128];
    snprintf(line, sizeof(line), "{\"t\":\"focus\",\"on\":true,\"ch\":%u,\"why\":\"%s\",\"frames\":%lu,\"secs\":%lu}",
             ch, why, (unsigned long)frames, (unsigned long)secs);
    hd_out_line(line);
}

static void emit_off(uint8_t ch, const char *why)
{
    char line[96];
    snprintf(line, sizeof(line), "{\"t\":\"focus\",\"on\":false,\"ch\":%u,\"why\":\"%s\"}", ch, why);
    hd_out_line(line);
}

void hd_focus_start(uint8_t ch, uint32_t secs, const char *why, uint32_t frames)
{
    ensure_lock();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_active = true;
    s_ch = ch;
    s_until_ms = now_ms() + secs * 1000;
    xSemaphoreGive(s_lock);
    emit_on(ch, why, frames, secs);
}

void hd_focus_stop(const char *why)
{
    ensure_lock();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool was = s_active;
    uint8_t ch = s_ch;
    s_active = false;
    s_ch = 0;
    xSemaphoreGive(s_lock);
    if (was) {
        emit_off(ch, why);
    }
}

uint8_t hd_focus_channel(void)
{
    ensure_lock();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool expired = false;
    uint8_t ch = s_active ? s_ch : 0;
    if (s_active && (int32_t)(now_ms() - s_until_ms) >= 0) {
        expired = true;
        s_active = false;
        s_ch = 0;
    }
    xSemaphoreGive(s_lock);
    if (expired) {
        emit_off(ch, "expired");
        return 0;
    }
    return ch;
}

static void refresh_cfg(void)
{
    uint32_t gen = hd_config_generation();
    if (gen != s_cfg_gen) {
        hd_config_t c;
        hd_config_get(&c);
        s_n_channels = c.n_channels;
        memset(s_in_plan, 0, sizeof(s_in_plan));
        for (int i = 0; i < c.n_channels; i++) {
            if (c.channels[i] < MAX_CH) {
                s_in_plan[c.channels[i]] = true;
            }
        }
        s_focus_frames = c.focus_frames;
        s_focus_secs = c.focus_secs;
        s_cfg_gen = gen;
    }
}

static bool is_broadcast(const uint8_t mac[6])
{
    static const uint8_t bc[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    return memcmp(mac, bc, 6) == 0;
}

void hd_focus_note(const hd_frame_t *f)
{
    refresh_cfg();
    if (s_focus_frames == 0 || f->ch >= MAX_CH) {
        return; /* auto focus disabled */
    }

    uint32_t now = now_ms();
    if (now - s_window_start >= WINDOW_MS) {
        memset(s_counts, 0, sizeof(s_counts));
        s_window_start = now;
    }
    if (s_counts[f->ch] < UINT16_MAX) {
        s_counts[f->ch]++;
    }

    bool broadcast = f->sub == HD_SUB_DEAUTH && is_broadcast(f->dst);
    bool over = s_counts[f->ch] >= s_focus_frames;
    if (!broadcast && !over) {
        return;
    }

    ensure_lock();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool active = s_active;
    bool same = active && s_ch == f->ch;
    if (same) {
        /* Activity continues: push the end time out, at most once per window. */
        uint32_t until = now + (uint32_t)s_focus_secs * 1000;
        if ((int32_t)(until - s_until_ms) > 0) {
            s_until_ms = until;
        }
    }
    xSemaphoreGive(s_lock);

    /* Frames heard on a sweep visit are reported, but don't pull the node off
     * its plan: the sweep is for spotting radios elsewhere, not chasing them. */
    if (!active && s_n_channels > 1 && s_in_plan[f->ch]) {
        hd_focus_start(f->ch, s_focus_secs, broadcast ? "broadcast" : "rate", s_counts[f->ch]);
    }
}
