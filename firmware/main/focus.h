#pragma once

#include <stdint.h>

#include "frame.h"

/*
 * Focus: stay on one channel for a while instead of cycling.
 *
 * Auto focus: while cycling, if focus_frames deauth/disassoc frames are seen on
 * one channel within a 10 s window, or any broadcast deauth is seen, the node
 * stays on that channel for focus_secs. Only channels in the plan start a
 * focus, not ones visited by the slow sweep. Continued activity extends the focus;
 * when it expires, cycling resumes. Auto focus never overrides a manual
 * single-channel lock.
 *
 * Manual focus: {"cmd":"focus","ch":N,"secs":S} and {"cmd":"focus","off":true}.
 * This is how a bridge or Ragnar can lock a channel temporarily without changing
 * the saved settings.
 *
 * Events: {"t":"focus","on":true,"ch":11,"why":"rate|broadcast|manual","frames":42,"secs":600}
 *         {"t":"focus","on":false,"ch":11,"why":"expired|manual"}
 */

/* Called by the report task for every validated frame. */
void hd_focus_note(const hd_frame_t *f);

void hd_focus_start(uint8_t ch, uint32_t secs, const char *why, uint32_t frames);
void hd_focus_stop(const char *why);

/* Channel currently in focus, or 0. Ends an expired focus (and reports it). */
uint8_t hd_focus_channel(void);
