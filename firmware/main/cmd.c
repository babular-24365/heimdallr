#include "cmd.h"

#include <stdio.h>
#include <string.h>

#include "ap.h"
#include "capture.h"
#include "eap.h"
#include "cJSON.h"
#include "config.h"
#include "driver/usb_serial_jtag.h"
#include "freertos/FreeRTOS.h"
#include "focus.h"
#include "freertos/task.h"
#include "report.h"

#define CMD_LINE_MAX 512

static void handle_set(const cJSON *root)
{
    hd_config_t c;
    hd_config_get(&c);

    const cJSON *chs = cJSON_GetObjectItemCaseSensitive(root, "channels");
    if (chs != NULL) {
        if (!cJSON_IsArray(chs)) {
            hd_report_err("channels must be an array");
            return;
        }
        c.n_channels = 0;
        const cJSON *it;
        cJSON_ArrayForEach(it, chs) {
            if (!cJSON_IsNumber(it) || it->valueint < 1 || it->valueint > 255) {
                hd_report_err("channels must be numbers 1-255");
                return;
            }
            if (c.n_channels == HD_MAX_CHANNELS) {
                hd_report_err("too many channels");
                return;
            }
            c.channels[c.n_channels++] = (uint8_t)it->valueint;
        }
    }

    const cJSON *dwell = cJSON_GetObjectItemCaseSensitive(root, "dwell_ms");
    if (dwell != NULL) {
        if (!cJSON_IsNumber(dwell)) {
            hd_report_err("dwell_ms must be a number");
            return;
        }
        c.dwell_ms = (uint16_t)(dwell->valueint < 0 ? 0 : dwell->valueint > 65535 ? 65535 : dwell->valueint);
    }

    const cJSON *node = cJSON_GetObjectItemCaseSensitive(root, "node");
    if (node != NULL) {
        if (!cJSON_IsString(node) || strlen(node->valuestring) >= HD_NODE_LEN) {
            hd_report_err("node must be a string under 24 characters");
            return;
        }
        for (const char *p = node->valuestring; *p; p++) {
            char ch = *p;
            bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                      ch == '-' || ch == '_' || ch == '.';
            if (!ok) {
                hd_report_err("node may only contain letters, digits, - _ .");
                return;
            }
        }
        strlcpy(c.node, node->valuestring, sizeof(c.node));
    }

    const cJSON *ff = cJSON_GetObjectItemCaseSensitive(root, "focus_frames");
    if (ff != NULL) {
        if (!cJSON_IsNumber(ff) || ff->valueint < 0 || ff->valueint > 65535) {
            hd_report_err("focus_frames must be 0-65535 (0 = auto focus off)");
            return;
        }
        c.focus_frames = (uint16_t)ff->valueint;
    }
    const cJSON *fs = cJSON_GetObjectItemCaseSensitive(root, "focus_secs");
    if (fs != NULL) {
        if (!cJSON_IsNumber(fs) || fs->valueint < 0 || fs->valueint > 65535) {
            hd_report_err("focus_secs must be a number");
            return;
        }
        c.focus_secs = (uint16_t)fs->valueint;
    }
    const cJSON *sw = cJSON_GetObjectItemCaseSensitive(root, "sweep_s");
    if (sw != NULL) {
        if (!cJSON_IsNumber(sw) || sw->valueint < 0 || sw->valueint > 65535) {
            hd_report_err("sweep_s must be a number (0 = off)");
            return;
        }
        c.sweep_s = (uint16_t)sw->valueint;
    }

    const cJSON *eapol = cJSON_GetObjectItemCaseSensitive(root, "eapol");
    if (eapol != NULL) {
        if (!cJSON_IsBool(eapol)) {
            hd_report_err("eapol must be true or false");
            return;
        }
        c.eapol = cJSON_IsTrue(eapol);
    }
    const cJSON *pnl = cJSON_GetObjectItemCaseSensitive(root, "pnl");
    if (pnl != NULL) {
        if (!cJSON_IsBool(pnl)) {
            hd_report_err("pnl must be true or false");
            return;
        }
        c.pnl = cJSON_IsTrue(pnl);
    }

    char err[96];
    if (hd_config_set(&c, err, sizeof(err)) != ESP_OK) {
        hd_report_err(err);
        return;
    }
    if (!c.pnl) {
        hd_eap_pnl_clear();   /* leak check off: no probe request leaves the sensor */
    }
    hd_sniffer_apply();
    hd_report_cfg();
}

/*
 * {"cmd":"focus","ch":36,"secs":600}  stay on channel 36 for 600 s (not saved)
 * {"cmd":"focus","off":true}          end any focus now and resume cycling
 */
static void handle_focus(const cJSON *root)
{
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "off"))) {
        hd_focus_stop("manual");
        return;
    }
    const cJSON *ch = cJSON_GetObjectItemCaseSensitive(root, "ch");
    if (!cJSON_IsNumber(ch) || ch->valueint < 1 || ch->valueint > 255 ||
        !hd_channel_supported((uint8_t)ch->valueint)) {
        hd_report_err("focus: ch must be a channel this chip supports");
        return;
    }
    hd_config_t c;
    hd_config_get(&c);
    uint32_t secs = c.focus_secs;
    const cJSON *s = cJSON_GetObjectItemCaseSensitive(root, "secs");
    if (s != NULL) {
        if (!cJSON_IsNumber(s) || s->valueint < HD_FOCUS_SECS_MIN || s->valueint > HD_FOCUS_SECS_MAX) {
            hd_report_err("focus: secs must be 10-36000");
            return;
        }
        secs = (uint32_t)s->valueint;
    }
    hd_focus_start((uint8_t)ch->valueint, secs, "manual", 0);
}

static void handle_line(char *line)
{
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r' || line[n - 1] == ' ')) {
        line[--n] = '\0';
    }
    if (n == 0) {
        return;
    }

    cJSON *root = cJSON_Parse(line);
    if (root == NULL) {
        hd_report_err("invalid JSON");
        return;
    }
    const cJSON *cmd = cJSON_GetObjectItemCaseSensitive(root, "cmd");
    if (!cJSON_IsString(cmd)) {
        hd_report_err("missing cmd");
    } else if (strcmp(cmd->valuestring, "hello") == 0) {
        hd_report_hello();
    } else if (strcmp(cmd->valuestring, "get") == 0) {
        hd_report_cfg();
    } else if (strcmp(cmd->valuestring, "set") == 0) {
        handle_set(root);
    } else if (strcmp(cmd->valuestring, "focus") == 0) {
        handle_focus(root);
    } else if (strcmp(cmd->valuestring, "debug") == 0) {
        const cJSON *on = cJSON_GetObjectItemCaseSensitive(root, "on");
        hd_report_set_debug(cJSON_IsTrue(on));
        char msg[48];
        snprintf(msg, sizeof(msg), "{\"t\":\"debug\",\"on\":%s}", cJSON_IsTrue(on) ? "true" : "false");
        hd_out_line(msg);
    } else if (strcmp(cmd->valuestring, "capture") == 0) {
        hd_capture_cmd(root);
    } else if (strcmp(cmd->valuestring, "pnl") == 0) {
        hd_eap_pnl_cmd(root);
    } else if (strcmp(cmd->valuestring, "aps") == 0) {
        hd_ap_request_dump();
    } else if (strcmp(cmd->valuestring, "reset") == 0) {
        hd_config_reset();
        hd_report_cfg();
    } else {
        hd_report_err("unknown cmd");
    }
    cJSON_Delete(root);
}

static void cmd_task(void *arg)
{
    static char line[CMD_LINE_MAX];
    size_t len = 0;
    bool overflow = false;
    uint8_t buf[64];

    for (;;) {
        int n = usb_serial_jtag_read_bytes(buf, sizeof(buf), portMAX_DELAY);
        for (int i = 0; i < n; i++) {
            char ch = (char)buf[i];
            if (ch == '\n' || ch == '\r') {
                if (overflow) {
                    hd_report_err("command too long");
                } else if (len > 0) {
                    line[len] = '\0';
                    handle_line(line);
                }
                len = 0;
                overflow = false;
            } else if (len < sizeof(line) - 1) {
                line[len++] = ch;
            } else {
                overflow = true; /* keep discarding until the end of the line */
            }
        }
    }
}

void hd_cmd_start(void)
{
    if (!hd_report_usb_ok()) {
        hd_report_err("usb serial driver unavailable; commands disabled");
        return;
    }
    xTaskCreate(cmd_task, "hd_cmd", 4096, NULL, 4, NULL);
}
