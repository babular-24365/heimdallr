#include "cmd.h"

#include <stdio.h>
#include <string.h>

#include "cJSON.h"
#include "config.h"
#include "driver/usb_serial_jtag.h"
#include "freertos/FreeRTOS.h"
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

    char err[96];
    if (hd_config_set(&c, err, sizeof(err)) != ESP_OK) {
        hd_report_err(err);
        return;
    }
    hd_report_cfg();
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
    } else if (strcmp(cmd->valuestring, "debug") == 0) {
        const cJSON *on = cJSON_GetObjectItemCaseSensitive(root, "on");
        hd_report_set_debug(cJSON_IsTrue(on));
        char msg[48];
        snprintf(msg, sizeof(msg), "{\"t\":\"debug\",\"on\":%s}", cJSON_IsTrue(on) ? "true" : "false");
        hd_out_line(msg);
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
