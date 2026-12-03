idf_component_register(
    SRCS "main.c" "frame.c" "config.c" "report.c" "cmd.c" "led.c" "focus.c" "ap.c" "sta.c" "join.c" "capture.c" "eap.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES esp_wifi esp_event nvs_flash json esp_driver_usb_serial_jtag esp_driver_ledc esp_timer esp_app_format
)
