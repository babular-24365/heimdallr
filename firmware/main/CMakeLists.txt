idf_component_register(
    SRCS "main.c" "frame.c" "config.c" "report.c" "cmd.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES esp_wifi esp_event nvs_flash json esp_driver_usb_serial_jtag esp_timer esp_app_format
)
