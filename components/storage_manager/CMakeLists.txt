idf_component_register(
    SRCS "storage_manager.c"
    INCLUDE_DIRS "interface" "."
    REQUIRES "pcap_serializer" "hccapx_serializer" esp_wifi esp_event esp_timer spiffs fatfs vfs
    PRIV_REQUIRES spi_flash
)
