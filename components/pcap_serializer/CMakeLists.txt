idf_component_register(SRCS "pcap_serializer.c"
                    INCLUDE_DIRS "interface"
                    REQUIRES esp_wifi esp_event esp_timer)