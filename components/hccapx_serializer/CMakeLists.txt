idf_component_register(SRCS "hccapx_serializer.c"
                    INCLUDE_DIRS "interface"
                    REQUIRES esp_wifi esp_event esp_timer frame_analyzer)