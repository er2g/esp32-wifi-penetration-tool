idf_component_register(SRCS "webserver.c" "webserver_auto.c" "webserver_smart.c"
                    INCLUDE_DIRS "interface"
                    REQUIRES esp_wifi esp_event esp_timer
                    PRIV_REQUIRES hccapx_serializer pcap_serializer esp_http_server wifi_controller main storage_manager)
