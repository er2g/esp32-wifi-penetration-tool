/**
 * @file webserver_auto.c
 * @brief Otomatik attack ve depolama endpoint'leri
 */

#include "webserver.h"
#include "auto_attack.h"
#include "storage_manager.h"

#define LOG_LOCAL_LEVEL ESP_LOG_VERBOSE
#include "esp_log.h"
#include "esp_err.h"
#include "esp_http_server.h"

static const char* TAG = "webserver_auto";

// Forward declarations
static esp_err_t uri_auto_scan_get_handler(httpd_req_t *req);
static esp_err_t uri_auto_start_post_handler(httpd_req_t *req);
static esp_err_t uri_auto_stop_post_handler(httpd_req_t *req);
static esp_err_t uri_auto_status_get_handler(httpd_req_t *req);
static esp_err_t uri_auto_results_get_handler(httpd_req_t *req);
static esp_err_t uri_auto_single_post_handler(httpd_req_t *req);
static esp_err_t uri_storage_list_get_handler(httpd_req_t *req);
static esp_err_t uri_storage_download_get_handler(httpd_req_t *req);
static esp_err_t uri_storage_delete_post_handler(httpd_req_t *req);
static esp_err_t uri_storage_clear_post_handler(httpd_req_t *req);

// URI handlers
static httpd_uri_t uri_auto_scan_get = {
    .uri = "/auto-scan",
    .method = HTTP_GET,
    .handler = uri_auto_scan_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_auto_start_post = {
    .uri = "/auto-start",
    .method = HTTP_POST,
    .handler = uri_auto_start_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_auto_stop_post = {
    .uri = "/auto-stop",
    .method = HTTP_POST,
    .handler = uri_auto_stop_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_auto_status_get = {
    .uri = "/auto-status",
    .method = HTTP_GET,
    .handler = uri_auto_status_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_auto_results_get = {
    .uri = "/auto-results",
    .method = HTTP_GET,
    .handler = uri_auto_results_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_auto_single_post = {
    .uri = "/auto-single",
    .method = HTTP_POST,
    .handler = uri_auto_single_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_storage_list_get = {
    .uri = "/storage-list",
    .method = HTTP_GET,
    .handler = uri_storage_list_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_storage_download_get = {
    .uri = "/storage-download",
    .method = HTTP_GET,
    .handler = uri_storage_download_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_storage_delete_post = {
    .uri = "/storage-delete",
    .method = HTTP_POST,
    .handler = uri_storage_delete_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_storage_clear_post = {
    .uri = "/storage-clear",
    .method = HTTP_POST,
    .handler = uri_storage_clear_post_handler,
    .user_ctx = NULL
};

void webserver_register_auto_endpoints(httpd_handle_t server) {
    ESP_LOGI(TAG, "Registering auto attack endpoints...");
    
    httpd_register_uri_handler(server, &uri_auto_scan_get);
    httpd_register_uri_handler(server, &uri_auto_start_post);
    httpd_register_uri_handler(server, &uri_auto_single_post);
    httpd_register_uri_handler(server, &uri_auto_stop_post);
    httpd_register_uri_handler(server, &uri_auto_status_get);
    httpd_register_uri_handler(server, &uri_auto_results_get);
    httpd_register_uri_handler(server, &uri_storage_list_get);
    httpd_register_uri_handler(server, &uri_storage_download_get);
    httpd_register_uri_handler(server, &uri_storage_delete_post);
    httpd_register_uri_handler(server, &uri_storage_clear_post);
    
    ESP_LOGI(TAG, "Auto attack endpoints registered");
}

static esp_err_t uri_auto_scan_get_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Auto scan requested");
    
    uint16_t count = auto_attack_scan_targets();
    
    char response[256];
    snprintf(response, sizeof(response), 
             "{\"status\":\"ok\",\"count\":%d}", count);
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}

static esp_err_t uri_auto_start_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Auto attack start requested");
    
    char buf[16];
    int ret = httpd_req_recv(req, buf, sizeof(buf) - 1);
    if (ret <= 0) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid request");
        return ESP_FAIL;
    }
    buf[ret] = '\0';
    
    // Parse method and timeout from request body
    uint8_t method = 0;
    uint8_t timeout = 30;
    sscanf(buf, "%hhu,%hhu", &method, &timeout);
    
    bool started = auto_attack_start(method, timeout);
    
    char response[128];
    snprintf(response, sizeof(response), 
             "{\"status\":\"%s\"}", started ? "started" : "failed");
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}

static esp_err_t uri_auto_stop_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Auto attack stop requested");
    
    auto_attack_stop();
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, "{\"status\":\"stopped\"}", 19);
}

static esp_err_t uri_auto_status_get_handler(httpd_req_t *req) {
    const auto_attack_session_t* session = auto_attack_get_session();
    
    char response[512];
    const char* state_str;
    
    switch (session->state) {
        case AUTO_ATTACK_IDLE: state_str = "idle"; break;
        case AUTO_ATTACK_SCANNING: state_str = "scanning"; break;
        case AUTO_ATTACK_ATTACKING: state_str = "attacking"; break;
        case AUTO_ATTACK_COMPLETE: state_str = "complete"; break;
        case AUTO_ATTACK_ERROR: state_str = "error"; break;
        default: state_str = "unknown";
    }
    
    snprintf(response, sizeof(response),
             "{\"state\":\"%s\",\"progress\":%d,\"current\":%d,\"total\":%d,"
             "\"success\":%d,\"failed\":%d}",
             state_str,
             auto_attack_get_progress(),
             session->current_index,
             session->target_count,
             session->success_count,
             session->failed_count);
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}

static esp_err_t uri_auto_results_get_handler(httpd_req_t *req) {
    const auto_attack_session_t* session = auto_attack_get_session();
    
    char* response = malloc(4096);
    if (response == NULL) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
        return ESP_FAIL;
    }
    
    int pos = 0;
    pos += snprintf(response + pos, 4096 - pos, "{\"targets\":[");
    
    for (uint16_t i = 0; i < session->target_count && pos < 3800; i++) {
        const target_ap_t* target = &session->targets[i];
        const char* status_str;
        
        switch (target->status) {
            case HANDSHAKE_STATUS_PENDING: status_str = "pending"; break;
            case HANDSHAKE_STATUS_CAPTURING: status_str = "capturing"; break;
            case HANDSHAKE_STATUS_SUCCESS: status_str = "success"; break;
            case HANDSHAKE_STATUS_FAILED: status_str = "failed"; break;
            case HANDSHAKE_STATUS_TIMEOUT: status_str = "timeout"; break;
            default: status_str = "unknown";
        }
        
        pos += snprintf(response + pos, 4096 - pos,
                        "{\"ssid\":\"%s\",\"bssid\":\"%02X:%02X:%02X:%02X:%02X:%02X\","
                        "\"channel\":%d,\"rssi\":%d,\"status\":\"%s\"}%s",
                        target->ssid,
                        target->bssid[0], target->bssid[1], target->bssid[2],
                        target->bssid[3], target->bssid[4], target->bssid[5],
                        target->channel,
                        target->rssi,
                        status_str,
                        (i < session->target_count - 1) ? "," : "");
    }
    
    pos += snprintf(response + pos, 4096 - pos, "]}");
    
    httpd_resp_set_type(req, "application/json");
    esp_err_t err = httpd_resp_send(req, response, pos);
    free(response);
    
    return err;
}

static esp_err_t uri_auto_single_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Single target attack requested");

    char buf[32];
    int ret = httpd_req_recv(req, buf, sizeof(buf) - 1);
    if (ret <= 0) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid request");
        return ESP_FAIL;
    }
    buf[ret] = '\0';

    // Parse: index,method,timeout
    uint16_t index = 0;
    uint8_t method = 0;
    uint8_t timeout = 30;
    sscanf(buf, "%hu,%hhu,%hhu", &index, &method, &timeout);

    ESP_LOGI(TAG, "Single attack: index=%d, method=%d, timeout=%d", index, method, timeout);

    bool started = auto_attack_single(index, method, timeout);

    char response[128];
    snprintf(response, sizeof(response),
             "{\"status\":\"%s\"}", started ? "started" : "failed");

    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}

static esp_err_t uri_storage_list_get_handler(httpd_req_t *req) {
    const storage_status_t* status = storage_manager_get_status();
    
    char* response = malloc(4096);
    if (response == NULL) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
        return ESP_FAIL;
    }
    
    int pos = 0;
    pos += snprintf(response + pos, 4096 - pos,
                    "{\"type\":\"%s\",\"total\":%llu,\"used\":%llu,\"files\":[",
                    status->storage_type == STORAGE_TYPE_SPIFFS ? "SPIFFS" : "NONE",
                    status->total_space,
                    status->used_space);
    
    for (uint16_t i = 0; i < status->file_count && pos < 3800; i++) {
        pos += snprintf(response + pos, 4096 - pos,
                        "{\"name\":\"%s\",\"size\":%lu}%s",
                        status->files[i].filename,
                        status->files[i].file_size,
                        (i < status->file_count - 1) ? "," : "");
    }
    
    pos += snprintf(response + pos, 4096 - pos, "]}");
    
    httpd_resp_set_type(req, "application/json");
    esp_err_t err = httpd_resp_send(req, response, pos);
    free(response);
    
    return err;
}

static esp_err_t uri_storage_download_get_handler(httpd_req_t *req) {
    char filename[128];
    
    // Get filename from query string
    size_t buf_len = httpd_req_get_url_query_len(req) + 1;
    if (buf_len > 1) {
        char* buf = malloc(buf_len);
        if (httpd_req_get_url_query_str(req, buf, buf_len) == ESP_OK) {
            if (httpd_query_key_value(buf, "file", filename, sizeof(filename)) == ESP_OK) {
                ESP_LOGI(TAG, "Download requested: %s", filename);
                
                // Read file
                uint8_t* file_buffer = malloc(32768);
                if (file_buffer != NULL) {
                    size_t file_size = storage_manager_read_file(filename, file_buffer, 32768);
                    
                    if (file_size > 0) {
                        // Set appropriate content type
                        if (strstr(filename, ".pcap") != NULL) {
                            httpd_resp_set_type(req, "application/vnd.tcpdump.pcap");
                        } else if (strstr(filename, ".hccapx") != NULL) {
                            httpd_resp_set_type(req, "application/octet-stream");
                        }
                        
                        // Set filename for download
                        char content_disp[256];
                        snprintf(content_disp, sizeof(content_disp), 
                                 "attachment; filename=\"%s\"", filename);
                        httpd_resp_set_hdr(req, "Content-Disposition", content_disp);
                        
                        esp_err_t err = httpd_resp_send(req, (char*)file_buffer, file_size);
                        free(file_buffer);
                        free(buf);
                        return err;
                    }
                    free(file_buffer);
                }
            }
        }
        free(buf);
    }
    
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "File not found");
    return ESP_FAIL;
}

static esp_err_t uri_storage_delete_post_handler(httpd_req_t *req) {
    char filename[128];
    int ret = httpd_req_recv(req, filename, sizeof(filename) - 1);
    
    if (ret > 0) {
        filename[ret] = '\0';
        ESP_LOGI(TAG, "Delete requested: %s", filename);
        
        bool deleted = storage_manager_delete_file(filename);
        
        char response[128];
        snprintf(response, sizeof(response),
                 "{\"status\":\"%s\"}", deleted ? "deleted" : "failed");
        
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_send(req, response, strlen(response));
    }
    
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid request");
    return ESP_FAIL;
}

static esp_err_t uri_storage_clear_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Clear all requested");
    
    storage_manager_clear_all();
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, "{\"status\":\"cleared\"}", 20);
}
