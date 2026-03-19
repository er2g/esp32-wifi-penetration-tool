/**
 * @file webserver_smart.c
 * @brief Akıllı izleme ve ağ veritabanı endpoint'leri
 */

#include "webserver.h"
#include "smart_monitor.h"

#define LOG_LOCAL_LEVEL ESP_LOG_VERBOSE
#include "esp_log.h"
#include "esp_err.h"
#include "esp_http_server.h"

static const char* TAG = "webserver_smart";

// Forward declarations
static esp_err_t uri_smart_start_post_handler(httpd_req_t *req);
static esp_err_t uri_smart_stop_post_handler(httpd_req_t *req);
static esp_err_t uri_smart_status_get_handler(httpd_req_t *req);
static esp_err_t uri_smart_db_get_handler(httpd_req_t *req);
static esp_err_t uri_smart_db_stats_get_handler(httpd_req_t *req);
static esp_err_t uri_smart_db_clear_post_handler(httpd_req_t *req);
static esp_err_t uri_smart_attack_post_handler(httpd_req_t *req);
static esp_err_t uri_smart_focus_post_handler(httpd_req_t *req);

// URI handlers
static httpd_uri_t uri_smart_start_post = {
    .uri = "/smart-start",
    .method = HTTP_POST,
    .handler = uri_smart_start_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_smart_stop_post = {
    .uri = "/smart-stop",
    .method = HTTP_POST,
    .handler = uri_smart_stop_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_smart_status_get = {
    .uri = "/smart-status",
    .method = HTTP_GET,
    .handler = uri_smart_status_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_smart_db_get = {
    .uri = "/smart-db",
    .method = HTTP_GET,
    .handler = uri_smart_db_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_smart_db_stats_get = {
    .uri = "/smart-db-stats",
    .method = HTTP_GET,
    .handler = uri_smart_db_stats_get_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_smart_db_clear_post = {
    .uri = "/smart-db-clear",
    .method = HTTP_POST,
    .handler = uri_smart_db_clear_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_smart_attack_post = {
    .uri = "/smart-attack",
    .method = HTTP_POST,
    .handler = uri_smart_attack_post_handler,
    .user_ctx = NULL
};

static httpd_uri_t uri_smart_focus_post = {
    .uri = "/smart-focus",
    .method = HTTP_POST,
    .handler = uri_smart_focus_post_handler,
    .user_ctx = NULL
};

void webserver_register_smart_endpoints(httpd_handle_t server) {
    ESP_LOGI(TAG, "Registering smart monitor endpoints...");
    
    httpd_register_uri_handler(server, &uri_smart_start_post);
    httpd_register_uri_handler(server, &uri_smart_stop_post);
    httpd_register_uri_handler(server, &uri_smart_status_get);
    httpd_register_uri_handler(server, &uri_smart_db_get);
    httpd_register_uri_handler(server, &uri_smart_db_stats_get);
    httpd_register_uri_handler(server, &uri_smart_db_clear_post);
    httpd_register_uri_handler(server, &uri_smart_attack_post);
    httpd_register_uri_handler(server, &uri_smart_focus_post);
    
    ESP_LOGI(TAG, "Smart monitor endpoints registered");
}

static esp_err_t uri_smart_start_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Smart monitor start requested");
    
    char buf[16];
    int ret = httpd_req_recv(req, buf, sizeof(buf) - 1);
    bool auto_attack = false;
    
    if (ret > 0) {
        buf[ret] = '\0';
        auto_attack = (buf[0] == '1');
    }
    
    smart_monitor_start();
    
    char response[128];
    snprintf(response, sizeof(response),
             "{\"status\":\"started\",\"auto_attack\":%s}",
             auto_attack ? "true" : "false");
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}

static esp_err_t uri_smart_stop_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Smart monitor stop requested");
    
    smart_monitor_stop();
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, "{\"status\":\"stopped\"}", 20);
}

static esp_err_t uri_smart_status_get_handler(httpd_req_t *req) {
    char* response = malloc(1024);
    if (response == NULL) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
        return ESP_FAIL;
    }
    
    size_t len = monitor_status_to_json(response, 1024);
    
    httpd_resp_set_type(req, "application/json");
    esp_err_t err = httpd_resp_send(req, response, len);
    free(response);
    
    return err;
}

static esp_err_t uri_smart_db_get_handler(httpd_req_t *req) {
    char* response = malloc(32768);
    if (response == NULL) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
        return ESP_FAIL;
    }
    
    size_t len = network_db_to_json(response, 32768);
    
    httpd_resp_set_type(req, "application/json");
    esp_err_t err = httpd_resp_send(req, response, len);
    free(response);
    
    return err;
}

static esp_err_t uri_smart_db_stats_get_handler(httpd_req_t *req) {
    uint16_t total, with_hs, with_pmkid, missing;
    network_db_get_stats(&total, &with_hs, &with_pmkid, &missing);
    
    char response[512];
    snprintf(response, sizeof(response),
             "{"
             "\"total_networks\":%d,"
             "\"with_handshake\":%d,"
             "\"with_pmkid\":%d,"
             "\"missing_handshake\":%d,"
             "\"completion_rate\":%.1f"
             "}",
             total, with_hs, with_pmkid, missing,
             total > 0 ? ((float)(with_hs + with_pmkid) / total * 100) : 0);
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}

static esp_err_t uri_smart_db_clear_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Database clear requested");
    
    network_db_clear();
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, "{\"status\":\"cleared\"}", 20);
}

static esp_err_t uri_smart_attack_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Manual attack requested");
    
    char buf[64];
    int ret = httpd_req_recv(req, buf, sizeof(buf) - 1);
    
    if (ret <= 0) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid request");
        return ESP_FAIL;
    }
    buf[ret] = '\0';
    
    // Parse BSSID
    uint8_t bssid[6];
    if (sscanf(buf, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
               &bssid[0], &bssid[1], &bssid[2],
               &bssid[3], &bssid[4], &bssid[5]) != 6) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid BSSID format");
        return ESP_FAIL;
    }
    
    network_record_t* record = network_db_find_by_bssid(bssid);
    if (record == NULL) {
        httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "Network not found");
        return ESP_FAIL;
    }
    
    // Attack in background (don't wait)
    // Note: In real implementation, this should be done via a task
    // For now, just return accepted
    
    char response[256];
    snprintf(response, sizeof(response),
             "{\"status\":\"accepted\",\"target\":\"%s\"}", record->ssid);
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}

static esp_err_t uri_smart_focus_post_handler(httpd_req_t *req) {
    ESP_LOGI(TAG, "Channel focus requested");
    
    char buf[8];
    int ret = httpd_req_recv(req, buf, sizeof(buf) - 1);
    
    if (ret <= 0) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid request");
        return ESP_FAIL;
    }
    buf[ret] = '\0';
    
    uint8_t channel = atoi(buf);
    smart_monitor_set_target_channel(channel);
    
    char response[128];
    snprintf(response, sizeof(response),
             "{\"status\":\"focused\",\"channel\":%d}", channel);
    
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_send(req, response, strlen(response));
}
