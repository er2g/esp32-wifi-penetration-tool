/**
 * @file storage_manager.c
 * @brief Handshake ve capture dosyalarını depolama implementasyonu
 * 
 * SD Kart veya dahili SPIFFS kullanarak yakalanan handshake'leri kaydeder.
 */

#include "interface/storage_manager.h"
#include "pcap_serializer.h"
#include "hccapx_serializer.h"

#define LOG_LOCAL_LEVEL ESP_LOG_VERBOSE
#include "esp_log.h"
#include "esp_err.h"
#include "esp_vfs.h"
#include "esp_spiffs.h"
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <dirent.h>

static const char* TAG = "storage_manager";
static storage_status_t storage_status;

// Forward declarations
static bool init_spiffs(void);
static void scan_existing_files(void);
static void generate_filename(const char* ssid, const uint8_t* bssid, 
                               const char* extension, char* filename, size_t max_len);
static bool write_file(const char* filepath, const uint8_t* data, size_t size);

bool storage_manager_init(void) {
    ESP_LOGI(TAG, "Initializing storage manager...");
    memset(&storage_status, 0, sizeof(storage_status));
    
    // Try SPIFFS first (internal flash)
    if (init_spiffs()) {
        storage_status.storage_type = STORAGE_TYPE_SPIFFS;
        ESP_LOGI(TAG, "Using SPIFFS storage");
    } else {
        ESP_LOGE(TAG, "Failed to initialize any storage!");
        storage_status.storage_type = STORAGE_TYPE_NONE;
        return false;
    }
    
    // Scan existing files
    scan_existing_files();
    
    // Update space info
    storage_manager_update_space_info();
    
    ESP_LOGI(TAG, "Storage manager initialized. Found %d existing captures", 
             storage_status.file_count);
    
    return true;
}

static bool init_spiffs(void) {
    ESP_LOGI(TAG, "Initializing SPIFFS...");
    
    esp_vfs_spiffs_conf_t conf = {
        .base_path = "/spiffs",
        .partition_label = NULL,
        .max_files = 10,
        .format_if_mount_failed = true
    };
    
    esp_err_t ret = esp_vfs_spiffs_register(&conf);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to mount SPIFFS (0x%x)", ret);
        return false;
    }
    
    // Check partition size
    size_t total = 0, used = 0;
    ret = esp_spiffs_info(NULL, &total, &used);
    if (ret == ESP_OK) {
        ESP_LOGI(TAG, "SPIFFS mounted. Total: %d, Used: %d", total, used);
    }
    
    return true;
}


bool storage_manager_save_handshake(const char* ssid, const uint8_t* bssid) {
    if (storage_status.storage_type == STORAGE_TYPE_NONE) {
        ESP_LOGE(TAG, "No storage available!");
        return false;
    }
    
    ESP_LOGI(TAG, "Saving handshake for: %s", ssid);
    
    bool success = true;
    char filename[MAX_FILENAME_LEN];
    char filepath[300];
    
    // Save PCAP file
    const uint8_t* pcap_data = pcap_serializer_get_buffer();
    size_t pcap_size = pcap_serializer_get_size();
    
    if (pcap_data != NULL && pcap_size > 0) {
        generate_filename(ssid, bssid, "pcap", filename, sizeof(filename));
        snprintf(filepath, sizeof(filepath), "/spiffs/%s", filename);
        
        if (write_file(filepath, pcap_data, pcap_size)) {
            ESP_LOGI(TAG, "PCAP saved: %s (%d bytes)", filename, pcap_size);
        } else {
            ESP_LOGE(TAG, "Failed to save PCAP");
            success = false;
        }
    }
    
    // Save HCCAPX file
    const uint8_t* hccapx_data = (const uint8_t*)hccapx_serializer_get();
    size_t hccapx_size = sizeof(hccapx_t);
    
    if (hccapx_data != NULL) {
        generate_filename(ssid, bssid, "hccapx", filename, sizeof(filename));
        snprintf(filepath, sizeof(filepath), "/spiffs/%s", filename);
        
        if (write_file(filepath, hccapx_data, hccapx_size)) {
            ESP_LOGI(TAG, "HCCAPX saved: %s (%d bytes)", filename, (int)hccapx_size);
        } else {
            ESP_LOGE(TAG, "Failed to save HCCAPX");
            success = false;
        }
    }
    
    // Update file list
    scan_existing_files();
    
    return success;
}

bool storage_manager_save_pcap(const char* ssid, const uint8_t* bssid, 
                                const uint8_t* data, size_t size) {
    char filename[MAX_FILENAME_LEN];
    char filepath[300];
    
    generate_filename(ssid, bssid, "pcap", filename, sizeof(filename));
    snprintf(filepath, sizeof(filepath), "/spiffs/%s", filename);
    
    return write_file(filepath, data, size);
}

bool storage_manager_save_hccapx(const char* ssid, const uint8_t* bssid, 
                                  const uint8_t* data, size_t size) {
    char filename[MAX_FILENAME_LEN];
    char filepath[300];
    
    generate_filename(ssid, bssid, "hccapx", filename, sizeof(filename));
    snprintf(filepath, sizeof(filepath), "/spiffs/%s", filename);
    
    return write_file(filepath, data, size);
}

static bool write_file(const char* filepath, const uint8_t* data, size_t size) {
    FILE* f = fopen(filepath, "wb");
    if (f == NULL) {
        ESP_LOGE(TAG, "Failed to open file for writing: %s", filepath);
        return false;
    }
    
    size_t written = fwrite(data, 1, size, f);
    fclose(f);
    
    if (written != size) {
        ESP_LOGE(TAG, "Failed to write complete file. Written: %d, Expected: %d", 
                 written, size);
        return false;
    }
    
    return true;
}

static void generate_filename(const char* ssid, const uint8_t* bssid,
                               const char* extension, char* filename, size_t max_len) {
    // Sanitize SSID for filename - keep short for SPIFFS 32-char limit
    // Format: SSID_XXYYZZ.ext (max ~31 chars)
    char safe_ssid[16]; // Keep SSID short
    strncpy(safe_ssid, ssid, 15);
    safe_ssid[15] = '\0';

    // Replace problematic characters
    for (int i = 0; safe_ssid[i]; i++) {
        if (safe_ssid[i] == '/' || safe_ssid[i] == '\\' ||
            safe_ssid[i] == ':' || safe_ssid[i] == '*' ||
            safe_ssid[i] == ' ' || safe_ssid[i] == '?') {
            safe_ssid[i] = '_';
        }
    }

    snprintf(filename, max_len, "%s_%02X%02X%02X.%s",
             safe_ssid,
             bssid[3], bssid[4], bssid[5],
             extension);
}

const storage_status_t* storage_manager_get_status(void) {
    return &storage_status;
}

size_t storage_manager_read_file(const char* filename, uint8_t* buffer, size_t max_size) {
    char filepath[300];
    snprintf(filepath, sizeof(filepath), "/spiffs/%s", filename);
    
    FILE* f = fopen(filepath, "rb");
    if (f == NULL) {
        ESP_LOGE(TAG, "Failed to open file: %s", filepath);
        return 0;
    }
    
    // Get file size
    fseek(f, 0, SEEK_END);
    size_t file_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    size_t to_read = (file_size < max_size) ? file_size : max_size;
    size_t read = fread(buffer, 1, to_read, f);
    fclose(f);
    
    ESP_LOGD(TAG, "Read %d bytes from %s", read, filename);
    
    return read;
}

bool storage_manager_delete_file(const char* filename) {
    char filepath[300];
    snprintf(filepath, sizeof(filepath), "/spiffs/%s", filename);
    
    if (remove(filepath) != 0) {
        ESP_LOGE(TAG, "Failed to delete file: %s", filepath);
        return false;
    }
    
    ESP_LOGI(TAG, "Deleted file: %s", filename);
    scan_existing_files();
    return true;
}

void storage_manager_clear_all(void) {
    ESP_LOGI(TAG, "Clearing all captures...");
    
    DIR* dir = opendir("/spiffs");
    if (dir == NULL) {
        ESP_LOGW(TAG, "Could not open spiffs directory");
        return;
    }

    struct dirent* entry;
    char filepath[300];
    int deleted = 0;

    while ((entry = readdir(dir)) != NULL) {
        char* ext = strrchr(entry->d_name, '.');
        if (ext && (strcmp(ext, ".pcap") == 0 || strcmp(ext, ".hccapx") == 0)) {
            snprintf(filepath, sizeof(filepath), "/spiffs/%s", entry->d_name);
            if (remove(filepath) == 0) {
                deleted++;
            }
        }
    }
    
    closedir(dir);
    
    ESP_LOGI(TAG, "Deleted %d files", deleted);
    
    // Reset file list
    memset(&storage_status.files, 0, sizeof(storage_status.files));
    storage_status.file_count = 0;
}

void storage_manager_get_full_path(const char* filename, char* full_path, size_t path_size) {
    snprintf(full_path, path_size, "/spiffs/%s", filename);
}

void storage_manager_update_space_info(void) {
    if (storage_status.storage_type == STORAGE_TYPE_SPIFFS) {
        size_t total, used;
        if (esp_spiffs_info(NULL, &total, &used) == ESP_OK) {
            storage_status.total_space = total;
            storage_status.used_space = used;
        }
    }
}

static void scan_existing_files(void) {
    DIR* dir = opendir("/spiffs");
    if (dir == NULL) {
        return;
    }

    struct dirent* entry;
    struct stat file_stat;
    char filepath[300];

    storage_status.file_count = 0;

    while ((entry = readdir(dir)) != NULL && storage_status.file_count < MAX_CAPTURE_FILES) {
        // Only list capture files
        char* ext = strrchr(entry->d_name, '.');
        if (ext == NULL || (strcmp(ext, ".pcap") != 0 && strcmp(ext, ".hccapx") != 0)) {
            continue;
        }

        capture_file_info_t* info = &storage_status.files[storage_status.file_count];

        strncpy(info->filename, entry->d_name, MAX_FILENAME_LEN - 1);
        info->filename[MAX_FILENAME_LEN - 1] = '\0';

        snprintf(filepath, sizeof(filepath), "/spiffs/%s", entry->d_name);

        if (stat(filepath, &file_stat) == 0) {
            info->file_size = file_stat.st_size;
            info->timestamp = file_stat.st_mtime;
        }

        if (strcmp(ext, ".pcap") == 0) {
            info->has_pcap = true;
        } else if (strcmp(ext, ".hccapx") == 0) {
            info->has_hccapx = true;
        }

        storage_status.file_count++;
    }

    closedir(dir);
}

size_t storage_manager_generate_session_json(char* buffer, size_t max_size) {
    int pos = 0;
    
    pos += snprintf(buffer + pos, max_size - pos, "{\n");
    pos += snprintf(buffer + pos, max_size - pos, "  \"storage_type\": \"%s\",\n",
                    storage_status.storage_type == STORAGE_TYPE_SPIFFS ? "SPIFFS" : "NONE");
    pos += snprintf(buffer + pos, max_size - pos, "  \"total_space\": %llu,\n", 
                    storage_status.total_space);
    pos += snprintf(buffer + pos, max_size - pos, "  \"used_space\": %llu,\n", 
                    storage_status.used_space);
    pos += snprintf(buffer + pos, max_size - pos, "  \"file_count\": %d,\n", 
                    storage_status.file_count);
    pos += snprintf(buffer + pos, max_size - pos, "  \"files\": [\n");
    
    for (uint16_t i = 0; i < storage_status.file_count && pos < max_size - 100; i++) {
        capture_file_info_t* info = &storage_status.files[i];
        pos += snprintf(buffer + pos, max_size - pos, "    {\n");
        pos += snprintf(buffer + pos, max_size - pos, "      \"filename\": \"%s\",\n", 
                        info->filename);
        pos += snprintf(buffer + pos, max_size - pos, "      \"size\": %lu,\n", 
                        info->file_size);
        pos += snprintf(buffer + pos, max_size - pos, "      \"timestamp\": %lu\n", 
                        info->timestamp);
        pos += snprintf(buffer + pos, max_size - pos, "    }%s\n", 
                        (i < storage_status.file_count - 1) ? "," : "");
    }
    
    pos += snprintf(buffer + pos, max_size - pos, "  ]\n");
    pos += snprintf(buffer + pos, max_size - pos, "}\n");
    
    return pos;
}
