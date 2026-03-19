/**
 * @file storage_manager.h
 * @brief Handshake ve capture dosyalarını depolama yönetimi
 * 
 * SD Kart veya dahili SPIFFS kullanarak yakalanan handshake'leri kaydeder.
 */

#ifndef STORAGE_MANAGER_H
#define STORAGE_MANAGER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define STORAGE_BASE_PATH "/captures"
#define MAX_CAPTURE_FILES 100
#define MAX_FILENAME_LEN 64

#ifdef MAX_SSID_LEN
#undef MAX_SSID_LEN
#endif
#define MAX_SSID_LEN 33

typedef enum {
    STORAGE_TYPE_NONE,
    STORAGE_TYPE_SDCARD,
    STORAGE_TYPE_SPIFFS
} storage_type_t;

typedef struct {
    char filename[MAX_FILENAME_LEN];
    char ssid[MAX_SSID_LEN];
    uint8_t bssid[6];
    uint32_t timestamp;
    uint32_t file_size;
    bool has_pcap;
    bool has_hccapx;
} capture_file_info_t;

typedef struct {
    capture_file_info_t files[MAX_CAPTURE_FILES];
    uint16_t file_count;
    storage_type_t storage_type;
    uint64_t total_space;
    uint64_t used_space;
} storage_status_t;

/**
 * @brief Depolama sistemini başlatır
 * @return true başarılı, false başarısız
 */
bool storage_manager_init(void);

/**
 * @brief Yakalanan handshake'i kaydeder
 * @param ssid Ağ adı
 * @param bssid MAC adresi
 * @return true başarılı, false başarısız
 */
bool storage_manager_save_handshake(const char* ssid, const uint8_t* bssid);

/**
 * @brief PCAP dosyasını kaydeder
 * @param ssid Ağ adı
 * @param bssid MAC adresi
 * @param data PCAP verisi
 * @param size Veri boyutu
 * @return true başarılı, false başarısız
 */
bool storage_manager_save_pcap(const char* ssid, const uint8_t* bssid, 
                                const uint8_t* data, size_t size);

/**
 * @brief HCCAPX dosyasını kaydeder
 * @param ssid Ağ adı
 * @param bssid MAC adresi
 * @param data HCCAPX verisi
 * @param size Veri boyutu
 * @return true başarılı, false başarısız
 */
bool storage_manager_save_hccapx(const char* ssid, const uint8_t* bssid, 
                                  const uint8_t* data, size_t size);

/**
 * @brief Tüm kaydedilmiş dosyaların listesini döndürür
 */
const storage_status_t* storage_manager_get_status(void);

/**
 * @brief Belirli bir dosyayı okur
 * @param filename Dosya adı
 * @param buffer Okunan veri
 * @param max_size Maksimum okuma boyutu
 * @return Okunan byte sayısı
 */
size_t storage_manager_read_file(const char* filename, uint8_t* buffer, size_t max_size);

/**
 * @brief Belirli bir dosyayı siler
 * @param filename Dosya adı
 * @return true başarılı, false başarısız
 */
bool storage_manager_delete_file(const char* filename);

/**
 * @brief Tüm capture dosyalarını siler
 */
void storage_manager_clear_all(void);

/**
 * @brief Dosyanın tam yolunu oluşturur
 * @param filename Dosya adı
 * @param full_path Tam yol (çıktı)
 * @param path_size Yol buffer boyutu
 */
void storage_manager_get_full_path(const char* filename, char* full_path, size_t path_size);

/**
 * @brief Depolama alanı durumunu günceller
 */
void storage_manager_update_space_info(void);

/**
 * @brief Session özetini JSON formatında oluşturur
 * @param buffer JSON buffer
 * @param max_size Maksimum boyut
 * @return Yazılan byte sayısı
 */
size_t storage_manager_generate_session_json(char* buffer, size_t max_size);

#endif // STORAGE_MANAGER_H
