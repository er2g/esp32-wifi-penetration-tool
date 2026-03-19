/**
 * @file smart_monitor.h
 * @brief Akıllı pasif izleme ve otomatik fırsat yakalama sistemi
 * 
 * Bu modül sürekli olarak tüm Wi-Fi kanallarını izler, handshake fırsatlarını
 * tespit eder ve anında müdahale eder. Ağ veritabanı tutar, sadece yeni veya
 * başarısız ağlara odaklanır.
 * 
 * Sadece eğitim ve kendi ağ testi amaçlıdır.
 */

#ifndef SMART_MONITOR_H
#define SMART_MONITOR_H

#include <stdint.h>
#include <stdbool.h>
#include "esp_wifi_types.h"

#define MAX_KNOWN_NETWORKS 100
#define MAX_CLIENTS_PER_NETWORK 32
#define MAX_CHANNEL 14
#define NETWORK_DB_MAGIC 0x4E574442  // "NWDB"
#define NETWORK_DB_VERSION 1

typedef enum {
    NW_STATUS_UNKNOWN,      // Henüz denenmedi
    NW_STATUS_PENDING,      // Beklemede (izleniyor)
    NW_STATUS_CAPTURING,    // Aktif olarak yakalanıyor
    NW_STATUS_HAVE_HANDSHAKE, // Handshake var
    NW_STATUS_HAVE_PMKID,   // PMKID var
    NW_STATUS_FAILED,       // Denendi ama başarısız
    NW_STATUS_NO_CLIENTS    // Client yok (boş ağ)
} network_status_t;

typedef struct {
    uint8_t mac[6];
    uint32_t last_seen;
    int8_t rssi;
    bool is_active;
} client_info_t;

typedef struct {
    char ssid[33];
    uint8_t bssid[6];
    uint8_t channel;
    wifi_auth_mode_t authmode;
    int8_t rssi;
    
    // Durum bilgisi
    network_status_t status;
    uint32_t first_seen;
    uint32_t last_attempt;
    uint32_t last_success;
    
    // İstatistikler
    uint8_t attempt_count;
    uint8_t success_count;
    uint8_t client_count;
    
    // Client listesi
    client_info_t clients[MAX_CLIENTS_PER_NETWORK];
    uint8_t client_list_size;
    
    // Dosya kayıtları
    char handshake_file[64];
    char pcap_file[64];
    
    // Öncelik skoru (0-100)
    uint8_t priority_score;
    
    // Aktif client var mı?
    bool has_active_clients;
    uint32_t last_client_activity;
} network_record_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t record_count;
    uint32_t last_updated;
    uint32_t total_handshakes;
    uint32_t total_pmkids;
} network_db_header_t;

typedef struct {
    network_db_header_t header;
    network_record_t records[MAX_KNOWN_NETWORKS];
} network_database_t;

typedef enum {
    MONITOR_STATE_IDLE,
    MONITOR_STATE_SCANNING,
    MONITOR_STATE_MONITORING,
    MONITOR_STATE_CAPTURING,
    MONITOR_STATE_HOPPING
} monitor_state_t;

typedef struct {
    monitor_state_t state;
    uint8_t current_channel;
    uint32_t channel_dwell_time_ms;
    uint32_t last_channel_switch;
    uint32_t networks_found;
    uint32_t handshakes_captured;
    uint32_t pmkids_captured;
    uint32_t start_time;
    bool auto_attack_enabled;
    uint8_t target_channel;  // Hedef kanal (0 = tüm kanallar)
} monitor_status_t;

// ============ AKILLI MONITOR FONKSIYONLARI ============

/**
 * @brief Akıllı izleme sistemini başlatır
 * @param auto_attack Otomatik saldırı modunu etkinleştir
 */
void smart_monitor_init(bool auto_attack);

/**
 * @brief Sürekli izlemeyi başlatır
 */
void smart_monitor_start(void);

/**
 * @brief İzlemeyi durdurur
 */
void smart_monitor_stop(void);

/**
 * @brief Mevcut izleme durumunu döndürür
 */
const monitor_status_t* smart_monitor_get_status(void);

/**
 * @brief Manuel olarak tüm kanalları taramaya zorlar
 */
void smart_monitor_force_rescan(void);

/**
 * @brief Belirli bir kanala odaklanır
 * @param channel Kanal numarası (1-14), 0 = tüm kanallar
 */
void smart_monitor_set_target_channel(uint8_t channel);

// ============ AĞ VERITABANI FONKSIYONLARI ============

/**
 * @brief Ağ veritabanını başlatır (flash'tan yükler)
 */
void network_db_init(void);

/**
 * @brief Ağ veritabanını flash'a kaydeder
 */
void network_db_save(void);

/**
 * @brief Yeni bir ağ kaydı ekler veya mevcut olanı günceller
 * @param ap_record WiFi AP kaydı
 * @return Eklenen/güncellenen kaydın indeksi
 */
int16_t network_db_add_or_update(const wifi_ap_record_t* ap_record);

/**
 * @brief Client bilgisini günceller
 * @param bssid Ağ BSSID
 * @param client_mac Client MAC adresi
 * @param rssi Sinyal gücü
 */
void network_db_update_client(const uint8_t* bssid, const uint8_t* client_mac, int8_t rssi);

/**
 * @brief Ağ durumunu günceller
 * @param bssid Ağ BSSID
 * @param status Yeni durum
 */
void network_db_set_status(const uint8_t* bssid, network_status_t status);

/**
 * @brief Handshake yakalandığını kaydeder
 * @param bssid Ağ BSSID
 * @param filename Dosya adı
 */
void network_db_record_handshake(const uint8_t* bssid, const char* filename);

/**
 * @brief PMKID yakalandığını kaydeder
 * @param bssid Ağ BSSID
 * @param filename Dosya adı
 */
void network_db_record_pmkid(const uint8_t* bssid, const char* filename);

/**
 * @brief BSSID'ye göre ağ kaydı arar
 * @param bssid Ağ BSSID
 * @return Kayıt bulunursa pointer, yoksa NULL
 */
network_record_t* network_db_find_by_bssid(const uint8_t* bssid);

/**
 * @brief SSID'ye göre ağ kaydı arar
 * @param ssid Ağ adı
 * @return Kayıt bulunursa pointer, yoksa NULL
 */
network_record_t* network_db_find_by_ssid(const char* ssid);

/**
 * @brief En yüksek öncelikli hedefi döndürür
 * @return Hedef kayıt pointer'ı, yoksa NULL
 */
network_record_t* network_db_get_top_priority_target(void);

/**
 * @brief Handshake'i olmayan ağları listeler
 * @param out_array Çıktı dizisi
 * @param max_count Maksimum kayıt sayısı
 * @return Bulunan kayıt sayısı
 */
uint16_t network_db_get_missing_handshakes(network_record_t** out_array, uint16_t max_count);

/**
 * @brief Aktif client'ı olan ağları listeler
 * @param out_array Çıktı dizisi
 * @param max_count Maksimum kayıt sayısı
 * @return Bulunan kayıt sayısı
 */
uint16_t network_db_get_active_networks(network_record_t** out_array, uint16_t max_count);

/**
 * @brief Tüm veritabanını döndürür
 */
const network_database_t* network_db_get_all(void);

/**
 * @brief Veritabanını temizler
 */
void network_db_clear(void);

/**
 * @brief İstatistikleri döndürür
 * @param total_networks Toplam ağ sayısı (çıktı)
 * @param with_handshake Handshake olan sayısı (çıktı)
 * @param with_pmkid PMKID olan sayısı (çıktı)
 * @param missing_handshake Eksik olan sayısı (çıktı)
 */
void network_db_get_stats(uint16_t* total_networks, uint16_t* with_handshake, 
                          uint16_t* with_pmkid, uint16_t* missing_handshake);

// ============ OTOMAtik SALDIRI FONKSIYONLARI ============

/**
 * @brief Belirli bir ağa hızlı saldırı başlatır
 * @param record Hedef ağ kaydı
 * @param timeout_s Timeout süresi
 * @return true başarılı, false başarısız
 */
bool smart_attack_network(network_record_t* record, uint8_t timeout_s);

/**
 * @brief Otomatik saldırı modunu açar/kapatır
 * @param enabled true/false
 */
void smart_attack_set_auto(bool enabled);

/**
 * @brief Aktif client tespit edildiğinde otomatik saldırı yapar
 * @param bssid Ağ BSSID
 */
void smart_attack_on_client_activity(const uint8_t* bssid);

// ============ WEB API İÇIN FONKSIYONLAR ============

/**
 * @brief Veritabanını JSON formatına dönüştürür
 * @param buffer Çıktı buffer'ı
 * @param max_size Maksimum boyut
 * @return Yazılan byte sayısı
 */
size_t network_db_to_json(char* buffer, size_t max_size);

/**
 * @brief Belirli bir kaydı JSON formatına dönüştürür
 * @param record Kayıt pointer'ı
 * @param buffer Çıktı buffer'ı
 * @param max_size Maksimum boyut
 * @return Yazılan byte sayısı
 */
size_t network_record_to_json(network_record_t* record, char* buffer, size_t max_size);

/**
 * @brief İzleme durumunu JSON formatına dönüştürür
 * @param buffer Çıktı buffer'ı
 * @param max_size Maksimum boyut
 * @return Yazılan byte sayısı
 */
size_t monitor_status_to_json(char* buffer, size_t max_size);

#endif // SMART_MONITOR_H
