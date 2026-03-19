/**
 * @file auto_attack.h
 * @brief Otomatik multi-target handshake capture sistemi
 * 
 * Bu modül, tüm bulunan AP'lere otomatik olarak handshake saldırısı yapar
 * ve sonuçları depolar. Sadece eğitim ve kendi ağ testi amaçlıdır.
 */

#ifndef AUTO_ATTACK_H
#define AUTO_ATTACK_H

#include <stdint.h>
#include <stdbool.h>
#include "esp_wifi_types.h"

#define MAX_TARGETS 50

#ifdef MAX_SSID_LEN
#undef MAX_SSID_LEN
#endif
#define MAX_SSID_LEN 33

#define MAX_CAPTURED_HANDSHAKES 20
#define HANDSHAKE_TIMEOUT_SEC 30
#define DELAY_BETWEEN_ATTACKS_MS 2000

typedef enum {
    AUTO_ATTACK_IDLE,
    AUTO_ATTACK_SCANNING,
    AUTO_ATTACK_ATTACKING,
    AUTO_ATTACK_COMPLETE,
    AUTO_ATTACK_ERROR
} auto_attack_state_t;

typedef enum {
    HANDSHAKE_STATUS_PENDING,
    HANDSHAKE_STATUS_CAPTURING,
    HANDSHAKE_STATUS_SUCCESS,
    HANDSHAKE_STATUS_FAILED,
    HANDSHAKE_STATUS_TIMEOUT
} handshake_status_t;

typedef struct {
    char ssid[MAX_SSID_LEN];
    uint8_t bssid[6];
    uint8_t channel;
    int8_t rssi;
    handshake_status_t status;
    char capture_file[64];
    uint32_t timestamp;
} target_ap_t;

typedef struct {
    target_ap_t targets[MAX_TARGETS];
    uint16_t target_count;
    uint16_t current_index;
    auto_attack_state_t state;
    uint16_t success_count;
    uint16_t failed_count;
    uint32_t start_time;
    uint32_t end_time;
} auto_attack_session_t;

/**
 * @brief Otomatik attack modülünü başlatır
 */
void auto_attack_init(void);

/**
 * @brief Tüm bulunan AP'leri tarar ve listeyi oluşturur
 * @return Bulunan AP sayısı
 */
uint16_t auto_attack_scan_targets(void);

/**
 * @brief Otomatik handshake capture işlemini başlatır
 * @param method Saldırı yöntemi (0: Broadcast, 1: Rogue AP, 2: Passive)
 * @param timeout_s Her hedef için timeout süresi (saniye)
 * @return true başarılı, false başarısız
 */
bool auto_attack_start(uint8_t method, uint8_t timeout_s);

/**
 * @brief Otomatik attack işlemini durdurur
 */
void auto_attack_stop(void);

/**
 * @brief Mevcut otomatik attack durumunu döndürür
 */
auto_attack_state_t auto_attack_get_state(void);

/**
 * @brief Hedef listesini döndürür
 */
const auto_attack_session_t* auto_attack_get_session(void);

/**
 * @brief Belirli bir hedefin durumunu döndürür
 * @param index Hedef indeksi
 */
const target_ap_t* auto_attack_get_target(uint16_t index);

/**
 * @brief Tek bir hedefe saldırı başlatır (scan sonrası index ile)
 * @param target_index Hedef indeksi (scan listesinden)
 * @param method Saldırı yöntemi (0: Broadcast, 1: Rogue AP, 2: Passive)
 * @param timeout_s Timeout süresi (saniye)
 * @return true başarılı, false başarısız
 */
bool auto_attack_single(uint16_t target_index, uint8_t method, uint8_t timeout_s);

/**
 * @brief Yakalanan handshake'leri SD karta kaydeder
 * @return Kaydedilen handshake sayısı
 */
uint16_t auto_attack_save_results(void);

/**
 * @brief Tüm sonuçları temizler
 */
void auto_attack_clear_results(void);

/**
 * @brief Aktif saldırıdaki ilerlemeyi döndürür (yüzde)
 */
uint8_t auto_attack_get_progress(void);

#endif // AUTO_ATTACK_H
