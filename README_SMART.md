# ESP32 Smart WiFi Monitor

Akıllı pasif izleme ve otomatik fırsat yakalama sistemi. Tüm Wi-Fi kanallarını sürekli izler, handshake fırsatlarını kaçırmaz ve ağ veritabanı tutar.

## Akıllı Özellikler

### 1. Sürekli Pasif İzleme
```
┌─────────────────────────────────────────────────────────────┐
│  Kanal 1 → 6 → 11 → 3 → 9 → 13 → 2 → 5 → ... (250ms)      │
│        ↓                                                    │
│  EAPOL Frame Tespiti → Anında Müdahale                      │
└─────────────────────────────────────────────────────────────┘
```

### 2. Akıllı Ağ Veritabanı (NVS/Flash)
```c
typedef struct {
    char ssid[33];
    uint8_t bssid[6];
    network_status_t status;    // UNKNOWN, HAVE_HANDSHAKE, FAILED, ...
    uint8_t priority_score;     // 0-100 (otomatik hesaplanır)
    uint8_t attempt_count;
    uint32_t last_attempt;
    uint32_t last_success;
    client_info_t clients[32];  // Client listesi
} network_record_t;
```

### 3. Otomatik Öncelik Hesaplama
```
Öncelik Skoru = 
    + 50 (handshake yoksa)
    + 30 (aktif client varsa)
    + 10 (5dk+ geçtiyse)
    - 20 (5+ deneme yapıldıysa)
    + 10 (RSSI > -50)
```

### 4. Fırsat Tespiti
- Client bağlandığında otomatik deauth
- Sadece handshake'i olmayan ağlara odaklanma
- Hızlı kanal değiştirme (250ms)

## API Endpoints

### Smart Monitor
```
POST /smart-start         → İzlemeyi başlat (body: "1" = auto-attack)
POST /smart-stop          → İzlemeyi durdur
GET  /smart-status        → Mevcut durum (JSON)
GET  /smart-db            → Tüm veritabanı (JSON)
GET  /smart-db-stats      → İstatistikler (JSON)
POST /smart-db-clear      → Veritabanını temizle
POST /smart-attack        → Manuel saldırı (body: BSSID)
POST /smart-focus         → Kanala odaklan (body: channel)
```

## Kullanım

### 1. Web Arayüzü
```
192.168.4.1/smart_monitor.html
```

### 2. Manuel Başlatma
```bash
# İzlemeyi başlat (auto-attack kapalı)
curl -X POST 192.168.4.1/smart-start -d "0"

# İzlemeyi başlat (auto-attack açık)
curl -X POST 192.168.4.1/smart-start -d "1"

# İzlemeyi durdur
curl -X POST 192.168.4.1/smart-stop
```

### 3. Veritabanı Sorgulama
```bash
# Tüm veritabanı
curl 192.168.4.1/smart-db | jq

# İstatistikler
curl 192.168.4.1/smart-db-stats | jq
```

### 4. Manuel Saldırı
```bash
# Belirli bir ağa saldır
curl -X POST 192.168.4.1/smart-attack -d "AA:BB:CC:DD:EE:FF"

# Belirli kanala odaklan
curl -X POST 192.168.4.1/smart-focus -d "6"
```

## JSON Çıktı Örneği

### /smart-status
```json
{
  "state": "monitoring",
  "current_channel": 6,
  "dwell_time_ms": 250,
  "networks_found": 15,
  "handshakes_captured": 7,
  "pmkids_captured": 2,
  "auto_attack": true,
  "uptime_seconds": 1847
}
```

### /smart-db
```json
{
  "magic": 1313756738,
  "version": 1,
  "record_count": 15,
  "total_handshakes": 7,
  "total_pmkids": 2,
  "last_updated": 1699123456,
  "networks": [
    {
      "ssid": "Ev-WiFi",
      "bssid": "AA:BB:CC:DD:EE:FF",
      "channel": 6,
      "rssi": -45,
      "status": "have_handshake",
      "priority": 0,
      "attempts": 2,
      "success": 1,
      "has_file": true
    },
    {
      "ssid": "Komşu-Ağ",
      "bssid": "11:22:33:44:55:66",
      "channel": 11,
      "rssi": -65,
      "status": "unknown",
      "priority": 80,
      "attempts": 0,
      "success": 0,
      "has_file": false
    }
  ]
}
```

## Akıllı Davranış

### 1. Kanal Gezme Stratejisi
```c
// En yaygın kanallar önce
static const uint8_t CHANNEL_HOP_SEQUENCE[] = {
    1, 6, 11,   // En yaygın (her zaman önce)
    3, 9, 13,   // Orta sıklık
    2, 5, 7, 10, // Diğerleri
    4, 8, 12, 14 // Nadir
};
```

### 2. Otomatik Saldırı Tetikleyicileri
- Yeni ağ keşfedildiğinde
- Client aktivitesi tespit edildiğinde
- Yüksek öncelikli ağ bulunduğunda

### 3. Veritabanı Otomatik Kaydetme
- Her 60 saniyede bir
- Handshake yakalandığında
- Sistem kapatıldığında

## Performans

| Metrik | Değer |
|--------|-------|
| Kanal gezme hızı | 4 kanal/sn (250ms/kanal) |
| Max kayıtlı ağ | 100 |
| Max client/ağ | 32 |
| NVS kayıt boyutu | ~8KB |
| Tepki süresi | <1 saniye |

## Güvenlik Notları

> ⚠️ **Sadece kendi ağlarınızda kullanın!**

### Kendi Ağınızı Koruma
```bash
# WPA3 geçiş (PMKID koruması)
# 802.11w etkinleştirme (deauth koruması)
# Güçlü parola (12+ karakter)
```

## Troubleshooting

### Sorun: Veritabanı yüklenmiyor
```bash
# NVS'i temizle ve yeniden başlat
idf.py erase-flash
idf.py flash
```

### Sorun: Handshake yakalanmıyor
- Timeout süresini artırın
- Rogue AP metodunu deneyin
- Client aktivitesini bekleyin

### Sorun: Çok fazla "FAILED"
- Sinyal gücünü kontrol edin (RSSI > -70)
- Kanal gürültüsünü kontrol edin
- Farklı metod deneyin

## Geliştirme

### Yeni Özellik Ekleme
```c
// 1. smart_monitor.h'e enum ekle
typedef enum {
    MY_NEW_FEATURE
} my_feature_t;

// 2. Callback fonksiyonu ekle
void my_callback(void* arg);

// 3. smart_monitor.c'de implemente et
```

---

**Akıllı izleme, hiçbir fırsatı kaçırmaz! 🎯**
