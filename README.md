# ESP32 Wi-Fi Penetration Tool - Otomatik Multi-Target Edition

Bu proje, ESP32 platformu için geliştirilmiş gelişmiş bir Wi-Fi güvenlik test aracıdır. Orijinal [risinek/esp32-wifi-penetration-tool](https://github.com/risinek/esp32-wifi-penetration-tool) projesine **otomatik multi-target handshake capture** ve **depolama sistemi** eklenmiştir.

> ⚠️ **UYARI**: Bu araç sadece eğitim amaçlı ve kendi ağlarınızda kullanım içindir. İzinsiz kullanım yasaktır!

<p align="center">
    <img src="doc/images/logo.png" alt="Logo" width="200">
</p>

## Yeni Özellikler

### 1. Otomatik Multi-Target Attack
- Tüm bulunan WPA/WPA2 ağlarına otomatik sırayla saldırı
- Her hedef için ayrı timeout ve method seçimi
- Gerçek zamanlı ilerleme takibi
- Başarılı/başarısız istatistikleri

### 2. Dahili Depolama Sistemi
- Yakalanan handshake'leri SPIFFS'e kaydetme
- PCAP ve HCCAPX formatında otomatik kayıt
- Web arayüzünden dosya indirme/silme
- Depolama alanı yönetimi

### 3. Gelişmiş Web Arayüzü
- Modern, responsive tasarım
- Türkçe dil desteği
- Gerçek zamanlı log görüntüleme
- Hedef ağ listesi ve durum takibi

## Özellikler

| Özellik | Açıklama |
|---------|----------|
| **PMKID Capture** | WPA/WPA2 ağlarından PMKID hash'i yakalama |
| **WPA/WPA2 Handshake Capture** | 4-way handshake yakalama ve parsing |
| **Deauthentication Attacks** | Broadcast ve Rogue AP yöntemleri |
| **DoS Attack** | Hizmet kesintisi saldırısı |
| **Otomatik Tarama** | Tüm ağları otomatik tespit etme |
| **Multi-Target Attack** | Birden fazla ağa sırayla saldırı |
| **Dahili Depolama** | SPIFFS üzerinde dosya kaydı |
| **PCAP Format** | Wireshark uyumlu format |
| **HCCAPX Format** | Hashcat uyumlu format |

## Donanım Gereksinimleri

- **ESP32-DEVKITC-32E** veya **ESP32-WROOM-32** modül
- USB kablo
- (Opsiyonel) SD kart modülü (harici depolama için)

## Kurulum

### 1. ESP-IDF Kurulumu

```bash
# ESP-IDF 4.1 kurulumu
git clone -b v4.1 --recursive https://github.com/espressif/esp-idf.git
cd esp-idf
./install.sh
. ./export.sh
```

### 2. Projeyi Derleme

```bash
cd esp32-wifi-penetration-tool
idf.py set-target esp32
idf.py build
```

### 3. Flash

```bash
idf.py flash
```

Veya hazır binary dosyalarını kullanarak:

```bash
esptool.py -p /dev/ttyUSB0 -b 115200 --after hard_reset write_flash \
    --flash_mode dio --flash_freq 40m --flash_size detect \
    0x8000 build/partition_table/partition-table.bin \
    0x1000 build/bootloader/bootloader.bin \
    0x10000 build/esp32-wifi-penetration-tool.bin
```

## Kullanım

### 1. Başlangıç

1. ESP32'yi güç kaynağına bağlayın
2. `ManagementAP` adlı Wi-Fi ağına bağlanın (şifre: `mgmtadmin`)
3. Tarayıcıda `192.168.4.1` adresini açın

### 2. Otomatik Attack

1. **"Ağları Tara"** butonuna tıklayın
2. Bulunan ağlar listelenecektir
3. Saldırı metodunu seçin:
   - **Broadcast Deauth**: Tüm istemcilere deauth gönderir
   - **Rogue AP**: Sahte AP oluşturur
   - **Passive**: Sadece dinler, deauth yapmaz
4. Timeout süresini seçin
5. **"Başlat"** butonuna tıklayın
6. İlerlemeyi ve logları takip edin

### 3. Sonuçları İndirme

1. "Yakalanan Handshake'ler" bölümüne gidin
2. İndirmek istediğiniz dosyanın yanındaki **"İndir"** butonuna tıklayın
3. `.hccapx` dosyalarını Hashcat ile kırabilirsiniz

### 4. Hashcat ile Kırma

```bash
# Wordlist attack
hashcat -m 2500 capture.hccapx wordlist.txt

# Brute-force (mask attack)
hashcat -m 2500 capture.hccapx -a 3 ?l?l?l?l?l?l?l?l

# Rule-based attack
hashcat -m 2500 capture.hccapx wordlist.txt -r rules/best64.rule
```

## API Endpoints

### Otomatik Attack Endpoints

| Endpoint | Method | Açıklama |
|----------|--------|----------|
| `/auto-scan` | GET | Ağları tara |
| `/auto-start` | POST | Otomatik attack başlat |
| `/auto-stop` | POST | Attack durdur |
| `/auto-status` | GET | Mevcut durum |
| `/auto-results` | GET | Tüm hedefler ve durumları |

### Depolama Endpoints

| Endpoint | Method | Açıklama |
|----------|--------|----------|
| `/storage-list` | GET | Kayıtlı dosyaları listele |
| `/storage-download?file=x` | GET | Dosya indir |
| `/storage-delete` | POST | Dosya sil |
| `/storage-clear` | POST | Tüm dosyaları sil |

## Güvenlik Önerileri

### Ağınızı Koruma

1. **Güçlü Parola Kullanın**
   - En az 12 karakter
   - Büyük/küçük harf, rakam, özel karakter
   - Rastgele ve tahmin edilemez

2. **WPA3 Kullanın**
   - Modern router'lar WPA3 destekler
   - PMKID saldırılarına karşı daha dirençli

3. **802.11w Etkinleştirin**
   - Management Frame Protection (MFP)
   - Deauth saldırılarına karşı koruma

4. **SSID Gizleme**
   - Ağ adınızı yayınlamayın
   - Tam koruma sağlamaz ama zorlaştırır

## Proje Yapısı

```
esp32-wifi-penetration-tool/
├── main/
│   ├── auto_attack.c/h      # Otomatik multi-target attack
│   ├── attack.c/h           # Attack wrapper
│   ├── attack_handshake.c/h # Handshake saldırıları
│   ├── attack_pmkid.c/h     # PMKID saldırısı
│   ├── attack_dos.c/h       # DoS saldırısı
│   ├── attack_method.c/h    # Saldırı metodları
│   └── main.c               # Ana giriş noktası
├── components/
│   ├── storage_manager/     # Dahili depolama sistemi
│   ├── webserver/           # Web sunucu + yeni endpoint'ler
│   ├── wifi_controller/     # Wi-Fi kontrol
│   ├── frame_analyzer/      # Frame analizi
│   ├── wsl_bypasser/        # Wi-Fi Stack bypass
│   ├── pcap_serializer/     # PCAP formatı
│   └── hccapx_serializer/   # HCCAPX formatı
└── doc/                     # Dokümantasyon
```

## Sık Sorulan Sorular

### Q: Hangi ESP32 modülleri destekleniyor?
**A:** ESP32-WROOM-32 ve ESP32-DEVKITC-32E ile test edilmiştir. Diğer ESP32 varyantları da çalışmalıdır.

### Q: SD kart yerine ne kullanılıyor?
**A:** Dahili SPIFFS (flash bellek) kullanılıyor. SD kart modülü ekleyerek harici depolama da eklenebilir.

### Q: Hashcat yerine başka kırma aracı kullanabilir miyim?
**A:** Evet, `.pcap` dosyalarını Wireshark ile açabilir, `.hccapx` dosyalarını John the Ripper ile de kırabilirsiniz.

### Q: Otomatik attack sırasında durdurabilir miyim?
**A:** Evet, "Durdur" butonuna tıklayarak veya `/auto-stop` endpoint'ini çağırarak durdurabilirsiniz.

## Yasal Uyarı

Bu araç **sadece eğitim amaçlı** ve **kendi ağlarınızda** kullanım içindir.

- ✅ Kendi ev ağınızı test etmek
- ✅ Eğitim ve öğrenme amacı
- ✅ Penetrasyon testi (yazılı izinle)

- ❌ Komşunun ağına izinsiz saldırmak
- ❌ Halka açık ağlarda kullanmak
- ❌ Kötü niyetli amaçlar

**İzinsiz kullanım yasaktır ve suçtur.**

## Lisans

MIT License - Orijinal proje [risinek](https://github.com/risinek) tarafından geliştirilmiştir.

## Teşekkürler

- [risinek](https://github.com/risinek) - Orijinal proje
- [ESP-IDF](https://github.com/espressif/esp-idf) - Espressif IoT Development Framework
- [Hashcat](https://hashcat.net/hashcat/) - Dünyanın en hızlı parola kırıcısı
- [Aircrack-ng](https://www.aircrack-ng.org/) - Wi-Fi güvenlik araçları paketi

---

<p align="center">
    <strong>Öğrenmek için kullanın, kötüye kullanmayın! 🎓</strong>
</p>
