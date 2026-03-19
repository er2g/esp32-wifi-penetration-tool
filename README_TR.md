# ESP32 Wi-Fi Penetration Tool - Türkçe Kullanım Kılavuzu

## Hızlı Başlangıç

### Gereksinimler
- ESP32 geliştirme kartı
- USB kablo
- Bilgisayar (Windows/Mac/Linux)

### Adım Adım Kurulum

#### 1. Windows İçin

1. **ESP32 Sürücülerini Yükleyin**
   - [Silabs CP210x sürücüleri](https://www.silabs.com/developers/usb-to-uart-bridge-vcp-drivers) indirin
   - Kurulumu tamamlayın

2. **Python ve ESP-IDF Kurulumu**
   ```powershell
   # Python 3.8+ kurulu olduğundan emin olun
   python --version
   
   # ESP-IDF indirme
   git clone -b v4.1 --recursive https://github.com/espressif/esp-idf.git
   cd esp-idf
   install.bat
   export.bat
   ```

3. **Projeyi Derleyin**
   ```powershell
   cd esp32-wifi-penetration-tool
   idf.py set-target esp32
   idf.py build
   ```

4. **ESP32'ye Yükleyin**
   ```powershell
   idf.py -p COM3 flash  # COM3 yerine kendi portunuzu yazın
   ```

#### 2. macOS/Linux İçin

```bash
# ESP-IDF kurulumu
git clone -b v4.1 --recursive https://github.com/espressif/esp-idf.git
cd esp-idf
./install.sh
. ./export.sh

# Projeyi derleme
cd ../esp32-wifi-penetration-tool
idf.py set-target esp32
idf.py build
idf.py flash
```

## Kullanım Senaryoları

### Senaryo 1: Tek Bir Ağa Saldırı

1. ESP32'yi çalıştırın
2. `ManagementAP` ağına bağlanın
3. Tarayıcıda `192.168.4.1` açın
4. Manuel attack modunda hedef ağı seçin
5. "Start Attack" butonuna tıklayın

### Senaryo 2: Otomatik Multi-Target Attack

1. `192.168.4.1/auto` adresine gidin (yeni arayüz)
2. "Ağları Tara" butonuna tıklayın
3. Saldırı metodunu seçin:
   - **Broadcast**: En hızlı, tüm cihazlara deauth
   - **Rogue AP**: Daha gizli, sahte AP
   - **Passive**: Sadece dinleme
4. Timeout süresini ayarlayın (30s önerilir)
5. "Başlat" butonuna tıklayın
6. İlerlemeyi takip edin

### Senaryo 3: Hashcat ile Parola Kırma

1. Yakalanan `.hccapx` dosyasını indirin
2. Hashcat'i kurun:
   ```bash
   # Ubuntu/Debian
   sudo apt install hashcat
   
   # macOS
   brew install hashcat
   
   # Windows: hashcat.net'ten indirin
   ```

3. Wordlist ile kırma:
   ```bash
   hashcat -m 2500 capture.hccapx /usr/share/wordlists/rockyou.txt
   ```

4. Brute-force ile kırma:
   ```bash
   # 8 karakter küçük harf
   hashcat -m 2500 capture.hccapx -a 3 ?l?l?l?l?l?l?l?l
   
   # 8 karakter karışık
   hashcat -m 2500 capture.hccapx -a 3 ?a?a?a?a?a?a?a?a
   ```

## Sorun Giderme

### Sorun: "Ağları Tara" çalışmıyor
**Çözüm:**
- ESP32'nin anteninin bağlı olduğundan emin olun
- Kanal değişikliği sonrası yeniden deneyin
- Logları kontrol edin

### Sorun: Handshake yakalanmıyor
**Çözüm:**
- Timeout süresini artırın (60s)
- Aktif cihaz olan ağları seçin
- Rogue AP metodunu deneyin
- Birden fazla deneme yapın

### Sorun: Derleme hatası
**Çözüm:**
```bash
# Temiz derleme
idf.py fullclean
idf.py build

# Veya
rm -rf build/
idf.py build
```

### Sorun: Flash hatası
**Çözüm:**
```bash
# Boot moduna alın (GPIO0 -> GND)
# Sonra flash yapın
idf.py -p /dev/ttyUSB0 flash

# Normal moda geri dönün (GPIO0 -> açık)
# Resetleyin
```

## Güvenlik Testi Kontrol Listesi

### Ağınızı Test Ederken

- [ ] Sadece kendi ağınızı test edin
- [ ] Güçlü parola kullanın (12+ karakter)
- [ ] WPA3 kullanın (mümkünse)
- [ ] 802.11w etkinleştirin
- [ ] Yönetici paneli şifresini değiştirin
- [ ] Misafir ağı kullanın
- [ ] Düzenli olarak test edin

### Test Sonrası

- [ ] Yakalanan dosyaları güvenli saklayın
- [ ] Hashcat sonuçlarını kontrol edin
- [ ] Zayıf parolaları güçlendirin
- [ ] Test raporu oluşturun

## Sık Kullanılan Komutlar

```bash
# Derleme
idf.py build

# Flash
idf.py -p /dev/ttyUSB0 flash

# Monitor (log izleme)
idf.py -p /dev/ttyUSB0 monitor

# Temiz derleme
idf.py fullclean

# Menüconfig
idf.py menuconfig

# Tüm hedefleri görüntüle
idf.py --list-targets
```

## Hashcat Komutları

```bash
# Temel kullanım
hashcat -m 2500 capture.hccapx wordlist.txt

# Brute-force
hashcat -m 2500 capture.hccapx -a 3 ?l?l?l?l?l?l?l?l

# Mask with charset
hashcat -m 2500 capture.hccapx -a 3 -1 ?l?d ?1?1?1?1?1?1?1?1

# Rule-based
hashcat -m 2500 capture.hccapx wordlist.txt -r rules/best64.rule

# Show cracked passwords
hashcat -m 2500 capture.hccapx --show

# Benchmark
hashcat -b
```

## İletişim ve Destek

Sorularınız veya önerileriniz için:
- GitHub Issues üzerinden bildirin
- Orijinal proje: https://github.com/risinek/esp32-wifi-penetration-tool

---

**Not:** Bu araç eğitim amaçlıdır. Sorumlu kullanın!
