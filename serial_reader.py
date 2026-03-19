import serial
import time
import sys

def main():
    try:
        # Portu aç, timeout'u 1 saniye yap ki sonsuz döngüde kalmasın
        ser = serial.Serial('COM6', 115200, timeout=1)
        # ESP32'nin resetlenmesini engellemek için DTR/RTS ayarları
        ser.setDTR(False)
        ser.setRTS(False)
        time.sleep(1) # Bağlantının oturması için bekle
        
        # Buffer'ı temizle
        ser.reset_input_buffer()
        
        # Scan komutunu gönder
        ser.write(b'scan\n')
        
        # 15 saniye boyunca cevapları oku
        end_time = time.time() + 15
        while time.time() < end_time:
            if ser.in_waiting > 0:
                try:
                    line = ser.readline().decode('utf-8', errors='ignore').strip()
                    if line:
                        print(line)
                except Exception as e:
                    print(f"Okuma hatası: {e}")
            else:
                time.sleep(0.1)
                
    except Exception as e:
        print(f"Bağlantı hatası: {e}")
    finally:
        if 'ser' in locals() and ser.is_open:
            ser.close()

if __name__ == "__main__":
    main()
