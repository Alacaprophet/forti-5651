# Değişiklikler

## [0.1.1] - 2026-12-22

### Düzeltildi
- Windows'ta çıktı dosyaya ya da pipe'a yönlendirildiğinde veya girdide Türkçe karakter olduğunda `UnicodeEncodeError` ile çökme
- Yardım ve hata mesajları her konsol kod sayfasında düzgün görünüyor

### Değişti
- README: pipx ile kurulum ve komut PATH'te değilse `python -m forti_5651`
- CI artık Windows'ta da çalışıyor ve kurulu komutu yönlendirilmiş çıktıyla deniyor

## [0.1.0] - 2026-12-20

İlk sürüm.

### Eklendi
- `denetle`: FortiGate config'inde 8 kontrol (trafik logu, uzak log hedefi, log filtresi,
  syslog taşıma güvenliği, NTP, olay logu, DHCP, içerik filtresi); metin, Markdown rapor, JSON
- `teyit`: log dosyaları için SHA-256 ve isteğe bağlı RFC 3161 zaman damgası
- `dogrula`: özet ve zaman damgası doğrulaması
