# Katkı rehberi

```bash
pip install -e . pytest
pytest
```

Testler `openssl` ile yerelde sahte bir zaman damgası sunucusu çalıştırır; ağ gerekmez.

- **Gerçek config ya da log eklemeyin.** Örnekleri elle yazın; IP'ler için 10.x,
  192.168.x ya da 203.0.113.x gibi aralıkları kullanın.
- Yeni bir kontrol önerirken yönetmelikte dayandığı maddeyi ve FortiOS'ta ilgili
  ayarın varsayılan değerini yazın.
- Kontroller "uyumlu" ya da "uyumsuz" hükmü vermez; teknik bulgu üretir. Bu dili koruyun.

Katkıya açık konular: FortiAnalyzer üzerinde log saklama süresi kontrolü (FAZ config'i),
Windows DHCP log dosyaları için teyit örnekleri, systemd timer örneği.
