# forti-5651

[![CI](https://github.com/Alacaprophet/forti-5651/actions/workflows/ci.yml/badge.svg)](https://github.com/Alacaprophet/forti-5651/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/forti-5651)](https://pypi.org/project/forti-5651/)

**FortiGate için 5651 loglama kontrolü ve günlük teyit değeri.**

İki iş yapar:

1. **`denetle`**: FortiGate config yedeğine bakar. İnternet erişim kayıtlarının
   gerçekten üretilip üretilmediğini, cihaz dışına aktarılıp aktarılmadığını
   ve yolda düşürülüp düşürülmediğini kontrol eder.
2. **`teyit` / `dogrula`**: Log sunucusundaki günlük dosyalar için SHA-256
   özeti ve isteğe bağlı RFC 3161 zaman damgası üretir, sonra doğrular.

```console
$ forti-5651 denetle fw01.conf
forti-5651: fw01.conf (FGT60F-7.4.3-FW-build2573-240201)

[HATA] T5651-01 İnternet policy'sinde trafik logu eksik
  yer:    firewall policy 1 ("LAN-to-WAN") (satır 64)
  dayanak: Madde 3(1)(e), 4(1)(b)
  logtraffic yazılmamış, varsayılan 'utm'. 'utm' sadece güvenlik olayı olan oturumları,
  'disable' hiçbirini loglar; hedef IP ve zaman bilgisi kaybolur. 'set logtraffic all' olmalı.

[HATA] T5651-02 Uzak log hedefi yok
...
```

> **Önemli:** Bu araç FortiGate yapılandırmasının *teknik* kontrolünü yapar.
> Kurumunuzun 5651 kapsamındaki yükümlülüklerini ve hangi yöntemin yeterli
> olduğunu belirlemek hukuki bir değerlendirmedir; bu araç hukuki görüş
> vermez.

## Kurulum

```bash
pipx install forti-5651       # önerilen
pip install forti-5651        # ya da pip
```

Windows, macOS ve Linux'ta çalışır. `pip install` sonrası `forti-5651` komutu
bulunamıyorsa (Windows'ta sık olur, pip komutu PATH'te olmayan bir klasöre koyar)
`python -m forti_5651 denetle fw.conf` yazın ya da [pipx](https://pipx.pypa.io/) ile kurun.

Zaman damgası için sistemde `openssl` komutu olmalı. Linux ve macOS'ta genelde
vardır; Windows'ta Git for Windows ile birlikte gelir (Git Bash'ten çalıştırın).

## Config kontrolü

```bash
forti-5651 denetle fw01.conf
forti-5651 denetle fw01.conf --format markdown > 5651-rapor.md   # müşteriye/denetime verilecek rapor
forti-5651 denetle fw01.conf --format json
```

Çıkış kodu: hata varsa `1`, yoksa `0`, config okunamazsa `2`.

| Kod | Seviye | Kontrol |
|---|---|---|
| `T5651-01` | hata | İnternete çıkan izinli policy'lerde `logtraffic all` değil. Varsayılan `utm` her oturumu loglamaz |
| `T5651-02` | hata | Etkin syslog, FortiAnalyzer ya da FortiCloud log hedefi yok |
| `T5651-03` | hata | Log hedefinin filtresi trafik loglarını düşürüyor (`forward-traffic disable` ya da `severity` notice'tan yüksek) |
| `T5651-04` | bilgi | Syslog şifresiz UDP ile gidiyor (iyi uygulama: reliable + TLS) |
| `T5651-05` | hata | NTP senkronu kapalı; kayıtlardaki zamanlar güvenilmez |
| `T5651-06` | hata | Olay logu (`event` / `system`) kapalı; DHCP IP-MAC kayıtları bu loglarda |
| `T5651-07` | bilgi | FortiGate'te DHCP sunucusu yok; IP dağıtım kayıtları başka sistemden gelmeli |
| `T5651-08` | uyarı | İnternet policy'sinde web/DNS filtresi ya da profil grubu yok |

FortiOS varsayılanları hesaba katılır: bir ayar config'te yazılmamışsa
FortiGate'in varsayılanı geçerli kabul edilir. Multi-VDOM yedekler
desteklenir.

Raporun sonunda config'ten kontrol edilemeyen maddeler (log sunucusunda
iki yıllık saklama, teyit değerleri, başka sistemlerin DHCP kayıtları) elle
işaretlenecek bir liste olarak yer alır.

## Günlük teyit değeri

```bash
# Her gece, bir önceki günün log dosyası için:
forti-5651 teyit /var/log/fortigate/2026-12-19.log

# Zaman damgasıyla (RFC 3161 uyumlu herhangi bir sunucu):
forti-5651 teyit /var/log/fortigate/2026-12-19.log --tsa https://tsa.example.com/

# Kimlik doğrulama isteyen sunucular için (parola sadece ortam değişkeninden okunur):
TSA_KULLANICI=kullanici TSA_PAROLA=... forti-5651 teyit "/var/log/fortigate/*.log" --tsa https://...

# Doğrulama:
forti-5651 dogrula "/var/log/fortigate/2026-12-*.log" --cafile tsa-ca.pem
```

Her log dosyasının yanına şunlar yazılır:

- `dosya.log.sha256`: `sha256sum -c` ile de doğrulanabilen özet
- `dosya.log.tsq` / `dosya.log.tsr`: zaman damgası isteği ve cevabı (`--tsa` verilirse)

Bu dosyaları log dosyalarıyla birlikte saklayın.

Örnek cron satırı:

```cron
15 0 * * * forti-5651 teyit /var/log/fortigate/$(date -d yesterday +\%F).log --tsa https://tsa.example.com/ >> /var/log/forti-5651.log 2>&1
```

## Yönetmelik ne diyor?

Dayanak: **İnternet Toplu Kullanım Sağlayıcıları Hakkında Yönetmelik**
(Resmî Gazete, 11 Nisan 2017, sayı 30035).
[Metin (mevzuat.gov.tr)](https://www.mevzuat.gov.tr/mevzuat?MevzuatNo=23501&MevzuatTur=7&MevzuatTertip=5)

Kısaca:

- **Erişim kayıtları** (Madde 3): iç ağda dağıtılan IP adresi, kullanım
  başlangıç ve bitiş zamanı, cihazın MAC adresi ve hedef IP gibi bilgiler.
- **Saklama** (Madde 4 ve 5): bu kayıtlar elektronik ortamda kaydedilir ve
  iki yıl saklanır.
- **İçerik filtreleme** (Madde 4): suç oluşturan içeriğe erişimi önleyici
  tedbirler.
- **Teyit değeri** (Madde 5, ticari amaçlı sağlayıcılar): kayıtların
  doğruluğunu, bütünlüğünü ve gizliliğini teyit eden değer her gün kaydedilir.
  Yönetmelik bu değerin nasıl üretileceğini belirtmez.

Yükümlülüklerin sizin kurumunuza nasıl uygulandığını (ör. ticari amaçlı
sağlayıcı sayılıp sayılmadığınız, hangi zaman damgası sağlayıcısının
kullanılacağı) bir hukukçuya danışın.

## Sık sorulan sorular

**FortiGate 5651 loglama nasıl yapılır?**
Kısaca: internete çıkan policy'lerde `set logtraffic all`, logları bir
syslog sunucusuna ya da FortiAnalyzer'a gönderin, filtrede trafik loglarının
gittiğinden emin olun, NTP açık olsun, DHCP kayıtlarını da toplayın ve
logları iki yıl saklayın. `forti-5651 denetle` bunların config tarafını
kontrol eder.

**`logtraffic utm` yetmez mi?**
`utm` sadece bir güvenlik profiline takılan (virüs, web filtresi olayı vb.)
oturumları loglar. Sıradan bir web sitesi ziyareti loglanmaz. Erişim
kayıtları için `all` gerekir.

**FortiGate'in kendi diski yetmez mi?**
Çoğu küçük ve orta model iki yıllık trafik logunu tutamaz; bazı modellerde
disk hiç yoktur. Logları harici bir sunucuya aktarmak gerekir.

**Zaman damgası zorunlu mu?**
Yönetmelik metni yöntem belirtmiyor. Zaman damgası, teyit değerinin hangi
tarihte üretildiğini üçüncü bir taraf üzerinden kanıtlamanın yaygın bir
yoludur. Hangi sağlayıcının kullanılacağı hukuki bir tercihtir.

## Katkı

Örnek config eklerken gerçek yedek kullanmayın. Yeni kontrol önerirken
dayandığı maddeyi yazın. Ayrıntılar [CONTRIBUTING.md](CONTRIBUTING.md) içinde.

## Lisans

MIT
