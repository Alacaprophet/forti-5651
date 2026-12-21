"""FortiGate config'i üzerinde 5651 kapsamındaki teknik kontroller.

Dayanak: İnternet Toplu Kullanım Sağlayıcıları Hakkında Yönetmelik
(Resmî Gazete 11.04.2017, sayı 30035). Kontroller yönetmeliğin istediği
kayıtların FortiGate'te üretilip üretilmediğine ve dışarı aktarılıp
aktarılmadığına bakar. Hukuki uygunluk değerlendirmesi değildir.

FortiOS varsayılanları (ayar yazılmamışsa geçerli olanlar) kontrollerde
hesaba katılır; ör. policy'de `logtraffic` yazılmamışsa varsayılan `utm`
olduğu için izin verilen her oturum loglanmaz.
"""

from collections import namedtuple

Bulgu = namedtuple("Bulgu", "kod seviye baslik detay madde yer satir")

SEVIYELER = ("bilgi", "uyari", "hata")

# Trafik logları "notice" seviyesindedir; filtre bundan yükseğe ayarlanırsa düşer
_TRAFIGI_DUSUREN_SEVIYELER = {"warning", "error", "critical", "alert", "emergency"}

_SYSLOG = ["log syslogd setting"] + ["log syslogd%d setting" % i for i in range(2, 5)]
_FAZ = ["log fortianalyzer setting"] + ["log fortianalyzer%d setting" % i for i in range(2, 4)] \
    + ["log fortianalyzer-cloud setting"]


def _bolumler(cfg, ad):
    return cfg.find_sections(ad)


def _wan_arayuzleri(cfg):
    wan = set()
    for bolum in _bolumler(cfg, "system interface"):
        for e in bolum.entries():
            if e.get("role") == "wan" or e.name.lower().startswith(("wan", "sd-wan", "sdwan")):
                wan.add(e.name)
    wan.update({"virtual-wan-link", "sd-wan"})
    return wan


def _internet_policyleri(cfg):
    """WAN'a giden, etkin, izin veren policy'ler (multi-VDOM dahil)."""
    wan = _wan_arayuzleri(cfg)
    for bolum in _bolumler(cfg, "firewall policy"):
        for p in bolum.entries():
            if p.get("status", "enable") == "disable":
                continue
            if p.get("action", "deny") != "accept":
                continue
            if set(p.get_list("dstintf")) & wan:
                yield p


def _etiket(p):
    return "firewall policy %s%s" % (p.name, ' ("%s")' % p.get("name") if p.get("name") else "")


def _aktif_log_hedefleri(cfg):
    """(tür, bölüm adı, düğüm) listesi: etkin uzak log hedefleri."""
    hedefler = []
    for ad in _SYSLOG:
        for n in _bolumler(cfg, ad):
            if n.get("status") == "enable" and n.get("server"):
                hedefler.append(("syslog", ad, n))
    for ad in _FAZ:
        for n in _bolumler(cfg, ad):
            if n.get("status") == "enable":
                hedefler.append(("fortianalyzer", ad, n))
    for n in _bolumler(cfg, "log fortiguard setting"):
        if n.get("status") == "enable":
            hedefler.append(("fortiguard", "log fortiguard setting", n))
    return hedefler


# --- kontroller --------------------------------------------------------------

def k_trafik_logu(cfg):
    """İnternete çıkan policy'lerde oturumların hepsi loglanıyor mu?"""
    for p in _internet_policyleri(cfg):
        deger = p.get("logtraffic", "utm")   # FortiOS varsayılanı utm
        if deger != "all":
            neden = "yazılmamış, varsayılan 'utm'" if "logtraffic" not in p.settings else "'%s'" % deger
            yield Bulgu(
                "T5651-01", "hata", "İnternet policy'sinde trafik logu eksik",
                "logtraffic %s. 'utm' sadece güvenlik olayı olan oturumları, 'disable' hiçbirini "
                "loglar; hedef IP ve zaman bilgisi kaybolur. 'set logtraffic all' olmalı." % neden,
                "Madde 3(1)(e), 4(1)(b)", _etiket(p), p.line)


def k_uzak_log(cfg):
    """Loglar cihaz dışında bir yere gidiyor mu?"""
    hedefler = _aktif_log_hedefleri(cfg)
    if hedefler:
        return
    disk = any(n.get("status", "enable") == "enable" for n in _bolumler(cfg, "log disk setting"))
    detay = ("Etkin syslog, FortiAnalyzer ya da FortiCloud log hedefi yok. "
             "Kayıtların iki yıl saklanması için loglar cihaz dışına aktarılmalı.")
    if disk:
        detay += " Disk loglaması açık ama cihaz diski iki yıllık trafik logu için genellikle yetmez."
    yield Bulgu("T5651-02", "hata", "Uzak log hedefi yok", detay, "Madde 4(1)(b)", "log", None)


def k_filtre(cfg):
    """Etkin log hedeflerinin filtreleri trafik loglarını düşürüyor mu?"""
    for tur, ad, n in _aktif_log_hedefleri(cfg):
        filtre_adi = ad.replace(" setting", " filter")
        for f in _bolumler(cfg, filtre_adi):
            if f.get("forward-traffic", "enable") == "disable":
                yield Bulgu("T5651-03", "hata", "Log hedefine trafik logu gönderilmiyor",
                            "%s filtresinde forward-traffic kapalı." % ad.split(" ")[1],
                            "Madde 4(1)(b)", filtre_adi, f.line)
            sev = f.get("severity", "information")
            if sev in _TRAFIGI_DUSUREN_SEVIYELER:
                yield Bulgu("T5651-03", "hata", "Log filtresi trafik loglarını eliyor",
                            "%s filtresinde severity '%s'. Trafik logları 'notice' seviyesinde "
                            "olduğu için gönderilmez; 'information' ya da daha düşük olmalı."
                            % (ad.split(" ")[1], sev),
                            "Madde 4(1)(b)", filtre_adi, f.line)


def k_syslog_guvenligi(cfg):
    """Syslog düz UDP ile mi gidiyor? (bütünlük ve gizlilik için bilgi)"""
    for tur, ad, n in _aktif_log_hedefleri(cfg):
        if tur != "syslog":
            continue
        guvenli = n.get("enc-algorithm", "disable") not in ("disable", "") or n.get("mode") == "reliable" \
            or n.get("reliable") == "enable"
        if not guvenli:
            yield Bulgu("T5651-04", "bilgi", "Syslog şifresiz UDP ile gönderiliyor",
                        "%s: kayıtlar yolda kaybolabilir ya da okunabilir. Mümkünse 'mode reliable' "
                        "ve 'enc-algorithm' ile TLS üzerinden gönderin." % ad,
                        "iyi uygulama", ad, n.line)


def k_ntp(cfg):
    """Zaman damgalarının doğru olması için NTP senkronu."""
    for n in _bolumler(cfg, "system ntp"):
        if n.get("ntpsync", "enable") == "disable":
            yield Bulgu("T5651-05", "hata", "NTP senkronu kapalı",
                        "Kayıtlardaki başlangıç/bitiş zamanlarının güvenilir olması için cihaz saati "
                        "senkron olmalı: 'set ntpsync enable'.",
                        "Madde 3(1)(e)", "system ntp", n.line)


def k_olay_logu(cfg):
    """DHCP (IP-MAC eşleşmesi, kira başlangıç/bitiş) olayları sistem olay logunda."""
    for n in _bolumler(cfg, "log eventfilter"):
        for ayar in ("event", "system"):
            if n.get(ayar, "enable") == "disable":
                yield Bulgu("T5651-06", "hata", "Olay logu kapalı",
                            "log eventfilter altında '%s' kapalı. FortiGate DHCP sunucusu "
                            "kullanılıyorsa IP-MAC eşleşmesi ve kira süreleri bu loglarda tutulur." % ayar,
                            "Madde 3(1)(e)", "log eventfilter", n.line)


def k_dhcp(cfg):
    """DHCP sunucusu FortiGate'te değilse kayıtların başka yerden gelmesi gerekir."""
    var = any(b.entries() for b in _bolumler(cfg, "system dhcp server"))
    if not var:
        yield Bulgu("T5651-07", "bilgi", "FortiGate'te DHCP sunucusu yok",
                    "İç IP dağıtımı başka bir sistemde (ör. Windows DHCP) yapılıyorsa o sistemin "
                    "IP-MAC-zaman kayıtları da iki yıl saklanmalı. Bu araç onları göremez.",
                    "Madde 3(1)(e), 4(1)(b)", "system dhcp server", None)


def k_icerik_filtre(cfg):
    """İnternet policy'lerinde web ya da DNS filtresi var mı?"""
    for p in _internet_policyleri(cfg):
        if p.get("webfilter-profile") or p.get("dnsfilter-profile"):
            continue
        # 7.x'te profiller bir profile-group üzerinden de verilebilir
        if p.get("profile-type") == "group" and p.get("profile-group"):
            continue
        yield Bulgu("T5651-08", "uyari", "İnternet policy'sinde içerik filtresi yok",
                    "webfilter-profile, dnsfilter-profile ya da profile-group tanımlı değil.",
                    "Madde 4(1)(a)", _etiket(p), p.line)


KONTROLLER = [k_trafik_logu, k_uzak_log, k_filtre, k_syslog_guvenligi, k_ntp,
              k_olay_logu, k_dhcp, k_icerik_filtre]

MANUEL = [
    ("Kayıtlar log sunucusunda en az iki yıl saklanıyor mu?", "Madde 4(1)(b)"),
    ("Ticari amaçlı sağlayıcıysanız: kayıtların doğruluğunu, bütünlüğünü ve gizliliğini teyit eden "
     "değer her gün üretilip iki yıl saklanıyor mu? (`forti-5651 teyit` bunun için)", "Madde 5(1)(e)"),
    ("FortiGate dışında IP dağıtan sistemlerin (Windows DHCP, kablosuz denetleyici) kayıtları "
     "da toplanıyor mu?", "Madde 3(1)(e)"),
]


def denetle(cfg):
    """Tüm kontrolleri çalıştırır, Bulgu listesi döndürür (önce hatalar)."""
    bulgular = []
    for k in KONTROLLER:
        bulgular.extend(k(cfg))
    sira = {s: i for i, s in enumerate(reversed(SEVIYELER))}
    bulgular.sort(key=lambda b: (sira[b.seviye], b.kod, b.satir or 0))
    return bulgular
