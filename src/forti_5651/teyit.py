"""Log dosyaları için günlük teyit değeri.

Yönetmelik ticari amaçlı toplu kullanım sağlayıcılardan, kayıtların
doğruluğunu, bütünlüğünü ve gizliliğini teyit eden bir değeri her gün
kaydetmesini istiyor ama yöntemi belirtmiyor. Yaygın uygulama:

1. Günün log dosyasının SHA-256 özetini almak (bu modül: .sha256 dosyası)
2. İsteğe bağlı olarak bu özeti bir zaman damgası sunucusuna (RFC 3161 TSA)
   damgalatmak (bu modül: .tsq / .tsr dosyaları, openssl gerekir)

Hangi TSA'nın kullanılacağı (ör. Kamu SM gibi yetkili bir sağlayıcı) hukuki
bir tercihtir; bu modül herhangi bir RFC 3161 sunucusuyla çalışır.
"""

import hashlib
import os
import subprocess
import urllib.request


class TeyitHatasi(Exception):
    pass


def sha256_dosya(yol, blok=1 << 20):
    h = hashlib.sha256()
    with open(yol, "rb") as f:
        for parca in iter(lambda: f.read(blok), b""):
            h.update(parca)
    return h.hexdigest()


def _openssl(args, openssl="openssl", girdi=None):
    try:
        r = subprocess.run([openssl, *args], input=girdi, capture_output=True)
    except FileNotFoundError:
        raise TeyitHatasi("openssl bulunamadı (zaman damgası için gerekli)") from None
    if r.returncode != 0:
        raise TeyitHatasi("openssl %s: %s" % (args[0:2], r.stderr.decode(errors="replace").strip()))
    return r.stdout


def teyit_uret(yol, tsa=None, openssl="openssl", timeout=30, kullanici=None, parola=None):
    """Dosya için .sha256 ve (tsa verilirse) .tsq/.tsr üretir.

    Dönen sözlük: {"sha256": ..., "sha256_dosyasi": ..., "tsr": ... ya da None}
    """
    ozet = sha256_dosya(yol)
    sha_yolu = yol + ".sha256"
    with open(sha_yolu, "w", encoding="utf-8", newline="\n") as f:
        # sha256sum biçimi: `sha256sum -c dosya.sha256` ile de doğrulanabilir
        f.write("%s  %s\n" % (ozet, os.path.basename(yol)))

    sonuc = {"sha256": ozet, "sha256_dosyasi": sha_yolu, "tsr": None}
    if tsa:
        tsq = yol + ".tsq"
        _openssl(["ts", "-query", "-data", yol, "-sha256", "-cert", "-out", tsq], openssl)
        with open(tsq, "rb") as f:
            istek = f.read()
        req = urllib.request.Request(tsa, data=istek, headers={
            "Content-Type": "application/timestamp-query",
            "User-Agent": "forti-5651",
        })
        if kullanici:
            import base64
            token = base64.b64encode(("%s:%s" % (kullanici, parola or "")).encode()).decode()
            req.add_header("Authorization", "Basic " + token)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                cevap = r.read()
        except OSError as e:
            raise TeyitHatasi("TSA'ya ulaşılamadı: %s" % e) from None
        tsr = yol + ".tsr"
        with open(tsr, "wb") as f:
            f.write(cevap)
        # En azından okunabilir bir TSA cevabı mı? Dosyaya ait olduğunu `dogrula` CA ile kontrol eder
        _openssl(["ts", "-reply", "-in", tsr, "-text"], openssl)
        sonuc["tsr"] = tsr
    return sonuc


def dogrula(yol, cafile=None, openssl="openssl"):
    """Dosyayı .sha256 (ve varsa .tsr) ile doğrular.

    Dönen sözlük: {"sha256": True/False, "tsr": True/False/None, "mesaj": ...}
    tsr None: zaman damgası dosyası yok ya da cafile verilmedi.
    """
    sha_yolu = yol + ".sha256"
    if not os.path.exists(sha_yolu):
        raise TeyitHatasi("%s yok" % sha_yolu)
    with open(sha_yolu, encoding="utf-8") as f:
        beklenen = f.read().split()[0].lower()
    sha_ok = sha256_dosya(yol) == beklenen

    tsr_ok = None
    mesaj = "özet tutuyor" if sha_ok else "ÖZET TUTMUYOR: dosya değişmiş"
    tsr = yol + ".tsr"
    if os.path.exists(tsr) and cafile:
        try:
            _openssl(["ts", "-verify", "-data", yol, "-in", tsr, "-CAfile", cafile], openssl)
            tsr_ok = True
            mesaj += ", zaman damgası geçerli"
        except TeyitHatasi as e:
            tsr_ok = False
            mesaj += ", ZAMAN DAMGASI GEÇERSİZ (%s)" % e
    elif os.path.exists(tsr):
        mesaj += ", zaman damgası var (doğrulamak için --cafile verin)"
    return {"sha256": sha_ok, "tsr": tsr_ok, "mesaj": mesaj}


def damga_zamani(yol, openssl="openssl"):
    """.tsr içindeki zaman damgası tarihini metin olarak döndürür."""
    metin = _openssl(["ts", "-reply", "-in", yol + ".tsr", "-text"], openssl).decode(errors="replace")
    for satir in metin.splitlines():
        if satir.strip().startswith("Time stamp:"):
            return satir.split(":", 1)[1].strip()
    return None
