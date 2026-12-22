"""Komut satırı.

    forti-5651 denetle fw.conf                  # FortiGate config kontrolü
    forti-5651 denetle fw.conf --format markdown > rapor.md
    forti-5651 teyit /var/log/fw/2026-12-19.log [--tsa URL]
    forti-5651 dogrula /var/log/fw/2026-12-19.log [--cafile tsa-ca.pem]
"""

import argparse
import datetime as dt
import glob
import json
import os
import sys

from fortios_parser import ParseError, parse_file

from . import __version__
from ._console import setup_stdio
from .kontroller import MANUEL, denetle
from .teyit import TeyitHatasi, damga_zamani, dogrula, teyit_uret

_ETIKET = {"hata": "HATA", "uyari": "UYARI", "bilgi": "BİLGİ"}


def _metin(dosya, surum, bulgular):
    satirlar = ["forti-5651: %s%s" % (dosya, " (%s)" % surum.split(":")[0] if surum else "")]
    if not bulgular:
        satirlar.append("Config tarafında bulgu yok.")
    for b in bulgular:
        yer = b.yer + (" (satır %d)" % b.satir if b.satir else "")
        satirlar += ["", "[%s] %s %s" % (_ETIKET[b.seviye], b.kod, b.baslik),
                     "  yer:    " + yer, "  dayanak: " + b.madde, "  " + b.detay]
    satirlar += ["", "Bu araçla kontrol edilemeyenler:"]
    satirlar += ["  - %s (%s)" % (soru, madde) for soru, madde in MANUEL]
    return "\n".join(satirlar) + "\n"


def _markdown(dosya, surum, bulgular):
    sayim = {s: sum(b.seviye == s for b in bulgular) for s in ("hata", "uyari", "bilgi")}
    s = ["# 5651 teknik kontrol raporu", "",
         "| | |", "|---|---|",
         "| Config | `%s` |" % dosya,
         "| FortiOS | %s |" % (surum.split(":")[0] if surum else "-"),
         "| Tarih | %s |" % dt.date.today().isoformat(),
         "| Sonuç | %d hata, %d uyarı, %d bilgi |" % (sayim["hata"], sayim["uyari"], sayim["bilgi"]),
         "", "## Bulgular", ""]
    if not bulgular:
        s.append("Config tarafında bulgu yok.")
    else:
        s += ["| Seviye | Kod | Konu | Yer | Dayanak |", "|---|---|---|---|---|"]
        for b in bulgular:
            s.append("| %s | %s | %s | %s%s | %s |" % (
                _ETIKET[b.seviye], b.kod, b.baslik, b.yer.replace("|", "\\|"),
                " (satır %d)" % b.satir if b.satir else "", b.madde))
        s += ["", "### Ayrıntılar", ""]
        for b in bulgular:
            s.append("- **%s %s** (%s): %s" % (b.kod, b.baslik, b.yer, b.detay))
    s += ["", "## Elle kontrol edilmesi gerekenler", ""]
    s += ["- [ ] %s (%s)" % (soru, madde) for soru, madde in MANUEL]
    s += ["", "---", "",
          "Dayanak: İnternet Toplu Kullanım Sağlayıcıları Hakkında Yönetmelik (RG 11.04.2017/30035). "
          "Bu rapor FortiGate yapılandırmasının teknik kontrolüdür, hukuki görüş değildir."]
    return "\n".join(s) + "\n"


def cmd_denetle(args):
    try:
        cfg = parse_file(args.config)
    except (OSError, ParseError) as e:
        print("forti-5651: %s" % e, file=sys.stderr)
        return 2
    bulgular = denetle(cfg)
    surum = cfg.get("config-version")
    if args.format == "json":
        json.dump({"config": args.config, "surum": surum,
                   "bulgular": [b._asdict() for b in bulgular],
                   "elle_kontrol": [{"soru": s, "madde": m} for s, m in MANUEL]},
                  sys.stdout, ensure_ascii=False, indent=2)
        print()
    elif args.format == "markdown":
        sys.stdout.write(_markdown(args.config, surum, bulgular))
    else:
        sys.stdout.write(_metin(args.config, surum, bulgular))
    return 1 if any(b.seviye == "hata" for b in bulgular) else 0


def _dosyalar(desenler):
    out = []
    for d in desenler:
        eslesen = sorted(glob.glob(d))
        out.extend(eslesen or [d])
    return out


def cmd_teyit(args):
    kod = 0
    for yol in _dosyalar(args.dosyalar):
        try:
            # Parola komut satırında süreç listesinde görünür; sadece ortam değişkeninden
            s = teyit_uret(yol, tsa=args.tsa, kullanici=args.kullanici, parola=os.environ.get("TSA_PAROLA"))
        except (OSError, TeyitHatasi) as e:
            print("%s: HATA %s" % (yol, e), file=sys.stderr)
            kod = 1
            continue
        ek = ""
        if s["tsr"]:
            try:
                ek = ", zaman damgası: %s" % damga_zamani(yol)
            except TeyitHatasi:
                ek = ", zaman damgası alındı"
        print("%s: sha256 %s%s" % (yol, s["sha256"], ek))
    return kod


def cmd_dogrula(args):
    kod = 0
    for yol in _dosyalar(args.dosyalar):
        try:
            s = dogrula(yol, cafile=args.cafile)
        except (OSError, TeyitHatasi) as e:
            print("%s: HATA %s" % (yol, e))
            kod = 1
            continue
        print("%s: %s" % (yol, s["mesaj"]))
        if not s["sha256"] or s["tsr"] is False:
            kod = 1
    return kod


def main(argv=None):
    setup_stdio()
    p = argparse.ArgumentParser(prog="forti-5651",
                                description="FortiGate için 5651 log kontrolleri ve günlük teyit değeri")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = p.add_subparsers(dest="komut")

    d = sub.add_parser("denetle", help="FortiGate config yedeğini kontrol et")
    d.add_argument("config")
    d.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    d.set_defaults(func=cmd_denetle)

    t = sub.add_parser("teyit", help="log dosyaları için SHA-256 (ve isteğe bağlı zaman damgası) üret")
    t.add_argument("dosyalar", nargs="+", help="dosya ya da glob (ör. '/var/log/fw/*.log')")
    t.add_argument("--tsa", help="RFC 3161 zaman damgası sunucusu adresi")
    t.add_argument("--kullanici", default=os.environ.get("TSA_KULLANICI"),
                   help="TSA kullanıcı adı (ya da TSA_KULLANICI ortam değişkeni)")
    t.set_defaults(func=cmd_teyit)

    v = sub.add_parser("dogrula", help="log dosyalarını teyit değerleriyle doğrula")
    v.add_argument("dosyalar", nargs="+")
    v.add_argument("--cafile", help="TSA'nın CA sertifikası (zaman damgasını doğrulamak için)")
    v.set_defaults(func=cmd_dogrula)

    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
