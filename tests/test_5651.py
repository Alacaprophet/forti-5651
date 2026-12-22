import http.server
import json
import shutil
import subprocess
import threading

import pytest
from fortios_parser import parse

from forti_5651 import TeyitHatasi, denetle, dogrula, teyit_uret
from forti_5651.cli import main

IYI = """#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
config system interface
    edit "wan1"
        set role wan
    next
    edit "lan"
        set role lan
    next
end
config system ntp
    set ntpsync enable
end
config system dhcp server
    edit 1
        set interface "lan"
    next
end
config log syslogd setting
    set status enable
    set server "10.0.0.50"
    set mode reliable
end
config log syslogd filter
    set severity information
end
config log eventfilter
    set event enable
end
config firewall policy
    edit 1
        set name "LAN-to-WAN"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set logtraffic all
        set webfilter-profile "default"
    next
end
"""


def kodlar(text):
    return [b.kod for b in denetle(parse(text))]


def degistir(*ciftler):
    t = IYI
    for eski, yeni in ciftler:
        assert eski in t, eski
        t = t.replace(eski, yeni)
    return t


def test_iyi_config_temiz():
    assert kodlar(IYI) == []


@pytest.mark.parametrize("eski, yeni", [
    ("        set logtraffic all\n", ""),                         # varsayılan utm
    ("set logtraffic all", "set logtraffic utm"),
    ("set logtraffic all", "set logtraffic disable"),
])
def test_trafik_logu(eski, yeni):
    assert kodlar(degistir((eski, yeni))) == ["T5651-01"]


def test_trafik_logu_sadece_internete_cikan_ve_aktif_policy():
    t = degistir(("set logtraffic all", "set logtraffic disable"),
                 ('set dstintf "wan1"', 'set dstintf "dmz"'))
    assert kodlar(t) == []
    t = degistir(("set logtraffic all", "set logtraffic disable"),
                 ("        set action accept\n", "        set action accept\n        set status disable\n"))
    assert kodlar(t) == []
    t = degistir(("set logtraffic all", "set logtraffic disable"), ("set action accept", "set action deny"))
    assert kodlar(t) == []


def test_sd_wan_ve_wan_isimli_arayuz():
    t = degistir(('set dstintf "wan1"', 'set dstintf "virtual-wan-link"'),
                 ("set logtraffic all", "set logtraffic utm"))
    assert kodlar(t) == ["T5651-01"]


def test_uzak_log_yok():
    t = degistir(("    set status enable\n    set server", "    set status disable\n    set server"))
    assert "T5651-02" in kodlar(t)


def test_fortianalyzer_da_yeterli():
    t = degistir(("config log syslogd setting\n    set status enable",
                  "config log fortianalyzer setting\n    set status enable\nend\nconfig log syslogd setting\n    set status disable"))
    assert "T5651-02" not in kodlar(t)


def test_disk_notu():
    t = degistir(("    set status enable\n    set server", "    set status disable\n    set server"))
    t += "config log disk setting\n    set status enable\nend\n"
    b = [x for x in denetle(parse(t)) if x.kod == "T5651-02"][0]
    assert "Disk loglaması açık" in b.detay


@pytest.mark.parametrize("filtre", ["set forward-traffic disable", "set severity warning"])
def test_filtre_trafigi_dusuruyor(filtre):
    t = degistir(("    set severity information\n", "    %s\n" % filtre))
    assert kodlar(t) == ["T5651-03"]


def test_syslog_udp_bilgi():
    t = degistir(("    set mode reliable\n", ""))
    b = denetle(parse(t))
    assert [(x.kod, x.seviye) for x in b] == [("T5651-04", "bilgi")]


def test_ntp_kapali():
    assert kodlar(degistir(("set ntpsync enable", "set ntpsync disable"))) == ["T5651-05"]


def test_olay_logu_kapali():
    assert kodlar(degistir(("set event enable", "set event disable"))) == ["T5651-06"]


def test_dhcp_yok_bilgi():
    t = degistir(("config system dhcp server\n    edit 1\n        set interface \"lan\"\n    next\nend\n", ""))
    assert kodlar(t) == ["T5651-07"]


def test_icerik_filtre():
    assert kodlar(degistir(('        set webfilter-profile "default"\n', ""))) == ["T5651-08"]
    t = degistir(('set webfilter-profile "default"', 'set dnsfilter-profile "default"'))
    assert kodlar(t) == []
    t = degistir(('set webfilter-profile "default"', 'set profile-type group\n        set profile-group "g1"'))
    assert kodlar(t) == []


def test_siralama_once_hatalar():
    t = degistir(("set ntpsync enable", "set ntpsync disable"), ("    set mode reliable\n", ""),
                 ('        set webfilter-profile "default"\n', ""))
    assert [b.seviye for b in denetle(parse(t))] == ["hata", "uyari", "bilgi"]


def test_multi_vdom():
    t = ("config vdom\n    edit root\n    next\nend\n"
         "config vdom\n    edit root\n"
         "        config system interface\n            edit \"wan1\"\n                set role wan\n            next\n        end\n"
         "        config firewall policy\n            edit 7\n                set dstintf \"wan1\"\n"
         "                set action accept\n            next\n        end\n"
         "    next\nend\n")
    assert "T5651-01" in kodlar(t)


# --- CLI denetle -------------------------------------------------------------

def test_cli_denetle(tmp_path, capsys):
    f = tmp_path / "fw.conf"
    f.write_text(IYI, encoding="utf-8")
    assert main(["denetle", str(f)]) == 0
    assert "Config tarafında bulgu yok" in capsys.readouterr().out

    f.write_text(degistir(("set ntpsync enable", "set ntpsync disable")), encoding="utf-8")
    assert main(["denetle", str(f), "--format", "markdown"]) == 1
    md = capsys.readouterr().out
    assert "# 5651 teknik kontrol raporu" in md and "T5651-05" in md and "- [ ]" in md
    assert "hukuki görüş değildir" in md

    assert main(["denetle", str(f), "--format", "json"]) == 1
    veri = json.loads(capsys.readouterr().out)
    assert veri["bulgular"][0]["kod"] == "T5651-05"

    f.write_text("config system global\n", encoding="utf-8")
    assert main(["denetle", str(f)]) == 2


# --- teyit / doğrula ---------------------------------------------------------

def test_teyit_ve_dogrula(tmp_path):
    log = tmp_path / "2026-12-19.log"
    log.write_text("date=2026-12-19 srcip=10.0.0.5 dstip=203.0.113.9\n", encoding="utf-8")
    s = teyit_uret(str(log))
    assert (tmp_path / "2026-12-19.log.sha256").read_text(encoding="utf-8").endswith("  2026-12-19.log\n")
    assert dogrula(str(log))["sha256"] is True

    with open(log, "a", encoding="utf-8") as f:
        f.write("sonradan eklenen satır\n")
    sonuc = dogrula(str(log))
    assert sonuc["sha256"] is False and "TUTMUYOR" in sonuc["mesaj"]
    assert len(s["sha256"]) == 64


@pytest.mark.skipif(not shutil.which("sha256sum"), reason="sha256sum yok")
def test_sha256sum_ile_uyumlu(tmp_path):
    log = tmp_path / "a.log"
    log.write_bytes(b"x" * 3_000_000)   # birden fazla blok
    teyit_uret(str(log))
    r = subprocess.run(["sha256sum", "-c", "a.log.sha256"], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_dogrula_sha_dosyasi_yok(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("x", encoding="utf-8")
    with pytest.raises(TeyitHatasi):
        dogrula(str(log))


@pytest.fixture(scope="module")
def tsa(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl yok")
    """openssl ile yerel, sahte bir RFC 3161 zaman damgası sunucusu."""
    d = tmp_path_factory.mktemp("tsa")

    def ossl(*a):
        subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)

    ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
         "-subj", "/CN=test TSA CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (d / "tsa.ext").write_text("extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n", encoding="utf-8")
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN=test TSA")
    ossl("x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
         "-out", "tsa.pem", "-days", "2", "-extfile", "tsa.ext")
    (d / "serial").write_text("01\n", encoding="utf-8")
    (d / "tsa.cnf").write_text(
        "[tsa]\ndefault_tsa = t\n[t]\ndir = %s\nserial = $dir/serial\nsigner_cert = $dir/tsa.pem\n"
        "signer_key = $dir/tsa.key\ncerts = $dir/tsa.pem\nsigner_digest = sha256\n"
        "default_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\nordering = no\n"
        "tsa_name = no\ness_cert_id_chain = no\ness_cert_id_alg = sha256\n" % d.as_posix(), encoding="utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            req = self.rfile.read(int(self.headers["Content-Length"]))
            (d / "in.tsq").write_bytes(req)
            subprocess.run(["openssl", "ts", "-reply", "-config", "tsa.cnf", "-queryfile", "in.tsq",
                            "-out", "out.tsr"], cwd=d, check=True, capture_output=True)
            body = (d / "out.tsr").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"url": "http://127.0.0.1:%d/" % srv.server_port, "ca": str(d / "ca.pem")}
    srv.shutdown()


def test_zaman_damgasi(tmp_path, tsa):
    log = tmp_path / "fw.log"
    log.write_text("trafik kayıtları\n", encoding="utf-8")
    s = teyit_uret(str(log), tsa=tsa["url"])
    assert s["tsr"] and (tmp_path / "fw.log.tsr").exists()

    sonuc = dogrula(str(log), cafile=tsa["ca"])
    assert sonuc == {"sha256": True, "tsr": True, "mesaj": "özet tutuyor, zaman damgası geçerli"}

    log.write_text("değiştirilmiş\n", encoding="utf-8")
    sonuc = dogrula(str(log), cafile=tsa["ca"])
    assert sonuc["sha256"] is False and sonuc["tsr"] is False


def test_tsa_ulasilamaz(tmp_path):
    log = tmp_path / "fw.log"
    log.write_text("x", encoding="utf-8")
    with pytest.raises(TeyitHatasi):
        teyit_uret(str(log), tsa="http://127.0.0.1:9/", timeout=2)


def test_cli_teyit_dogrula(tmp_path, tsa, capsys):
    for g in ("17", "18"):
        (tmp_path / ("2026-12-%s.log" % g)).write_text("gün %s\n" % g, encoding="utf-8")
    desen = str(tmp_path / "*.log")
    assert main(["teyit", desen, "--tsa", tsa["url"]]) == 0
    out = capsys.readouterr().out
    assert out.count("sha256") == 2 and "zaman damgası:" in out
    assert main(["dogrula", desen, "--cafile", tsa["ca"]]) == 0
    assert capsys.readouterr().out.count("zaman damgası geçerli") == 2
    (tmp_path / "2026-12-17.log").write_text("oynanmış\n", encoding="utf-8")
    assert main(["dogrula", desen, "--cafile", tsa["ca"]]) == 1
