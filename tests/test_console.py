"""Windows'ta çıktı bir dosyaya ya da pipe'a yönlendirildiğinde Python eski kod
sayfasını (cp1252, cp1254) kullanıyor. Türkçe karakter ya da sembol içeren
çıktı orada UnicodeEncodeError ile çökmemeli. Burada aynı durumu
PYTHONIOENCODING=cp1252 ile taklit ediyoruz.
"""

import os
import subprocess
import sys

import pytest

TR_CONF = 'config system global\n    set hostname "Şube-İzmir"\nend\nconfig system admin\n    edit "yönetici"\n        set password ENC xx\n    next\nend\nconfig firewall address\n    edit "ğüşıöç"\n        set comment "Çağrı merkezi"\n    next\nend\n'


@pytest.mark.parametrize("args", [["--help"], ["teyit", "--help"], ["denetle", "{conf}"], ["denetle", "{conf}", "--format", "markdown"], ["denetle", "{conf}", "--format", "json"]])
def test_no_crash_with_legacy_code_page(tmp_path, args):
    conf = tmp_path / "şube.conf"
    conf.write_text(TR_CONF, encoding="utf-8")
    args = [a.replace("{conf}", str(conf)) for a in args]
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
    r = subprocess.run([sys.executable, "-m", "forti_5651", *args], capture_output=True, env=env)
    out = r.stdout.decode("cp1252", errors="replace") + r.stderr.decode("cp1252", errors="replace")
    assert "Traceback" not in out, out
    assert "UnicodeEncodeError" not in out, out
