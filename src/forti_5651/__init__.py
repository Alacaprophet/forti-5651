"""FortiGate için 5651 sayılı kanun kapsamında log kontrolleri ve günlük teyit değeri.

    >>> from fortios_parser import parse
    >>> from forti_5651 import denetle
    >>> cfg = parse("config system ntp\\n    set ntpsync disable\\nend\\n")
    >>> [b.kod for b in denetle(cfg) if b.seviye == "hata"]
    ['T5651-02', 'T5651-05']
"""

from .kontroller import MANUEL, Bulgu, denetle
from .teyit import TeyitHatasi, dogrula, teyit_uret

__version__ = "0.1.1"

__all__ = ["denetle", "Bulgu", "MANUEL", "teyit_uret", "dogrula", "TeyitHatasi"]
