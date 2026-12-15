"""Stato UTC del nodo letto dal kernel, per Authorization nel profilo M8 v3.

Riporta ciò che il kernel dichiara. Se il nodo non è sincronizzato lo scrive, e M8 resta giustamente fermo.
"""
import ctypes
import json
import os
import time
from pathlib import Path


class Timex(ctypes.Structure):
    """`struct timex` di Linux a 64 bit; la coda copre i campi non letti."""
    _fields_ = [("modes", ctypes.c_uint), ("offset", ctypes.c_long), ("freq", ctypes.c_long),
                ("maxerror", ctypes.c_long), ("esterror", ctypes.c_long), ("status", ctypes.c_int),
                ("coda", ctypes.c_byte * 256)]


STA_UNSYNC, TIME_ERROR = 0x0040, 5
libc = ctypes.CDLL(None, use_errno=True)
finale = Path("/orologio/utc.json")
while True:
    lettura = Timex()
    stato = libc.adjtimex(ctypes.byref(lettura))
    provvisorio = finale.with_suffix(".nuovo")
    provvisorio.write_text(json.dumps({
        "synchronized": 0 <= stato < TIME_ERROR and not lettura.status & STA_UNSYNC,
        "observedAtMs": time.time_ns() // 1_000_000, "maxErrorMs": -(-lettura.maxerror // 1000)}))
    os.chmod(provvisorio, 0o444)
    provvisorio.replace(finale)
    time.sleep(1)
