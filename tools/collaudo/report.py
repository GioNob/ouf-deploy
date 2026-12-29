"""Esiti chiusi. Mai serializzare valori ricevuti, percorsi o eccezioni."""
from contextlib import contextmanager
import subprocess

from tools.cert_autorenew import flow

AREAS = ("Distinta", "Ruoli e permessi", "Rotte", "Certificati", "Grant database",
         "Token", "Deposito e reti", "Segreti", "Percorso umano")
OK, BAD, UNKNOWN = "conforme", "difforme", "non verificabile"
WAIT = "lettura temporaneamente indisponibile, ripetere"
INCOMPLETE = "lettura incompleta, controllare formato e versione del lettore"
MISSING = "lettore o materiale non disponibile, verificare installazione e accesso locale"


class Drift(Exception):
    """Solo messaggi costanti del collaudo."""


def expect(condition, message):
    if not condition:
        raise Drift(message)


class Report:
    def __init__(self, mode):
        self.mode = mode
        self.rows = []
        self.pins = {}
        self.coverage = {}

    def add(self, area, point, status, reason="", count=1):
        self.rows.append(dict(area=AREAS[area], punto=point, esito=status, motivo=reason, casi=count))

    def compare(self, area, point, equal, reason, count=1):
        self.add(area, point, OK if equal else BAD, "" if equal else reason, count)

    @contextmanager
    def reading(self, area, point):
        try:
            yield
        except Drift as exc:
            self.add(area, point, BAD, exc.args[0])
        except (TimeoutError, ConnectionError, subprocess.TimeoutExpired, flow.Pending):
            self.add(area, point, UNKNOWN, WAIT)
        except (FileNotFoundError, PermissionError, ImportError, NotImplementedError):
            self.add(area, point, UNKNOWN, MISSING)
        except Exception:
            self.add(area, point, UNKNOWN, INCOMPLETE)

    def result(self):
        totals = {}
        for area in AREAS:
            rows = [r for r in self.rows if r["area"] == area]
            totals[area] = {state: sum(r["casi"] for r in rows if r["esito"] == state)
                            for state in (OK, BAD, UNKNOWN)}
            totals[area]["provato"] = totals[area][OK] + totals[area][BAD]
        code = 2 if any(t[BAD] for t in totals.values()) else 75 if (
            any(t[UNKNOWN] for t in totals.values()) or not self.rows) else 0
        # A declared limit stays. These two can change, by trying again or by repairing the reader.
        waiting = sum(r["motivo"] == WAIT for r in self.rows)
        broken = sum(r["motivo"] in (INCOMPLETE, MISSING) for r in self.rows)
        return dict(versione="ouf.collaudo.v1", modo=self.mode, codice=code, attese=waiting, incomplete=broken,
                    impronte=self.pins, copertura=self.coverage, aree=totals, controlli=self.rows)


def display(doc):
    print("Collaudo", doc["modo"])
    print(f"{'Area':20}  Provato  Conforme  Difforme  Non verificabile")
    for area, t in doc["aree"].items():
        if doc["modo"] not in ("leggi", "prova") and not sum(t.values()):
            continue
        print(f"{area:20}  {t['provato']:7}  {t[OK]:8}  {t[BAD]:8}  {t[UNKNOWN]:16}")
    for row in doc["controlli"]:
        if row["esito"] != OK:
            print(row["area"], row["punto"], row["esito"], row["motivo"], sep=" · ")
    for key, value in doc["impronte"].items():
        print(key, value)
    if doc["attese"]:
        print("Controlli da ripetere quando i servizi sono pronti", doc["attese"])
    print("Esito", doc["codice"])
