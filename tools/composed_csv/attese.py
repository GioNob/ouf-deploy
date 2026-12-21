"""Misura dal vivo le attese di MCP quando M8 risponde 503 durante la ricerca delle proprietà.

Si avvia accanto a un giro (`esame C`). Toglie ad Authorization la via verso Onboarding, e quindi M8 risponde davvero
503. La rimette appena la bozza mostra i rinvii cercati. Il database di MCP si legge soltanto.
Fasi: due rinvii di fila, un rinvio dopo un successo, un rinvio dopo una nuova ricerca (REFORMULATE).
"""
import json
import subprocess
import time

LETTURA = """set default_transaction_read_only=on;
select json_build_object('analisi', analysis_id, 'colonna', ordinal,
 'falliti', coalesce((work->>'consecutiveFailures')::int,0), 'tentativi', coalesce((work->>'attempts')::int,0),
 'ricerche', coalesce((work->>'reformulations')::int,0), 'lavoro', due_at is not null,
 'attesa', round(extract(epoch from due_at-clock_timestamp())::numeric,2))
from ouf_mcp.analysis_table_item where (work->>'started')::timestamptz > now()-interval '20 minutes' \\watch i=0.2 c=7500
"""
# nome, rinvii di fila da provocare, ricerche già chieste dal chatbot, limiti in secondi di ogni rinvio
FASI = (("due rinvii di fila", 0, ((4.5, 6.1), (14.5, 18.1))),
        ("dopo un successo", 0, ((4.5, 6.1),)),
        ("dopo una nuova ricerca", 1, ((4.5, 6.1),)))


class Via:
    """Collegamento di Authorization verso Onboarding: toglierlo produce un vero 503 di M8."""

    def __init__(self, banco, servizio='onboarding'):
        self.rete, self.contenitore = f"{banco.progetto}_rete", f"{banco.progetto}-onboarding-tls-1"
        self.nomi = ["onboarding-tls", banco.nome("onboarding"), banco.nome("authorization")]
        if servizio != "onboarding":
            if servizio not in ("semantic", "udp", "ingestion"):
                raise ValueError(servizio)
            self.contenitore = f"{banco.progetto}-{servizio}-tls-1"
            self.nomi = [servizio + "-tls", banco.nome(servizio)]
        self.aperta = True

    def __enter__(self):
        self.togli()
        return self

    def __exit__(self, *exc):
        self.rimetti()

    def togli(self):
        subprocess.run(["docker", "network", "disconnect", self.rete, self.contenitore], check=True)
        self.aperta = False

    def rimetti(self):
        if not self.aperta:
            alias = [x for nome in self.nomi for x in ("--alias", nome)]
            subprocess.run(["docker", "network", "connect", *alias, self.rete, self.contenitore], check=True)
            self.aperta = True


def misura(banco, secondi: int = 1500) -> int:
    lettore = subprocess.Popen(
        ["docker", "exec", "-i", f"{banco.progetto}-pg-mcp-1", "sh", "-c", 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -qAt'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    lettore.stdin.write(LETTURA)
    lettore.stdin.flush()  # stdin resta aperto: alla sua chiusura psql termina
    via, inizio, vecchie, prima = Via(banco), time.monotonic(), set(), {}
    fase = 0
    presi: list[float] = []
    esito = 0
    pronte = False
    print("in attesa di un giro nuovo", flush=True)
    try:
        for testo in lettore.stdout:
            if time.monotonic() - inizio > secondi:
                break
            if not testo.startswith("{"):
                continue
            riga = json.loads(testo)
            if time.monotonic() - inizio < 2:  # ciò che c'era già non appartiene al giro da misurare
                vecchie.add(riga["analisi"])
            if riga["analisi"] in vecchie:
                continue
            chiave = riga["analisi"], riga["colonna"]
            precedente, prima[chiave] = prima.get(chiave), riga
            if precedente is None:
                continue
            nome, ricerche, limiti = FASI[fase]
            if via.aperta:
                # Si riparte soltanto da un lavoro in corso senza rinvii pendenti e, dopo la prima fase, già riuscito.
                avanza = riga["tentativi"] > precedente["tentativi"] and riga["falliti"] == 0
                if riga["lavoro"] and riga["ricerche"] >= ricerche and avanza and (fase != 1 or pronte):
                    via.togli()
                    chi = chiave
                    presi = []
                elif fase == 1 and chiave == chi and riga["falliti"] == 0:
                    pronte = True
            elif riga["falliti"] > precedente["falliti"]:
                if chiave[1] != chi[1] and not presi:
                    chi = chiave  # la ricerca pubblicata raggruppa le colonne: si segue la prima rinviata
                if chiave != chi or riga["attesa"] is None:
                    continue
                presi.append(riga["attesa"])
                minimo, massimo = limiti[len(presi) - 1]
                bene = riga["falliti"] == len(presi) and minimo <= riga["attesa"] <= massimo
                esito |= not bene
                print(f"{'OK  ' if bene else 'FAIL'} {nome}: rinvio {riga['falliti']} dopo {riga['tentativi']} tentativi, "
                      f"attesa {riga['attesa']} s (prevista {minimo}-{massimo})", flush=True)
                if len(presi) == len(limiti):
                    via.rimetti()
                    fase += 1
                    if fase == len(FASI):
                        return int(esito)
    finally:
        via.rimetti()
        lettore.kill()
    print("NON PROVATE:", ", ".join(f[0] for f in FASI[fase:]), flush=True)
    return 1
