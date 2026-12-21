"""Strumenti confinati al progetto D-166."""
import json
import subprocess
import time
from contextlib import contextmanager

from config import QUI

PG = ["pg-"+s for s in ("iam", "onboarding", "semantic", "ingestion", "udp", "mcp")]
JVM = ["keycloak", *(s+t for s in ("onboarding", "semantic", "ingestion", "udp") for t in ("", "-tls"))]
SERVIZI = PG + JVM + ["credenziali", "gateway", "gateway-privato", "m8", "strumenti", "driver"]


def prepara(b):
    cartella = b.generati / "tempo"
    cartella.mkdir(exist_ok=True)
    plugin = cartella / "apisix/plugins"
    plugin.mkdir(parents=True, exist_ok=True)
    (plugin / "riprese.lua").write_bytes((QUI / "servizi/riprese.lua").read_bytes())
    (cartella / "ore").write_bytes(bytes([0]))
    (cartella / "guasto").write_text("")
    subprocess.run(["docker", "run", "--rm", "-v", f"{QUI / 'servizi'}:/src:ro", "-v", f"{cartella}:/tempo",
                    "gcc:14-bookworm", "gcc", "-O2", "-shared", "-fPIC", "-nostdlib", "-o",
                    "/tempo/tempo.so", "/src/tempo.c"], check=True)
    servizi = {s: {"volumes": [cartella.as_posix()+":/tempo:ro"],
                   "environment": {"LD_PRELOAD": "/tempo/tempo.so"}} for s in SERVIZI}
    (cartella / "fornitore").write_text("ok")
    servizi["fornitore"] = {
        "image": b.parametri["immagini"]["python"], "group_add": ["10990"],
        "command": ["python","-u","/servizi/fornitore.py"],
        "networks": {"rete": {"aliases": [b.nome("fornitore")]}},
        "environment": {"LD_PRELOAD": "/tempo/tempo.so"},
        "volumes": ["materiale:/materiale:ro", QUI.as_posix()+"/servizi:/servizi:ro", cartella.as_posix()+":/tempo:ro"]}
    (b.generati / "d166.json").write_text(json.dumps({"services": servizi}))


def file_compose(b):
    return ["-f", str(QUI / "compose.yaml"), *(["-f", str(b.generati / "d166.json")]
                                              if b.parametri.get("riprese") else [])]


def leggi(b, compose, modulo, query):
    esito = compose(b, "exec", "-T", "pg-"+modulo, "sh", "-c",
        'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -qAt -v ON_ERROR_STOP=1',
        input="BEGIN READ ONLY;\n"+query+";\nROLLBACK;\n", capture_output=True, check=True, timeout=30)
    return [json.loads(r) for r in esito.stdout.splitlines() if r]


def attendi(lettura, criterio, secondi=120):
    fine = time.monotonic()+secondi
    while True:
        valore = lettura()
        if criterio(valore):
            return valore
        if time.monotonic() >= fine:
            raise TimeoutError("evidenza attesa non osservata")
        time.sleep(1)


@contextmanager
def avanti(b, compose, ore):
    if ore not in (25, 30) or not b.parametri.get("riprese"):
        raise ValueError("profilo o durata non ammessi")
    file = b.generati / "tempo/ore"
    if file.read_bytes() != bytes([0]):
        raise RuntimeError("tempo iniziale diverso da zero")

    def imposta(n):
        with file.open("r+b", buffering=0) as f:
            f.write(bytes([n]))
        orologi = {}
        for s in PG:
            valore, = leggi(b, compose, s[3:], "select extract(epoch from clock_timestamp())")
            orologi[s] = valore
            if abs(valore-time.time()-3600*n) > 10:
                raise RuntimeError("orologio incoerente "+s)
        for servizio in JVM + ["credenziali"]:
            def osservato():
                r = compose(b, "exec", "-T", servizio, "sh", "-c", 'read n < /tmp/d166-clock; printf "%s" "$n"',
                            capture_output=True, timeout=15)
                return r.stdout.strip() if not r.returncode else None
            orologi[servizio] = attendi(osservato,lambda v:v==f"{n:02}",30)
        return orologi
    try:
        yield imposta(ore)
    finally:
        imposta(0)


@contextmanager
def guasto(b, percorso, modo):
    if not b.parametri.get("riprese") or modo not in ("403", "503", "perdi", "VETO", "REVOKED", "SUPERSEDED", "CONTENT_CHANGED", "EXPIRED", "ABSENT"):
        raise ValueError("guasto non ammesso")
    file = b.generati / "tempo/guasto"
    if file.read_text():
        raise RuntimeError("altro guasto presente")
    try:
        file.write_text(modo+" "+percorso)
        yield file
    finally:
        file.write_text("")
