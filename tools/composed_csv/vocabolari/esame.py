"""Passaggio privato delle sole impronte per i permessi prima della conferma."""
import json
import re
from config import QUI
import subprocess
from . import VOCI, PROP, ONTO

EVIDENZA = """
begin read only;
select e.digest from ouf_sem.codelist_artifact r
join ouf_sem.codelist_artifact e using (tenant_id, operation, source_hash, generation)
where r.kind='receipt' and r.digest=:'receipt' and e.kind='evidence';
"""


def giro(banco, comando, registro, compose, strumento):
    args = ["docker", "compose", "--env-file", str(banco.generati / "compose.env"),
            "-f", str(QUI / "compose.yaml"), "-f", str(banco.generati / "vocabolari.json"),
            "--progress", "quiet", *comando, "--registry", registro]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8") as driver:
        for linea in driver.stdout:
            if not linea.startswith("D158 "):
                continue
            pin = json.loads(linea[5:])
            if not re.fullmatch("sha256:[a-f0-9]{64}", pin["receipt"]):
                raise ValueError("ricevuta non valida")
            esito = compose(banco, "exec", "-T", "pg-semantic", "psql", "-U", "semantic", "-d", "semantic",
                            "-qAt", "-v", "ON_ERROR_STOP=1", "-v", "receipt=" + pin["receipt"],
                            input=EVIDENZA, capture_output=True)
            pin["evidence"] = esito.stdout.strip()
            ok = (not esito.returncode and re.fullmatch("sha256:[a-f0-9]{64}", pin["evidence"])
                  and not strumento(banco, "/servizi/permessi_v.py", input=json.dumps(pin)).returncode)
            driver.stdin.write("OK\n" if ok else "STOP\n")
            driver.stdin.flush()
        return driver.wait()


def verifica(cartella, ids, banco, strumento):
    if len(set(ids)) != 24 or len(ids) != 24:
        return 1
    richiesta = dict(ids=ids, labels=VOCI, property=PROP, name=ONTO + "denominazione")
    return strumento(banco, "/servizi/lettura_v.py", "/sessioni/" + cartella.name,
                     input=json.dumps(richiesta)).returncode
