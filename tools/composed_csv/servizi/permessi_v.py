"""Permessi per la sola regola confermata dalla persona sintetica."""
import datetime
import hashlib
import json
import sys

from persona import P, Persona
from prova import proponi, _concessioni


def concedi(pin):
    admin = Persona("admin")
    attivi = {g["grantId"] for g in _concessioni(admin)}
    da = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    forma = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
    for servizio in ("ouf-ingestion", "ouf-udp"):
        for nome in ("index", "receipt", "evidence"):
            ref = pin[nome]
            indice = nome == "index"
            capability = "ouf.semantic.row-model.read" if indice else "ouf.semantic.codelist.artifact.read"
            grant = "banco-v-" + hashlib.sha256((servizio + nome + ref).encode()).hexdigest()[:32]
            if grant in attivi:
                continue
            proponi(admin, grant, {
                "operation": "UPSERT", "grantId": grant, "reason": "Verifica CSV sintetico D-158",
                "grant": {"grantId": grant, "capabilityId": capability, "tenantId": P["tenant"],
                          "servicePrincipalId": servizio, "validFrom": forma(da),
                          "validUntil": forma(da + datetime.timedelta(days=1)),
                          "constraints": {"effect": "ALLOW", "resourceType": "semantic.row-model",
                                          "resourceAttributes": {"module": "SEMANTIC",
                                                                 "indexRef" if indice else "digest": ref}}}})


if __name__ == "__main__":
    concedi(json.load(sys.stdin))
