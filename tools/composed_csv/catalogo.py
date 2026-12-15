"""Capability e scope dell'installazione, ricavati dai moduli e mai scritti a mano.

Fonti, in ordine di autorità: catalogo di Onboarding, manifesto pubblicato da MCP,
scope richiesti dalle rotte del Gateway.
"""
from __future__ import annotations

import json
import re

from config import Banco

AVVIO = [("authorization.policy.admin", "EXECUTE", "HUMAN"), ("authorization.bundle.read", "READ", "SERVICE")]
TRASPORTO = "mcp.connect"
# Permessi dei workload fuori dalle rotte private; quelli delle rotte private si leggono dal Gateway (`scope_privati`).
SERVIZI = {
    "ouf-mcp-server": ["authorization.bundle.read"],
    "ouf-semantic": ["authorization.bundle.read"],
    "ouf-onboarding": ["ouf.object-storage.content.read", "ouf.semantic.read"],
    "ouf-authorization": [],
    "ouf-ingestion": ["authorization.bundle.read"],
    "ouf-udp": ["authorization.bundle.read"],
    "ouf-diritti": ["authorization.bundle.read"],
}
# Separazione fra chi propone, chi rivede la semantica e chi amministra i permessi.
AMMINISTRAZIONE = {"authorization.policy.admin"}
REVISIONE = {"ouf.semantic.approve", "ouf.semantic.publish", "ouf.semantic.review"}
PERSONE = {
    "titolare": lambda c: c not in AMMINISTRAZIONE | REVISIONE,
    "revisore": lambda c: c not in AMMINISTRAZIONE,
    "admin": lambda c: c.startswith("authorization."),
}
# Verbi usati dai titolari quando la capability compare solo come scope di una rotta.
LETTURA = re.compile(r"(\.read|\.search|\.status|\.review)$")


def _voce(identificatore, operazione, scope, attori, titolare):
    return {"ownerRef": titolare, "descriptor": {"capabilityId": identificatore, "operation": operazione,
                                                  "requiredScope": scope, "allowedActors": sorted(attori)}}


def capability(banco: Banco, risorse: list) -> list[dict]:
    """Descrittori da registrare in Authorization, uno per capability."""
    voci = {i: _voce(i, o, i, [a], "authorization") for i, o, a in AVVIO}
    for percorso in sorted((banco.sorgente("onboarding") / "catalogue").glob("*.json")):
        documento = json.loads(percorso.read_text(encoding="utf-8"))
        for voce in documento if isinstance(documento, list) else []:
            if "descriptor" in voce:
                voci.setdefault(voce["descriptor"]["capabilityId"], voce)
    manifesto = json.loads((banco.sorgente("mcp") / "internal/manifest/capabilities.json").read_text(encoding="utf-8"))
    for voce in manifesto["capabilities"]:
        identificatore = voce["requiredAuthorizationCapability"]
        if "." in identificatore:  # BOUND_READ di ouf.wait eredita il permesso della lettura legata
            voci.setdefault(identificatore, _voce(identificatore, voce["operationClass"],
                                                  voce.get("requiredScope", identificatore), ["HUMAN"], voce["owner"]))
    for identita, scopes in _scope_rotte(risorse).items():
        for scope in scopes:
            if scope != TRASPORTO and scope not in {v["descriptor"]["requiredScope"] for v in voci.values()}:
                voci[scope] = _voce(scope, "READ" if LETTURA.search(scope) else "COMMAND", scope, [identita], "gateway")
    return list(voci.values())


def _scope_rotte(risorse: list) -> dict:
    esito = {"HUMAN": set(), "SERVICE": set()}
    for risorsa in risorse:
        corpo = risorsa["body"]
        umana = "human" in risorsa["id"] or risorsa["id"].startswith(("ths-", "public-mcp")) or (
            corpo.get("labels", {}).get("ouf-surface", "").startswith("TRUSTED_HUMAN")
            or "trusted-human" in str(corpo.get("uri") or corpo.get("uris")))
        for scope in corpo["plugins"].get("openid-connect", {}).get("required_scopes") or []:
            esito["HUMAN" if umana else "SERVICE"].add(scope)
    return esito


# Concesse solo dalla regola THS delle bozze CSV (D-147), mai dai permessi iniziali.
DELLA_REGOLA = {"ouf.semantic.row-model.assess", "ouf.onboarding.row-model.pin.read", "ouf.onboarding.row-model.evidence.read",
                "ouf.onboarding.row-model.attest"}
WORKLOAD_CSV = ("ouf-onboarding", "ouf-authorization", "ouf-ingestion", "ouf-udp")
# Convenzione 48, in attesa di decisione: l'identità è pronta, il permesso nascerà dalla regola THS `csv-execution-v2`.
CONFERME_CSV = {"ouf-ingestion": ["ouf.onboarding.lot-candidate.read"], "ouf-udp": ["ouf.onboarding.lot-run.read"]}


def scope_privati(risorse: list, client: str) -> list[str]:
    """Scope delle rotte private che il Gateway riserva a questo workload."""
    ruolo = client.removeprefix("ouf-").removesuffix("-server")
    return sorted({s for r in risorse for s in (r["body"]["plugins"].get("openid-connect", {}).get("required_scopes") or [])
                   if ruolo in r["body"].get("labels", {}).get("ouf-caller", "").split("-or-")})


def scope_csv(risorse: list, client: str) -> list[str]:
    """Scope del ramo CSV dopo la conferma: le rotte private più le due conferme della convenzione 48."""
    return sorted({*scope_privati(risorse, client), *CONFERME_CSV.get(client, ())})


def servizi(risorse: list, voci: list) -> dict[str, list[str]]:
    """Capability concesse a ogni workload."""
    per_scope = {v["descriptor"]["requiredScope"]: v["descriptor"]["capabilityId"] for v in voci}
    return {client: sorted({*elenco, *(per_scope[s] for s in scope_privati(risorse, client))} - DELLA_REGOLA)
            for client, elenco in SERVIZI.items()}


def scope_mcp(risorse: list, voci: list) -> list[str]:
    """Scope che le rotte private pretendono sul token di MCP, oltre alla delega della persona."""
    umani = set(scope(voci, "HUMAN"))
    return sorted({s for r in risorse if r["body"].get("labels", {}).get("ouf-mediation") == "row-model-v2"
                   for s in (r["body"]["plugins"]["openid-connect"].get("required_scopes") or []) if s in umani})


def bundle_iniziale(voci: list, di_servizio: dict, tenant: str, soggetti: dict, adesso: str, scadenza: str) -> dict:
    """Primo bundle di permessi, pubblicato dall'amministratore attraverso l'API di Authorization."""
    descrittori = [v["descriptor"] for v in voci]
    concessioni = [(c["capabilityId"], soggetti[p], None) for p, ammette in PERSONE.items() for c in descrittori
                   if "HUMAN" in c["allowedActors"] and ammette(c["capabilityId"])]
    concessioni += [(c, None, servizio) for servizio, elenco in di_servizio.items() for c in elenco]
    concesso = lambda c, s, p: {"capabilityId": c, "tenantId": tenant, "subjectId": s, "servicePrincipalId": p,
                                "organizationId": None, "validFrom": adesso, "validUntil": scadenza}
    grants = [{"grantId": f"banco-{n:04d}", **concesso(*c)} for n, c in enumerate(concessioni, 1)]
    # I dati operativi del tenant (stato dei lavori, esecuzioni) richiedono il livello nominato nel permesso.
    grants += [{"grantId": f"banco-{n:04d}-operativo", **concesso(*c), "constraints": {
        "effect": "ALLOW", "allowedDetailLevels": ["TENANT_OPERATIONAL"]}} for n, c in enumerate(concessioni, 1) if c[1]]
    return {"bundleId": "permessi-banco", "version": 1, "publishedAt": adesso, "capabilities": descrittori, "grants": grants}


def scope(voci: list, attore: str) -> list[str]:
    trovati = {v["descriptor"]["requiredScope"] for v in voci if attore in v["descriptor"]["allowedActors"]}
    return sorted(trovati | ({TRASPORTO} if attore == "HUMAN" else set()))
