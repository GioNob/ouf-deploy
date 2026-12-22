"""Capability e scope dell'installazione, ricavati dai moduli e mai scritti a mano.

Fonti, in ordine di autorità: catalogo di Onboarding, manifesto pubblicato da MCP,
scope richiesti dalle rotte del Gateway.
"""
from __future__ import annotations

import json
import re

import yaml

from config import Banco

AVVIO = [("authorization.policy.admin", "EXECUTE", "HUMAN"), ("authorization.bundle.read", "READ", "SERVICE")]
TRASPORTO = "mcp.connect"
RECUPERO = "mcp.attempt.recover"  # chiesto dalla manutenzione di MCP per la ripresa generica
# Rotte R2B del Gateway riservate a Ingestion e UDP, con il loro token di base. La regola csv-execution-v2 non le copre:
# è un requisito di chi installa (difetto 67), nella forma di r4a-udp-published-execution-grants.json di Onboarding.
LETTURE_DI_BASE = ["ouf.onboarding.configuration.read", "ouf.semantic.read"]
# Permessi dei workload fuori dalle rotte private; quelli delle rotte private si leggono dal Gateway (`scope_privati`).
SERVIZI = {
    "ouf-mcp-server": ["authorization.bundle.read"],
    "ouf-semantic": ["authorization.bundle.read"],
    "ouf-onboarding": ["ouf.object-storage.content.read", "ouf.semantic.read"],
    "ouf-authorization": [],
    "ouf-ingestion": ["authorization.bundle.read", *LETTURE_DI_BASE],
    "ouf-udp": ["authorization.bundle.read", *LETTURE_DI_BASE],
}
# Permessi concessi ai servizi: solo quelli del sito, non gli scope qui sopra, che dicono che cosa un token può chiedere.
# Un permesso mancante deve fermare la pratica: si registra fra i difetti e si aggiunge uno alla volta, con il motivo.
LAVORI_UDP, PUBBLICATE = ("ingestion-intake", "UDP"), ("published-configuration", "ONBOARDING")
CONCESSI = [  # (servizio, capability, tipo di risorsa e modulo del vincolo)
    ("ouf-ingestion", "ouf.semantic.read", None),
    ("ouf-ingestion", "ouf.onboarding.configuration.read", PUBBLICATE),
    ("ouf-ingestion", "datalake.write", LAVORI_UDP),
    ("ouf-ingestion", "udp.candidate.write", LAVORI_UDP),
    ("ouf-ingestion", "ouf.object-storage.content.read", None),
    ("ouf-ingestion", "ouf.ingestion.configuration.attest", None),
    ("ouf-udp", "ouf.semantic.read", None),
    ("ouf-udp", "ouf.onboarding.configuration.read", None),
    ("ouf-onboarding", "ouf.object-storage.content.read", None),
    ("ouf-semantic", "authorization.bundle.read", None),
    ("ouf-mcp-server", "authorization.bundle.read", None),
]
# Permessi delle persone che sul sito mancano: si aggiungono con un ruolo, dal chatbot e dalla THS (`prova ruolo`).
DEL_RUOLO = {"ouf.semantic.discovery.row-classes", "ouf.semantic.discovery.assess"}
# Le registra Onboarding all'avvio e si concedono con proposta e conferma (`prova permessi`), come sul sito (difetto 77).
STABILI = {"ouf.udp.lot.ingestion.head.read", "ouf.udp.lot-outcome.write", "ouf.semantic.row-model.read",
           "ouf.onboarding.row-model.invalidate"}
# Capability di servizio che il sito ha già registrate, ma che nessun catalogo dei moduli dichiara.
TITOLARI = {"datalake.write": "udp", "udp.candidate.write": "udp"}
AMMINISTRAZIONE = {"authorization.policy.admin"}
REVISIONE = {"ouf.semantic.approve", "ouf.semantic.publish", "ouf.semantic.review"}
PERSONE = {
    # Come sul sito, chi carica un CSV approva anche i termini che gli mancano.
    "titolare": lambda c: c not in AMMINISTRAZIONE,
    "revisore": lambda c: c not in AMMINISTRAZIONE,
    "admin": lambda c: c.startswith("authorization."),
    # Rivede i termini ma non li approva: la scheda glielo deve dire prima della conferma (difetto 94).
    "proponente": lambda c: c not in AMMINISTRAZIONE | REVISIONE - {"ouf.semantic.review"},
    "lettore": lambda c: c in {"ouf.semantic.search", "ouf.semantic.consultation.read"},
}
# Ha la capability ma solo lo scope del manifesto di MCP: mostra che cosa succede senza quello del Gateway (difetto 60).
SOLO_MANIFESTO = {"lettore"}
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
                voci[scope] = _voce(scope, "READ" if LETTURA.search(scope) else "COMMAND", scope, [identita], TITOLARI.get(scope, "gateway"))
    if banco.vocabolari:
        for scope, owner, actor in (("urban.object.read", "udp", "HUMAN"),
                                    ("ouf.semantic.codelist.artifact.read", "semantic", "SERVICE")):
            voci[scope] = _voce(scope, "READ", scope, [actor], owner)
    return list(voci.values())


def registrate(voci: list) -> list[dict]:
    """Capability da registrare: quelle di servizio note solo dalle rotte restano fuori, così la mancanza si vede."""
    return [v for v in voci if v["descriptor"]["capabilityId"] not in STABILI
            and (v["ownerRef"] != "gateway" or "SERVICE" not in v["descriptor"]["allowedActors"])]


def scope_gateway(banco: Banco, voci: list) -> dict[str, list[str]]:
    """Scope che il Gateway dichiara per una capability umana e il manifesto di MCP no, con le persone che la possiedono."""
    noti, esito = scope(voci, "HUMAN"), {}
    umane = {v["descriptor"]["capabilityId"] for v in voci if "HUMAN" in v["descriptor"]["allowedActors"]}
    for percorso in sorted((banco.sorgente("gateway") / "ouf-config/capabilities").glob("*.yaml")):
        documento = yaml.safe_load(percorso.read_text(encoding="utf-8"))
        identificatore, dichiarato = documento["metadata"]["id"], documento["spec"]["scope"]
        if identificatore in umane and dichiarato not in noti:
            esito.setdefault(dichiarato, set()).update(
                p for p, ammette in PERSONE.items() if ammette(identificatore) and p not in SOLO_MANIFESTO)
    return {s: sorted(persone) for s, persone in esito.items()}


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


# Concesse ai servizi solo dalle due regole THS dei CSV, mai dai permessi iniziali: così la prova dimostra le regole.
DELLE_BOZZE = {"ouf.semantic.row-model.assess", "ouf.onboarding.row-model.pin.read", "ouf.onboarding.row-model.evidence.read",
               "ouf.onboarding.row-model.attest"}  # csv-draft-v2 (D-147)
DELL_ESECUZIONE = {  # csv-execution-v2 (convenzione 48)
    "ouf.ingestion.lot-preflight.write", "ouf.ingestion.mapping.check", "ouf.ingestion.onboarding.decisions.write",
    "ouf.ingestion.onboarding.withdrawals.write", "ouf.udp.mapping.check", "ouf.udp.onboarding.decisions.write",
    "ouf.udp.onboarding.withdrawals.write", "ouf.udp.lot.onboarding.install", "ouf.udp.lot.onboarding.installed.read",
    "ouf.udp.lot.onboarding.head.read", "ouf.ingestion.authorization.decisions.write", "ouf.udp.authorization.decisions.write",
    "ouf.udp.lot.authorization.installed.read", "ouf.udp.lot.authorization.head.read", "ouf.onboarding.configuration.read",
    "ouf.onboarding.lot-candidate.read", "ouf.onboarding.lot-run.read", "ouf.object-storage.content.read",
    "ouf.onboarding.mapping-evidence.read", "ouf.onboarding.lot-outcome.write", "ouf.onboarding.lot-grant.request",
    "ouf.onboarding.ingestion-decision.read", "ouf.authorization.ingestion-decision.read"}
DELLE_REGOLE = DELLE_BOZZE | DELL_ESECUZIONE
WORKLOAD_CSV = ("ouf-onboarding", "ouf-authorization", "ouf-ingestion", "ouf-udp")
LETTURA_FILE = "ouf.internal.object-storage.read"  # rotta storica, senza l'etichetta del chiamante


def scope_privati(risorse: list, client: str) -> list[str]:
    """Scope delle rotte private che il Gateway riserva a questo workload."""
    ruolo = client.removeprefix("ouf-").removesuffix("-server")
    return sorted({s for r in risorse for s in (r["body"]["plugins"].get("openid-connect", {}).get("required_scopes") or [])
                   if ruolo in r["body"].get("labels", {}).get("ouf-caller", "").split("-or-")})


def scope_csv(risorse: list, client: str) -> list[str]:
    """Scope del ramo CSV: le rotte private del workload e, per Ingestion, la lettura del file originale."""
    return sorted({*scope_privati(risorse, client), *([LETTURA_FILE] if client == "ouf-ingestion" else [])})


def servizi(risorse: list, voci: list) -> dict[str, list[str]]:
    """Capability di cui ogni workload può chiedere lo scope in IAM. I permessi sono in `CONCESSI`."""
    per_scope = {v["descriptor"]["requiredScope"]: v["descriptor"]["capabilityId"] for v in voci}
    return {client: sorted({*elenco, *({per_scope[s] for s in scope_privati(risorse, client)} - DELLE_REGOLE)})
            for client, elenco in SERVIZI.items()}


def scope_mcp(risorse: list, voci: list) -> list[str]:
    """Scope che le rotte private pretendono sul token di MCP, oltre alla delega della persona."""
    umani = set(scope(voci, "HUMAN"))
    return sorted({s for r in risorse if r["body"].get("labels", {}).get("ouf-mediation") == "row-model-v2"
                   # Le rotte comuni ad API e CSV dichiarano lo scope del ramo CSV in un'etichetta.
                   for s in [*(r["body"]["plugins"]["openid-connect"].get("required_scopes") or []),
                             r["body"]["labels"].get("ouf-csv-scope")] if s in umani})


def bundle_iniziale(voci: list, tenant: str, soggetti: dict, adesso: str, scadenza: str) -> dict:
    """Primo bundle di permessi, pubblicato dall'amministratore attraverso l'API di Authorization."""
    descrittori = [v["descriptor"] for v in voci if v["descriptor"]["capabilityId"] not in DEL_RUOLO]
    concessioni = [(c["capabilityId"], soggetti[p], None) for p, ammette in PERSONE.items() for c in descrittori
                   if "HUMAN" in c["allowedActors"] and ammette(c["capabilityId"])]
    concesso = lambda c, s, p: {"capabilityId": c, "tenantId": tenant, "subjectId": s, "servicePrincipalId": p,
                                "organizationId": None, "validFrom": adesso, "validUntil": scadenza}
    grants = [{"grantId": f"banco-{n:04d}", **concesso(*c)} for n, c in enumerate(concessioni, 1)]
    # I dati operativi del tenant (stato dei lavori, esecuzioni) richiedono il livello nominato nel permesso.
    grants += [{"grantId": f"banco-{n:04d}-operativo", **concesso(*c), "constraints": {
        "effect": "ALLOW", "allowedDetailLevels": ["TENANT_OPERATIONAL"]}} for n, c in enumerate(concessioni, 1) if c[1]]
    grants += [{"grantId": f"banco-servizio-{n:02d}", **concesso(capability, None, servizio), **({} if vincolo is None else {
        "constraints": {"effect": "ALLOW", "resourceType": vincolo[0], "resourceAttributes": {"module": vincolo[1]}}})}
        for n, (servizio, capability, vincolo) in enumerate(CONCESSI, 1)]
    return {"bundleId": "permessi-banco", "version": 1, "publishedAt": adesso, "capabilities": descrittori, "grants": grants}


def scope(voci: list, attore: str) -> list[str]:
    trovati = {v["descriptor"]["requiredScope"] for v in voci if attore in v["descriptor"]["allowedActors"]}
    return sorted(trovati | ({TRASPORTO} if attore == "HUMAN" else set()))
