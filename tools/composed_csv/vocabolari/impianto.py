"""Configurazione esclusiva del banco CSV D-158."""
from copy import deepcopy
import json
from . import PACCHETTO, rilascio


def matrice(banco):
    root = banco.sorgente("gateway") / "contracts" / PACCHETTO
    return json.loads((root / "routes.json").read_bytes())["routes"]


def origine(banco):
    return f"https://{banco.nome('scambio')}:19443"


def configura(banco, servizio, valori):
    from materiale import impronta, leggi
    rotte = matrice(banco)
    url = lambda nome: origine(banco) + rotte[nome]["path"]
    token = lambda nome: f"/token/{servizio}/csv/" + rotte[nome]["scope"]
    valori["codelist-v1-enabled"] = True
    if servizio in ("onboarding", "semantic"):
        valori["csv-reader-proofs-v1"] = False
    if servizio == "onboarding":
        valori.update({"catalog-url": url("CATALOG"), "codelist-url": url("VERIFY"),
                       "first-lot-url": url("FIRST_LOT"), "first-lot-token-file": token("FIRST_LOT"),
                       "first-lot-client": "ouf-ingestion"})
    elif servizio == "semantic":
        pin = json.loads((banco.generati / "semantic/rilascio.json").read_bytes())
        valori["index-readers"] = "ouf-ingestion,ouf-udp"
        valori["vocabularies"] = [rilascio(banco.parametri["ontopia"], pin["catalogHash"])]
        valori["remote"]["attest-uri"] = url("PIN_CSV").rsplit("/", 1)[0] + "/attest"
    elif servizio == "udp":
        valori.update({"codelist-index-directory": "/stato/indice",
                       "codelist-identity-key": leggi(banco, "chiavi", "identita-udp"),
                       "codelist-recovery-enabled": True, "codelist-recheck-path": rotte["RECHECK"]["path"]})
        valori["execution"]["gateway-url"] = origine(banco)
    elif servizio == "ingestion":
        valori.update({"codelist-semantic-enabled": True,
                       "codelist-first-lot-client": "ouf-onboarding", "codelist-recovery-client": "ouf-udp",
                       "codelist-first-lot-enabled": True, "codelist-recovery-enabled": True,
                       "codelist-first-lot-probe-certificate-sha256": "sha256:" + impronta(banco, "gateway-privato")})
        for nome, prefisso in dict(MANDATE="first-lot", READ="recovery", SNAPSHOT="snapshot",
                                   PROBE_MANDATE="probe-mandate", PROBE_READ="probe-read",
                                   PROBE_SNAPSHOT="probe-snapshot", MANIFEST_I="semantic",
                                   ARTIFACT_I_receipt="artifact").items():
            base = "codelist-" + prefisso
            valori[base + ("-index-url" if prefisso == "semantic" else "-url")] = url(nome)
            valori[base + "-token-file"] = token(nome)


def completa(banco, documento):
    # Le rotte aggregate non hanno ouf-caller. Ricavare i client dalla matrice,
    # anche quando lo stesso metodo/path serve due lettori distinti.
    ruoli = dict(M="mcp", S="semantic", O="onboarding", I="ingestion", U="udp")
    routes = list(matrice(banco).values())
    for r in documento["resources"]:
        if r["id"].startswith("codelist-"):
            body = r["body"]
            callers = {ruoli[v["from"]] for v in routes if v["path"] == body["uri"] and v["method"] in body["methods"]}
            body["labels"]["ouf-caller"] = "-or-".join(sorted(callers))


def private(banco, rotte):
    # I client con una sola origine devono raggiungere anche le rotte ordinarie.
    # A parità di metodo e percorso vince sempre la matrice, senza retry legacy.
    host = banco.nome("scambio")
    def chiavi(r):
        return {(m, p) for m in r.get("methods", []) for p in r.get("uris", [r.get("uri")])}
    usate = set().union(*(chiavi(r) for r in rotte if r.get("host") == host))
    for r in list(rotte):
        if r.get("host") != banco.nome("interno") or not chiavi(r).isdisjoint(usate):
            continue
        if not r["id"].startswith("row-model-"):
            continue
        rotte.append(dict(r, id="v-" + r["id"], host=host))


def lettura(banco, rotte):
    # Binding northbound r2b-object-read del Gateway, escluso dal bundle MCP.
    oidc = deepcopy(next(r for r in rotte if r["id"] == "semantic-human-terms")["plugins"]["openid-connect"])
    oidc["required_scopes"] = ["urban.object.read"]
    rotte.append(dict(id="banco-udp-persona", host=banco.nome("api"), methods=["GET"],
                       uri="/api/udp/v1/objects/*", plugins={"openid-connect": oidc, "request-id": {}},
                       upstream=dict(type="roundrobin", scheme="http", nodes=[
                           dict(host=banco.nome("udp-http"), port=8080, weight=1)])))


def overlay(banco):
    banco.generati.mkdir(parents=True, exist_ok=True)
    # I PEM rimangono nel volume protetto. Soltanto il Gateway privato li esporta.
    comando = ('export OUF_CODELIST_CLIENT_CERT="$$(cat /materiale/tls/gateway-privato.pem)" '
               'OUF_CODELIST_CLIENT_KEY="$$(cat /materiale/tls/gateway-privato.key)" && '
               'cp /usr/local/apisix/conf-banco/*.yaml /usr/local/apisix/conf/ && '
               'exec /docker-entrypoint.sh docker-start')
    servizi = {"gateway-privato": {"entrypoint": ["bash", "-ec", comando]},
               "custodia": {"volumes": ["stato-udp:/u"]}}
    import yaml
    from config import QUI
    originale = yaml.safe_load((QUI / "compose.yaml").read_bytes())
    servizi["custodia"]["command"] = originale["services"]["custodia"]["command"][:]
    servizi["custodia"]["command"][-1] += " && mkdir -p /u/indice && chown 10004:10004 /u/indice && chmod 700 /u/indice"
    for nome in ("udp", "udp-tls"):
        servizi[nome] = {"volumes": ["stato-udp:/stato"]}
    (banco.generati / "vocabolari.json").write_text(json.dumps(
        dict(services=servizi, volumes={"stato-udp": {}})), encoding="utf-8")
