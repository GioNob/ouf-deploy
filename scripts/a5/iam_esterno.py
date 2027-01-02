"""Parametri non segreti dell'emittente già in esercizio."""
from pathlib import PurePosixPath
import re

from scripts.a5.machine import Stop, require
from tools.iam_profile import plan
from tools.site_profile import access, authorization


def expected(p):
    from scripts.a5.tls_pubblico import names
    from tools.site_profile import first_site
    require(p["iamKind"] == "existing-iam", "Impostare iamKind a existing-iam")
    api, iam = names(p)
    rows = dict(installationId=p["generation"], issuer="https://"+iam+"/realms/"+p["realm"],
                gatewayOrigin="https://"+api, gatewayAudience=first_site.AUDIENCE,
                tenant=p["tenant"], callback=p["callback"], **{"human.pkce":"S256", "ths.optional":authorization.BOOT})
    for role, client in first_site.first_clients(p).items():
        rows["client."+role] = client
        rows["flow."+role] = flow(role)
    rows.update({"role."+k:v for k,v in first_site.first_roles(p).items()})
    require(all(isinstance(v,str) and v.isprintable() and v.strip() for v in rows.values()),
            "Completare i parametri del sito, i ruoli e la callback")
    return rows


def flow(role):
    return "authorization_code" if role in ("human","ths") else "client_credentials"


def validate(p):
    external = p.get("iamExternal", {})
    kind = p.get("iamKind", "keycloak-ouf")
    if kind == "keycloak-ouf":
        require(external == {}, "IAM locale, togliere iamExternal")
        return
    require(kind == "existing-iam" and isinstance(external, dict) and
            set(external) == {"profile", "snapshot", "receipt", "observation", "chain", "certificate", "clientDir"},
            "IAM esterno, completare profilo, fotografia, ricevuta, osservazione, certificati e clientDir")
    observed = external["observation"]
    require(isinstance(observed, dict) and set(observed) == {"issuer", "facts"}
            and isinstance(observed["facts"], dict), "IAM esterno, fornire issuer e facts")
    for key, value in observed["facts"].items():
        # This projection travels in the sealed delivery. Accept only the
        # vocabulary of csv_additions and the explicit realm role checks.
        if key.startswith("role/"):
            ok = value is True
        elif key.startswith("scope/"):
            ok = value == "openid-connect"
        else:
            prefix, _, suffix = key.partition("/")
            client, _, field = suffix.partition("/")
            ok = prefix == "client" and bool(client) and (
                field == "flow" and value in ("authorization_code", "client_credentials")
                or field == "pkce" and value == "S256"
                or field in ("consentRequired","fullScopeAllowed") and type(value) is bool
                or field.startswith(("optional/","default/","redirect/","audience/","role/","scope-mapping/"))
                and value is True
                or field.startswith("claim/") and value in ("constant:"+p["tenant"], "constant:SERVICE",
                    "attribute:tenant_id", "attribute:ouf_actor_type", "realm-roles", "session:AUTH_TIME",
                    "client-roles:realm-management", "constant:workload:"+client))
        require(ok, "IAM esterno, usare soltanto i fatti non riservati della proiezione CSV")
    for key in ("chain", "certificate", "clientDir"):
        path = external[key]
        require(isinstance(path, str) and re.fullmatch(r"/[a-zA-Z0-9_./-]+", path)
                and str(PurePosixPath(path)) == path and ".." not in path.split("/") and not path.startswith("//"),
                "IAM esterno, correggere il percorso "+key)
    require(external["chain"] != external["certificate"] and
            plan.gate(external["profile"], external["snapshot"], external["receipt"])["status"] == "VERIFIED",
            "IAM esterno, verificare catena separata e ripetere il controllo del profilo")


def bind(p, site, cfg, media):
    validate(p)
    e = p["iamExternal"]
    a, urls = site["access"], access.origins(site)
    proof, profile, observed = e["receipt"], e["profile"], e["observation"]
    require(proof["kind"] == a["iamKind"] == "existing-iam" and
            profile["installationId"] == a["installationId"] and
            proof["issuer"] == urls["issuer"] == observed["issuer"] and
            profile["trust"]["gatewayOrigin"].rstrip("/") == urls["public"] and
            profile["trust"]["gatewayAudience"] == site["audience"] and
            all(proof["clients"][k]["clientId"] == a["clients"][k] for k in ("mcp", "ths")),
            "IAM esterno, riallineare emittente, installazione, Gateway e client")
    facts = observed["facts"]
    human = "client/"+a["clients"]["human"]+"/"
    boot = "client/"+a["clients"]["ths"]+"/optional/"+authorization.BOOT
    require(set(observed) == {"issuer", "facts"} and isinstance(facts, dict)
            and facts.get(human+"flow") == "authorization_code" and facts.get(human+"pkce") == "S256"
            and facts.get(human+"redirect/"+p["callback"]) is True and facts.get(boot) is True
            and all(facts.get("role/"+name) is True for name in site["authorization"]["roles"].values())
            and all(facts.get("client/"+client+"/flow") == flow(role)
                    for role, client in a["clients"].items())
            and all(k == boot or not k.endswith("/"+authorization.BOOT) or k.startswith("scope/") for k in facts),
            "IAM esterno, verificare ruoli, client, PKCE, callback e scope temporaneo riservato a THS")
    a["observation"] = observed
    a["certificates"]["iam"] = {k:e[k] for k in ("chain", "certificate")}
    cfg["images"]["keycloak"] = cfg["addresses"]["iam"] = ""
    docs = {}
    for key in ("profile", "snapshot", "receipt"):
        name = "ingressi/iam-"+key+".json"
        docs[name] = e[key]
        cfg["iam"][key] = media+"/"+name
    return docs


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path
    cli = argparse.ArgumentParser(description="Valori IAM attesi prima della raccolta")
    cli.add_argument("parametri",type=Path)
    args = cli.parse_args()
    try:
        rows = expected(json.loads(args.parametri.read_bytes()))
    except (OSError, ValueError, KeyError, TypeError, Stop):
        cli.error("Verificare il JSON, iamKind, generazione, nomi TLS, realm, tenant, callback e ruoli")
    print(f"{'Parametro':32} Valore atteso")
    for key, value in rows.items():
        print(f"{key:32} {value}")
