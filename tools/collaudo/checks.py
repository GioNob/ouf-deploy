"""Confronti D-213. Gli indici in uscita seguono l'ordine lessicografico del piano."""
import json
from pathlib import Path
import re
import time

from tools.analysis_mandate_deploy import clock
from tools.module_release.contract import digest
from tools.site_profile import access, authorization_step as auth, expiry, first_features, human as h, permission
from .readers import permissions
from .report import OK, BAD, UNKNOWN, WAIT, Drift, expect


def iam(plan, observed, report):
    """Proiezione ottenuta dalla sessione IAM già aperta dal banco."""
    report.compare(1, "scope di avvio", observed["bootstrap"] is False,
                   "scope di avvio presente, verificare la chiusura del bootstrap IAM")
    report.compare(1, "ruoli gestiti", observed["issuer"] == plan["issuer"]
                   and sorted(observed["roles"]) == sorted(set(plan["roles"].values())),
                   "proiezione IAM diversa, riconciliare emittente e ruoli gestiti")


def human(report, lot):
    """Il chiamante consegna direttamente il risultato di prova_percorso.run."""
    valid = isinstance(lot, (list, tuple)) and len(lot) == 6
    if valid:
        source, publication, identifier, sequence, visible, count = lot
        valid = (all((source, publication, identifier)) and type(sequence) is int and sequence > 0
                 and isinstance(visible, str) and re.fullmatch("sha256:[0-9a-f]{64}", visible)
                 and type(count) is int and count > 0)
    report.compare(8, "chatbot, THS e pubblicazione", valid,
                   "ricevuta incompleta, verificare l'esito della pubblicazione sintetica")
    if valid:
        report.pins["lotto"] = digest(lot)


def policy(src, report):
    plan = src.document("authorization.json")
    site = src.site
    roles = set(plan["roles"].values())
    bundle = plan["bundle"]
    caps = {row["capabilityId"] for row in bundle["capabilities"]}
    card, = plan["proposals"]
    expected = bundle["grants"] + card["members"]
    catalogue, = [e["roleCatalogue"] for e in card["arguments"]["entries"] if e["operation"] == "REPLACE_ROLES"]
    expect(roles and caps and expected and len(caps) == len(bundle["capabilities"])
           and plan["tenant"] == site["tenant"] and plan["audience"] == site["audience"]
           and plan["issuer"] == access.origins(site)["issuer"]
           and plan["roles"] == site["authorization"]["roles"]
           and all(g["capabilityId"] in caps and g["tenantId"] == plan["tenant"] for g in expected),
           "matrice incoerente, verificare contratti e profilo")
    report.coverage.update(ruoli=len(roles), capacita=len(caps), coppie=len(roles)*len(caps))
    snapshot = src.policy()
    active = snapshot["policy"]
    expect(active is not None, "policy assente, verificare la pubblicazione")
    if h.ADOPT in caps:
        # An older installation can agree with its saved plan and still lack the explicit permission.
        limits = dict(effect="ALLOW", **h.constraints("titolare", h.ADOPT))
        published = [(role["roleId"], p.get("constraints")) for row in auth.compact(snapshot["catalogues"])
                     for role in row["payload"]["roles"] for p in role["permissions"]
                     if p["capabilityId"] == h.ADOPT]
        offered = first_features.discovery_v2(first_features.live_catalog(site))
        report.compare(1, "adozione dei significati", published == [("titolare", limits)]
                       and h.adoption_granted(plan, auth.compact(active["grants"]))
                       and (not offered or "ouf.semantic.discovery" in plan["scopes"]["ths"]), h.ADOPTION_DRIFT)
    if "nativeMode" in site["access"].get("control", {}):
        from . import pages
        with report.reading(1, "continuità delle pagine"):
            pages.inspect(src, report, plan, active)
    report.compare(1, "registro capacità", sorted(map(digest, snapshot["registered"])) ==
                   sorted(map(digest, plan["registrations"] + plan["released"])),
                   "capacità mancante o in più, riconciliare il registro con i contratti")
    report.compare(1, "chiusura bootstrap", snapshot["closed"] is True and snapshot["bindings"] == [
        dict(tenant=plan["tenant"], issuer=plan["issuer"], role=plan["roles"]["amministratore"], revision=0)],
        "designazione diversa o avvio aperto, verificare la pubblicazione HUMAN")
    try:
        same_catalogue = auth.compact(snapshot["catalogues"]) == [
            dict(tenant=plan["tenant"], payload=auth.compact(catalogue))]
    except (ValueError, KeyError, TypeError):
        same_catalogue = False
    report.compare(1, "catalogo e assegnazioni", same_catalogue,
                   "ruoli o assegnazioni diversi, riesaminare la pubblicazione HUMAN")
    try:
        auth.check_policy(plan, active, access.installed_policy(plan)["version"])
    except (ValueError, KeyError, TypeError):
        report.add(1, "policy ACTIVE", BAD, "capacità o grant diversi, riconciliare la policy pubblicata")
    else:
        report.add(1, "policy ACTIVE", OK)
    try:
        observed, = snapshot["catalogues"]
        start = auth.validity(plan, active["grants"] + observed["payload"]["assignments"])
        valid = permission.effective(start, site["access"]["eligibleFrom"])
    except (KeyError, TypeError, ValueError):
        valid = False
    report.compare(1, "permessi e assegnazioni fino a revoca", valid,
                   "data di installazione diversa o termine inatteso, verificare piano e pubblicazione")

    def pairs(grants):
        return {(g.get("constraints", {}).get("externalRoleRef"), g["capabilityId"]) for g in grants
                if g.get("constraints", {}).get("externalRoleRef") and g["tenantId"] == plan["tenant"]}

    wanted, actual = pairs(expected), pairs(active["grants"])
    expect(all(role in roles for role, _ in wanted), "ruolo non dichiarato, verificare la matrice")
    report.coverage["assegnate"] = len(wanted)
    report.coverage["senzaGrant"] = len(roles)*len(caps)-len(wanted)
    for i, role in enumerate(sorted(roles), 1):
        for j, cap in enumerate(sorted(caps), 1):
            pair = role, cap
            report.compare(1, f"ruolo {i} capacità {j}", (pair in wanted) == (pair in actual),
                           "grant assente, verificare assegnazione" if pair in wanted else
                           "grant in più, verificare revoca e ruolo")


def routes(src, report):
    bundle = src.document("gateway.json")
    rows = src.routes(bundle)
    wanted = [(r["id"], r["body"]) for r in bundle["resources"] if r["kind"] == "routes"]
    live = dict(rows)
    control = src.site.get("access", {}).get("control", {})
    if "nativeMode" in control:
        mode = control["nativeMode"]
        sources = control.get("sources")
        try:
            access.native_registry(mode, sources)
        except (ValueError, TypeError):
            raise Drift("modalità e registro delle sorgenti native discordanti") from None
        for key in access.NATIVE:
            state = "accesa" if sources else "spenta"
            report.compare(2, key+" dichiarata "+state,
                           all(key in inventory and inventory[key].get("status", 1) == int(bool(sources))
                               for inventory in (dict(wanted), live)), "rotta incoerente con la modalità nativa")
    expect(wanted and len(dict(wanted)) == len(wanted) and len(live) == len(rows),
           "inventario vuoto o duplicato, controllare la pubblicazione Gateway")
    report.coverage.update(rotte=len(wanted), rotteLette=len(rows),
                           rotteAttive=sum(b.get("status", 1) == 1 for _, b in wanted))
    for i, (key, body) in enumerate(sorted(wanted), 1):
        observed = live.pop(key, None)
        if observed is None:
            report.add(2, f"rotta {i}", BAD, "rotta mancante, verificare il rilascio del Gateway")
            continue
        # I soli default ammessi da gateway_operation.window_matches.
        target = {**{k: v for k, v in (("priority", 0), ("status", 1)) if k in observed}, **body}
        report.compare(2, f"rotta {i}", digest(target) == digest(observed),
                       "rotta diversa, verificare metodo, percorso, stato, destinazione e plugin")
    if live:
        report.add(2, "inventario APISIX", BAD, "rotta in più, riconciliare l'inventario con il rilascio", len(live))


def databases(src, report):
    if src.site["access"].get("iamKind") == "keycloak-ouf" and "sourceCid" not in src.site.get("origin", {}):
        with report.reading(4, "Keycloak su PostgreSQL"):
            src.iam_database()
            report.add(4, "Keycloak su PostgreSQL", OK)
    report.coverage["moduli"] = len(src.batch["modules"])
    report.coverage["oggettiSenzaMatriceACL"] = []
    for i, module in enumerate(sorted(src.batch["modules"]), 1):
        point = f"modulo {i}"
        with report.reading(4, point):
            receipt = src.batch["receipts"][module]
            facts, acl = src.database(module)
            report.compare(4, point+" identità", facts["system"] == receipt["system"]
                           and facts["roleOid"] == str(receipt["roleOid"])
                           and facts["databaseOid"] == str(receipt["databaseOid"])
                           and facts["marker"] == "module-bootstrap/"+receipt["planSha256"]
                           and facts["extensions"] == src.batch["inventories"][module]["final"],
                           "identità o estensioni diverse, riesaminare la generazione")
            report.compare(4, point+" privilegi", facts["exclusive"] is True and acl["ownerOnly"] is True,
                           "proprietà o grant database diversi, verificare ruolo, membership e PUBLIC")
            report.compare(4, point+" lettore", acl["readerOff"] is True,
                           "lettore ancora abilitato, verificare la chiusura del lettore temporaneo")
            report.coverage["oggettiSenzaMatriceACL"].append(dict(
                modulo=i, tabelle=acl["tables"], viste=acl["views"], sequenze=acl["sequences"],
                schemi=acl["schemas"], funzioni=acl["functions"], privilegiPredefiniti=acl["defaults"]))
            with report.reading(4, point+" schema"):
                report.compare(4, point+" schema", src.schema_matches(module),
                               "schema o migrazioni diversi, verificare la prova SQL della distinta")


def tls(src, report):
    table = src.tls_table()
    rows = table["rows"]
    expect(rows and table["inventory"]["docker"] and set(src.site["access"]["certificates"]) <= rows.keys(),
           "inventario TLS incompleto, verificare la distinta")
    report.coverage["righeTLS"] = len(rows)
    for i, (role, row) in enumerate(sorted(rows.items()), 1):
        point = f"TLS {i}"
        with report.reading(3, point):
            if row["adapter"] in ("internal", "storage"):
                for j, spec in enumerate(row["files"], 1):
                    with report.reading(7, point):
                        report.compare(7, f"{point} file {j}",
                                       permissions(Path(spec["path"]), spec["uid"], int(spec["mode"], 8), spec["uid"]),
                                       "proprietario o modo diverso, verificare il materiale TLS")
            if row["usage"] == ["ca"]:
                dates = list(expiry.dates(Path(row["files"][0]["path"])))
                report.compare(3, point+" scadenza CA", bool(dates) and min(dates) > time.time(),
                               "CA scaduta, verificare il rinnovo")
                continue
            if row["adapter"] == "storage":
                row = dict(row, certificate=row["files"][0]["path"], adapter="internal",
                           chain=rows[row["authority"]]["files"][0]["path"])
                leaf = src.certificate(row)
                report.add(3, point+" installato", OK)
                actual = src.storage_leaf(row, src.document("storage.json"))
                report.compare(3, point+" servito", actual == leaf,
                               "certificato servito diverso, controllare la ricarica del deposito")
                continue
            if row["adapter"] not in ("internal", "watch"):
                report.add(3, point, UNKNOWN, "manca il lettore della coppia TLS delegata")
                continue
            leaf = src.certificate(row)
            report.add(3, point+" installato", OK)
            if "server" in row["usage"]:
                if role not in table["inventory"]["docker"]:
                    report.add(3, point, UNKNOWN, "endpoint esterno senza osservatore del certificato servito")
                    continue
                actual = src.served(table, role)
                if actual != leaf and src.certificate(row) != leaf:
                    raise TimeoutError
                report.compare(3, point+" servito", actual == leaf,
                               "certificato servito diverso, verificare ricarica e montaggio")
    for i, role in enumerate(sorted(table["inventory"]["docker"]), 1):
        with report.reading(6, f"rete {i}"):
            report.compare(6, f"rete {i}", src.network(table, role),
                           "rete o pubblicazione diversa, verificare la topologia del sito")


def settled(read, requesting, pause=time.sleep):
    """A renewal under way is a moment of ordinary work. Look again before reporting a wait."""
    for left in range(4, -1, -1):
        rows = list(read())
        if not left or all(row[3] != requesting for row in rows):
            return rows
        pause(5)


def tokens(src, report):
    names = sorted(n for n in src.files if re.fullmatch(r"tokens-[a-z0-9-]+\.json", n))
    expect(names, "produttori assenti, verificare la distinta")
    total = 0
    for i, name in enumerate(names, 1):
        with report.reading(5, f"produttore {i}"):
            profile = src.document(name)
            expect(profile["issuer"] == access.origins(src.site)["issuer"]
                   and profile["audience"] == src.site["audience"] and profile["tenant"] == src.site["tenant"],
                   "produttore discordante, verificare il profilo IAM")
            if name == "tokens-onboarding.json":
                from tools.site_profile.renewal import keeper_profile
                expected = keeper_profile(src.site["access"]["storage"])
                expect(profile.get("keeper") == expected and "catalog" in profile["files"],
                       "custode IAM assente o destinazione diversa")
                with report.reading(7, "chiave pubblica IAM"):
                    report.compare(7, "chiave pubblica IAM",
                                   permissions(Path(expected["publicKeyFile"]), 0, 0o440, profile["gid"]),
                                   "controllare i permessi della chiave pubblica")
            if "generation" in profile:
                from tools.site_profile import renewal_state as renewal
                with report.reading(5, "stato rinnovi"):
                    for title, healthy, detail, state in settled(
                            lambda: renewal.summaries(profile, name, with_state=True), renewal.REQUESTING):
                        outcome = OK if healthy else UNKNOWN
                        if state in (renewal.REQUESTING, renewal.WAITING):
                            detail = WAIT + " · " + detail
                        elif state == renewal.REFUSED:
                            outcome = BAD
                        report.add(5, "rinnovo "+title, outcome, detail)
            for j, (member, scope) in enumerate(sorted(profile["files"].items()), 1):
                total += 1
                point = f"token {i}.{j}"
                with report.reading(7, point):
                    report.compare(7, point, permissions(Path(profile["directory"])/member, 0, 0o440, profile["gid"]),
                                   "permessi diversi, verificare la pubblicazione del token")
                with report.reading(5, point):
                    src.token(profile, member, scope)
                    report.add(5, point, OK)
    report.coverage["token"] = total
    if not total:
        report.add(5, "token", UNKNOWN, "nessun file di servizio verificabile")


def containers(src, report):
    from tools.module_release.contract import Held
    from tools.site_profile import minima
    if not src.bench and "liveCatalog" in src.site:
        with report.reading(6, "porta dei cataloghi"):
            from tools.ontopia_egress import live
            expect(not (live.ROOT/"alert").exists(), "porta sospesa, verificare recinto e rinnovo")
            destinations = live.verify_site(src.site)
            waiting = sum(not active for active in destinations.values())
            report.add(6, "porta dei cataloghi", OK, f"destinazioni in attesa: {waiting}" if waiting else "")
            report.coverage["destinazioniInAttesa"] = waiting
    try:
        count = minima.installed(src)
    except (ValueError, KeyError, TypeError, Held):
        report.compare(7, "protezioni contenitori", False, "confrontare limiti, privilegi, registri e montaggi")
    else:
        report.compare(7, "protezioni contenitori", True, "", count)


def clock_margin(report, *, bench=False):
    if bench:
        sample = clock.kernel()
        report.add(6, "orologio M8", OK if sample.ready else UNKNOWN,
                   "" if sample.ready else WAIT+" · "+clock.WAIT)
        return
    observation = clock.observe()
    if not observation.sample.ready or observation.configured is None:
        report.add(6, "orologio M8", UNKNOWN, WAIT+" · "+observation.summary)
    else:
        report.add(6, "orologio M8", OK if observation.configured else BAD, observation.summary)


def storage(src, report):
    from tools.storage.generation import policy as s3_policy
    cfg = src.document("storage.json")
    doc = src.storage(cfg)
    with report.reading(7, "file deposito"):
        uid = cfg["renewal"]["server"]["uid"]
        report.compare(7, "file deposito", permissions(Path(cfg["root"])/cfg["configDir"]/"s3.json", uid, 0o600, uid),
                       "permessi diversi, verificare la configurazione del deposito")
    for i, (role, spec) in enumerate(sorted(cfg["renewal"]["clients"].items()), 1):
        for j, entry in enumerate(spec["credentialFiles"], 1):
            with report.reading(7, f"deposito {i}.{j}"):
                path = Path(cfg["root"])/cfg["clientDirs"][role]/entry["file"]
                report.compare(7, f"deposito {i}.{j}", permissions(path, spec["uid"], 0o400, spec["uid"]),
                               "permessi diversi, verificare il file del client deposito")
    wanted = {}
    for role, row in cfg["renewal"]["clients"].items():
        name = cfg["identities"][role]
        wanted[name] = s3_policy(dict(row, label=role), cfg["prefixes"][role])
    actual = {p["name"]: json.loads(p["content"]) for p in doc["policies"]}
    names = {p["name"] for p in doc["identities"]}
    report.compare(6, "policy deposito installata", bool(wanted) and set(doc) == {"identities", "policies"}
                   and all(set(p) == {"name", "content"} for p in doc["policies"]) and
                   len(doc["policies"]) == len(actual) == len(doc["identities"]) == len(names)
                   and names == wanted.keys() and digest(actual) == digest(wanted)
                   and all(set(p) == {"name", "credentials", "policyNames"}
                           and p["policyNames"] == [p["name"]] and len(p["credentials"]) == 1
                           for p in doc["identities"]),
                   "identità o grant deposito diversi, confrontare contenitori e prefissi")
    target = src.document("m8-init.json")
    report.compare(6, "configurazione M8", digest(src.m8(target))
                   == digest(src.document("m8.json")) == target["profileSha256"],
                   "configurazione M8 diversa, verificare la generazione installata")
