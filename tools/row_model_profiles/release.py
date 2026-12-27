"""Offline reconciliation of externally approved pins and observed receipts."""

import hashlib
import re
import zipfile

from tools.analysis_mandate_deploy import activation_check, authority_absence
from . import H, ROOT, digest, fields, identifier, load, require

PLAN = ROOT / "releases/row-model-plan.json"
PLAN_HASH = "sha256:e0fccfe47edb6bfa7d751c2361c2bd2f358d74816e1ebcc319f8fe3fe5eb2259"
SQL_TESTS = ["populated-v1", "expand", "candidate-write", "stop-starts", "drain-or-isolate",
             "restart-predecessor", "read", "write", "retry", "denial-persists"]
FAILURES = ["timeout", "crash-before-commit", "crash-after-commit", "replay", "revocation"]


def plan():
    value = load(PLAN)
    require(H(value) == PLAN_HASH, "PLAN_DRIFT")
    return value


def protected(approved, events, archive):
    fields(approved, "finalRef launcher zipHash")
    for key in ("finalRef", "launcher"):
        require(re.fullmatch("[a-f0-9]{40}", approved[key]), "REVISION")
    require(events == [316, 317, "task-37", dict(approved, action="human-A2", result="verified")],
            "A2_DRIFT_OR_INTERMEDIATE_APPLY")
    with archive.open("rb") as stream:
        require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
                == digest(approved["zipHash"]), "ZIP_DRIFT")
        with zipfile.ZipFile(stream) as z:
            require(z.namelist() and len(set(z.namelist())) == len(z.namelist())
                    and z.testzip() is None, "ZIP_CONTENT")


def jump(module, approved, proof):
    """Single exact edge. An operator boolean alone never makes it compatible."""
    states = plan()["states"][module]
    fields(approved, "previous candidate previousConfig candidateConfig sql migrations database "
           "states ciHash")
    for key in ("previous", "candidate", "previousConfig", "candidateConfig", "ciHash"):
        digest(approved[key])
    require(approved["previous"] != approved["candidate"] and approved["states"] == states
            and H(proof) == approved["ciHash"], "UNSUPPORTED_JUMP")
    sql, migrations = approved["sql"], approved["migrations"]
    require(type(sql) is list and type(migrations) is list and all(identifier(s) for s in sql), "SQL")
    for migration in migrations:
        fields(migration, "digest mode version" if module == "udp" else "digest mode")
        require(digest(migration["digest"]) and migration["mode"] == "additive", "EXPAND_ONLY")
    if module == "udp":
        require(migrations == plan()["udpTrain"]
                and {"ouf_udp.lot_control_ready", "ouf_udp.lot_install_request",
                     "ouf_udp.lot_control"} <= set(sql), "UDP_MIGRATION")
    if module == "gateway":
        require(approved["database"] is None and not sql and not migrations, "GATEWAY_SQL")
        checks = ["v1", "candidate", "previous-routes", "retry", "denial-persists"]
    else:
        require(sql and digest(approved["database"]), "DATABASE_REQUIRED")
        checks = SQL_TESTS
    expected = {k: v for k, v in approved.items() if k != "ciHash"}
    require(proof == dict(expected, module=module, restartImage=approved["previous"],
                          restartConfig=approved["previousConfig"], restartDb=approved["database"],
                          preservedSql=sql, passed=checks, faultsPassed=FAILURES, v1=True)
            and proof["v1"] is True, "PREDECESSOR_NOT_PROVEN")


def rollback(applied):
    order = plan()
    require(applied == order["forward"][:len(applied)], "ORDER")
    return order["beforeReturn"] + list(reversed(applied)) + order["return"][-2:]


def replicas(live, retained, expected):
    require(set(live) == set(expected) and live and not set(live).intersection(retained), "COVERAGE")
    for name, row in retained.items():
        identifier(name)
        require(row == {"state": "exited", "networks": [], "restart": "no"}, "CUSTODY")
    for capture in live.values():
        require(activation_check.mcp_disabled(capture)
                and activation_check.mcp_batch_env_absent(capture), "MCP_ENV")


def m8(line, completed, preflight, reread, t2, absence=None):
    """Validate a proposed next round. No grant, lock, topology scan or listener change."""
    require(line in ("D129", "porting", "V") and type(completed) is int and completed in (0, 1),
            "CLOSE_PAIR")
    fields(preflight, "plan image topology identities checks mandates batchOptIn")
    require(H(preflight) == H(reread) and preflight["batchOptIn"] is False
            and type(preflight["mandates"]) is int and preflight["mandates"] == 1, "CLOSE_DRIFT")
    for key in ("plan", "image", "topology"):
        digest(preflight[key])
    ids = preflight["identities"]
    require(type(ids) is list and len(ids) == len(set(ids)) == 2 and all(digest(x) for x in ids), "MTLS")
    required = ["human", "image-governed", "iam", "active-reader", "ths-diff", "mtls",
                "nft-live", "nft-boot", "sql-writer", "audit", "D080", "listener", "apisix"]
    if line == "V":
        required += plan()["V"]
    require(preflight["checks"] == required, "CLOSE_GATE")
    if absence is not None:
        require(line == "D129" and t2 == {}, "D131_SCOPE")
        receipt, approved, rows, now = absence
        require(preflight["plan"] == "sha256:" + receipt["planSha256"]
                and preflight["topology"] == H(rows), "ABSENCE_SCOPE")
        authority_absence.verify(receipt, approved, rows, now)
        authority_absence.check_live_mcp(rows, enabled=False)
    else:
        require(t2 and H(t2) == preflight["topology"]
                and all(activation_check.authority_disabled(row) for row in t2.values()), "T2")


def rotation(previous, candidate, steps):
    require(identifier(previous) != identifier(candidate) and steps == [
        "stop-sessions", "drain-or-isolate", "retain-previous", "switch-all",
        "reauthorize", "resume-on-peer", "stop-sessions", "drain-or-isolate",
        "return-all", "reauthorize", "resume-on-peer", "verify-drain"], "ROTATION")


def separate(site, instance_plan, peer, databases, profiles, inventories, receipts):
    """D-213. R3 retains the Semantic identity and binds its Flyway source separately."""
    from tools.module_release import bootstrap, contract, frame_spec, generation

    old = site["origin"]
    require(instance_plan["volume"] != old["volume"] and instance_plan["sourceSystem"] == old["sourceSystem"]
            and instance_plan["sourceCid"] == old["sourceCid"] and instance_plan["image"] == old["image"]
            and instance_plan["networkId"] == old["networkId"], "Server o volume PostgreSQL discordante")
    if peer is not None:
        require(peer == dict(instance_plan, status="READY", planSha256=contract.digest(instance_plan),
                             postgresCid=peer.get("postgresCid"), system=peer.get("system"))
                and peer["sourceSystem"] != peer["system"] and peer["sourceCid"] != peer["postgresCid"]
                and contract.matches(contract.SHA, peer["postgresCid"])
                and contract.matches(r"[1-9][0-9]*", peer["system"]), "Server o ricevuta PostgreSQL discordante")
    else:
        require(not receipts, "Manca ricevuta istanza — DBA")
    names = set(site["modules"])
    require(names == set(profiles) == set(databases) == set(inventories) == set(old["modules"])
            and receipts.keys() <= names, "Copertura delle banche discordante")
    previous = [frame_spec.path(v) for v in old["paths"]]
    require(previous and frame_spec.disjoint(frame_spec.path(site["root"]), previous),
            "Percorso condiviso con la versione precedente")
    used = {"container": {instance_plan["container"]}, "ip": set(),
            "role": {site["observer"]}, "database": set()}
    for item in old["modules"].values():
        for key in ("container", "ip", "database"):
            if key != "database":
                require(item[key].lower() not in used[key], "Identità di origine già occupata")
            used[key].add(item[key].lower())
        require(contract.matches(contract.IMAGE, item["imageId"])
                and all(contract.matches(contract.SHA, item[k]) for k in ("historySha256", "configSha256")),
                "Inventario precedente non valido")
    writable, sources = [], []
    oids = set()
    for name in sorted(names):
        p, db, row = profiles[name], databases[name], site["modules"][name]
        g, ci = p["generation"], p["ci"]
        semantic = name == "semantic"
        source = old["modules"][name] if semantic else None
        for key, taken in used.items():
            if semantic and key in ("container", "ip"):
                require(row[key] == source[key], "Identità Semantic R3 discordante")
                continue
            value = row[key].lower()
            require(value not in taken, name + " — " + key + " già occupato")
            taken.add(value)
        for reserved in ([p["failedName"], p["retainedName"]] if semantic else [p["install"]["failedName"]]):
            require(reserved.lower() not in used["container"], name + " — nome di isolamento occupato")
            used["container"].add(reserved.lower())
        require(db == dict(module=name, journal=instance_plan["journal"],
                           instanceSha256=contract.digest(instance_plan),
                           role=row["role"], database=row["database"], source=source and source["database"], ip=row["ip"])
                and p["module"] == name and p["journal"] == db["journal"] and p["container"] == row["container"]
                and g["database"] == db["database"] and g["role"] == db["role"]
                and (p["networks"] == site["semanticR3"]["networks"]
                     and p["networks"][instance_plan["network"]]["ipv4"] == db["ip"]
                     and p["oldImage"] == source["imageId"] and "install" not in p if semantic else
                     p["networks"] == {instance_plan["network"]: dict(ipv4=db["ip"], aliases=[row["container"]])}
                     and g["previousWritablePaths"] == old["paths"]), name + " — banca o rete discordante")
        binding = p["migration"].get("flyway") or p["migration"]["database"]
        host, role, database = instance_plan["container"], db["role"], db["database"]
        destination = f"{host}/{database}?sslmode=verify-full"
        expected = ({binding["urlEnv"]: f"postgresql://{role}@{destination}"} if name == "mcp" else
                    {binding["urlEnv"]: "jdbc:postgresql://" + destination, binding["userEnv"]: role})
        require(g["mode"] == "new" and g["observer"] == site["observer"] and g["environment"] == expected
                and p["dockerSocket"] == instance_plan["dockerSocket"], name + " — connessione discordante")
        require(binding["postgresCid"] == (old["sourceCid"] if semantic else peer and peer["postgresCid"])
                and binding["database"] == (source["database"] if semantic else db["database"]),
                name + " — destinazione discordante")
        require(ci["imageId"] in inventories[name]["artifact"]["verifiedImageIds"]
                and ci == ({k: row["ci"][k] for k in contract.CI_COORDINATES} if semantic else row["ci"])
                and ci["imageId"] != old["modules"][name]["imageId"],
                name + " — immagine discordante")
        require(inventories[name]["profileSha256"] == contract.digest(p),
                name + " — configurazione o montaggi discordanti")
        for mount in ([] if semantic else p["install"]["binds"]):
            path = frame_spec.path(mount["source"])
            require(frame_spec.disjoint(path, previous + writable), name + " — montaggio condiviso")
            if mount["mode"] == "rw":
                require(frame_spec.disjoint(path, sources), name + " — spazio scrivibile condiviso")
                writable.append(path)
            sources.append(path)
        plan = peer and bootstrap.proposal(db, peer)
        require(g["bootstrapSha256"] == (peer and contract.digest(plan)), name + " — piano banca discordante")
        if name in receipts:
            receipt = receipts[name]
            require(receipt == dict(plan, planSha256=g["bootstrapSha256"], status="CREATED",
                                    databaseOid=receipt.get("databaseOid"), roleOid=receipt.get("roleOid")),
                    name + " — ricevuta bootstrap discordante")
            for key in ("databaseOid", "roleOid"):
                oid = receipt[key]
                require(contract.matches(r"[1-9][0-9]*", oid) and (key, oid) not in oids,
                        name + " — OID discordante")
                oids.add((key, oid))
        inventory = inventories[name]
        generation.check_extensions(name, inventory["initial"], empty=True, final=False)
        generation.check_extensions(name, inventory["final"], empty=False, final=True)
        rows = inventory["history"]
        require(rows and (p["migration"]["migrations"] == rows if name == "mcp" else
                binding["expectedTail"] == [dict(version=r["version"], checksum=r["checksum"]) for r in rows]),
                name + " — storia SQL discordante")


def separate_return(batch, approved, proof):
    """Compare independently pinned observations, including the complete first-install configuration."""
    from tools.module_release.contract import digest as stamp, matches, SHA
    from tools.module_release.install_operation import public_ci, summary

    require(approved.keys() == {"batchSha256", "observations"}, "Approvazione incompleta")
    require(batch["status"] == "CREATED" and approved["batchSha256"] == stamp(batch),
            "Distinta o ricevute delle banche discordanti")
    modules = batch["modules"]
    require(proof.keys() == modules.keys() == approved["observations"].keys(), "Fascicolo incompleto")
    seen = {batch["origin"]["sourceCid"], batch["instanceReceipt"]["postgresCid"]}
    for name, p in modules.items():
        obs = proof[name]
        if obs.get("status") == "RETRY":
            raise TimeoutError("Attesa della verifica " + name)
        require(set(obs) == {"plan", "receipt", "candidate", "return"}, name + " — osservazione incompleta")
        require(stamp(obs) == approved["observations"][name], name + " — impronta osservazione discordante")
        plan, receipt = obs["plan"], obs["receipt"]
        old = batch["origin"]["modules"][name]
        db = batch["receipts"][name]
        inventory = batch["inventories"][name]
        require(stamp(p) == inventory["profileSha256"], name + " — configurazione discordante")
        endpoint = p["networks"][batch["instance"]["network"]]
        for key, value in (("container", p["container"]), ("ip", endpoint["ipv4"])):
            owners = {k for k, item in batch["origin"]["modules"].items() if item[key].lower() == value.lower()}
            require(owners == ({"semantic"} if name == "semantic" else set()), name + " — identità discordante")
        dest = {k: db[k] for k in ("postgresCid", "system", "database", "role", "databaseOid", "roleOid")}
        dest["bootstrapReceiptSha256"] = stamp(db)
        if name == "semantic":
            r3 = inventory["artifact"]["r3"]
            site = r3["site"]
            pair = plan["semanticGeneration"]
            require(plan["old"] == site["originalCid"] and plan["successorImage"]["ci"] == p["ci"]
                    and plan["successorImage"]["migrations"] == inventory["artifact"]["migrations"]
                    and pair["mode"] == "new" and pair["migrationMode"] == p["migration"]["mode"]
                    and site["generation"]["profileSha256"] == stamp(p)
                    and plan["original"]["configurationSha256"] == old["configSha256"]
                    and plan["target"]["configurationSha256"] == site["generation"]["targetSha256"]
                    and plan["original"]["image"] == old["imageId"] and plan["target"]["image"] == p["ci"]["imageId"]
                    and pair["site"] == site["generation"] and pair["site"]["receiptSha256"] == stamp(db)
                    and pair["targetFrame"] == p["semanticFrameSha256"] and pair["destination"] == dest
                    and pair["origin"]["database"] == old["database"]
                    and pair["origin"]["postgresCid"] == batch["origin"]["sourceCid"]
                    and pair["origin"]["system"] == batch["origin"]["sourceSystem"]
                    and p["container"] == old["container"] and p["oldImage"] == old["imageId"]
                    and p["networks"][batch["instance"]["network"]]["ipv4"] == old["ip"],
                    "Semantic — piano R3 discordante")
            candidate = obs["candidate"]
            require(receipt["ingress"] == "VERIFIED" and receipt["readiness"] == "UP"
                    and receipt["probe"] == "C_PROBE_PASSED" and receipt["worker"] == "on"
                    and matches(SHA, candidate["cid"]) and candidate["cid"] not in seen | {plan["old"]}
                    and candidate == dict(destination=dest, cid=candidate["cid"], imageId=p["ci"]["imageId"],
                                          networks=p["networks"], container=p["container"], configSha256=pair["site"]["targetSha256"],
                                          frameSha256=pair["targetFrame"], historySha256=stamp(inventory["history"]),
                                          extensions=inventory["final"], emptyBefore=True)
                    and candidate["emptyBefore"] is True, "Semantic — osservazione R3 discordante")
            seen.add(candidate["cid"])
            require(obs["return"] == dict(old, cid=plan["old"], networks=p["networks"], paths=batch["origin"]["paths"],
                                          postgresCid=batch["origin"]["sourceCid"], system=batch["origin"]["sourceSystem"],
                                          status="READY", probe="C_PROBE_PASSED"), "Semantic — ritorno discordante")
            continue
        pair = dict(mode="new", origin=None, destination=dest, migrationMode=p["migration"]["mode"])
        if name == "mcp":
            pair.update(migrationsSha256=stamp(inventory["history"]),
                        targetSchemaSha256=p["migration"]["targetSchemaSha256"])
        # Reuse the installer review without requesting a private HMAC. The independently
        # approved observation pins those HMACs. Check them against the custody entries.
        mounts = p["install"]["binds"]
        public = [{k: v for k, v in b.items() if k != "sha256"} for b in mounts]
        review = summary(dict(p, install=dict(p["install"], binds=public)))
        custody = plan["preconditions"]["bindCustody"]
        require(len(mounts) == len(custody), name + " — numero montaggi discordante")
        for mount, item, facts in zip(mounts, review["binds"], custody):
            if "sha256" in mount:
                require(matches(SHA, facts.get("hmacSha256")), name + " — impronta montaggio assente")
                item["hmacSha256"] = facts["hmacSha256"]
        require(plan["operation"] == "module-install" and plan["module"] == name
                and plan["ci"] == public_ci(p["ci"]) and plan["generation"] == pair
                and plan["review"] == review and plan["artifact"] == inventory["artifact"]
                and plan["preconditions"]["absent"] == [p["container"], p["install"]["failedName"]]
                and plan["preconditions"]["bindingsFree"] is True and plan["preconditions"]["pending"] is False
                and matches(SHA, plan["profileSha256"]) and matches(SHA, plan["requestSha256"])
                and plan["preconditions"]["networks"] == {batch["instance"]["network"]: {"NetworkID": db["networkId"]}}, name + " — piano di installazione discordante")
        require(receipt == dict(status="READY", operation="module-install", cid=receipt["cid"],
                                imageId=p["ci"]["imageId"], frameSha256=receipt["frameSha256"],
                                planSha256=stamp(plan), readyHttp=p["readiness"]["acceptStatus"][0])
                and matches(SHA, receipt["cid"]) and receipt["cid"] not in seen
                and matches(SHA, receipt["frameSha256"]), name + " — ricevuta installazione discordante")
        seen.add(receipt["cid"])
        require(obs["candidate"] == dict(destination=dest, imageId=receipt["imageId"], cid=receipt["cid"],
                                         frameSha256=receipt["frameSha256"], configSha256=stamp(p),
                                         binds=p["install"]["binds"], historySha256=stamp(inventory["history"]),
                                         extensions=inventory["final"], emptyBefore=True)
                and obs["candidate"]["emptyBefore"] is True, name + " — configurazione, montaggi o storia discordanti")
        require(obs["return"] == dict(old, paths=batch["origin"]["paths"], postgresCid=batch["origin"]["sourceCid"],
                                      system=batch["origin"]["sourceSystem"], status="READY"),
                name + " — ritorno alla banca precedente non provato")
