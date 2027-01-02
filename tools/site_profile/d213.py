"""Distinta privata D-213. Nessuna risoluzione di credenziali o chiamata al runtime."""
import argparse
import copy
import hashlib
import io
import ipaddress
import json
import os
import subprocess
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tempfile
import traceback
import zipfile

from tools.module_release import bootstrap, contract, flyway, frame, frame_spec, generation, instance, install_contract
from tools.module_release.contract import digest, matches, SHA
from tools.row_model_profiles import require, load, release
from . import access, first_features
from .generate import _package, _check_literals, _publish, _write, Invalid

# Dockerfile, application.yml e contratti di avvio dei cinque publisher.
MODULES = {
    "onboarding": (10003, "ONB", "ouf_onboarding", "application.jar"),
    "udp": (10004, "UDP", "ouf_udp", "app.jar"),
    "ingestion": (10002, "ING", "ouf_ingestion", "app.jar"),
    "semantic": (10001, "SEM", "ouf_sem", "application.jar"),
    "mcp": (10005, None, "ouf_mcp", None),
}
STATE = {"udp": ["indice"], "ingestion": ["giornale", "autorita"]}
SECRETS = ("postgres.key", "fingerprint", "mcp-client", "mcp-fingerprint", "semantic-policy", "udp-policy", "ingestion-policy")
ACCESS_SECRETS = ("fingerprint", "mcp-client", "mcp-fingerprint",
                  "onboarding-private-value", "udp-private-value", "identity", "cursors", "gateway-oidc",
                  "onboarding-owner", "udp-owner", "ingestion-owner", "semantic-proposal", "csv-semantic",
                  "client-onboarding", "client-authorization", "client-ingestion", "client-udp", "client-semantic")
PUBLIC = ("ca.pem", "postgres.crt", "truststore")
SPRING = "/app/config/application.properties"


def sha(data):
    return hashlib.sha256(data).hexdigest()


FIRST_SECRETS = ACCESS_SECRETS + ("udp-recovery-cursor",) + (("client-certificates",) if first_features.enabled("certificates") else ())


def inputs(site, folder, inbox=None):
    require({"r3", "semanticR3"}.isdisjoint(site), "Distinta R3 obsoleta. Rigenerare senza R3.")
    errors = []

    def need(obj, names, prefix="", owner="gestore del sito"):
        for key in names:
            if not isinstance(obj, dict) or obj.get(key) in (None, "", [], {}):
                errors.append(f"valore {prefix}{key} — {owner}")

    required = ("domain iamHost iamPort dockerSocket nsenter tenant audience realm client gatewayPort "
                "root observer attempts postgres origin modules").split()
    need(site, required)
    need(site.get("postgres"), "container volume network subnet memoryMiB sharedBuffersMiB maxConnections".split(),
         "postgres.", "DBA")
    origin = site.get("origin", {})
    require(isinstance(origin, dict), "Origine non valida")
    empty = origin.keys() == {"image", "networkId"}
    if not empty:
        need(origin, "sourceCid sourceSystem image networkId volume paths modules".split(), "origin.", "gestore")
    require(site.keys() <= set(required) | {"files", "secrets", "instanceReceipt", "bootstrapReceipts",
                                              "approved", "returnProof", "access", "authorization", "recovery",
                                              "sourceTimeZone", "rawRetentionDays", "reprocessing", "liveCatalog"}, "Campi della distinta non ammessi")
    for module in MODULES:
        row = site.get("modules", {}).get(module, {})
        common = "container ip port database role memoryMiB tmpMiB".split()
        need(row, common, module + ".")
        options = {"evidenceSha256", "schemaProofSha256"} if module == "mcp" else {"maxRamPercentage"}
        require("r3" not in row and "semanticR3" not in row, "Distinta R3 obsoleta. Rigenerare.")
        require(row.keys() <= {"ci", *common} | options, module + " — opzione o configurazione non ammessa")
        if module != "mcp":
            need(row, ["maxRamPercentage"], module + ".")
        else:
            need(row, ["evidenceSha256", "schemaProofSha256"], module + ".", "CI e architetto PostgreSQL")
        ci = row.get("ci", {})
        names = (contract.MCP_CI_COORDINATES + ("transportSha256",) if module == "mcp"
                 else contract.CI_COORDINATES + ("artifactPrefix",))
        need(ci, names, module + ".ci.", "CI")
        if not empty:
            need(origin.get("modules", {}).get(module, {}),
                 "database imageId historySha256 configSha256 container ip".split(), "origin." + module + ".", "gestore")
        for key, pin, suffix in (("immagine", ci.get("zipSha256"), ".zip"),
                                 ("SQL", row.get("evidenceSha256"), ".zip"),
                                 ("schema", row.get("schemaProofSha256"), ".json")):
            source = inbox if inbox and suffix == ".zip" else folder
            if pin and (not matches(SHA, pin) or (source / (pin + suffix)).is_symlink()
                        or not (source / (pin + suffix)).is_file()):
                errors.append(f"file {module} {key} o impronta errata — CI / architetto")
    public = ("ca.pem", "truststore") if "access" in site else PUBLIC
    for name in public:
        if not (folder / name).is_file():
            errors.append(f"file {name} — PKI")
        need(site.get("files"), [name], "files.", "PKI")
    secrets = ACCESS_SECRETS if "access" in site else SECRETS
    option = site.get("access", {}).get("certificateSettings", {})
    require(isinstance(option, dict), "certificateSettings")
    if "nativeMode" in site.get("access", {}).get("control", {}):
        secrets += ("udp-recovery-cursor",)
    if option and "client-certificates" in site.get("secrets", []):
        secrets += ("client-certificates",)
    for name in secrets:
        if name not in site.get("secrets", []):
            errors.append(f"segreto {name} — custode")
    if errors:
        raise ValueError("Manca " + "\nManca ".join(errors))
    require(set(site["files"]) == set(public) and set(site["postgres"]) == {
        "container", "volume", "network", "subnet", "memoryMiB", "sharedBuffersMiB", "maxConnections"
    }, "Campi dei file o di PostgreSQL non ammessi")
    require(empty or set(origin) == {"sourceCid", "sourceSystem", "image", "networkId", "volume", "paths", "modules"}
            and all(set(m) == {"database", "imageId", "historySha256", "configSha256", "container", "ip"}
                    for m in site["origin"]["modules"].values()), "Campi origine non ammessi")
    require(set(site["modules"]) == set(MODULES) and (empty or set(origin["modules"]) == set(MODULES)), "Moduli discordanti")
    require(isinstance(site["secrets"], list) and sorted(site["secrets"]) == sorted(secrets),
            "Attesi solo nomi dei segreti del custode")
    for item in origin.get("modules", {}).values():
        require(matches(contract.NAME, item["container"]) and matches(r"[a-z_][a-z0-9_]{0,62}", item["database"])
                and str(ipaddress.IPv4Address(item["ip"])) == item["ip"], "Identità modulo precedente — gestore")
    for name in public:
        path = folder / name
        require(not path.is_symlink() and sha(path.read_bytes()) == site["files"][name], f"Impronta {name} — PKI")
    # The receipt includes PostgreSQL settings such as password_encryption=scram-sha-256.
    # Its entire content is compared with the regenerated instance plan below.
    from .catalogues import configuration
    _check_literals({k: configuration(site) if k == "liveCatalog" else v
                     for k, v in site.items() if k != "instanceReceipt"})
    require(matches(r"(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", site["domain"])
            and matches(r"(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", site["iamHost"])
            and all(matches(contract.NAME, site[k]) for k in ("tenant", "audience", "client", "realm"))
            and all(type(site[k]) is int and 0 < site[k] < 65536 for k in ("iamPort", "gatewayPort")),
            "Dominio, ente, IAM o porta Gateway non validi — gestore")


JAVA = {"onboarding": ("ONB", "ouf_onboarding", 141, "144"),
        "udp": ("UDP", "ouf_udp", 98, "99"),
        "ingestion": ("ING", "ouf_ingestion", 39, "41"),
        "semantic": ("SEM", "ouf_sem", 64, "64")}


MCP_REQUIRED = "042_iam_probe.sql"


def required_migrations(module, scripts):
    required = {"onboarding": {"V138__csv_references.sql", "V139__csv_reference_discovery.sql",
                               "V140__csv_reference_review_pending.sql"},
                "udp": {"V94__lot_row_quarantine.sql", "V98__reference_governance.sql", "V99__reference_keys.sql"},
                "semantic": {"V62__reference_definitions.sql", "V63__reference_discovery.sql",
                             "V64__codelist_local_publication.sql"}}
    missing = required.get(module, set()).difference(scripts)
    require(not missing, "Migrazioni mancanti " + module + " " + ", ".join(sorted(missing)))


def java_rows(archive, jar, locations, manifest, inspect_jar=None, *, module=None):
    # Read only the application JAR from the verified docker-save, never unpack the filesystem.
    archive.seek(0)
    with tarfile.open(fileobj=archive, mode="r:gz") as image:
        entry, = json.load(image.extractfile("manifest.json"))
        for name in reversed(entry["Layers"]):
            with image.extractfile(name) as stream, tarfile.open(fileobj=stream, mode="r|*") as layer:
                for file in layer:
                    path = file.name.removeprefix("./")
                    require(path not in (".wh.app", "app/.wh." + jar, "app/.wh..wh..opq"), "JAR oscurato")
                    if path != "app/" + jar:
                        continue
                    require(file.isfile() and 0 < file.size <= flyway.MAX_JAR_BYTES, "JAR non valido")
                    scripts = {}
                    content = layer.extractfile(file).read()
                    rows = flyway.java_migrations(io.BytesIO(content), locations=locations, scripts=scripts)
                    require(rows, "Inventario Flyway vuoto")
                    if module:
                        required_migrations(module, scripts)
                    if manifest is not None:
                        require(sorted(manifest, key=lambda x: x["name"]) ==
                                [dict(name=k, sha256=sha(scripts[k])) for k in sorted(scripts)],
                                "Inventario Semantic discordante")
                    if inspect_jar:
                        inspect_jar(content)
                    return rows
    raise ValueError("JAR assente nell'immagine")


def chatbot(row, facts, folder, staging, inbox=None):
    ci = row["ci"]
    require(ci["sourceBranch"] != contract.MCP_T2_SOURCE_BRANCH, "Serie MCP precedente")
    rows = evidence_sql(row, facts, inbox or folder, staging)
    proof = load(folder / (row["schemaProofSha256"] + ".json"))
    require(digest(proof) == row["schemaProofSha256"] and matches(SHA, proof["targetSchemaSha256"]),
            "Impronta prova schema MCP — architetto")
    require(proof == schema_proof(row, rows, proof["targetSchemaSha256"]), "Prova schema, run o SQL MCP discordanti")
    return rows, proof["targetSchemaSha256"]


def schema_proof(row, rows, target):
    ci = row["ci"]
    return dict(runId=ci["runId"], runAttempt=ci["runAttempt"], imageId=ci["imageId"],
                evidenceSha256=row["evidenceSha256"], historySha256=digest(rows), targetSchemaSha256=target)


def evidence_sql(row, facts, folder, staging):
    pin = row["evidenceSha256"]
    require(matches(SHA, pin), "Impronta evidence MCP")
    sql = staging / "sql"
    sql.mkdir(mode=0o700)
    with (folder / (pin + ".zip")).open("rb") as stream:
        require(contract.checksum(stream) == pin, "Impronta evidence MCP")
        with zipfile.ZipFile(stream) as evidence:
            require(sha(evidence.read("internal/manifest/capabilities.json")) == facts["capabilitiesSha256"],
                    "Manifest MCP discordante")
            prefix = "internal/adapter/postgres/migrations/"
            for member in evidence.infolist():
                if member.filename.startswith(prefix) and member.filename.endswith(".sql"):
                    name = member.filename[len(prefix):]
                    require(matches(r"[0-9]{3}_[A-Za-z0-9_.-]+\.sql", name)
                            and member.file_size <= 16 << 20 and not (sql / name).exists(), "SQL MCP non valido")
                    private_bytes(sql / name, evidence.read(member))
    rows = [dict(version=i, checksum=sha(file.read_bytes()))
            for i, file in enumerate(sorted(sql.glob("*.sql")), 1)]
    bootstrap.mcp_scripts(dict(sqlDirectory=str(sql.resolve()), migrations=rows))
    require((sql / MCP_REQUIRED).is_file(), "Migrazione MCP 042 assente")
    return rows

def private_bytes(path, raw):
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(raw)


def application(site, module, row, staging, binds, ctx=None):
    from . import csv_config
    root = site["root"]
    port = "" if site["iamPort"] == 443 else ":" + str(site["iamPort"])
    issuer = f"https://{site['iamHost']}{port}/realms/{site['realm']}"
    base = f"https://{site['domain']}:{site['gatewayPort']}/internal/capabilities/v1/"
    if ctx:
        base = ctx["urls"]["services"] + "/internal/capabilities/v1/"
    policy = base + "authorization/policy-bundle/active"

    def mount(name, target, pin=None):
        bind = dict(source=f"{root}/{name}", target=target, mode="ro")
        if pin:
            bind["sha256"] = pin
        binds.append(bind)
        return target

    ca = site["files"]["ca.pem"]
    if module == "mcp":
        require(row["port"] == 8080, "MCP server richiede porta 8080")
        env = dict(SSL_CERT_FILE=mount("ca.pem", "/trust/ca.pem", ca),
                    MCP_GATEWAY_ENDPOINT=base + "execute", MCP_GATEWAY_RECOVERY_ENDPOINT=base + "recovery",
                    MCP_AUTHORIZATION_BUNDLE_ENDPOINT=policy, MCP_OIDC_CLIENT_ID=site["client"],
                    MCP_OIDC_TOKEN_ENDPOINT=issuer + "/protocol/openid-connect/token",
                    MCP_OIDC_CLIENT_SECRET_FILE=mount("mcp-client", "/private/client"),
                    MCP_FINGERPRINT_KEY_FILE=mount("mcp-fingerprint", "/private/fingerprint"),
                    OUF_ANALYSIS_RUN_ENABLED=str(first_features.enabled("run")).lower())
        from tools.module_release import reprocessing
        env.update(reprocessing.options(site, binds))
        if ctx:
            env.update(csv_config.mcp(site, ctx))
            env.update(ctx["env"][module])
        return env

    # PgJDBC verify-full uses user.home/.postgresql/root.crt. No DB setting in the file.
    home = "onboarding" if module == "onboarding" else "ouf"
    mount("ca.pem", f"/home/{home}/.postgresql/root.crt", ca)
    if not ctx or module in ("ingestion", "semantic"):
        mount("truststore", "/trust/cacerts", site["files"]["truststore"])
    iam = "ouf.iam" if module in ("semantic", "onboarding") else f"ouf.{module}.iam"
    props = {"server.port": row["port"], iam + ".enabled": "true", iam + ".issuer": issuer,
             iam + ".audience": site["audience"]}
    if module == "onboarding":
        props["ouf.runtime-publications.tenant-id"] = site["tenant"]
    else:
        props["ouf.authorization.registry-url"] = policy
        if not ctx:
            props["ouf.authorization.registry-token-file"] = mount(module + "-policy", "/private/policy")
    env = {}
    if module in generation.FILE_MODULES:
        for target in generation.PASSWORD_TARGETS:
            mount(module+"-db", target)
        if not ctx:
            props["spring.config.import"] = "configtree:/database/"
    if module == "udp":
        props["ouf.udp.codelist-index-directory"] = "/stato/indice"
        env["SPRING_FLYWAY_LOCATIONS"] = "classpath:db/migration,classpath:db/lot"
    if module in ("ingestion", "semantic"):
        from .access import truststore_environment
        env.update(truststore_environment(module, "/trust/cacerts"))
    if module == "ingestion":
        props["ouf.ingestion.activation.tenant-id"] = site["tenant"]
        props["ouf.ingestion.mapping-bundle.directory"] = "/stato/giornale"
        props["ouf.ingestion.mapping-bundle.authority-directory"] = "/stato/autorita"
    if ctx:
        props.update(csv_config.properties(site, ctx, module))
        env.update(ctx["env"][module])
        if first_features.discovery_v2(first_features.live_catalog(site)):
            private = ctx["urls"]["private"] if module == "onboarding" else ""
            env.update(first_features.discovery_environment(site, module, private))
        if module == "semantic":
            for member in ("csv-semantic", "client-semantic", "semantic-proposal"):
                mount(member, "/private/" + member)
        if module == "onboarding":
            mount("rotte.json", "/csv/rotte.json", sha((staging / "rotte.json").read_bytes()))
        if module in ("onboarding", "udp"):
            key = ("spring.security.oauth2.client.registration.ouf-ths.client-secret" if module == "onboarding"
                   else "ouf.udp.codelist-identity-key")
            mount(module + "-private-value", "/private-values/" + key)
        if module == "udp" and "nativeMode" in site["access"]["control"]:
            mount("udp-recovery-cursor", "/private-values/ouf.udp.materialization-recovery.cursor-key")
    raw = properties_bytes(props)
    name = module + ".properties"
    private_bytes(staging / name, raw)
    mount(name, SPRING, sha(raw))
    return env


def properties_bytes(props):
    def escape(value):
        value = str(value)
        require("${" not in value, "Spring placeholder not permitted")
        # Java properties accept Unicode escapes, not Python's hex escapes.
        if not value.isascii():
            return json.dumps(value, ensure_ascii=True)[1:-1]
        return value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
    return "".join(f"{key}={escape(value)}\n" for key, value in sorted(props.items())).encode("ascii")


def module_readiness(site, module):
    port = site["modules"][module]["port"]
    return dict(port=access.MCP_LOCAL_PORT if "access" in site and module == "mcp" else port,
                attempts=site["attempts"], functionsPath=None, path="/health/ready", acceptStatus=[204])


def database_environment(module, host, db):
    if module == "mcp":
        return dict(MCP_DATABASE_URL=f"postgresql://{db['role']}@{host}/{db['database']}?sslmode=verify-full")
    key = "OUF_" + MODULES[module][1] + "_DB_"
    return {key+"URL": f"jdbc:postgresql://{host}/{db['database']}?sslmode=verify-full",
            key+"USER": db["role"]}


def module_profile(site, module, plan, db, folder, staging, ctx=None, inspect_jar=None, inbox=None):
    row, root = site["modules"][module], site["root"]
    peer = site.get("instanceReceipt")
    ci = row["ci"]
    uid, prefix, schema, jar = MODULES[module]
    user = f"{uid}:{uid}"
    java = jar is not None
    if java:
        require(ci["manifestSchema"] == f"ouf.{module}-tested-image.v1", "Schema publisher discordante")
    else:
        require(ci["publisherFormat"] == "acquisition-mcp", "Publisher MCP discordante")
    _package(dict(module=module, ci=ci), module)
    binds = [dict(source=f"{root}/stato/{path}", target="/stato/" + path, mode="rw")
             for path in STATE.get(module, [])]
    if ctx:
        binds = list(ctx["mounts"][module])
    elif module == "mcp":
        binds.append(dict(source=root+"/stato/probes", target="/var/lib/ouf-mcp", mode="rw"))
    env = application(site, module, row, staging, binds, ctx=ctx)
    ready = module_readiness(site, module)
    memory = dict(limitBytes=row["memoryMiB"] << 20)
    command = ["/usr/local/bin/ouf-mcp", "server"]
    binding = dict(database=db["database"], postgresCid=peer and peer["postgresCid"], socket="/var/run/postgresql")
    host = site["postgres"]["container"]
    defaults = {}
    with tempfile.TemporaryFile() as archive:
        facts = contract.package(dict(ci=ci, inbox=str(inbox or folder)), archive, image_defaults=defaults,
                                 migrations_field="flywayMigrations" if module == "semantic" else None)
        require(defaults.get("User") == user and defaults.get("WorkingDir") == "/app",
                "UID:GID o WORKDIR discordante")
        if java:
            ready.update(path="/actuator/health/readiness", acceptStatus=[200], jsonStatus="UP")
            if ctx:
                ready["tls"] = dict(address=row["ip"], serverName=row["container"], caFile=root+"/ca.pem")
            if module == "onboarding":
                ready["functionsPath"] = "/actuator/health/functions"
            memory["maxRamPercentage"] = row["maxRamPercentage"]
            command = ["java", "-Djavax.net.ssl.trustStore=/trust/cacerts", "-jar", "/app/" + jar]
            if "JDK_JAVA_OPTIONS" in env:
                command = ["java", "-jar", "/app/" + jar]
            if module in ("udp", "ingestion", "semantic"):
                # Pin argv[0] across a musl launcher re-exec. The supervisor
                # checks both the exact child command and its executable.
                homes = [v.removeprefix("JAVA_HOME=") for v in defaults.get("Env") or []
                         if v.startswith("JAVA_HOME=")]
                if homes:
                    home, = homes
                    command[0] = str(frame_spec.path(home) / "bin/java")
            key = "OUF_" + prefix + "_DB_"
            binding.update(schema=schema, urlEnv=key+"URL", userEnv=key+"USER", passwordEnv=key+"PASSWORD",
                           effectiveDatasource="profile-env")
            if module in generation.FILE_MODULES:
                binding["passwordFiles"] = True
            if module == "udp":
                binding["locations"] = env["SPRING_FLYWAY_LOCATIONS"]
            rows = java_rows(archive, jar, binding.get("locations", "classpath:db/migration"),
                             facts.get("migrations"), inspect_jar, module=module)
            if inspect_jar and module == "semantic" and "mirror" in ctx:
                for bind in binds:
                    if bind["target"] == SPRING:
                        bind["sha256"] = sha((staging / (module + ".properties")).read_bytes())
                for file in ("catalogo.json", "rilascio.json"):
                    binds.append(dict(source=root+"/"+file, target="/catalogo/"+file, mode="ro",
                                      sha256=sha((staging/file).read_bytes())))
                if "liveFiles" in ctx["mirror"]:
                    from tools.ontopia_egress import projection
                    for name in projection.FILES:
                        binds.append(dict(source=root+"/"+name, target=projection.MOUNT+name, mode="ro",
                                          sha256=sha((staging/name).read_bytes())))
                    binds.append(dict(source=root+"/client-semantic", target=projection.MOUNT+"client-semantic",
                                      mode="ro"))
                snapshot = ctx["mirror"]["snapshot"]
                binds.append(dict(source=snapshot, target=snapshot, mode="dirRo"))
                if "weekly" in ctx["mirror"]["policy"]:
                    updates = root + "/ontopia-updates"
                    binds.append(dict(source=updates, target=updates, mode="dirRo"))
            binding["expectedTail"] = [dict(version=r["version"], checksum=r["checksum"]) for r in rows]
            migration = dict(mode="spring-flyway", rollbackCompatible=False, flyway=binding)
        else:
            rows, target = chatbot(row, facts, folder, staging, inbox)
            binding.update(urlEnv="MCP_DATABASE_URL", version=0)
            migration = dict(mode="dedicated", rollbackCompatible=False, database=binding,
                             command=[command[0], "migrate"], migrations=rows,
                             targetSchemaSha256=target, sqlDirectory=root + "/sql")
    db_env = database_environment(module, host, db)
    proposal = peer and bootstrap.proposal(db, peer)
    gen = dict(mode="new", database=db["database"], role=db["role"], observer=site["observer"],
               bootstrapSha256=peer and digest(proposal), environment=db_env, previousWritablePaths=site["origin"].get("paths", []))
    if module == "mcp" and site.get("reprocessing", {}).get("enabled"):
        gen["reprocessing"] = dict(installation=site["access"]["installationId"], tenant=site["tenant"],
                                   option=site["reprocessing"])
    install = dict(user=user, failedName=row["container"] + "-failed", readonlyRootfs=True,
                   bindRoots=[root], binds=binds, env=[dict(name=k, value=v) for k, v in env.items()],
                   tmpfs=[dict(target="/tmp", options=f"rw,nosuid,nodev,noexec,size={row['tmpMiB']}m,mode=1777")])
    if ctx and module == "udp":
        install["tmpfs"] = []
    p = dict(schema=install_contract.SCHEMA, module=module, container=row["container"], ci=ci, install=install,
             journal=db["journal"], inbox=root + "/inbox", dockerSocket=plan["dockerSocket"], nsenter=site["nsenter"],
             fingerprintKeyFile=root + "/fingerprint", gate=dict(command=command), generation=gen,
             networks={plan["network"]: dict(ipv4=db["ip"], aliases=[row["container"]])},
             readiness=ready, migration=migration, resilience=dict(restart=True, memory=memory))
    ids = {plan["network"]: plan["networkId"]}
    if ctx:
        storage = site["access"]["storage"]
        if "subnet" in storage and module in storage["renewal"]["clients"]:
            name = storage["renewal"]["network"]
            require(matches(SHA, storage.get("networkId")) and storage["networkId"] != plan["networkId"],
                    "ID della rete del deposito assente o duplicato")
            p["networks"][name] = storage_endpoint(storage, module, row["container"])
            ids[name] = storage["networkId"]
    if module == "semantic":
        require(ci["repository"].endswith("/ouf-semantic-registry")
                and ci["artifactPrefix"] == "semantic-registry-governed-image", "Publisher Semantic — CI")
        require(all(r["version"] == str(i) for i, r in enumerate(rows, 1)), "Inventario Semantic discordante")
    admit(p, defaults, ids)
    facts.pop("migrations", None)
    return p, rows, facts


def storage_endpoint(storage, module, container):
    address = ipaddress.IPv4Network(storage["subnet"])[{"onboarding": 62, "udp": 63}[module]]
    return dict(ipv4=str(address), aliases=[container])


def admit(p, defaults, ids):
    if p["generation"]["bootstrapSha256"] is None:
        # As in install_contract.validate, placeholders exist only in the grammar check.
        key = "database" if p["module"] == "mcp" else "flyway"
        migration = p["migration"]
        p = dict(p, generation=dict(p["generation"], bootstrapSha256="0"*64),
                 migration={**migration, key: dict(migration[key], postgresCid="0"*64)})
    install_contract.validate(p)
    live = {k: dict(NetworkID=ids[k], ips=[], aliases=[]) for k in p["networks"]}
    facts = dict(imageId=p["ci"]["imageId"], Config=defaults, networks=live)
    request = frame_spec.create_request(p, facts, digest(p))
    # Same merge and selectors as plan_binding. Never read a bootstrap password.
    projected = generation.project_environment(p, "offline")
    request["Env"].extend(k + "=" + v for k, v in projected.items())
    frame.merge_image(request, defaults)
    generation.check_application_config(p, request, projected)
    if "flyway" in p["migration"]:
        flyway.datasource(dict(p["migration"]["flyway"], generationPeer=True), request, predecessor=False)


def build(site, folder, staging, authorization_sources=None, ontopia_policy=None, semantic_service=None, *,
          inbox=None, baseline=None, bench=False):
    original_access = site.get("access")
    if original_access:
        from .foundation import certificate_pins
        site = copy.deepcopy(site)
        a = site["access"]
        pins = certificate_pins(a["installationId"], control="uid" in a.get("control", {}))
        require(a.get("pins", pins) == pins, "Certificate pin diverso dall'URI")
        a["pins"] = pins
    require("liveCatalog" not in site or ontopia_policy, "Serve la policy dei cataloghi")
    require(not semantic_service or ontopia_policy, "Serve --ontopia")
    if ontopia_policy is not None:
        from . import ontopia
        site = ontopia.initial(site, ontopia_policy)
    inputs(site, folder, inbox)
    return _compose(site, folder, staging, original_access, authorization_sources, ontopia_policy,
                    semantic_service, inbox, baseline, bench=bench)


def check_delivery(site, folder, policy, sources):
    """Run the same graph before sealing offline media. No host identities leave this scope."""
    from datetime import datetime, timezone
    from . import first_site, ontopia
    # The fingerprints used for structural checks are unbound parameters, as in
    # admit(). They must never be serialized into the delivery or used to start A2.
    projected = first_site.issue(ontopia.initial(copy.deepcopy(site), policy), datetime.now(timezone.utc))
    projected["origin"]["networkId"] = digest(["unbound", "network"])
    projected["access"]["storage"]["networkId"] = digest(["unbound", "storage"])
    projected["files"] = {k: digest(["unbound", k]) for k in ("ca.pem", "truststore")}
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        _compose(projected, folder, staging, site["access"], sources, policy, None, folder, None, delivery=True)
        if site["access"]["iamKind"] == "existing-iam":
            require(not load(staging/"iam-additions.json")["additions"] and
                    not load(staging/"authorization.json")["iamAfterAccess"]["additions"],
                    "IAM esterno, completare le aggiunte CSV e ripetere la fotografia")


def database_roles(site):
    from . import evidence, keycloak
    pairs = {name: [m["database"], m["role"]] for name, m in site["modules"].items()}
    access = site.get("access", {})
    if site["origin"].get("sourceCid") is None and access.get("iamKind") == "keycloak-ouf":
        pairs["iam"] = [keycloak.DATABASE, keycloak.ROLE]
        require(site["observer"] != keycloak.ROLE, "Separare il ruolo IAM dall'osservatore")
    result = dict(databaseRoles=pairs)
    readers = evidence.profiles(site) if access else {}
    if access:
        result["evidenceRoles"] = {row["module"]: evidence.PROFILES[role].database_user for role, row in readers.items()}
    if "subnet" in access.get("storage", {}):
        clients = {name: row["ip"] for name, row in site["modules"].items()}
        if "iam" in pairs:
            clients["iam"] = str(ipaddress.IPv4Network(site["postgres"]["subnet"])[13])
        for reader in readers.values():
            clients["evidence_"+reader["module"]] = reader["ip"]
        result["databaseClients"] = clients
    return result


def _compose(site, folder, staging, original_access, authorization_sources, ontopia_policy,
             semantic_service, inbox, baseline, *, bench=False, delivery=False):
    if original_access and "certificateSettings" in site["access"]:
        a = site["access"]
        option = a.pop("certificateSettings")
        require(isinstance(option, dict) and type(option.get("enabled")) is bool
                and option.keys() <= {"enabled", "client", "gid"}, "certificateSettings")
        if option["enabled"]:
            with tempfile.TemporaryFile() as archive:
                contract.package(dict(ci=site["modules"]["onboarding"]["ci"], inbox=str(inbox or folder)), archive)
                history = java_rows(archive, MODULES["onboarding"][3], "classpath:db/migration", None)
            present = any(r["script"] == "V122__certificate_settings.sql" for r in history)
            first = "nativeMode" in a["control"]
            require(not first or present, "certificate-settings richiede Onboarding V122")
            if present:
                require("authorization" in site and "client-certificates" in site["secrets"]
                        and option.keys() == {"enabled", "client", "gid"}
                        and (a["clients"].get("certificates") == option["client"] if first
                             else "certificates" not in a["clients"]),
                        "Certificate settings require authorization, client, gid and client-certificates")
                a["certificateSettings"] = option
                a["clients"]["certificates"] = option["client"]
    permissions = None
    if "authorization" in site or authorization_sources is not None:
        from . import authorization
        require("access" in site and "authorization" in site and authorization_sources,
                "Richiesti access, authorization e --authorization-sources")
        site, permissions = authorization.prepare(site, *authorization_sources)
    root, old = site["root"], site["origin"]
    for path in (root, site["dockerSocket"], site["nsenter"]):
        frame_spec.path(path)
    require(matches(SHA, old["networkId"]) and matches(contract.IMAGE, old["image"])
            and ("sourceSystem" not in old or matches(r"[1-9][0-9]*", old["sourceSystem"])), "Identità origine — gestore")
    require(matches(r"[a-z_][a-z0-9_]{0,62}", site["observer"]) and site["observer"] != "postgres"
            and not site["observer"].startswith("pg_"), "Osservatore dedicato richiesto — DBA")
    require("volume" not in old or matches(contract.NAME, old["volume"]), "Nome volume precedente — gestore")
    require(isinstance(old.get("paths", []), list) and all(isinstance(v, str) for v in old.get("paths", [])),
            "Percorsi della versione precedente richiesti — gestore")
    pg = dict(site["postgres"], journal=root + "/journal", dockerSocket=site["dockerSocket"],
              sourceCid=old.get("sourceCid"), certFile=root + "/postgres.crt", keyFile=root + "/postgres.key")
    if pg["sourceCid"] is None:
        pg["initialImage"] = old["image"]
    if "access" in site:
        pg.update(certFile=root + "/postgres-tls/server.crt", keyFile=root + "/postgres-tls/server.key")
    pg.update(database_roles(site))
    instance.validate_profile(pg, PurePosixPath)
    subnet = ipaddress.IPv4Network(pg["subnet"])
    plan = instance.instance_plan(pg, old["image"], old["networkId"], old.get("sourceSystem"), None)
    observed = site.get("instanceReceipt")
    receipts = site.get("bootstrapReceipts", {})
    if any(v.get("status") == "RETRY" for v in [observed or {}, *receipts.values()]):
        raise TimeoutError
    require(observed is None or {"postgresCid", "system"} <= observed.keys(), "Ricevuta istanza incompleta — DBA")
    ctx = None
    if "access" in site:
        from . import access
        ctx = access.prepare(site, folder, staging, {k: v[0] for k, v in MODULES.items()})
        if "certificateSettings" in site["access"]:
            from tools.cert_autorenew.table import compile_rows
            ctx["tlsRows"] = compile_rows(site, ctx, access.inventory(site), plan)
        if permissions:
            ctx["bootstrap"] = permissions["bootstrap"]
            authorization.finish(site, ctx, staging, permissions)
    profiles, databases, inventories = {}, {}, {}
    from . import evidence, endpoints
    managed = ctx is not None and bool(evidence.profiles(site))
    require(not first_features.discovery_v2(first_features.live_catalog(site)) or managed and authorization_sources,
            "CSV_EXTERNAL_DISCOVERY_V2 richiede gli inventari dei moduli e i sorgenti di autorizzazione")
    channel = site.get("access", {}).get("quarantineChannel", False)
    require(not channel or managed, "QuarantineChannel richiede la verifica del JAR Onboarding")
    mains, handlers = {}, set()
    catalogue = {}

    def inspect_semantic(content):
        from . import ontopia
        catalogue.update(ontopia.prepare(site, ontopia_policy, ctx, staging, content, semantic_service,
                                         baseline=baseline, delivery=delivery))
        ctx["mirror"] = catalogue
        site["access"]["catalogHash"] = catalogue["catalogHash"]

    for module in MODULES:
        row = site["modules"][module]
        ip = ipaddress.IPv4Address(row["ip"])
        require(ip in subnet and ip not in (subnet.network_address, subnet.broadcast_address),
                module + " — indirizzo fuori rete")
        require(all(type(row[k]) is int and row[k] > 0 for k in ("memoryMiB", "port", "tmpMiB"))
                and row["tmpMiB"] <= row["memoryMiB"] and type(site["attempts"]) is int,
                module + " — porte o limiti non validi")
        db = dict(module=module, database=row["database"], role=row["role"], source=None,
                  journal=pg["journal"], instanceSha256=digest(plan), ip=row["ip"])
        require(not db["role"].startswith("pg_"), module + " — ruolo riservato")
        bootstrap.validate_profile(db, PurePosixPath)
        databases[module] = db
        def inspect(content):
            if managed:
                handlers.update(endpoints.inventory(module, content, mains,
                                                    quarantine=module == "onboarding" and channel,
                                                    live=first_features.live_catalog(site)))
            if module == "semantic" and ontopia_policy:
                inspect_semantic(content)

        try:
            p, rows, facts = module_profile(site, module, plan, db, folder, staging,
                                               ctx,
                                               inspect if managed or (module == "semantic" and ontopia_policy) else None,
                                               inbox)
        except Invalid as exc:
            raise ValueError(f"{module} — coordinate CI non valide ({exc.code})") from None
        except contract.Held as exc:
            raise ValueError(f"{module} — scheda o artefatto CI rifiutato ({exc})") from None
        profiles[module] = p
        initial, final = generation.extension_inventory(module)
        inventories[module] = dict(initial=initial, final=final, history=rows, artifact=facts, profileSha256=digest(p))
    release.separate(site, plan, observed, databases, profiles, inventories, receipts)
    status = "CREATED" if receipts.keys() == profiles.keys() else "PLANNED" if observed else "DRAFT"
    extra = {"ontopia": catalogue} if catalogue else {}
    if ctx:
        if managed:
            require(permissions is not None, "Permessi governati richiesti per A5")
            extra["readers"] = evidence.compile_profiles(site, ctx, staging, mains)
        access.write_producers(site, ctx, staging)
        access.check(site, ctx, profiles, staging)
        access.jobs(site, staging, ctx, permissions, profiles, plan)
        from .recovery import inventory
        extra["recovery"] = inventory(site, profiles, load(staging / "tls.json")["inventory"])
        if managed:
            from . import continuity, minima
            minima.inventory(extra["recovery"], site=site, bench=bench)
            minima.applications(site, profiles, extra["readers"], staging, load(staging/"gateway.json"), pg)
            control = load(authorization_sources[2]/"control-endpoints.json")
            require(control["image"] == site["access"]["control"]["image"], "Endpoint controllo Gateway")
            handlers.update(("control", verb, path) for service, verb, path in control["endpoints"] if service == "control")
            continuity.check(site, staging, authorization_sources[1], inventories["mcp"]["artifact"],
                             handlers, profiles, extra)
        extra["access"] = dict(inputSha256=digest(original_access), gatewayCI=original_access["gateway"]["ci"],
                               files={f.name: sha(f.read_bytes()) for f in staging.iterdir() if f.is_file()})
        if permissions:
            extra["authorizationSha256"] = digest(site["authorization"])
    return dict(**extra, transport=transport_inputs(site), strategy="D-213", status=status, origin=old, instance=pg, instancePlan=plan,
                instanceReceipt=observed, receipts=receipts, databases=databases, modules=profiles,
                inventories=inventories)


def transport_inputs(site):
    return dict(inbox=site["root"] + "/inbox", modules={
        name: dict(ci=row["ci"], destination=row["container"],
                   **({"evidenceSha256": row["evidenceSha256"]} if name == "mcp" else {}))
        for name, row in site["modules"].items()})


def database_result(state, draft):
    # Only read the aggregate for this exact batch. Never inspect password files.
    pin = digest(draft)
    found = []
    for path in state.glob("*/bootstrap.result"):
        if path.parent.name.isascii() and path.parent.name.isdigit():
            value = load(path)
            if value["batchSha256"] == pin:
                require(load(path.parent / "approvals") == ["apply"], "Approvazioni A2 discordanti")
                found.append(value)
    require(len(found) <= 1, "Ricevute A2 ambigue")
    if not found:
        raise TimeoutError
    return found[0]


def require_current(batch):
    require(contract.ordinary_batch(batch),
            "Distinta R3 obsoleta. Rigenerare la distinta per module-install.")


def executor_profile(base, batch, staging, destination):
    require_current(batch)
    require(not (base.keys() & {"semanticT2Base", "runbooks", "probe", "roleCids", "roleTables", "queue",
                                "leaseJournal", "semanticDatabase", "originalProfile", "nextSuccessorImage"}),
            "Profilo A2 R3 obsoleto. Preparare una base senza R3.")
    cfg = copy.deepcopy(base)
    cfg.setdefault("modules", {})
    key = batch["modules"]["semantic"]["fingerprintKeyFile"]
    require(cfg.setdefault("fingerprintKeyFile", key) == key, "Riferimento fingerprint A2 discordante")
    require(cfg["socket"] == batch["instance"]["dockerSocket"], "Socket A2 discordante")
    if batch["status"] == "DRAFT":
        require(not cfg["modules"] and "d213Gateway" not in cfg, "La base iniziale A2 richiede modules vuoto")
        cfg["d213"] = dict(path=str(destination / "d213.json"), sha256=sha((staging / "d213.json").read_bytes()))
    else:
        require(batch["status"] == "CREATED", "Servono cinque ricevute")
        cfg.pop("d213", None)
        # A2 accepts a single key reference at the top level. Keep standalone
        # module files intact and never replace the custodian's existing binding.
        modules = copy.deepcopy(batch["modules"])
        for profile in modules.values():
            if "fingerprintKeyFile" in profile:
                key = profile.pop("fingerprintKeyFile")
                require(cfg.setdefault("fingerprintKeyFile", key) == key, "Riferimento fingerprint A2 discordante")
        cfg["modules"].update(modules)
        if batch.get("ontopia", {}).get("phase") == "BASE":
            # The chatbot pins the live catalogue, unknown until Semantic publishes it.
            cfg["modules"].pop("mcp")
        if "access" in batch:
            cfg["d213Gateway"] = dict(sourceSha256=digest(load(staging / "gateway-materialized.json")),
                                      path=str(destination / "gateway.json"),
                                      sha256=batch["access"]["files"]["gateway.json"])
            if "ontopia" in batch:
                from .ontopia import base as base_catalogue, hash_json
                delivery = batch["ontopia"]
                policy = delivery["policy"]
                manifest, initial = base_catalogue(delivery["tenant"], policy["manifestSha256"])
                template = copy.deepcopy(modules["mcp"])
                entry, = [e for e in template["install"]["env"] if e["name"] == "OUF_ANALYSIS_TABLE_CATALOG_HASH"]
                require(entry["value"] == delivery["catalogHash"] and matches(SHA, delivery["frame"]),
                        "Catalogo o frame discordante")
                entry["value"] = initial["catalogHash"]
                cfg["d213Gateway"]["catalogue"] = dict(template=digest(template), frame=delivery["frame"], tenant=delivery["tenant"],
                    mirror=policy["manifestSha256"], search=policy["search"], commit=policy["commit"], base=initial["catalogHash"],
                    destination=delivery["destinationSha256"], policy=digest(policy))
                if delivery["phase"] == "ACKED":
                    manifest["publicationSetId"] = delivery["publicationSetId"]
                    require(hash_json(manifest) == delivery["catalogHash"] != initial["catalogHash"],
                            "Pubblicazione MCP discordante")
                    # Keep the installed BASE paths. The ACKED output has its own directory.
                    destination = Path(base["d213Gateway"]["path"]).parent
                    cfg["d213Gateway"]["path"] = str(destination / "gateway.json")
                else:
                    require(delivery["phase"] == "BASE" and initial["catalogHash"] == delivery["catalogHash"],
                            "Fase catalogo inattesa")
    return cfg


def with_receipts(site, draft, records):
    require(draft["status"] == "DRAFT" and records.keys() == {"batchSha256", "instanceReceipt", "bootstrapReceipts"}
            and records["batchSha256"] == digest(draft) and set(records["bootstrapReceipts"]) == set(MODULES),
            "Ricevute A2 discordanti")
    return dict(site, instanceReceipt=records["instanceReceipt"], bootstrapReceipts=records["bootstrapReceipts"])


def main(argv=None, *, baseline_frame=None, propagate=False, bench=False):
    parser = argparse.ArgumentParser(description="Controllo offline della distinta D-213")
    parser.add_argument("distinta", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--artifact-inbox", type=Path)
    parser.add_argument("--a2-base", type=Path, help="Profilo A2 con binding del gestore")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--database-receipts", type=Path, help="A2 state/<run>/bootstrap.result")
    source.add_argument("--database-state", type=Path, help="Directory state privata di A2")
    parser.add_argument("--require-access", action="store_true")
    parser.add_argument("--ontopia", type=Path, help="Perimetro D-180 approvato, JDK 21 e mirror locale")
    parser.add_argument("--semantic-service", help="Servizio libpq di sola lettura per acquisire il catalogo vivo")
    parser.add_argument("--authorization-sources", nargs=3, type=Path, metavar=("ONBOARDING", "MCP", "GATEWAY"))
    args = parser.parse_args(argv)
    try:
        site = load(args.distinta)
        require(not args.require_access or "access" in site, "Manca access per CSV")
        if args.database_receipts or args.database_state:
            with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
                draft = build(site, args.distinta.parent, Path(tmp), args.authorization_sources,
                              load(args.ontopia) if args.ontopia else None, inbox=args.artifact_inbox,
                              baseline=baseline_frame, bench=bench)
                records = (database_result(args.database_state, draft) if args.database_state
                           else load(args.database_receipts))
                site = with_receipts(site, draft, records)
        with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
            staging = Path(tmp)
            sources = (args.authorization_sources, load(args.ontopia) if args.ontopia else None, args.semantic_service)
            batch = build(site, args.distinta.parent, staging, *sources, inbox=args.artifact_inbox,
                          baseline=baseline_frame, bench=bench)
            if "returnProof" in site or "approved" in site:
                release.separate_return(batch, site["approved"], site["returnProof"])
            _write(staging / "d213.json", batch)
            _write(staging / "instance.json", batch["instance"])
            for module in MODULES:
                if module != "mcp" or not args.ontopia or args.semantic_service:
                    _write(staging / (module + ".json"), batch["modules"][module])
                _write(staging / ("bootstrap-" + module + ".json"), batch["databases"][module])
            if args.a2_base:
                base = load(args.a2_base)
                cfg = executor_profile(base, batch, staging, args.output.resolve())
                if "access" in batch:
                    from . import access
                    from .foundation import certificate_pins
                    a = dict(site["access"])
                    a.setdefault("pins", certificate_pins(a["installationId"], control="uid" in a.get("control", {})))
                    site = dict(site, access=a)
                    a["humanScopes"] = access.published(load(staging/"gateway.json")["resources"])
                    cfg["gateway"]["values"] = access.executor_values(site)
                    if batch["status"] == "CREATED":
                        cfg["d213Gateway"]["zipSha256"] = a["gateway"]["ci"]["zipSha256"]
                        cfg["d213Gateway"]["ingress"] = dict(path=site["root"]+"/public/apisix.yaml",
                                                             port=a["privatePort"])
                if args.semantic_service:
                    previous = copy.deepcopy(cfg)
                    previous["modules"].pop("mcp")
                    require(digest(previous) == digest(base), "Profilo BASE cambiato oltre MCP")
                _write(staging / "a2.json", cfg)
            if args.ontopia and args.output.exists():
                from .ontopia import same_output
                same_output(staging, args.output)
            else:
                _publish(staging, args.output)
        print("D-213 — controllo superato. 5 banche, 5 schede,", end=" ")
        print(sum(len(v["history"]) for v in batch["inventories"].values()), "migrazioni.")
        if args.ontopia and not args.semantic_service:
            print("Base D-180. MCP sospeso fino alla lettura con --semantic-service.")
        if batch["status"] == "DRAFT":
            print("Bozze non installabili. Attesa istanza da d213-databases.yml.")
        pending = sorted(batch["modules"].keys() - batch["receipts"].keys())
        if pending:
            print("Attesa ricevute A2 per", ", ".join(pending))
        if "returnProof" in site:
            print("Confronto delle ricevute e del ritorno superato.")
        return 0
    except FileNotFoundError:
        if propagate:
            raise
        message = "Manca file della distinta o cartella di uscita — gestore"
    except (TimeoutError, subprocess.TimeoutExpired, generation.Retry) as exc:
        if isinstance(exc, TimeoutError) and exc.errno is None and exc.args:
            print(exc, file=sys.stderr)  # Names the check still waiting, see ontopia_check.wait_for.
        print("Attesa della verifica. Riprendere con le stesse approvazioni.", file=sys.stderr)
        return 75
    except OSError:
        print("Attesa I/O. Ripetere lo stesso comando.", file=sys.stderr)
        return 75
    except Invalid as exc:
        if propagate:
            raise
        message = "Distinta o destinazione non valida — gestore (" + exc.code + ")"
    except contract.Held as exc:
        if propagate:
            raise
        message = f"Contratto di installazione rifiutato — gestore ({exc})"
    except ValueError as exc:
        if propagate:
            raise
        message = str(exc) if type(exc) is ValueError else "Formato non valido — gestore"
    except (KeyError, TypeError, AttributeError, IndexError, RuntimeError, tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        if propagate:
            raise
        # Only the code position: the exception text may carry private values.
        at = traceback.extract_tb(exc.__traceback__)[-1]
        message = ("Distinta, ricevute o archivi non validi — gestore e CI"
                   f" ({type(exc).__name__}, {Path(at.filename).name}:{at.lineno})")
    print(message, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
