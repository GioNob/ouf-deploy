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
ACCESS_SECRETS = ("fingerprint", "mcp-client", "mcp-fingerprint", "semantic-policy",
                  "onboarding-private-value", "udp-private-value", "identity", "cursors", "gateway-oidc",
                  "onboarding-owner", "udp-owner", "ingestion-owner", "semantic-proposal", "csv-semantic",
                  "client-onboarding", "client-authorization", "client-ingestion", "client-udp", "client-semantic")
PUBLIC = ("ca.pem", "postgres.crt", "truststore")
SPRING = "/app/config/application.properties"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs(site, folder, inbox=None, *, calculate_frame=False):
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
    need(site.get("origin"), "sourceCid sourceSystem image networkId volume paths modules".split(), "origin.", "gestore")
    require(site.keys() <= set(required) | {"files", "secrets", "instanceReceipt", "bootstrapReceipts",
                                              "approved", "returnProof", "semanticR3", "access", "authorization"}, "Campi della distinta non ammessi")
    need(site.get("semanticR3"), "originalCid networks queueRole targetSha256 predecessorMigrations rowRoles".split()
         + ([] if calculate_frame else ["semanticFrameSha256"]),
         "semanticR3.", "gestore R3 e DBA")
    if site.get("semanticR3", {}).get("rowRoles"):
        need(site["semanticR3"], ["previousRowImage"], "semanticR3.", "gestore R3")
    for module in MODULES:
        row = site.get("modules", {}).get(module, {})
        common = "container ip port database role memoryMiB tmpMiB".split()
        need(row, common, module + ".")
        options = {"evidenceSha256", "schemaProofSha256"} if module == "mcp" else {"maxRamPercentage"}
        require(row.keys() <= {"ci", *common} | options, module + " — opzione o configurazione non ammessa")
        if module != "mcp":
            need(row, ["maxRamPercentage"], module + ".")
        else:
            need(row, ["evidenceSha256", "schemaProofSha256"], module + ".", "CI e architetto PostgreSQL")
        ci = row.get("ci", {})
        names = (contract.MCP_CI_COORDINATES + ("transportSha256",) if module == "mcp"
                 else contract.CI_COORDINATES + ("artifactPrefix",))
        need(ci, names, module + ".ci.", "CI")
        need(site.get("origin", {}).get("modules", {}).get(module, {}),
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
    require(set(site["origin"]) == {"sourceCid", "sourceSystem", "image", "networkId", "volume", "paths", "modules"}
            and all(set(m) == {"database", "imageId", "historySha256", "configSha256", "container", "ip"}
                    for m in site["origin"]["modules"].values()), "Campi origine non ammessi")
    require(set(site["modules"]) == set(MODULES) == set(site["origin"]["modules"]), "Moduli discordanti")
    require(isinstance(site["secrets"], list) and sorted(site["secrets"]) == sorted(secrets),
            "Attesi solo nomi dei segreti del custode")
    for item in site["origin"]["modules"].values():
        require(matches(contract.NAME, item["container"]) and matches(r"[a-z_][a-z0-9_]{0,62}", item["database"])
                and str(ipaddress.IPv4Address(item["ip"])) == item["ip"], "Identità modulo precedente — gestore")
    for name in public:
        path = folder / name
        require(not path.is_symlink() and sha(path.read_bytes()) == site["files"][name], f"Impronta {name} — PKI")
    # The receipt includes PostgreSQL settings such as password_encryption=scram-sha-256.
    # Its entire content is compared with the regenerated instance plan below.
    _check_literals({k: v for k, v in site.items() if k != "instanceReceipt"})
    require(matches(r"(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", site["domain"])
            and matches(r"(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", site["iamHost"])
            and all(matches(contract.NAME, site[k]) for k in ("tenant", "audience", "client", "realm"))
            and all(type(site[k]) is int and 0 < site[k] < 65536 for k in ("iamPort", "gatewayPort")),
            "Dominio, ente, IAM o porta Gateway non validi — gestore")


def java_rows(archive, jar, locations, manifest, inspect_jar=None):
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
    rows = [dict(version=i, checksum=sha(file.read_bytes().replace(b"\r\n", b"\n")))
            for i, file in enumerate(sorted(sql.glob("*.sql")), 1)]
    bootstrap.mcp_scripts(dict(sqlDirectory=str(sql.resolve()), migrations=rows))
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
        base = ctx["urls"]["public"] + "/internal/capabilities/v1/"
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
                    OUF_ANALYSIS_RUN_ENABLED="false")
        if ctx:
            env.update(csv_config.mcp(site, ctx))
            env.update(ctx["env"][module])
        return env

    # PgJDBC verify-full uses user.home/.postgresql/root.crt. No DB setting in the file.
    home = "onboarding" if module == "onboarding" else "ouf"
    mount("ca.pem", f"/home/{home}/.postgresql/root.crt", ca)
    if not ctx or module == "ingestion":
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
    if module == "udp":
        props["ouf.udp.codelist-index-directory"] = "/stato/indice"
        env["SPRING_FLYWAY_LOCATIONS"] = "classpath:db/migration,classpath:db/lot"
    if module == "ingestion":
        from .access import truststore_environment
        env.update(truststore_environment(module, "/trust/cacerts"))
        props["ouf.ingestion.activation.tenant-id"] = site["tenant"]
        props["ouf.ingestion.mapping-bundle.directory"] = "/stato/giornale"
        props["ouf.ingestion.mapping-bundle.authority-directory"] = "/stato/autorita"
    if ctx:
        props.update(csv_config.properties(site, ctx, module))
        env.update(ctx["env"][module])
        if module == "onboarding":
            mount("rotte.json", "/csv/rotte.json", sha((staging / "rotte.json").read_bytes()))
        if module in ("onboarding", "udp"):
            key = ("spring.security.oauth2.client.registration.ouf-ths.client-secret" if module == "onboarding"
                   else "ouf.udp.codelist-identity-key")
            mount(module + "-private-value", "/private-values/" + key)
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
    env = application(site, module, row, staging, binds, ctx=ctx)
    ready = dict(port=row["port"], attempts=site["attempts"], functionsPath=None,
                 path="/health/ready", acceptStatus=[204])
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
            if ctx and module in ("udp", "ingestion"):
                # Pin argv[0] across a musl launcher re-exec. The supervisor
                # checks both the exact child command and its executable.
                homes = [v.removeprefix("JAVA_HOME=") for v in defaults.get("Env") or []
                         if v.startswith("JAVA_HOME=")]
                if homes:
                    home, = homes
                    command[0] = str(frame_spec.path(home) / "bin/java")
            if module == "semantic":
                # The inherited gate is fixed by semantic.prepare.
                command = ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/application.jar"]
                memory["maxRamPercentage"] = 75
            key = "OUF_" + prefix + "_DB_"
            binding.update(schema=schema, urlEnv=key+"URL", userEnv=key+"USER", passwordEnv=key+"PASSWORD",
                           effectiveDatasource="profile-env")
            if module == "udp":
                binding["locations"] = env["SPRING_FLYWAY_LOCATIONS"]
            rows = java_rows(archive, jar, binding.get("locations", "classpath:db/migration"),
                             facts.get("migrations"), inspect_jar)
            binding["expectedTail"] = [dict(version=r["version"], checksum=r["checksum"]) for r in rows]
            migration = dict(mode="spring-flyway", rollbackCompatible=False, flyway=binding)
            db_env = {key+"URL": f"jdbc:postgresql://{host}/{db['database']}?sslmode=verify-full",
                      key+"USER": db["role"]}
        else:
            rows, target = chatbot(row, facts, folder, staging, inbox)
            binding.update(urlEnv="MCP_DATABASE_URL", version=0)
            migration = dict(mode="dedicated", rollbackCompatible=False, database=binding,
                             command=[command[0], "migrate"], migrations=rows,
                             targetSchemaSha256=target, sqlDirectory=root + "/sql")
            db_env = dict(MCP_DATABASE_URL=f"postgresql://{db['role']}@{host}/{db['database']}?sslmode=verify-full")
    proposal = peer and bootstrap.proposal(db, peer)
    gen = dict(mode="new", database=db["database"], role=db["role"], observer=site["observer"],
               bootstrapSha256=peer and digest(proposal), environment=db_env, previousWritablePaths=site["origin"]["paths"])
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
    if module == "semantic":
        r3, old = site["semanticR3"], site["origin"]["modules"][module]
        require(r3.keys() <= set("originalCid networks queueRole semanticFrameSha256 targetSha256 predecessorMigrations rowRoles previousRowImage book".split())
                and type(r3["rowRoles"]) is bool and r3["rowRoles"] == ("previousRowImage" in r3)
                and all(net.keys() == {"ipv4", "aliases"} for net in r3["networks"].values())
                and matches(SHA, r3["originalCid"]) and matches(SHA, r3["targetSha256"])
                and matches(r"[a-z_][a-z0-9_]{0,62}", r3["queueRole"])
                and r3["queueRole"] not in ("postgres", db["role"])
                and not r3["queueRole"].startswith("pg_"), "Identità Semantic R3 — gestore e DBA")
        require(ci["repository"].endswith("/ouf-semantic-registry")
                and ci["artifactPrefix"] == "semantic-registry-governed-image", "Publisher Semantic R3 — CI")
        del p["install"], p["fingerprintKeyFile"], gen["previousWritablePaths"]
        binding.update(postgresCid=site["origin"]["sourceCid"], database=old["database"])
        p.update(schema="ouf.module-release.v1", networks=r3["networks"], oldImage=old["imageId"],
                 retainedName=old["container"] + "-retained", failedName=install["failedName"],
                 ci={k: ci[k] for k in contract.CI_COORDINATES}, semanticFrameSha256=r3["semanticFrameSha256"],
                 semanticMigrationsSha256=digest(sorted(facts["migrations"], key=lambda m: m["name"])))
        if "previousRowImage" in r3:
            prior = r3["previousRowImage"]
            require(prior.keys() == {"ci", "inbox", "migrationsField", "predecessorMigrations"}
                    and prior["ci"].keys() == set(contract.CI_COORDINATES)
                    and prior["migrationsField"] == "flywayMigrations"
                    and isinstance(prior["predecessorMigrations"], list), "previousRowImage — gestore R3")
            frame_spec.path(prior["inbox"])
            contract.validate_ci(prior["ci"])
            p["previousRowImage"] = prior
        facts["r3"] = admit_semantic(p, r3, old, rows, facts["migrations"], site.get("bootstrapReceipts", {}).get(module))
        projected = generation.project_environment(p, "offline")
        request = dict(Cmd=command, Entrypoint=[], Env=[k + "=" + v for k, v in projected.items()])
        frame.merge_image(request, defaults)
        generation.check_application_config(p, request, projected)
        flyway.datasource(generation.target_binding(p, dict(database=db["database"], postgresCid=None)),
                          request, predecessor=False)
    else:
        admit(p, defaults, plan["networkId"])
        facts.pop("migrations", None)
    return p, rows, facts


def admit_semantic(p, r3, old, rows, manifest, receipt):
    # A2 is also installed as flat Python modules. Use its own admission functions.
    tools = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(tools / "privileged_executor"), str(tools)]
    try:
        import mandate
        import semantic_database as database
        import semantic_t2_install_books as books
        import successor_image
        from module_release.contract import Held
        queue = dict(container=p["migration"]["flyway"]["postgresCid"], database=old["database"],
                     socket="/var/run/postgresql", role=r3["queueRole"], subjectTenants={})
        spec = dict(ci=p["ci"], inbox=p["inbox"], migrationsField="flywayMigrations",
                    predecessorMigrations=r3["predecessorMigrations"])
        cfg = dict(socket=p["dockerSocket"], queue=queue, originalProfile=dict(containerName=old["container"]),
                   nextSuccessorImage=spec, modules=dict(semantic=p))
        site = dict(schema=books.GENERATION_SITE, image=p["ci"]["imageId"], originalCid=r3["originalCid"],
                    generation=dict(profileSha256=books.digest(p), receiptSha256=receipt and books.digest(receipt),
                                    targetSha256=r3["targetSha256"]))
        # Only public bindings. Do not open the authority profile, chain or site files.
        if "book" in r3:
            book = r3["book"]
            pins = {"baseInputs", "baseAuthorization", "authorityProfile", "docker", "systemctl"}
            require(book.keys() == pins | {"wrapper", "custody"}, "Book R3 incompleto — gestore")
            for key in pins:
                ref = book[key]
                require(ref.keys() == ({"path", "sha256", "socket"} if key == "docker" else {"path", "sha256"})
                        and matches(SHA, ref["sha256"]), "Riferimento book R3 — gestore")
                frame_spec.path(ref["path"])
            for key in ("wrapper", "custody"):
                frame_spec.path(book[key])
            require(book["docker"]["socket"] == "unix://" + cfg["socket"], "Socket R3 discordante")
            site.update(book)
        try:
            if p["generation"]["bootstrapSha256"] is None:
                cfg["modules"]["semantic"] = dict(p, generation=dict(p["generation"], bootstrapSha256="0"*64))
            database.generation_profile(cfg)
            database.full_inventory(rows)
            require(successor_image.inventory(spec["predecessorMigrations"]) <= successor_image.inventory(manifest),
                    "Inventario predecessore R3 discordante")
            if receipt:
                books.generation_site(site, p, mandate.need)
        except (Held, mandate.Held) as exc:
            raise ValueError(f"Semantic R3 — contratto rifiutato ({exc})") from None
        db = dict(postgresCid=queue["container"], socket=queue["socket"], database=old["database"],
                  user=queue["role"], schema="ouf_sem")
        require(contract.valid_semantic_database(db), "Semantic — banca di origine non valida")
        return dict(queue=queue, semanticDatabase=db, nextSuccessorImage=spec, site=site,
                    retainedName=p["retainedName"], failedName=p["failedName"], readinessPort=p["readiness"]["port"])
    finally:
        del sys.path[:2]


def admit(p, defaults, network_id):
    if p["generation"]["bootstrapSha256"] is None:
        # As in install_contract.validate, placeholders exist only in the grammar check.
        key = "database" if p["module"] == "mcp" else "flyway"
        migration = p["migration"]
        p = dict(p, generation=dict(p["generation"], bootstrapSha256="0"*64),
                 migration={**migration, key: dict(migration[key], postgresCid="0"*64)})
    install_contract.validate(p)
    live = {k: dict(NetworkID=network_id, ips=[], aliases=[]) for k in p["networks"]}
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
          inbox=None, baseline=None):
    original_access = site.get("access")
    if original_access:
        from tools.cert_autorenew.identity import pin
        site = copy.deepcopy(site)
        a = site["access"]
        pins = {k: pin("spiffe://" + a["installationId"] + "/ouf/" + k)
                for k in (*MODULES, "authorization", "gateway", "m8")}
        require(a.get("pins", pins) == pins, "Certificate pin diverso dall'URI")
        a["pins"] = pins
    require(not semantic_service or ontopia_policy, "Serve --ontopia")
    if ontopia_policy is not None:
        from . import ontopia
        site = ontopia.initial(site, ontopia_policy)
    inputs(site, folder, inbox, calculate_frame=bool(ontopia_policy))
    if original_access and "certificateSettings" in site["access"]:
        a = site["access"]
        option = a.pop("certificateSettings")
        require(isinstance(option, dict) and type(option.get("enabled")) is bool
                and option.keys() <= {"enabled", "client", "gid"}, "certificateSettings")
        if option["enabled"]:
            with tempfile.TemporaryFile() as archive:
                contract.package(dict(ci=site["modules"]["onboarding"]["ci"], inbox=str(inbox or folder)), archive)
                history = java_rows(archive, MODULES["onboarding"][3], "classpath:db/migration", None)
            if any(r["script"] == "V122__certificate_settings.sql" for r in history):
                require("authorization" in site and "client-certificates" in site["secrets"]
                        and option.keys() == {"enabled", "client", "gid"} and "certificates" not in a["clients"],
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
            and matches(r"[1-9][0-9]*", old["sourceSystem"]), "Identità origine — gestore")
    require(matches(r"[a-z_][a-z0-9_]{0,62}", site["observer"]) and site["observer"] != "postgres"
            and not site["observer"].startswith("pg_"), "Osservatore dedicato richiesto — DBA")
    require(matches(contract.NAME, old["volume"]), "Nome volume precedente — gestore")
    require(isinstance(old["paths"], list) and all(isinstance(v, str) for v in old["paths"]),
            "Percorsi della versione precedente richiesti — gestore")
    pg = dict(site["postgres"], journal=root + "/journal", dockerSocket=site["dockerSocket"],
              sourceCid=old["sourceCid"], certFile=root + "/postgres.crt", keyFile=root + "/postgres.key")
    if "access" in site:
        pg.update(certFile=root + "/postgres-tls/server.crt", keyFile=root + "/postgres-tls/server.key")
    instance.validate_profile(pg, PurePosixPath)
    subnet = ipaddress.IPv4Network(pg["subnet"])
    plan = instance.instance_plan(pg, old["image"], old["networkId"], old["sourceSystem"], None)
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
    delivery = {}

    def inspect_semantic(content):
        delivery.update(ontopia.prepare(site, ontopia_policy, ctx, staging, content, semantic_service, baseline=baseline))
        site["semanticR3"]["semanticFrameSha256"] = delivery["frame"]
        site["access"]["catalogHash"] = delivery["catalogHash"]

    for module in MODULES:
        row = site["modules"][module]
        ip = ipaddress.IPv4Address(row["ip"])
        require(ip in subnet and ip not in (subnet.network_address, subnet.broadcast_address),
                module + " — indirizzo fuori rete")
        require(all(type(row[k]) is int and row[k] > 0 for k in ("memoryMiB", "port", "tmpMiB"))
                and row["tmpMiB"] <= row["memoryMiB"] and type(site["attempts"]) is int,
                module + " — porte o limiti non validi")
        source = old["modules"][module]["database"] if module == "semantic" else None
        db = dict(module=module, database=row["database"], role=row["role"], source=source,
                  journal=pg["journal"], instanceSha256=digest(plan), ip=row["ip"])
        require(not db["role"].startswith("pg_"), module + " — ruolo riservato")
        bootstrap.validate_profile(db, PurePosixPath)
        databases[module] = db
        try:
            p, rows, facts = module_profile(site, module, plan, db, folder, staging,
                                               ctx,
                                               inspect_semantic if module == "semantic" and ontopia_policy else None,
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
    extra = {"ontopia": delivery} if delivery else {}
    if ctx:
        access.check(site, ctx, profiles, staging)
        access.jobs(site, staging, ctx, permissions, profiles, plan)
        extra["access"] = dict(inputSha256=digest(original_access), gatewayCI=original_access["gateway"]["ci"],
                               files={f.name: sha(f.read_bytes()) for f in staging.iterdir() if f.is_file()})
        if permissions:
            extra["authorizationSha256"] = digest(site["authorization"])
    return dict(**extra, strategy="D-213", status=status, origin=old, instance=pg, instancePlan=plan,
                instanceReceipt=observed, receipts=receipts, databases=databases, modules=profiles,
                inventories=inventories)


def database_result(state, draft):
    # Only read the aggregate for this exact batch. Never inspect password files.
    pin = digest(draft)
    found = []
    for path in state.glob("*/bootstrap.result"):
        if path.parent.name.isascii() and path.parent.name.isdigit():
            value = load(path)
            if value["batchSha256"] == pin:
                require(load(path.parent / "approvals") == ["apply", "bootstrap"], "Approvazioni A2 discordanti")
                found.append(value)
    require(len(found) <= 1, "Ricevute A2 ambigue")
    if not found:
        raise TimeoutError
    return found[0]


def executor_profile(base, batch, staging, destination):
    cfg = copy.deepcopy(base)
    require(cfg["socket"] == batch["instance"]["dockerSocket"], "Socket A2 discordante")
    if batch["status"] == "DRAFT":
        cfg["d213"] = dict(path=str(destination / "d213.json"), sha256=sha((staging / "d213.json").read_bytes()))
    else:
        require(batch["status"] == "CREATED" and (staging / "semantic-site-v6.json").is_file(),
                "Servono cinque ricevute e il book R3")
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
                require(entry["value"] == delivery["catalogHash"] and
                        delivery["frame"] == cfg["modules"]["semantic"]["semanticFrameSha256"],
                        "Catalogo o frame discordante")
                entry["value"] = initial["catalogHash"]
                cfg["d213Gateway"]["catalogue"] = dict(template=digest(template), tenant=delivery["tenant"],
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
        r3 = batch["inventories"]["semantic"]["artifact"]["r3"]
        for key in ("nextSuccessorImage", "semanticDatabase", "retainedName", "failedName", "readinessPort"):
            cfg[key] = r3[key]
        cfg["queue"].pop("proof", None)
        cfg["queue"].pop("proofWaitSeconds", None)
        require(cfg["queue"]["subjectTenants"], "Manca il perimetro della coda R3")
        cfg["queue"].update({k: v for k, v in r3["queue"].items() if k != "subjectTenants"})
        releases = cfg["semanticT2Base"]["releases"]
        latest = releases[max(releases, key=int)]
        require("generationReplacement" in latest, "Coppia R3 non preparata")
        latest["site"] = dict(path=str(destination / "semantic-site-v6.json"),
                              sha256=sha((staging / "semantic-site-v6.json").read_bytes()))
    return cfg


def with_receipts(site, draft, records):
    require(draft["status"] == "DRAFT" and records.keys() == {"batchSha256", "instanceReceipt", "bootstrapReceipts"}
            and records["batchSha256"] == digest(draft) and set(records["bootstrapReceipts"]) == set(MODULES),
            "Ricevute A2 discordanti")
    return dict(site, instanceReceipt=records["instanceReceipt"], bootstrapReceipts=records["bootstrapReceipts"])


def main(argv=None, *, baseline_frame=None):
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
                              load(args.ontopia) if args.ontopia else None, inbox=args.artifact_inbox)
                records = (database_result(args.database_state, draft) if args.database_state
                           else load(args.database_receipts))
                site = with_receipts(site, draft, records)
        with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
            staging = Path(tmp)
            sources = (args.authorization_sources, load(args.ontopia) if args.ontopia else None, args.semantic_service)
            batch = build(site, args.distinta.parent, staging, *sources, inbox=args.artifact_inbox,
                          baseline=baseline_frame)
            if "returnProof" in site or "approved" in site:
                release.separate_return(batch, site["approved"], site["returnProof"])
            _write(staging / "d213.json", batch)
            _write(staging / "instance.json", batch["instance"])
            r3 = batch["inventories"]["semantic"]["artifact"]["r3"]
            _write(staging / "semantic-r3.json", r3)
            if "book" in site["semanticR3"] and "semantic" in batch["receipts"]:
                _write(staging / "semantic-site-v6.json", r3["site"])
            for module in MODULES:
                if module != "mcp" or not args.ontopia or args.semantic_service:
                    _write(staging / (module + ".json"), batch["modules"][module])
                _write(staging / ("bootstrap-" + module + ".json"), batch["databases"][module])
            if args.a2_base:
                base = load(args.a2_base)
                cfg = executor_profile(base, batch, staging, args.output.resolve())
                if "d213Gateway" in cfg and batch["status"] == "CREATED":
                    from . import access
                    a = site["access"]
                    data = access._open_data_projection(access.open_data_settings(a["openData"]))
                    cfg["gateway"]["values"] = a["gateway"]["values"] | access.gateway_values(site, access.origins(site), data)
                    cfg["d213Gateway"]["zipSha256"] = a["gateway"]["ci"]["zipSha256"]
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
        if "book" not in site["semanticR3"]:
            print("Manca semanticR3.book — gestore R3 (baseInputs, baseAuthorization, authorityProfile,"
                  " wrapper, custody, docker, systemctl). Sito v6 parziale.")
        print("R3 — mancano verifica della testa autenticata, coppia libera e riscontro del profilo precedente"
              " (gestore R3), firme (custode).")
        print("Semantic eredita i montaggi dal predecessore. Gestore R3 — verificare configurazione, fiducia TLS,"
              " subjectTenants e prova worker prima della consegna.")
        print("Il custode ha dichiarato i nomi dei segreti", ", ".join(sorted(site["secrets"])))
        if "returnProof" in site:
            print("Confronto delle ricevute e del ritorno superato.")
        return 0
    except FileNotFoundError:
        message = "Manca file della distinta o cartella di uscita — gestore"
    except (TimeoutError, subprocess.TimeoutExpired, generation.Retry):
        print("Attesa della verifica. Riprendere con le stesse approvazioni.", file=sys.stderr)
        return 75
    except OSError:
        print("Attesa I/O. Ripetere lo stesso comando.", file=sys.stderr)
        return 75
    except Invalid as exc:
        message = "Distinta o destinazione non valida — gestore (" + exc.code + ")"
    except contract.Held as exc:
        message = f"Contratto di installazione rifiutato — gestore ({exc})"
    except ValueError as exc:
        message = str(exc) if type(exc) is ValueError else "Formato non valido — gestore"
    except (KeyError, TypeError, AttributeError, IndexError, RuntimeError, tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        # Only the code position: the exception text may carry private values.
        at = traceback.extract_tb(exc.__traceback__)[-1]
        message = ("Distinta, ricevute o archivi non validi — gestore e CI"
                   f" ({type(exc).__name__}, {Path(at.filename).name}:{at.lineno})")
    print(message, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
