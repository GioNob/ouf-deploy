"""Compile the D-213 TLS inventory from public configuration only."""
import hashlib
import json
from pathlib import PurePosixPath
import re

from tools.site_profile.evidence import PROFILES, profiles as reader_profiles
from tools.site_profile.expiry import IMPACT
from tools.site_profile.renew import names
from tools.module_release import frame_spec
from .identity import pin

LABELS = dict(semantic="Registro semantico", mcp="Assistente", udp="Lago dati",
              onboarding="Pratiche", authorization="Permessi", ingestion="Acquisizione",
              control="Stato Gateway", gateway="Ingresso privato", m8="Mandati", postgres="Banca dati",
              iam="Accesso", public="Ingresso pubblico", storage="Deposito file",
              ca="Autorità interna", **{"storage-ca": "Autorità deposito", "r3-ca": "Autorità R3",
              "r3-provider": "Fornitore di vocabolari", "r3-southbound": "Collegamento esterno"})


def require(ok, message):
    if not ok:
        raise ValueError(message)


def row(role, adapter, authority, producer, owner, hosts, files, reload, verify, *,
        uri=None, usage=("server",), days=90, advance=30, **extra):
    return dict(name=LABELS.get(role, role), impact=IMPACT.get(role, role), owner=owner, adapter=adapter,
                authority=authority, producer=producer, names=list(hosts), uri=uri, usage=list(usage),
                days=days, advance=advance, files=files, reload=reload, verify=verify,
                depends=[authority] if authority != role else [], **extra)


def target(path, uid, mode="0600"):
    return dict(path=path, uid=uid, mode=mode)


def issuer_path(generation):
    return f"/etc/ouf/{generation}/issuer.key"


def authority_row(ca):
    return row("ca", "authority", "ca", "issue.py", "custode CA interna", [],
               [target(ca, 0, "0444")], "fiducia progressiva", "tutti i client", usage=["ca"],
               days=365, advance=120, overlapDays=91)


def compile_rows(site, ctx, inv, plan):
    a, root = site["access"], site["root"]
    ca = root + "/ca.pem"
    rows = {"ca": authority_row(ca)}
    required = set(a["pins"]) | {"iam", "public", "postgres"}
    missing = required - a["certificates"].keys()
    require(not missing, f"TLS coverage: aggiungere riga per {sorted(missing)}")
    folders = {k: next(m["source"] for m in mounts if m["target"] == "/config")
               for k, mounts in ctx["mounts"].items()}
    folders["m8"] = root + "/m8-" + inv["generation"] + "/config"
    uids = dict(a["storage"]["modules"], m8=a["m8Uid"])
    chains = {}
    for role, spec in sorted(a["certificates"].items()):
        if role == "storage":
            raise ValueError("Il deposito ha gia una riga generata dal suo profilo")
        require(re.fullmatch("[a-z][a-z0-9-]{0,40}", role) and role not in rows
                and (role in required or role not in IMPACT), "Nome riga TLS non valido")
        require(spec.keys() <= {"certificate", "chain", "sha256", "uid", "names",
                               "owner", "impact", "name", "usage", "client", "unit"}, "Campi TLS non validi")
        frame_spec.path(spec["chain"])
        if "certificate" in spec:
            frame_spec.path(spec["certificate"])
        host = {"iam": site["iamHost"], "public": site["domain"]}
        hosts = [host[role]] if role in host else names(site, role) if role in required else spec["names"]
        require(hosts and all(re.fullmatch("[a-zA-Z0-9.-]+", h) for h in hosts), "Nome DNS non valido")
        owner = spec.get("owner", {"iam": "gestore IAM", "public": "gestore Gateway",
                                    "postgres": "DBA"}.get(role, "gestore OUF"))
        if spec["chain"] != ca:
            require("certificate" in spec, f"{role} richiede il file pubblico")
            require(role in host or role not in required, f"{role} richiede la CA interna")
            authority = chains.setdefault(spec["chain"], "chain-" + str(len(chains)+1))
            rows[authority] = row(authority, "watch", authority, "PKI esterna", owner, [],
                                  [target(spec["chain"], 0, "0444")], "nessuna", "scadenza catena",
                                  usage=["ca"], days=None, advance=None)
            rows[role] = row(role, "watch", authority, "PKI esterna", owner, hosts,
                             [target(spec["certificate"], 0, "0444")], "nessuna", "catena e nome",
                             certificate=spec["certificate"], chain=spec["chain"], days=None, advance=None)
            continue
        uri = "spiffe://" + a["installationId"] + "/ouf/" + role
        stable = pin(uri)
        require(spec.get("sha256", stable) == stable and a["pins"].get(role, stable) == stable,
                f"{role} richiede SHA-256 dell'URI di identità")
        service = "onboarding" if role == "authorization" else role
        uid = uids.get(service, spec.get("uid"))
        require(type(uid) is int and 0 < uid < 2**31, f"{role} richiede uid del servizio")
        leaf = (plan["certFile"] if role == "postgres" else folders[service]+"/"+role+".pem"
                if service in folders else spec.get("certificate"))
        require(leaf and spec.get("certificate", leaf) == leaf, f"{role} destinazione diversa dal profilo")
        require(spec.get("uid", uid) == uid, f"{role} proprietario diverso dal profilo")
        key = str(PurePosixPath(leaf).with_suffix(".key"))
        require(key != leaf and leaf.startswith(root+"/") and re.fullmatch(r"/[A-Za-z0-9_./-]+", leaf),
                f"{role} richiede destinazione nella generazione")
        purposes = ["client"] if role == "authorization" else ["server"] if role in (*host, "postgres", "control", *PROFILES) else [
            "server", "client"]
        client = spec.get("client", {"postgres": "onboarding", "gateway": "mcp", "m8": "mcp", "mcp": "m8",
                                     "authorization": "onboarding", "iam": "mcp", "public": "mcp"}.get(role, "gateway"))
        if role == "mcp":
            require(client == "m8", "Verifica stato MCP riservata a M8")
        unit = ("ouf-tls@" + role + ".service" if role in required
                else spec.get("unit", "ouf-" + inv["generation"] + "-" + service + ".service"))
        if role in required:
            require(spec.get("unit", unit) == unit, "Ricarica Docker discordante")
        require(re.fullmatch(r"ouf-(?:tls@)?[a-z0-9-]+\.service", unit) and re.fullmatch("[a-z][a-z0-9-]*", client),
                "Unità o client non valido")
        usage = purposes if role in required else spec.get("usage", purposes)
        require(usage in (["server"], ["client"], ["server", "client"]), "Uso TLS non valido")
        rows[role] = row(role, "internal", "ca", "issue.py", owner, hosts,
                         [target(leaf, uid), target(key, uid)], unit, client, uri=uri,
                         usage=usage,
                         chain=ca, sha256=stable, certificate=leaf)
        for k in ("name", "impact"):
            if k in spec:
                rows[role][k] = spec[k]
    storage = a["storage"]
    cfg = storage["renewal"]
    path = inv["storageRoot"] + "/" + inv["storageTls"] + "/"
    uid = cfg["server"]["uid"]
    for role, files, days, advance in (
            ("storage", [target(path+"server.pem", uid), target(path+"server.key", uid)],
             cfg["leafDays"], cfg["leafThresholdDays"]),
            ("storage-ca", [target(path+"ca.pem", uid), target(storage["root"]+"/issuer/issuer.key", 0),
                            *[target(storage["root"]+"/"+storage["clientDirs"][k]+"/"+v["truststore"],
                                     v["uid"], "0400") for k, v in cfg["clients"].items()]],
             cfg["caDays"], cfg["caThresholdDays"])):
        rows[role] = row(role, "storage", "storage-ca", "generation.py", "gestore deposito", [cfg["host"]],
                         files, "SeaweedFS e JVM", "JSSE e oggetti S3", days=days, advance=advance,
                         usage=["ca" if role.endswith("-ca") else "server"],
                         **({"overlapDays": cfg["leafDays"]+1} if role == "storage-ca" else {}))
    if "semanticR3" in site:
        rows["r3-ca"] = row("r3-ca", "r3", "r3-ca", "r3.py", "custode CA R3", [],
                            [target("/etc/ouf/r3-cert-renewal/ca.crt", 0)], "book A2", "testa firmata",
                            usage=["ca"], days=365, advance=120, overlapDays=91)
        for role, host, uid, files in (("r3-provider", "provider", 10006, ["server.crt", "server.key"]),
                                       ("r3-southbound", "southbound", 636, ["historical-apisix.yaml"])):
            rows[role] = row(role, "r3", "r3-ca", "/opt/ouf-a2/lib/r3_cert/r3.py", "gestore R3",
                             ["ouf-semantic-"+host+"-v2"], [target("signed:"+f, uid) for f in files],
                             "book A2", "sonda C e osservatore firmato")
    paths = [f["path"] for r in rows.values() for f in r["files"]]
    require(len(paths) == len(set(paths)), "Destinazione TLS condivisa")
    return rows


def coverage(rows, site, profiles):
    """Inspect generated values, never dereference the paths they contain."""
    known = {f["path"] for spec in rows.values() for f in spec["files"]}
    for spec in rows.values():
        if spec["adapter"] == "internal":
            known.update("/config/"+PurePosixPath(f["path"]).name for f in spec["files"])
    if "ca" in rows:
        known.update(("/config/ca.pem", "/trust/ca.pem", "/trust/cacerts", site["root"]+"/truststore",
                      "/home/onboarding/.postgresql/root.crt", "/home/ouf/.postgresql/root.crt"))
    if "postgres" in rows:
        known.update(("/run/postgres-tls/server.key", "/run/postgres-tls/server.crt"))
    if "storage-ca" in rows:
        for c in site["access"]["storage"]["renewal"]["clients"].values():
            known.update((c["truststore"], c["destination"]+"/"+c["truststore"], c["cacerts"]))
    # JWT verification key, not a TLS credential.
    known.add("/config/issuer.pem")
    if "tokens-onboarding.json" in profiles:
        from tools.site_profile.renewal import keeper_profile
        known.add(keeper_profile(site["access"]["storage"])["publicKeyFile"])

    def visit(process, key, value):
        if isinstance(value, dict):
            for k, v in value.items():
                visit(process, k, v)
        elif isinstance(value, list):
            for item in value:
                visit(process, key, item)
        elif isinstance(value, str):
            path = value.removeprefix("file:")
            if "=" in path:
                for word in path.split():
                    if "=" in word:
                        name, subvalue = word.split("=", 1)
                        if subvalue.startswith(("/", "file:")):
                            visit(process, name, subvalue)
            if path.startswith(("ssl_cert_file=", "ssl_key_file=")):
                path = path.split("=", 1)[1]
            field = re.sub("[^a-z]", "", key.lower())
            tls = (re.search(r"\.(?:crt|cer|key|pem|jks|p12|pfx|der)$", path, re.I)
                   or re.search(r"(?:cert|certificate|ca|tlskey|sslkey|privatekey|truststore|keystore)(?:file|path)$", field)
                   or field in {"cert", "certificate", "privatekey", "clientcert", "sslcertificatekey"}
                   or re.search(r"(?:ssl|tls)(?:key|truststore|keystore|ca|cert)$", field)
                   or (field in {"key", "ca", "clientkey", "keyfile", "truststore", "keystore"}
                       and path.startswith("/"))
                   or re.search("-----BEGIN (?:CERTIFICATE|.*PRIVATE KEY)", path))
            if tls and path not in known:
                label = PurePosixPath(path).stem if re.fullmatch(r"[a-zA-Z0-9_./-]+", path) else key
                raise ValueError(f"{process} usa materiale TLS non dichiarato. Aggiungere la riga {label}")
    for process, profile in profiles.items():
        visit(process, "", profile)


def generate(site, ctx, inv, staging, profiles, plan):
    rows = ctx.get("tlsRows") or compile_rows(site, ctx, inv, plan)
    a = site["access"]
    gen = inv["generation"]
    ports = dict(m8=a["m8Port"], gateway=a["privatePort"], public=site["gatewayPort"],
                 iam=site["iamPort"], postgres=5432, mcp=a["statePort"])
    docker = {}
    if "control" in a["pins"]:
        ports.update({role: row["port"] for role, row in reader_profiles(site).items()})
        ports["control"] = a["control"]["port"]
    for role in sorted(site["modules"].keys() | ports.keys()):
        if rows[role]["adapter"] != "internal":
            continue
        service = site["modules"].get(role, {})
        name = service.get("container", gen+"-"+role)
        if role == "postgres":
            name = site["postgres"]["container"]
        mount = {"postgres": "/run/postgres-tls", "gateway": "/lab", "public": "/lab", "iam": "/lab"}
        docker[role] = dict(name=name, port=ports.get(role, service.get("port")),
                            mount=mount.get(role, "/config"))
        if role in site["modules"]:
            if role == "mcp":
                docker[role]["gatewayPort"] = service["port"]
            profile = profiles[role]
            docker[role].update(command=profile["gate"]["command"], imageId=profile["ci"]["imageId"],
                                readiness=profile["readiness"])
            if "install" in profile:
                docker[role]["journal"] = profile["journal"]
    if "iam" in plan.get("databaseRoles", {}):
        require("iam" in docker, "Keycloak locale assente")
        inv["iamPostgres"] = True
    inv["stores"] = {role: a["storage"]["root"]+"/"+a["storage"]["clientDirs"][role]+"/"+spec["truststore"]
                     for role, spec in a["storage"]["renewal"]["clients"].items()}
    inv.update(docker=docker, network=site["postgres"]["network"], networkId=site["origin"]["networkId"],
               socket=site["dockerSocket"], realm=site["realm"])
    from .settings import resolve
    resolve(rows, None)
    generated = dict(profiles, postgres=plan)
    for path in staging.iterdir():
        if path.is_symlink():
            raise ValueError("Profilo non regolare")
        if path.suffix == ".properties":
            generated[path.name] = [{key: value.strip()} for key, _, value in
                                    (line.partition("=") for line in path.read_text("utf8").splitlines())]
        elif path.suffix == ".json" and path.name != "tls.json":
            generated[path.name] = json.loads(path.read_bytes())
    coverage(rows, site, generated)
    write_units(staging, site, inv, rows)


def write_units(staging, site, inv, rows):
    from tools.site_profile.d213 import _write
    docker = inv["docker"]
    path = staging/"tls.json"
    _write(path, dict(schema="ouf.certificates.v1", inventory=inv, rows=rows))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    root, code, gen = site["root"], site["access"]["codeRoot"], inv["generation"]
    store = inv["storageRoot"]
    require(all(re.fullmatch(r"/[A-Za-z0-9_./-]+", p) for p in (code, root, store)), "Percorso unità TLS")
    issuer = issuer_path(gen)
    state = f"ouf-{gen}-tls"
    base = ("[Unit]\nAfter=docker.service time-sync.target\n[Service]\nType=oneshot\nUMask=0077\n"
            "TimeoutStartSec=2h\nNoNewPrivileges=yes\nPrivateTmp=yes\n")
    cmd = "/usr/bin/python3 -I -B "
    writable = sorted({str(PurePosixPath(r["certificate"]).parent) for r in rows.values()
                       if r["adapter"] == "internal"})
    if "certificateSettings" in inv:
        report = inv["certificateSettings"]["report"]
        for directory in (report, root+"/certificate-tokens"):
            require(frame_spec.disjoint(PurePosixPath(directory),
                    [PurePosixPath(f["path"]) for r in rows.values() for f in r["files"]]),
                    "Certificate directory must be dedicated")
        writable.append(report)

    storage_private = f"-{store}/issuer -{store}/work"
    r3_work = "-/var/lib/ouf-r3-cert-renewal/private"
    r3_private = f"-/etc/ouf/r3-cert-renewal {r3_work}"
    units = {
        "ouf-certificati.timer": "[Timer]\nOnBootSec=1min\nOnCalendar=*:0/15\nPersistent=yes\n"
                                  "AccuracySec=10s\n[Install]\nWantedBy=timers.target\n",
        "ouf-certificati.service": base + f"StateDirectory={state}\nStateDirectoryMode=0700\nSuccessExitStatus=75\n"
            f"ProtectSystem=strict\nReadWritePaths={' '.join('-'+p for p in writable)}\n"
            f"InaccessiblePaths=-/etc/ouf/{gen} {storage_private} -/etc/ouf/r3-cert-renewal/issuer.key {r3_work} -/run/docker.sock\n"
            f"ExecStart={cmd}{code}/tools/cert_autorenew/manager.py {root}/tls.json {digest} controlla\n",
        "ouf-certificati@.service": base + "DynamicUser=yes\nPrivateNetwork=yes\nPrivateDevices=yes\n"
            "CapabilityBoundingSet=\nProtectProc=invisible\nStateDirectory=ouf-certificati@%i\nStateDirectoryMode=0700\n"
            f"InaccessiblePaths={storage_private} {r3_private} -/run/docker.sock\n"
            f"LoadCredential=ca.pem:{root}/ca.pem\nLoadCredential=issuer.key:{issuer}\n"
            f"LoadCredential=job.json:/var/lib/{state}/%i.job\n"
            f"ExecStart={cmd}{code}/tools/cert_autorenew/issue.py %i\n",
        "ouf-certificati-storage.service": base + f"InaccessiblePaths=-/etc/ouf/{gen} {r3_private}\n"
            f"LoadCredential=timing:/var/lib/{state}/ouf-certificati-storage.job\n"
            f"ExecStart={cmd}{code}/tools/storage/generation.py renew {store}\n",
    }
    if "r3-provider" in rows:
        units["ouf-r3-cert-renewal.service"] = (
            base + f"InaccessiblePaths=-/etc/ouf/{gen} {storage_private}\n"
            f"LoadCredential=timing:/var/lib/{state}/ouf-r3-cert-renewal.job\n"
            f"ExecStart={cmd}/opt/ouf-a2/lib/r3_cert/r3.py\n")
    program = f"{cmd}{code}/tools/cert_autorenew/runtime.py {root}/tls.json {digest}"
    worker = (base + "ProtectSystem=strict\nPrivateDevices=yes\n"
              "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER\n"
              f"InaccessiblePaths=-/etc/ouf/{gen} {storage_private} {r3_private}\n")
    units["ouf-autorita.service"] = (base + "PrivateNetwork=yes\nPrivateDevices=yes\nProtectSystem=strict\n"
        f"ReadWritePaths=/etc/ouf/{gen} /var/lib/{state}\n"
        f"InaccessiblePaths={storage_private} {r3_private} -/run/docker.sock\n"
        f"ExecStart={cmd}{code}/tools/cert_autorenew/custody.py {issuer} /var/lib/{state}\n")
    trust_dirs = sorted(set(writable + [root] + [str(PurePosixPath(p).parent) for p in inv["stores"].values()]))
    units["ouf-fiducia.service"] = (worker + f"ReadWritePaths=/var/lib/{state}/errors " + " ".join("-"+p for p in trust_dirs) +
                                  f"\nExecStart={program} trust root\n")
    yaml_dirs = sorted({str(PurePosixPath(rows[k]["certificate"]).parent)
                        for k in ("gateway", "public") if k in docker})
    units["ouf-tls@.service"] = (worker + f"ReadWritePaths=/var/lib/{state}/errors " + " ".join("-"+p for p in yaml_dirs) +
                                  f"\nExecStart={program} reload %i\n")
    units["ouf-prova-tls@.service"] = (worker + f"ReadWritePaths=/var/lib/{state}\n"
                                       f"ExecStart={program} verify %i\n")
    for client in {r["verify"] for r in rows.values() if r["adapter"] == "internal"}:
        units["prova-tls-"+client] = f'#!/bin/sh\nexec {program} request "${{0##*/}}" "$@"\n'
    units["ouf-certificati"] = (f"#!/bin/sh\nexec {cmd}{code}/tools/cert_autorenew/manager.py "
                                f'{root}/tls.json {digest} "$@"\n')
    for name, content in units.items():
        (staging/name).write_bytes(content.encode("ascii"))
