"""Read-only v2 draft. Emit selectors and counts, never inspect bodies or values."""
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import uuid

from . import acme, live, sources
from .contract import ROOT, Held, custody, digest_file, read_json
from .host import Host

ERRORS = (OSError, Held, ValueError, KeyError, TypeError, subprocess.SubprocessError)


def tools():
    result = {}
    for key in ("docker", "age", "nice"):
        try:
            path = shutil.which(key, path="/usr/local/bin:/usr/bin:/bin")
            if path:
                p = Path(path).resolve(strict=True)
                custody(p)
                result[key] = dict(path=str(p), sha256=digest_file(p))
        except ERRORS:
            continue
    return result


def units():
    return [line.split()[0] for line in live.command(
        "systemctl", "list-unit-files", "ouf-*", "docker.service", "--no-legend", "--no-pager"
    ).splitlines() if line.strip()]


def propose(seed):
    cfg = read_json(ROOT / "config/capture-profile-v2.example.json")
    example = cfg.pop("survey")
    decisions, reasons = {}, []
    run = uuid.uuid4().hex
    meta = dict(decisions=decisions, reasons=reasons, containers=[], volumes=[], units=[], databases=[], tables=[])
    cfg.update(proposal=meta, outputDir=str(PurePosixPath(seed.get("outputRoot", "/var/lib/ouf-capture")) / run),
               dockerSocket=seed.get("dockerSocket", "/run/docker.sock"), recipients=seed.get("recipients", []))
    if not seed.get("outputRoot"):
        decisions["outputDir"] = "Confermare la radice privata di destinazione"
    if not cfg["recipients"]:
        decisions["recipients"] = "Indicare il destinatario pubblico age"
    for key in ("maxFileMiB", "minFreeMiB", "maxTotalGiB"):
        cfg[key] = seed.get(key, cfg[key])
    for owner in cfg["secretOwners"]:
        owner["custodian"] = seed.get("custodian", "")
    if not seed.get("custodian"):
        decisions["secretOwners"] = "Indicare il custode delle rotazioni"
    binaries = tools()
    for key in ("docker", "age", "nice"):
        cfg[key] = binaries.get(key, {})
        if not cfg[key]:
            decisions[key] = "Installare o indicare uno strumento sotto custodia root"
    cfg["postgres"] = dict(user="postgres", database="postgres")
    cfg["postgres"].update(seed.get("postgres", {}))
    cfg["etcd"] = dict(seed.get("etcd", {}))
    site = seed.get("survey", {})
    roots = list(site.get("roots", []))
    denied = list(site.get("denied", []))
    rules = list(site.get("rules", []))
    for rule in example["rules"]:
        if rule[0] != "volume" and not re.search(r"STORAGE|_SCHEMA", rule[1]) and rule not in rules:
            rules.append(rule)
    s = cfg["survey"] = dict(scope="completo", smallMiB=site.get("smallMiB", 16),
        omissions=dict(site.get("omissions", {})), links=site.get("links", []), run=run, roots=roots, denied=denied,
        rules=rules, sources=site.get("sources", {"gateway": [], "keycloak": []}), defaults={}, public=[],
        keycloak=site.get("keycloak", {"mode": "postgres"}), iamDatabase=site.get("iamDatabase", ""),
        gatewayPrefix=site.get("gatewayPrefix", "/apisix/"), workflows=str(ROOT / ".github/workflows"),
        destination=site.get("destination", {"mode": "pull"}))
    for key in ("storage", "proxy"):
        s[key] = site.get(key, {})
        if not s[key]:
            decisions["survey." + key] = "Indicare endpoint HTTPS, CA, percorso e riferimento di accesso"
    for key in ("roots", "denied", "gatewayPrefix", "sources"):
        if key not in site:
            decisions["survey." + key] = "Verificare copertura e percorsi locali"
    if not denied:
        decisions["survey.denied"] = "Dichiarare percorsi in custodia locale e volumi fisici da escludere"
    for root in ("/etc/docker/daemon.json", "/etc/sysctl.d"):
        if "roots" not in site and Path(root).exists() and root not in roots:
            roots.append(root)
    try:
        meta["units"] = sorted(units())
        for root in sources.discover(live.services() if meta["units"] else {}, cfg["outputDir"]):
            if root not in roots and root not in denied:
                roots.append(root)
    except ERRORS:
        decisions["units"] = "Verificare systemctl e i percorsi delle unità"
    host = Host(cfg)
    try:
        inv = host.engine_inventory()
    except ERRORS:
        inv = dict(containers=[], volumes=[], parameters={})
        decisions["containers"] = "Verificare socket e inventario locale Docker"
    containers = {c["name"]: c for c in inv["containers"]}
    for key, pattern in (("postgres", r"postgres(?:ql)?|pg"), ("etcd", "etcd")):
        candidates = []
        for name in containers:
            image = inv["parameters"][name]["Config"].get("Image", "")
            if re.search(r"(?:^|[/_.-])(?:" + pattern + r")(?:$|[:/_.@-])", name + "/" + image, re.I):
                candidates.append(name)
        binding = cfg[key]
        if "container" not in binding and len(candidates) == 1:
            binding["container"] = candidates[0]
        if binding.get("container") not in containers:
            decisions[key + ".container"] = dict(choose="Selezionare contenitore", candidates=candidates)
    pg = cfg["postgres"].get("container")
    kv = cfg["etcd"].get("container")
    stores = {}
    embedded = [c["name"] for c in containers.values()
                if any(m[0] == "bind" and m[2] == sources.IAM_PATH for m in c["mounts"])]
    if len(embedded) == 1 and "keycloak" not in site and not s["iamDatabase"]:
        s["keycloak"] = dict(mode="iam-data", container=embedded[0])
    if embedded and embedded != [s["keycloak"].get("container")]:
        decisions["survey.keycloak"] = "Verificare il bind della banca integrata e il contenitore IAM"
    for name, c in containers.items():
        meta["containers"].append(dict(name=name, mounts=c["mounts"]))
        for kind, src, dst, rw in c["mounts"]:
            if kind not in ("volume", "bind"):
                continue
            if kind == "bind" and dst == "/data" and acme.store(c):
                if src not in roots:
                    roots.append(src)
                rules.insert(0, ["file", src+"/caddy/*", "dati", acme.FAMILY])
                reasons.append([src, "Stato ACME di Caddy nella copia cifrata, comprese le chiavi TLS pubbliche"])
                continue
            if kind == "bind" and dst == sources.IAM_PATH:
                reasons.append([src, "Esportazione logica IAM a servizio fermo, escluso H2 fisico"])
                continue
            if (name == pg and dst.startswith("/var/lib/postgresql") or
                    name == kv and dst in ("/etcd-data", "/var/lib/etcd", "/bitnami/etcd", "/data")):
                stores[src] = "dump" if name == pg else "etcd"
                if kind == "bind" and src not in denied:
                    denied.append(src)
                s["omissions"].setdefault(("file " if kind == "bind" else "volume ") + src,
                                          "Lettura logica del servizio " + stores[src])
                reasons.append([src, "Archivio in uso, usare la lettura logica del servizio"])
            elif kind == "bind" and src not in roots and src not in denied:
                roots.append(src)
                if rw or src in ("/", "/var/run/docker.sock", "/run/docker.sock"):
                    decisions["bind " + src] = "Classificare il mount scrivibile o di sistema"
                elif not any(k == "file" and fnmatchcase(src, pat) for k, pat, *_ in rules):
                    pattern = src.rstrip("/") + "/*" if Path(src).is_dir() else src
                    rules.append(["file", pattern, "configurazione", "mount"])
                    reasons.append([pattern, "Mount di sola lettura in " + name])
    for name, driver, _, path in inv["volumes"]:
        meta["volumes"].append(dict(name=name, driver=driver, path=path))
        if name in stores:
            rules.insert(0, ["volume", name, "ricreabile", stores[name]])
    for path in denied:
        if not s["omissions"].get("file " + path):
            decisions["file " + path] = "Motivare il percorso escluso in survey.omissions"
    candidates = []
    if pg in containers:
        # Only the role and database selectors are eligible for projection.
        env = inv["parameters"][pg]["Config"].get("Env", {})
        for key, name in (("user", "POSTGRES_USER"), ("database", "POSTGRES_DB")):
            values = env.get(name, [])
            if key not in seed.get("postgres", {}) and len(values) == 1 and re.fullmatch(
                    r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", values[0]):
                cfg["postgres"][key] = values[0]
        cid = containers[pg]["cid"]
        try:
            meta["databases"] = host.database_list(cid)
        except ERRORS:
            decisions["postgres"] = "Verificare ruolo e banca di lettura locale"
        for db, connect, _ in meta["databases"]:
            if not connect:
                continue
            try:
                tables = live.sql(host, cid, db, "SELECT schemaname,tablename FROM pg_tables WHERE "
                    "schemaname NOT IN ('pg_catalog','information_schema') ORDER BY 1,2")
            except ERRORS:
                decisions["database " + db] = "Verificare il catalogo della banca"
                continue
            if set(live.IAM_TABLES) <= {t["tablename"] for t in tables}:
                candidates.append(db)
            meta["tables"].extend("/".join((db, t["schemaname"], t["tablename"])) for t in tables)
    if s["keycloak"]["mode"] == "postgres" and not s["iamDatabase"] and len(candidates) == 1:
        s["iamDatabase"] = candidates[0]
    if s["keycloak"]["mode"] == "postgres" and s["iamDatabase"] not in candidates:
        decisions["survey.iamDatabase"] = dict(choose="Verificare banca Keycloak", candidates=candidates)
    for path in meta["tables"]:
        if path.split("/")[0] == s["iamDatabase"]:
            continue
        if not any(k == "table" and fnmatchcase(path, pat) for k, pat, *_ in rules):
            rules.append(["table", path, "dati", "applicazione"])
    for rule in rules:
        _, pattern, cls, family = rule
        origin = "regola del sito" if rule in site.get("rules", []) else "modello OUF o mount rilevato"
        reasons.append([pattern, f"{cls} per la famiglia {family} ({origin})"])
    return cfg
