"""Census extension for capture.plan. Raw observations live only inside age streams."""
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile

from . import live
from .contract import CHUNK, GIB, MIB, canonical, read_json, require, sha
from .plan import file_state

FILE_REQUIRED = {"approvazioni", "rilasci", "profili", "autorizzazioni", "proxy", "gateway-file",
                 "certificati", "unita", "timer", "sudoers", "temi", "provider"}
CLASSES = {"configurazione", "prova", "dati", "ricreabile", "escluso per regola"}
UNKNOWN = "non riconosciuto"
KEY = re.compile(r"(?i)(?:^|[/\\._-])(?:r3|sign(?:ing|er)?|issuer|installer|private|ca)(?:[/\\._-]|$)")
SENSITIVE = re.compile(r"(?i)secret|token|key|password|credential|passphrase|authorization|cookie|bearer|auth|passwd|pwd")
FORBIDDEN = re.compile(r"(?i)(?:private|sign(?:ing|er)?|installer|r3)[-_. ]*(?:rsa[-_. ]*)?key(?![-_. ]?(?:file|path|ref|id|name))")
LABEL = re.compile(r"[\w./:@~\\+-]{1,400}")


def label(name):
    if LABEL.fullmatch(name) and not re.search(r"(?i)(?:bearer|password|token|secret)[-_][^/]{8,}", name):
        return name
    return "[nome riservato " + sha(name.encode())[:12] + "]"


def leaves(value, path=""):
    if isinstance(value, (list, dict)) and value:
        for key, child in (value.items() if isinstance(value, dict) else enumerate(value)):
            yield from leaves(child, path + "/" + str(key).replace("~", "~0").replace("/", "~1"))
    else:
        yield path, value


def file_parameters(path, raw):
    if path.suffix == ".json":
        return live.load(raw)
    if path.suffix in (".yaml", ".yml"):
        import yaml
        return yaml.safe_load(raw)
    if path.suffix == ".toml":
        import tomllib
        return tomllib.loads(raw.decode())
    if b"\x00" in raw or path.suffix in (".crt", ".pem", ".key", ".jar", ".p12", ".jks"):
        return {"sha256": sha(raw)}
    result = {}
    section = ""
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1] + "."
            continue
        pair = re.match(r"^([\w.-]+)(?:\s*=\s*|\s+)(.*)$", line)
        key, value = pair.groups() if pair else ("direttiva", line)
        result.setdefault(section + key, []).append(value)
    return result


def counts(data):
    require(live.REQUIRED <= data.keys(), "Famiglia assente: " + ",".join(sorted(live.REQUIRED - data.keys())))
    result = {}
    for family, value in data.items():
        require(isinstance(value, (list, dict)) and (value or family == "tables"),
                "Famiglia vuota: " + family)
        result[family] = len(value)
        if family in ("mcp", "semantic"):
            require(any(value.values()), "Famiglia vuota: " + family)
    for kind in live.GATEWAY:
        group = data["gateway"].get(kind)
        require(isinstance(group, dict) and group and all(isinstance(v, dict) and v for v in group.values()),
                "Famiglia gateway vuota o parziale: " + kind)
        result["gateway." + kind] = len(group)
    plugins = sum(len(obj.get("plugins", {})) for group in data["gateway"].values()
                  for obj in group.values() if isinstance(obj, dict))
    require(plugins, "Famiglia gateway vuota: plugins")
    result["gateway.plugins"] = plugins
    for name, realm in data["keycloak"].items():
        require(realm.get("realm") == name and {"components", "ssoSessionIdleTimeout"} <= realm.keys(),
                "Famiglia keycloak parziale")
        for field in ("clients", "clientScopes", "users", "roles", "groups", "authenticationFlows", "requiredActions"):
            require(isinstance(realm.get(field), (dict, list)), "Famiglia keycloak parziale: " + field)
            key = "keycloak." + field
            count = len(realm[field])
            if field == "roles":
                count = len(realm[field].get("realm", [])) + sum(
                    len(v) for v in realm[field].get("client", {}).values())
            result[key] = result.get(key, 0) + count
        for collection in ("clients", "clientScopes"):
            total = sum(len(v.get("protocolMappers", [])) for v in realm[collection])
            result["keycloak.mappers"] = result.get("keycloak.mappers", 0) + total
        for account in realm["users"]:
            require({"username", "groups", "realmRoles"} <= account.keys(), "Famiglia keycloak utenti parziale")
    require(all(v for k, v in result.items() if k.startswith("keycloak.")),
            "Famiglia keycloak vuota")
    return result


def source_projection(family, obj, data):
    if family == "gateway":
        return live.gateway_file(obj)
    if family == "keycloak" and obj.get("kind") == "keycloak-ouf":
        # iam_profile indexes clients by role, Keycloak by position in a realm.
        realm = obj["trust"]["issuer"].rsplit("/", 1)[1]
        desired = {c["clientId"]: c for c in [*obj["clients"].values(), obj["grant"]["resourceServer"]]}
        clients = {}
        for index, observed in enumerate(data[family].get(realm, {}).get("clients", [])):
            candidate = desired.get(observed["clientId"])
            if candidate:
                clients[index] = {k: v for k, v in candidate.items() if k in observed}
                for key in ("defaultClientScopes", "optionalClientScopes"):
                    if "scopes" in candidate and set(candidate["scopes"]) == set(observed.get(key, [])):
                        clients[index][key] = observed[key]
        return {realm: {"realm": realm, "clients": clients}}
    if family == "keycloak" and "realm" in obj:
        return {obj["realm"]: obj}
    return obj


def compare(s, data, files):
    sources = {}
    for family, paths in s["sources"].items():
        for path in paths:
            obj = read_json(Path(path))
            obj = source_projection(family, obj, data)
            for name, value in leaves(obj):
                key = family + name
                require(key not in sources or sources[key] == value, "AMBIGUOUS_SOURCE")
                sources[key] = value
    defaults = s["defaults"]
    rows = []
    for origin, family, obj in [("effettivo", k, v) for k, v in data.items()] + files:
        for name, value in leaves(obj):
            key = family + name
            if value and family != "tls-private":
                require(not FORBIDDEN.search(name) and
                        not (isinstance(value, str) and live.PEM.search(value.encode())
                             and not (family == "gateway" and name.startswith("/ssls/"))),
                        "D072_INLINE_KEY")
            if isinstance(value, str) and family in ("container", "services"):
                require(not FORBIDDEN.search(value) or value.startswith("/"), "D072_INLINE_KEY")
            status = "solo sul server" if family in s["sources"] else "sorgente non disponibile"
            if key in sources:
                status = "riprodotto" if canonical(value) == canonical(sources[key]) else "diverso dai sorgenti"
            default = "ignoto"
            if key in defaults:
                default = "uguale" if defaults[key] == value else "diverso"
            if family == "postgres" and name.endswith("/setting"):
                db, setting, _ = name[1:].split("/")
                default = "uguale" if obj[db][setting]["boot_val"] == value else "diverso"
            public = key in s["public"] and not SENSITIVE.search(key)
            if family == "keycloak" and isinstance(value, str) and value and not value.strip("*"):
                display = "segreto, presente (mascherato nell'export, rigenerare)"
            elif family == "actions":
                display = "solo nome, valori segreti non leggibili"
            elif public and not (isinstance(value, str) and
                                 ("://" in value and "@" in value or live.PEM.search(value.encode()))):
                display = json.dumps(value, ensure_ascii=True)
            else:
                display = "segreto, presente (cifrato)" if value is not None else "assente"
            rows.append(dict(component=family, name=name, origin=origin, default=default,
                             source=status, display=display, value=value))
    return rows


def render(inv):
    params = inv["parametersList"]
    lines = ["Solo sul server o diverso dai sorgenti (confronto limitato alle fonti disponibili)"]
    for known in (False, True):
        if known:
            lines.append("Riprodotto dall'installatore")
        for r in params:
            if (r["source"] == "riprodotto") == known:
                lines.append(f'{label(r["component"])} {label(r["name"])} = {r["display"]} '
                             f'({label(r["origin"])}, predefinito {r["default"]}, {r["source"]})')
    lines.append("Segreti: firme e R3 restano locali. Password dei ruoli e chiavi realm da rigenerare.")
    lines.append("Credenziali IAM, TLS autorizzato e impostazioni applicative: cifrati per il ripristino.")
    lines.append("Censimento " + inv["scope"] + " in byte")
    for item in inv["items"]:
        lines.append(f'{item["class"]} | {item["kind"]} {label(item["name"])} | {item["bytes"]} | '
                     f'{item["reason"]}')
    lines.extend(inv["warnings"])
    lines.append("Conteggi letti " + json.dumps(inv["counts"], sort_keys=True))
    lines.append("Azioni GitHub: solo nomi. I valori segreti non sono leggibili.")
    return "\n".join(lines)


def build(host, cfg, entries, profile_path, commit, inv):
    from .apply import source_file
    s = cfg["survey"]
    full = s["scope"] == "completo"
    items, unknown, warnings, files, params = [], [], [], {}, []
    reasons = set()
    denied = [Path(p) for p in s["denied"]] + [profile_path]
    for b in ("keycloak", "storage", "proxy"):
        if "tokenFile" in s.get(b, {}):
            denied.append(Path(s[b]["tokenFile"]))
    output = Path(cfg["outputDir"])
    visited = set()
    file_counts = {}
    gateway = {}

    def add(kind, name, size, cls, reason):
        if cls == UNKNOWN:
            unknown.append([kind, label(name)])
            reasons.add("CAPTURE_UNCLASSIFIED")
        items.append({"kind": kind, "name": name, "bytes": size, "class": cls, "reason": reason})

    def classify(kind, name, size):
        for target, pattern, cls, family in s["rules"]:
            if target == kind and fnmatchcase(name.replace("\\", "/"), pattern):
                add(kind, name, size, cls, family + (" fuori ambito" if cls == "dati" and not full else ""))
                return cls, family
        add(kind, name, size, UNKNOWN, "nessuna regola nel profilo per " + kind)
        return UNKNOWN, ""

    def visit(p, binding=None):
        if p in visited:
            return
        visited.add(p)
        require(p.is_absolute() and ".." not in p.parts and not p.is_relative_to(output)
                and not output.is_relative_to(p), "CAPTURE_OUTPUT_OVERLAP")
        if any(p.is_relative_to(q) for q in denied):
            add("file", str(p), 0, "escluso per regola", "custodia locale, rigenerare")
            return
        require(not any(q.is_symlink() for q in p.parents), "SOURCE_ANCESTOR_LINK")
        info = p.lstat()
        state = file_state(info)
        size = state[3]
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(p.iterdir()):
                visit(child, binding)
            files[str(p)] = dict(state=state, link="", family="directory")
            return
        if (KEY.search(str(p)) and (p.suffix.lower() in (".key", ".p12", ".pfx", ".jks", ".der")
                                   or re.search(r"(?i)private|signing|issuer\.pem", p.name))):
            add("file", str(p), size, "escluso per regola", "D-072, rigenerare")
            return
        if binding:
            cls, family = binding
            add("file", str(p), size, cls, family)
        else:
            cls, family = classify("file", str(p), size)
        if cls not in ("configurazione", "prova") and not (cls == "dati" and full):
            return
        require(stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode), "CAPTURE_SPECIAL_FILE")
        row = dict(state=state, link="", family=family)
        if stat.S_ISLNK(info.st_mode):
            row["link"] = os.readlink(p)
        else:
            require(info.st_nlink == 1 and size <= cfg["maxFileMiB"] * MIB, "SOURCE_HARDLINK_OR_SIZE")
            with source_file(p) as stream:
                require(file_state(os.fstat(stream.fileno())) == state, "SOURCE_CHANGED")
                if cls == "dati":
                    digest = hashlib.sha256()
                    previous = b""
                    while chunk := stream.read(CHUNK):
                        require(not live.PEM.search(previous + chunk), "D072_PRIVATE_KEY")
                        previous = chunk[-128:]
                        digest.update(chunk)
                    row["sha256"] = digest.hexdigest()
                else:
                    raw = stream.read()
                    row["sha256"] = sha(raw)
                    require(not live.PEM.search(raw) or family == "tls-private" and not KEY.search(str(p)),
                            "D072_PRIVATE_KEY")
                    if cls == "prova":
                        try:
                            schema = live.load(raw).get("schema")
                            require(isinstance(schema, str) and schema.startswith("ouf."), "FORMAT")
                        except Exception:
                            warnings.append("Avviso, formato non riconosciuto, byte conservati " + label(str(p)))
                    else:
                        try:
                            value = file_parameters(p, raw)
                        except Exception:
                            require(False, "Configurazione illeggibile: " + family)
                        params.append((str(p), family, value))
                        if family == "gateway-file" and isinstance(value, dict):
                            for kind, group in live.gateway_file(value).items():
                                current = gateway.setdefault(kind, {})
                                require(not current.keys() & group.keys(), "GATEWAY_FILE_CONFLICT")
                                current.update(group)
            if size:
                file_counts[family] = file_counts.get(family, 0) + 1
        files[str(p)] = row

    for d in host.unit_dirs:
        if d.is_dir():
            for child in sorted(d.iterdir()):
                if child.name.startswith("ouf-") or child.name == "docker.service.d":
                    visit(child, ("configurazione", "timer" if ".timer" in child.name else "unita"))
                elif child.name.endswith((".wants", ".requires")) and not child.is_symlink():
                    for linked in sorted(child.glob("ouf-*")):
                        visit(linked, ("configurazione", "unita"))
    if host.sudoers.is_dir():
        visit(host.sudoers, ("configurazione", "sudoers"))
    for name, driver, _, mount in inv["volumes"]:
        cls, family = classify("volume", name, 0)
        if cls in ("configurazione", "prova") or (full and cls == "dati"):
            require(driver == "local" and mount, "VOLUME_MOUNTPOINT_REQUIRED")
            visit(Path(mount), (cls, family))
        elif mount:
            denied.append(Path(mount))
    for root in s["roots"]:
        visit(Path(root))
    for c in inv["containers"]:
        add("container", c["name"], 0, "configurazione", "configurazione effettiva")
        for kind, source, dest, _ in c["mounts"]:
            if kind == "bind":
                visit(Path(source))
            elif kind == "tmpfs":
                add(kind, dest, 0, "ricreabile", "volatile")
            elif kind != "volume" or not any(v[0] == source for v in inv["volumes"]):
                add("mount", source or dest, 0, UNKNOWN, "mount non censito")
    for _, name, *_ in inv["networks"]:
        add("rete", name, 0, "configurazione", "rete Docker")
    local = []
    for name, image in sorted(inv["images"].items()):
        if not image["digests"] and full:
            local.append(name)
        add("immagine", name, image["size"], "ricreabile" if image["digests"] else "dati",
            "digest registro" if image["digests"] else "locale" + ("" if full else " fuori ambito"))
    data = live.collect(host, inv, classify)
    live_counts = counts(data)
    for family in FILE_REQUIRED:
        if family not in file_counts:
            reasons.add("Famiglia file vuota: " + family)
    for family in ("approvazioni", "rilasci"):
        require(all(f["state"][3] or not stat.S_ISREG(f["state"][0]) for f in files.values()
                    if f["family"] == family), "Prova vuota: " + family)
    if gateway.get("routes"):
        delta = live.differences(gateway, data["gateway"])
        warnings.extend("Gateway diverso fra file e stato effettivo " + label(k) for k in delta)
    elif "gatewayPrefix" in s:
        reasons.add("Gateway su file non confrontabile")
    for family, obj in data.items():
        add("famiglia", family, len(canonical(obj)), "configurazione", "lettura effettiva")
    for db, schemas in data["schemas"].items():
        for row in schemas if isinstance(schemas, list) else []:
            add("schema", db + "/" + row["nspname"], 0, "configurazione", "catalogo PostgreSQL")
    pg_bytes = pg_count = 0
    for db, connect, size in inv["databases"]:
        iam = db == s["iamDatabase"]
        saved = connect and (iam or full)
        if saved:
            pg_bytes += size
            pg_count += 1
        add("database", db, size, "configurazione" if iam else "dati",
            "dump logico" if saved else "modello non connettibile" if not connect else "solo configurazioni")
    require(any(n == s["iamDatabase"] and c for n, c, _ in inv["databases"]), "IAM_DATABASE_REQUIRED")
    for item in items:
        if item["class"] in ("prova", "configurazione") and item["kind"] == "file":
            require(item["name"] in files, "INCOMPLETE_FILE_CENSUS")
    require(set(inv["parameters"]) == {c["name"] for c in inv["containers"]}, "CONTAINER_CENSUS")
    inv.update(scope=s["scope"], run=s["run"], live=data, items=items, warnings=warnings,
               counts={**live_counts, **{"file."+k: v for k, v in file_counts.items()}},
               fileIndex=files, parametersList=compare(s, {**data, "container": inv["parameters"]}, params))
    inv["report"] = render(inv)
    families = {}

    def family(name, ids, size, **totals):
        families[name] = dict(ids=ids, estimate=size, counts=totals)
    family("postgres", ["capture.postgres", "capture.iam"], pg_bytes, databases=pg_count)
    if full:
        family("etcd", ["capture.etcd"], inv["etcdBytes"], snapshots=1)
    family("docker-inventory", ["capture.docker"], len(canonical(inv)),
           containers=len(inv["containers"]), volumes=len(inv["volumes"]), localImages=len(local),
           parameters=len(inv["parametersList"]), items=len(items))
    for i, image in enumerate(local, 1):
        family(f"images-{i}", ["capture.images"], inv["images"][image]["size"], images=1)
    family("host-files", ["capture.bind-sources"], 10240 + sum(
        2048 + row["state"][3] for row in files.values()), files=len(files))
    total = sum(f["estimate"] for f in families.values())
    if total > cfg["maxTotalGiB"] * GIB:
        reasons.add("CAPTURE_TOTAL_CAP")
    plan = dict(version="2", commit=commit, bootId=host.boot_id(), profileSha256=sha(canonical(cfg)),
                registerSha256=sha(canonical(entries)), inventory=inv, files=files, localImages=local,
                families=families, excluded=[], reasons=sorted(reasons), unclassified=unknown, estimatedBytes=total)
    return plan, sha(canonical(plan))


def reconcile(inv, opened, doc):
    expected = counts(inv["live"])
    require(set(inv["parameters"]) == {c["name"] for c in inv["containers"]}, "CONTAINER_CENSUS")
    for item in inv["items"]:
        if item["kind"] == "file" and (item["class"] in ("configurazione", "prova") or
                                       inv["scope"] == "completo" and item["class"] == "dati"):
            require(item["name"] in inv["fileIndex"], "MISSING_FILE")
    for name in ("postgres", "host-files", "docker-inventory"):
        require(name in opened, "MISSING_ARCHIVE")
    index = inv["fileIndex"]
    require(inv["report"] == render(inv) and inv["scope"] == doc["scope"] and inv["run"] == doc["run"],
            "REPORT_CHANGED")
    with tarfile.open(opened["host-files"], "r:") as tar:
        seen = set()
        for m in tar:
            row = index["/" + m.name] if "/" + m.name in index else index[m.name.replace("/", os.sep)]
            require(m.name not in seen and m.size == row["state"][3] and m.linkname == row["link"],
                    "CENSUS_MISMATCH")
            seen.add(m.name)
            if m.isfile():
                require(hashlib.file_digest(tar.extractfile(m), "sha256").hexdigest() == row["sha256"],
                        "FILE_HASH_CHANGED")
                if m.size:
                    key = "file." + row["family"]
                    expected[key] = expected.get(key, 0) + 1
    require(len(seen) == len(index) and expected == inv["counts"] and
            all("file."+k in expected for k in FILE_REQUIRED), "CENSUS_MISMATCH")
    require(not any(x["class"] == UNKNOWN for x in inv["items"]), "CAPTURE_UNCLASSIFIED")
    require(sum(i["kind"] == "database" and i["reason"] == "dump logico" for i in inv["items"])
            == doc["archives"]["postgres"]["counts"]["databases"], "DUMP_COUNT_CHANGED")
    totals = doc["archives"]["docker-inventory"]["counts"]
    require(len(inv["parametersList"]) == totals["parameters"] and len(inv["items"]) == totals["items"],
            "PARAMETERS_CHANGED")
    return expected
