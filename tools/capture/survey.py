"""Census extension for capture.plan. Raw observations live only inside age streams."""
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import shutil
import tarfile

from . import live, sources
from .contract import CHUNK, GIB, MIB, Held, canonical, custody, read_json, require, sha
from .plan import file_ref, file_state

FILE_REQUIRED = {"approvazioni", "rilasci", "profili", "autorizzazioni", "proxy", "gateway-file",
                 "certificati", "unita", "timer", "sudoers", "temi", "provider"}
CLASSES = {"configurazione", "prova", "dati", "ricreabile", "escluso per regola"}
UNKNOWN = "non riconosciuto"
KEY = re.compile(r"(?i)(?:^|[/\\._-])(?:r3|sign(?:ing|er)?|issuer|installer|private|ca)(?:[/\\._-]|$)")
SENSITIVE = re.compile(r"(?i)secret|token|key|password|credential|passphrase|authorization|cookie|bearer|auth|passwd|pwd")
FORBIDDEN = re.compile(r"(?i)(?:private|sign(?:ing|er)?|installer|r3)[-_. ]*(?:rsa[-_. ]*)?key(?![-_. ]?(?:file|path|ref|id|name))")
RAW_KEY = re.compile(rb"""(?i)(?:private|sign(?:ing|er)?|installer|r3)[-_. ]*(?:rsa[-_. ]*)?key["']?\s*[:=]\s*["']?[A-Za-z0-9+/]{4,}""")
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


def counts(data, issue=live.fail):
    result = {}

    def missing(name):
        issue(name, "Famiglia vuota o parziale", "Verificare origine, profilo e permessi di lettura")

    for name in sorted(live.REQUIRED | data.keys()):
        value = data.get(name)
        if not isinstance(value, (dict, list)) or not value and name != "tables":
            missing(name)
            continue
        result[name] = len(value)
        if name in ("mcp", "semantic") and (not isinstance(value, dict) or not any(value.values())):
            missing(name)
    gateway = data.get("gateway") or {}
    if not isinstance(gateway, dict):
        missing("gateway")
        gateway = {}
    for kind in live.GATEWAY:
        group = gateway.get(kind, {})
        if not isinstance(group, dict) or not all(isinstance(v, dict) and v for v in group.values()):
            missing("gateway." + kind)
            continue
        if not group:
            issue("gateway." + kind, "Nessuna risorsa nel prefisso etcd",
                  "Verificare il prefisso e le risorse attese", kind == "routes")
        result["gateway." + kind] = len(group)
    result["gateway.plugins"] = sum(len(obj["plugins"]) for group in gateway.values()
        if isinstance(group, dict) for obj in group.values()
        if isinstance(obj, dict) and isinstance(obj.get("plugins"), dict))
    if not result["gateway.plugins"]:
        issue("gateway.plugins", "Nessun plugin attivo", "Verificare lo stato di APISIX", False)
    iam = data.get("keycloak") or {}
    if not isinstance(iam, dict):
        missing("keycloak")
        return result
    if iam.get("mode") == "iam-data":
        if not iam.get("sha256") or not iam.get("bytes"):
            missing("keycloak.h2")
        return result
    if iam.get("mode") == "postgres":
        tables = iam.get("tables", {})
        for table in live.IAM_TABLES:
            rows = [n for path, n in tables.items() if path.endswith("/" + table)]
            if len(rows) != 1 or table in ("realm", "client") and not sum(rows):
                missing("keycloak." + table)
            result["keycloak." + table] = sum(rows)
        return result
    for name, realm in iam.items():
        path = "keycloak/" + name
        if not isinstance(realm, dict) or realm.get("realm") != name:
            missing(path)
            continue
        for field in ("components", "ssoSessionIdleTimeout"):
            if field not in realm:
                missing(path + "/" + field)
        for field in ("clients", "clientScopes", "users", "roles", "groups", "authenticationFlows", "requiredActions"):
            key = "keycloak." + field
            try:
                items = realm[field]
                if field == "roles":
                    count = len(items.get("realm", [])) + sum(len(v) for v in items.get("client", {}).values())
                else:
                    if not isinstance(items, list):
                        raise TypeError
                    count = len(items)
                if field in ("clients", "clientScopes"):
                    total = sum(len(v.get("protocolMappers", [])) for v in items)
                    result["keycloak.mappers"] = result.get("keycloak.mappers", 0) + total
                if field == "users":
                    for i, account in enumerate(items):
                        if not {"username", "groups", "realmRoles"} <= account.keys():
                            missing(path + "/users/" + str(i))
                result[key] = result.get(key, 0) + count
            except (TypeError, KeyError, AttributeError):
                missing(path + "/" + field)
    for key, n in result.items():
        if key.startswith("keycloak.") and not n:
            missing(key)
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


def inline(family, name, value):
    if not value:
        return False
    if family == "container" and "/Env/" in name:
        key = name.split("/Env/", 1)[1].split("/", 1)[0]
        if (key in {"OUF_ADMIN", "SPRING_APPLICATION_JSON", "MCP_DATABASE_URL"}
                or isinstance(value, str) and "trustStorePassword=" in value
                or SENSITIVE.search(key) and not key.endswith(("_FILE", "_PATH", "_DIR"))):
            return True
    if FORBIDDEN.search(name):
        return True
    if isinstance(value, str):
        if live.PEM.search(value.encode()):
            return True
        if family in ("container", "services") and FORBIDDEN.search(value) and not value.startswith("/"):
            return True
        if family in ("gateway", "gateway-file") and "/ssls/" in name and re.search(r"/keys?(?:/|$)", name):
            return True
    return False


def scrub(value, family, excluded, prefix=""):
    # Sanitize the observation itself, not just its printed projection.
    if isinstance(value, dict):
        return {k: scrub(v, family, excluded, prefix + "/" + k) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v, family, excluded, prefix + "/" + str(i)) for i, v in enumerate(value)]
    if inline(family, prefix, value):
        excluded(family + prefix)
        return None
    return value


def compare(s, data, files, issue=live.fail, cached=None):
    sources = {}
    origins = {}
    for family, paths in sorted(s["sources"].items()):
        if not paths:
            issue(family, "Sorgente non disponibile", "Integrare i file per il confronto", False)
        for path in paths:
            try:
                if cached is not None:
                    custody(path)
                obj = cached[path] if cached is not None and path in cached else read_json(Path(path))
                if obj is None:
                    raise ValueError
                canonical(obj)
                if family == "keycloak" and data.get(family, {}).get("mode") == "postgres":
                    issue(path, "IAM censito per tabella", "Confrontare il contenuto dopo il ripristino", False)
                    continue
                obj = source_projection(family, obj, data)
                fields = list(leaves(obj))
            except (Held, OSError, TypeError, KeyError, ValueError, AttributeError, RecursionError):
                issue(path, "Sorgente non confrontabile", "Verificare formato, percorso e custodia", False)
                continue
            for name, value in fields:
                key = family + name
                if key in sources and canonical(sources[key]) != canonical(value):
                    issue(key, "Sorgenti discordanti " + label(origins[key]) + " e " + label(path),
                          "Indicare una sorgente univoca nel profilo")
                sources[key] = value
                origins[key] = path
    defaults = s["defaults"]
    rows = []
    for origin, family, obj in [("effettivo", k, v) for k, v in data.items()] + files:
        for name, value in leaves(obj):
            if (origin == "effettivo" and family == "keycloak" and obj.get("mode") == "postgres"
                    and name.startswith("/tables/")):
                continue  # IAM row counts only belong to the census and PostgreSQL archive.
            key = family + name
            status = "solo sul server" if family in s["sources"] else "sorgente non disponibile"
            if key in sources:
                status = "riprodotto" if canonical(value) == canonical(sources[key]) else "diverso dai sorgenti"
            default = "ignoto"
            if key in defaults:
                default = "uguale" if defaults[key] == value else "diverso"
            if family == "postgres" and name.endswith("/setting") and name.count("/") == 3:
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


HEADING = "Solo sul server o diverso dai sorgenti (confronto limitato alle fonti disponibili)"


def approval_digest(text):
    lines = text.rstrip("\n").splitlines()
    require(lines and lines[0] in (HEADING, "Solo sul server") and
            sum(line.startswith("Piano SHA256 ") for line in lines) == 1 and
            not any(line.startswith("BLOCC") for line in lines), "APPROVED_PLAN_REQUIRED")
    match = re.fullmatch("Piano SHA256 ([0-9a-f]{64})", lines[-1])
    require(match, "APPROVED_PLAN_REQUIRED")
    return match[1]


def render(inv):
    params = inv["parametersList"]
    lines = [HEADING]
    for known in (False, True):
        if known:
            lines.append("Riprodotto dall'installatore")
        for r in params:
            if (r["source"] == "riprodotto") == known:
                lines.append(f'{label(r["component"])} {label(r["name"])} = {r["display"]} '
                             f'({label(r["origin"])}, predefinito {r["default"]}, {r["source"]})')
    lines.append("Segreti: firme e R3 restano locali. Password dei ruoli e chiavi realm da rigenerare.")
    if "issues" in inv:
        lines.append("Credenziali IAM e impostazioni applicative cifrate. Rigenerare le chiavi TLS.")
    else:
        lines.append("Credenziali IAM, TLS autorizzato e impostazioni applicative: cifrati per il ripristino.")
    lines.append("Censimento " + inv["scope"] + " in byte")
    for item in inv["items"]:
        lines.append(f'{item["class"]} | {item["kind"]} {label(item["name"])} | {item["bytes"]} | '
                     f'{item["reason"]}')
    lines.extend(inv["warnings"])
    for problem in inv.get("issues", []):
        level = "BLOCCO" if problem["blocking"] else "Avviso"
        lines.append(f'{level} | {problem["object"]} | {problem["reason"]} | {problem["action"]}')
    lines.append("Conteggi letti " + json.dumps(inv["counts"], sort_keys=True))
    lines.append("Azioni GitHub: solo nomi. I valori segreti non sono leggibili.")
    return "\n".join(lines)


def decision(plan, cfg):
    """Only these named facts authorize a survey run. Never print their values or hashes."""
    inv, site = plan["inventory"], cfg["survey"]
    facts = {}

    def bind(kind, name, *values):
        # Labels are for diagnostics only. Even two redacted names must remain distinct.
        key = kind + " " + label(name)
        facts.setdefault(key, []).append(sha(canonical([name, *values])))

    for key in ("version", "commit", "bootId", "profileSha256", "registerSha256"):
        bind("piano", key, plan[key])
    bind("piano", "destinazione", cfg["outputDir"], site["destination"])
    bind("piano", "ambito", inv["scope"], inv["run"], inv.get("etcdMode"))
    for root in sorted(set(site["roots"]).union(inv["discovered"])):
        bind("radice", root)
    for name, family in plan["families"].items():
        bind("archivio", name, family["ids"])
    for c in inv["containers"]:
        bind("contenitore", c["name"], c["cid"], c["image"], c["mounts"], c.get("networks", {}))
    for name, driver, scope, mount in inv["volumes"]:
        bind("volume", name, driver, scope, mount)
    for nid, name, driver, ipam, *isolation in inv["networks"]:
        bind("rete", name, nid, driver, ipam, *isolation)
    for name, image in inv["images"].items():
        bind("immagine", name, image["digests"], image.get("tags", []))
    for db, connect, _ in inv["databases"]:
        bind("banca", db, connect)

    data = inv["live"]
    iam = data.get("keycloak", {})
    sql_iam = iam.get("mode") == "postgres"
    if sql_iam:
        for path in iam.get("tables", {}):
            bind("tabella IAM", path)
    for realm in iam.get("realms", []) if sql_iam else iam:
        bind("realm", realm)
    for unit in data.get("services", {}):
        bind("unità", unit)
    for kind, group in data.get("gateway", {}).items():
        for resource in group if isinstance(group, dict) else ():
            bind("risorsa " + label(kind), resource)
    for name, cls in data.get("tables", {}).items():
        bind("tabella", name, cls)
    for item in inv["items"]:
        kind, name, cls = item["kind"], item["name"], item["class"]
        if kind == "file":
            # Ordinary data and evidence instances are covered by the ordered profile rules.
            if cls in ("prova", "dati") or item["reason"] == "SQLite backup":
                continue
            row = inv["fileIndex"].get(name, {})
            bind("file", name, cls, item["reason"], row.get("sha256"), row.get("link"))
        else:
            bind("classe " + kind, name, cls, item["reason"])
    for issue in inv["issues"]:
        if issue["blocking"] or issue["reason"].startswith("D072"):
            bind("blocco" if issue["blocking"] else "esclusione",
                 issue["object"], issue["reason"], issue["action"])

    for row in inv["parametersList"]:
        family, path, origin = row["component"], row["name"], row["origin"]
        if origin == "effettivo":
            # IAM table values are row counts. SQL evidence records are payload.
            if family == "keycloak" and sql_iam:
                continue
            parts = path.split("/")
            table = parts[1].replace("~1", "/").replace("~0", "~") if len(parts) > 1 else ""
            if data.get("tables", {}).get(table) == "prova" and family != "tables":
                continue
            if family == "gateway" and len(parts) == 4 and parts[-1] in ("create_time", "update_time"):
                continue
            if family == "container" and len(parts) == 3 and parts[-1] == "State":
                continue
        key = family + path if origin == "effettivo" else origin + path
        bind("parametro", key, family, origin, row["value"], row["source"], row["default"])
    return {key: sorted(values) for key, values in facts.items()}


def check_decision(plan, digest, expected, reference):
    if digest == expected and not plan["reasons"]:
        return
    before, after = reference, plan["decision"]
    changes = []
    if digest != expected:
        if before is not None and sha(canonical(before)) == expected:
            for name in sorted(before.keys() | after.keys()):
                if before.get(name) != after.get(name):
                    action = "aggiunto" if name not in before else "rimosso" if name not in after else "modificato"
                    changes.append(f"{name} {action}")
        else:
            changes.append("Riferimento approvato non disponibile per il confronto. Ripetere il piano.")
    for problem in plan["inventory"]["issues"]:
        if problem["blocking"]:
            changes.append(f'{problem["object"]} | {problem["reason"]} | {problem["action"]}')
    raise Held("Piano cambiato o bloccato\n" + "\n".join(changes))


class SourceChanged(Held):
    def __init__(self, path):
        super().__init__("File instabile durante la lettura " + label(str(path)))


ATTEMPTS = 3


def build(host, cfg, entries, profile_path, commit, inv):
    from .apply import source_file
    from . import acme
    s = cfg["survey"]
    acme_roots = {Path(p) for c in inv["containers"] if (p := acme.store(c)) is not None}
    for base in acme_roots:
        require(["file", base.as_posix()+"/caddy/*", "dati", acme.FAMILY] in s["rules"]
                and not any(base.is_relative_to(path) for path in s["denied"]), "ACME_PROFILE_REQUIRED")
    require(s["scope"] == "completo", "COMPLETE_SCOPE_REQUIRED")
    payloads = {}
    small = s.get("smallMiB", 16) * MIB
    omissions = s.get("omissions", {})
    items, unknown, warnings, files, params = [], [], [], {}, []
    reasons = set()
    issues = []
    cached = {}
    source_paths = {path for paths in s["sources"].values() for path in paths}

    def issue(obj, reason, action, blocking=True):
        issues.append(dict(object=label(str(obj)), reason=reason, action=action, blocking=blocking))
        if blocking:
            reasons.add(reason)

    def excluded(obj):
        if str(obj).startswith("gateway/"):
            inv["etcdMode"] = "logical-d072"
        issue(obj, "D072 materiale di chiave privata escluso", "Rigenerare in sede", False)

    for name in inv.get("unavailable", []):
        issue(name, "Inventario indisponibile", "Controllare contenitore e accesso locale")

    denied = {Path(p): omissions.get("file " + p) for p in s["denied"]}
    for p, why in denied.items():
        if not why:
            issue(p, "Esclusione senza motivo", "Compilare survey.omissions per file")
    denied[profile_path] = "Profilo privato di cattura"
    for b in ("keycloak", "storage", "proxy"):
        if "tokenFile" in s.get(b, {}):
            denied[Path(s[b]["tokenFile"])] = "D072 accesso temporaneo"
    output = Path(cfg["outputDir"])
    visited = set()
    file_counts = {}
    gateway = {}

    def add(kind, name, size, cls, reason):
        if cls == UNKNOWN:
            unknown.append([kind, label(name)])
            reasons.add("CAPTURE_UNCLASSIFIED")
            issue(name, reason, "Aggiungere una regola motivata per " + kind)
        items.append({"kind": kind, "name": name, "bytes": size, "class": cls, "reason": reason})

    def classify(kind, name, size):
        for target, pattern, cls, family in s["rules"]:
            if target == kind and fnmatchcase(name.replace("\\", "/"), pattern):
                reason = family
                if cls in ("ricreabile", "escluso per regola"):
                    why = omissions.get(kind + " " + name)
                    if not why:
                        issue(name, "Esclusione senza motivo", "Compilare survey.omissions per " + kind)
                    else:
                        reason += " | " + why
                add(kind, name, size, cls, reason)
                return cls, family
        if kind in ("layer", "etcd", "volume") and size <= small:
            add(kind, name, size, "dati", "copia integrale entro soglia")
            return "dati", kind
        if kind != "file":
            add(kind, name, size, UNKNOWN, "nessuna regola nel profilo per " + kind)
        return UNKNOWN, ""

    def visit(p, binding=None, *, listed=False):
        try:
            inspect(p, binding)
        except FileNotFoundError:
            if listed:
                raise SourceChanged(p) from None
            issue(p, "Percorso illeggibile", "Controllare presenza e permessi")
        except OSError:
            issue(p, "Percorso illeggibile", "Controllare presenza e permessi")

    def inspect(p, binding):
        if p in visited:
            return
        visited.add(p)
        if not p.is_absolute() or ".." in p.parts or p.is_relative_to(output) or output.is_relative_to(p):
            issue(p, "Percorso non sicuro o sovrapposto alla destinazione", "Separare le radici e la destinazione")
            return
        if p.name in {"iam.env", "gateway.env", "admin.env"}:
            add("file", str(p), 0, "escluso per regola", "custodia locale, rigenerare")
            return
        for q in (p, *p.parents):
            if q in denied:
                add("file", str(p), 0, "escluso per regola", denied[q] or "senza motivo")
                return
        if any(q.is_symlink() for q in p.parents):
            issue(p, "Collegamento nel percorso", "Indicare la radice fisica")
            return
        info = p.lstat()
        state = file_state(info)
        size = state[3]
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(p.iterdir()):
                visit(child, binding, listed=True)
            files[str(p)] = dict(state=state, link="", family="directory")
            return
        for suffix in ("-wal", "-shm", "-journal"):
            if p.name.endswith(suffix):
                main = p.with_name(p.name.removesuffix(suffix))
                if main.is_file() and not main.is_symlink() and sources.sqlite_main(main):
                    visit(main, binding)
                    if str(main) not in payloads:
                        issue(p, "SQLite senza backup", "Verificare il file principale")
                    add("file", str(p), size, "ricreabile", "SQLite backup")
                    return
        store = next((base for base in acme_roots if p.is_relative_to(base/"caddy")), None)
        acme_key = False
        if store is not None:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "ACME_FILE")
            binding = ("dati", acme.FAMILY)
            acme_key = acme.key(p.relative_to(store))
        if not acme_key and (p.suffix.lower() in (".key", ".p12", ".pfx", ".jks") or (
                KEY.search(str(p)) and p.suffix.lower() in ("", ".der"))):
            add("file", str(p), size, "escluso per regola", "D072")
            excluded(p)
            return
        if binding:
            cls, family = binding
            add("file", str(p), size, cls, family)
        else:
            cls, family = classify("file", str(p), size)
        # A previously unseen regular file can still be a private key.
        if cls == UNKNOWN and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or size > cfg["maxFileMiB"] * MIB):
            add("file", str(p), size, UNKNOWN, "Nessuna regola nel profilo per file")
        if cls not in ("configurazione", "prova", "dati", UNKNOWN):
            return
        if not stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            issue(p, "File speciale", "Classificare o escludere esplicitamente")
            return
        row = dict(state=state, link="", family=family)
        if stat.S_ISLNK(info.st_mode):
            row["link"] = os.readlink(p)
            issue(p, "Collegamento conservato senza seguire la destinazione", "Verificare la destinazione", False)
        else:
            if info.st_nlink != 1:
                issue(p, "Collegamento fisico multiplo", "Verificare la custodia degli alias")
            if size > cfg["maxFileMiB"] * MIB:
                issue(p, "Superato maxFileMiB", "Rivedere limite e spazio disponibile")
            if info.st_nlink != 1 or size > cfg["maxFileMiB"] * MIB:
                return
            digest = hashlib.sha256()
            previous = b""
            content = bytearray()
            private = False
            with source_file(p) as stream:
                if stream.read(16) == b"SQLite format 3\x00" and cls != UNKNOWN:
                    raw = sources.sqlite_backup(p)
                    require(os.path.samestat(p.lstat(), os.fstat(stream.fileno())), "SOURCE_CHANGED")
                    require(len(raw) <= cfg["maxFileMiB"] * MIB, "SQLITE_LIMIT")
                    require(not live.PEM.search(raw) and not RAW_KEY.search(raw), "D072_SQLITE")
                    state[3] = len(raw)
                    row.update(sqlite=True, sha256=sha(raw))
                    payloads[str(p)] = raw
                    files[str(p)] = row
                    file_counts[family] = file_counts.get(family, 0) + 1
                    return
                stream.seek(0)
                if file_state(os.fstat(stream.fileno())) != state:
                    raise SourceChanged(p)
                remaining = size
                while remaining and (chunk := stream.read(min(remaining, CHUNK))):
                    remaining -= len(chunk)
                    window = previous + chunk
                    private |= bool(live.PEM.search(window) or RAW_KEY.search(window))
                    previous = chunk[-128:]
                    digest.update(chunk)
                    if cls != "dati" and size <= 16 * MIB:
                        content.extend(chunk)
                if remaining or file_state(os.fstat(stream.fileno())) != state:
                    raise SourceChanged(p)
            row["sha256"] = digest.hexdigest()
            value = None
            if cls != "dati" and not private:
                try:
                    if size > 16 * MIB:
                        raise ValueError
                    raw = bytes(content)
                    value = live.load(raw) if cls == "prova" else file_parameters(p, raw)
                    canonical(value)
                    private = any(inline(family, name, v) for name, v in leaves(value))
                    if cls == "prova" and not (isinstance(value, dict) and
                                                str(value.get("schema", "")).startswith("ouf.")):
                        raise ValueError
                except MemoryError:
                    raise
                except Exception:
                    value = None
                    issue(p, "formato non riconosciuto, byte conservati", "Verificare manualmente il contenuto", False)
            if str(p) in source_paths:
                cached[str(p)] = None if private else value
            if cls == UNKNOWN:
                if private:
                    add("file", str(p), size, "escluso per regola", "D072")
                    excluded(p)
                else:
                    add("file", str(p), size, UNKNOWN, "Nessuna regola nel profilo per file")
                return
            if private and not acme_key:
                items[-1].update({"class": "escluso per regola", "reason": "D072"})
                excluded(p)
                return
            if cls == "prova":
                from datetime import datetime
                event = None
                if isinstance(value, dict):
                    for key in ("eventAt", "occurredAt", "decidedAt", "approvedAt", "revokedAt", "utc"):
                        try:
                            stamp = datetime.fromisoformat(value.get(key))
                            if stamp.tzinfo:
                                event = stamp.isoformat()
                                break
                        except (TypeError, ValueError):
                            pass
                row.update(eventAt=event, fileTimeNs=state[4])
            for pattern, field, table, column in s.get("links", []):
                if fnmatchcase(p.as_posix(), pattern):
                    token = row["sha256"] if field == "$sha256" else (
                        value.get(field) if isinstance(value, dict) else None)
                    if type(token) not in (str, int) or not str(token):
                        issue(p, "Riferimento SQL mancante", "Controllare campo o impronta")
                    else:
                        row.setdefault("links", []).append([table, column, sha(str(token).encode())])
            if cls == "prova" and not size:
                issue(p, "Prova vuota", "Verificare il documento originale")
            if family == "rilasci" and (p.name == "receipt.json" or p.suffix == ".receipt"):
                if not isinstance(value, dict) or "successorFrameSha256" not in value:
                    issue(p, "Ricevuta senza successorFrameSha256", "Conservare il formato storico", False)
                if not (p.parent / "plan.json").exists():
                    issue(p, "plan.json assente", "Verificare se il rilascio prevedeva migrazione", False)
            if cls == "configurazione" and value is not None:
                params.append((str(p), family, value))
                if family == "gateway-file":
                    try:
                        groups = live.gateway_file(value)
                        if not groups:
                            raise ValueError
                        for kind, group in groups.items():
                            current = gateway.setdefault(kind, {})
                            for key in group:
                                if key in current and current[key] != group[key]:
                                    issue(str(p) + "/" + kind + "/" + key, "Rotta o risorsa ambigua",
                                          "Scegliere la sorgente corretta")
                            current.update(group)
                    except (Held, TypeError, ValueError, AttributeError, KeyError):
                        issue(p, "Formato gateway non confrontabile", "Verificare i file conservati", False)
            file_counts[family] = file_counts.get(family, 0) + 1
        files[str(p)] = row

    def children(directory):
        try:
            return sorted(directory.iterdir())
        except OSError:
            issue(directory, "Elenco unità illeggibile", "Controllare permessi e percorso")
            return []

    data = live.collect(host, inv, classify, issue)
    try:
        binding = sources.iam_binding(inv, s)
        if binding:
            data["keycloak"] = binding
            denied[Path(binding["path"]).parent] = "D072 H2 fisico sostituito da export IAM"
            issue("iam-data", "D072 esportazione senza chiavi di firma", "Rigenerare in sede", False)
    except (Held, OSError) as exc:
        # Never visit an unqualified H2 store even under a broader root.
        raise Held("IAM_DATA_CHECK_FAILED") from exc
    for d in host.unit_dirs:
        if d.is_dir():
            for child in children(d):
                if child.name.startswith("ouf-") or child.name == "docker.service.d":
                    visit(child, ("configurazione", "timer" if ".timer" in child.name else "unita"))
                elif child.name.endswith((".wants", ".requires")) and not child.is_symlink():
                    for linked in children(child):
                        if linked.name.startswith("ouf-"):
                            visit(linked, ("configurazione", "unita"))
    if host.sudoers.is_dir():
        visit(host.sudoers, ("configurazione", "sudoers"))
    for name, driver, _, mount in inv["volumes"]:
        size = 0
        if mount and driver == "local" and Path(mount).is_dir():
            def failed(exc):
                raise exc
            for folder, _, names in os.walk(mount, onerror=failed):
                size += sum((Path(folder) / f).lstat().st_size for f in names)
        cls, family = classify("volume", name, size)
        if cls in ("configurazione", "prova", "dati"):
            if driver != "local" or not mount:
                issue(name, "Volume senza percorso locale", "Indicare una sorgente leggibile")
                continue
            visit(Path(mount), (cls, family))
        elif mount:
            denied[Path(mount)] = omissions.get("volume " + name, "volume escluso")
    roots = set(s["roots"])
    discovered = sources.discover(data.get("services", {}), output)
    inv["discovered"] = discovered
    for root in sorted(roots.union(discovered)):
        visit(Path(root))
    for path in denied:
        if path not in visited and os.path.lexists(path):
            visit(path)
    for c in inv["containers"]:
        layer = sources.layer(host, c, cfg["maxFileMiB"] * MIB, classify, issue)
        if layer is not None:
            inv.setdefault("layers", {})[c["name"]] = layer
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
        if not image["digests"]:
            local.append(name)
        add("immagine", name, image["size"], "ricreabile" if image["digests"] else "dati",
            "digest registro" if image["digests"] else "locale")
    for name in sorted(data):
        data[name] = scrub(data[name], name, excluded)
    inv["parameters"] = scrub(inv["parameters"], "container", excluded)
    if inv.get("etcdMode"):
        issue("etcd", ("D072 " if inv["etcdMode"] == "logical-d072" else "") +
              "Snapshot non disponibile, copia logica delle chiavi ammesse",
              "Rigenerare le chiavi e verificare altre utenze di etcd", False)
    live_counts = counts(data, issue)
    if isinstance(data.get("keycloak"), dict) and data["keycloak"].get("mode") == "postgres":
        issue("keycloak/component_config", "D072 esclusione delle configurazioni delle chiavi di firma",
              "Rigenerare i materiali dei provider", False)
        issue("keycloak", "Dump IAM filtrato, solo sessioni persistenti",
              "Rigenerare le chiavi e verificare le sessioni al ripristino", False)
    for family in sorted(FILE_REQUIRED - file_counts.keys()):
        issue(family, "Famiglia file vuota", "Controllare radici e regole del profilo")
    if gateway.get("routes") and isinstance(data.get("gateway"), dict) and data["gateway"]:
        for key in live.differences(gateway, data["gateway"]):
            issue(key, "Gateway diverso fra file e stato effettivo", "Verificare la risorsa in etcd", False)
    elif "gatewayPrefix" in s:
        issue("gateway-file", "Gateway su file non confrontabile", "Verificare prefisso e file conservati", False)
    for family, obj in data.items():
        add("famiglia", family, len(canonical(obj)), "configurazione", "lettura effettiva")
    for db, schemas in data.get("schemas", {}).items():
        for row in schemas if isinstance(schemas, list) else []:
            add("schema", db + "/" + row["nspname"], 0, "configurazione", "catalogo PostgreSQL")
    pg_bytes = pg_count = 0
    for db, connect, size in inv["databases"]:
        iam = db == s["iamDatabase"]
        saved = connect
        if saved:
            pg_bytes += size
            pg_count += 1
        add("database", db, size, "configurazione" if iam else "dati",
            "dump logico" if saved else "modello non connettibile")
    if s["iamDatabase"] and not any(n == s["iamDatabase"] and c for n, c, _ in inv["databases"]):
        issue(s["iamDatabase"], "Banca IAM non disponibile", "Controllare iamDatabase e accesso PostgreSQL")
    for name in sorted(set(inv["parameters"]) ^ {c["name"] for c in inv["containers"]}):
        issue(name, "Parametri e contenitori non corrispondono", "Ripetere il censimento Docker")
    inv.update(scope=s["scope"], run=s["run"], live=data, items=items, warnings=warnings, issues=issues,
               counts={**live_counts, **{"file."+k: v for k, v in file_counts.items()}},
               fileIndex=files, parametersList=compare(s, {**data, "container": inv["parameters"]}, params, issue, cached))
    inv["report"] = render(inv)
    families = {}

    def family(name, ids, size, **totals):
        families[name] = dict(ids=ids, estimate=size, counts=totals)
    iam_counts = {}
    if data.get("keycloak", {}).get("mode") == "postgres":
        iam_counts = {"keycloak." + k: live_counts.get("keycloak." + k, 0) for k in live.IAM_TABLES}
    family("postgres", ["capture.postgres"] if binding else ["capture.postgres", "capture.iam"],
           pg_bytes, databases=pg_count, **iam_counts)
    if not inv.get("etcdMode"):
        family("etcd", ["capture.etcd"], inv["etcdBytes"], snapshots=1)
    family("docker-inventory", ["capture.docker", "capture.iam"] if binding else ["capture.docker"],
           len(canonical(inv)) + (binding["bytes"] if binding else 0),
           containers=len(inv["containers"]), volumes=len(inv["volumes"]), localImages=len(local),
           parameters=len(inv["parametersList"]), items=len(items))
    for i, image in enumerate(local, 1):
        family(f"images-{i}", ["capture.images"], inv["images"][image]["size"], images=1)
    family("host-files", ["capture.bind-sources"], 10240 + sum(
        2048 + row["state"][3] for row in files.values()), files=len(files))
    total = sum(f["estimate"] for f in families.values())
    # Apply validates the checkpoint and reserves space for the remaining families only.
    resuming = any((output / name).exists() for name in ("manifest.partial.json", "manifest.json"))
    if not resuming and shutil.disk_usage(output if output.exists() else output.parent).free < cfg["minFreeMiB"] * MIB + total:
        issue(output, "Spazio libero insufficiente", "Liberare spazio o selezionare una destinazione diversa")
    if not resuming and total > cfg["maxTotalGiB"] * GIB:
        issue("maxTotalGiB", "Stima superiore al limite", "Verificare spazio e limite totale")
    inv["report"] = render(inv)
    plan = dict(version="2", commit=commit, bootId=host.boot_id(), profileSha256=sha(canonical(cfg)),
                registerSha256=sha(canonical(entries)), inventory=inv, files=files, localImages=local,
                families=families, excluded=[], reasons=sorted(reasons), unclassified=unknown, estimatedBytes=total)
    plan["payloads"] = payloads
    plan["decision"] = decision(plan, cfg)
    return plan, sha(canonical(plan["decision"]))


def member_index(files):
    """Public manifest references. Names and raw content digests stay in encrypted fileIndex."""
    return {file_ref(name): sha(canonical([name, row])) for name, row in files.items()}


def reconcile(inv, opened, doc):
    require(not any(i["blocking"] for i in inv.get("issues", [])), "HELD_INVENTORY")
    require(doc.get("etcdMode") == inv.get("etcdMode"), "ETCD_MODE_CHANGED")
    if inv.get("etcdMode") == "logical-d072":
        require(any(i["object"] == "etcd" and i["reason"].startswith("D072") for i in inv["issues"]),
                "MISSING_ETCD_EXCLUSION")
    expected = counts(inv["live"])
    require(set(inv["parameters"]) == {c["name"] for c in inv["containers"]}, "CONTAINER_CENSUS")
    for item in inv["items"]:
        if item["kind"] == "file" and (item["class"] in ("configurazione", "prova") or
                                       inv["scope"] == "completo" and item["class"] == "dati"):
            require(item["name"] in inv["fileIndex"], "MISSING_FILE")
    for name in ("postgres", "host-files", "docker-inventory"):
        require(name in opened, "MISSING_ARCHIVE")
    for key, n in doc["archives"]["postgres"]["counts"].items():
        if key.startswith("keycloak."):
            require(expected.get(key) == n, "IAM_DUMP_CHANGED_OR_INCOMPLETE")
    index = inv["fileIndex"]
    if doc.get("sealed"):
        from .apply import extra_index, layer_index
        require(layer_index(inv) == doc["archives"]["docker-inventory"]["layers"], "LAYER_INDEX_CHANGED")
        copy = live.CopyIndex(index)
        with opened["postgres"].open("rb") as stream:
            for line in stream:
                copy.line(line)
        require(copy.finish(inv["live"].get("tables", {})) == doc["archives"]["postgres"]["tables"],
                "SQL_INDEX_CHANGED")
        require(extra_index(inv) == doc["archives"]["docker-inventory"]["extra"], "ETCD_INDEX_CHANGED")
        embedded = inv["live"]["keycloak"].get("mode") == "iam-data"
        require(embedded == ("capture.iam" in doc["archives"]["docker-inventory"]["ids"]), "IAM_BINDING")
        if embedded:
            require(inv.get("iamExport") and all(r.get("realm") == k and r.get("clients")
                    for k, r in inv["iamExport"].items()), "IAM_EXPORT_MISSING")
    members = doc["archives"]["host-files"].get("members")
    if members is not None:
        require(members == member_index(index), "CENSUS_MISMATCH")
    require(inv["report"] == render(inv) and inv["scope"] == doc["scope"] and inv["run"] == doc["run"],
            "REPORT_CHANGED")
    with tarfile.open(opened["host-files"], "r:") as tar:
        seen = set()
        for m in tar:
            row = index["/" + m.name] if "/" + m.name in index else index[m.name.replace("/", os.sep)]
            mode = row["state"][0]
            require(m.name not in seen and m.size == row["state"][3] and m.linkname == row["link"]
                    and m.isfile() == stat.S_ISREG(mode) and m.isdir() == stat.S_ISDIR(mode)
                    and m.issym() == stat.S_ISLNK(mode),
                    "CENSUS_MISMATCH")
            seen.add(m.name)
            if m.isfile():
                require(hashlib.file_digest(tar.extractfile(m), "sha256").hexdigest() == row["sha256"],
                        "FILE_HASH_CHANGED")
                if m.size or "issues" in inv:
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
