"""Read-only reconciliation of a reviewed Spring/Flyway launch."""
import json
import os
import re
import stat
import subprocess
from urllib.parse import urlsplit
import zipfile
import zlib
from contextlib import ExitStack
from .contract import Held, digest, jar_name, matches, require


HISTORY_QUERY = """SELECT json_build_object('databaseOid',(SELECT oid::text FROM pg_database WHERE datname=current_database()),
'history',(SELECT json_agg(json_build_object('version',version,'script',script,'type',type,
'checksum',checksum,'success',success) ORDER BY installed_rank) FROM :"schema".flyway_schema_history))"""

SQL = f"""BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
{HISTORY_QUERY};
ROLLBACK;"""


def flyway_checksum(raw):
    """Flyway ChecksumCalculator: first BOM removed, CR/LF excluded, signed CRC32."""
    text = raw.decode('utf-8')
    if text.startswith('\ufeff'):
        text = text[1:]
    value = 0
    for line in re.split(r'\r\n|\n|\r', text):
        value = zlib.crc32(line.encode('utf-8'), value)
    return value if value < 2**31 else value-2**32


def migration_version(name):
    match = re.fullmatch(r'V([0-9]+(?:[._][0-9]+)*)__([A-Za-z0-9_-]+)\.sql', name)
    require(match is not None, 'REPEATABLE_OR_CUSTOM_MIGRATION_REQUIRES_REVIEW')
    return match[1].replace('_','.')


def java_migrations(jar, *, scripts=None, locations="classpath:db/migration", source=None):
    """Reconcile the executable and its manifest class path as one inventory."""
    rows = []
    with zipfile.ZipFile(jar) as archive:
        inventory = MigrationInventory(locations)
        inventory.collect(archive, source)
        require(inventory.found == inventory.paths, 'BOUNDED_PACKAGED_MIGRATIONS_REQUIRED')
        for member, payload in inventory.members:
            name = member.filename.split('/')[-1]
            version = migration_version(name)
            raw = archive.read(member) if payload is None else payload
            if scripts is not None:
                scripts[name] = raw
            rows.append({'version':version,'script':name,'type':'SQL',
                         'checksum':flyway_checksum(raw),'success':True})
    rows.sort(key=lambda r:tuple(int(v) for v in r['version'].split('.')))
    require(len({version_key(r['version']) for r in rows}) == len(rows), 'DUPLICATE_MIGRATION_VERSION_DENIED')
    return rows


def inventory(doc, *, scripts=None, locations="classpath:db/migration", jar_digest=None):
    origin = jar_name(doc["Config"]["Cmd"])
    with ExitStack() as stack:
        flags = os.O_RDONLY | os.O_DIRECTORY
        root = os.open(f"/proc/{doc['State']['Pid']}/root", flags)
        stack.callback(os.close, root)
        app = os.open("app", flags | os.O_NOFOLLOW, dir_fd=root)
        stack.callback(os.close, app)
        fd = os.open(origin, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=app)

        # Keep /app pinned until all manifest references have been read.
        # The gate has not yet exec'd Java. Never follow links out of its root.
        jar = stack.enter_context(os.fdopen(fd, "rb"))
        source = (app, origin)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_JAR_BYTES, "FLYWAY_JAR_UNPROVEN")
        if jar_digest is not None:
            from .contract import checksum
            jar_digest.append(checksum(jar))
            jar.seek(0)
        return java_migrations(jar, scripts=scripts, locations=locations, source=source)


def canonical_property(name):
    return re.sub(r"[._-]", "", name).lower()


def check_application_json(raw, binding, values=None):
    """Check Spring's nested and dotted properties without exporting keys or values."""
    denied = "FLYWAY_DATASOURCE_UNPROVEN"

    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), denied)
        return obj

    def invalid_constant(_):
        raise Held(denied)

    protected = ("springdatasource", "springflyway", "springconfig", "springprofiles",
                 "springapplicationjson", "springmain", "springautoconfigure", "springjndi",
                 canonical_property(binding["urlEnv"]), canonical_property(binding["userEnv"]))

    def walk(obj, prefix):
        for key, value in obj.items():
            require(matches(r"[a-zA-Z0-9_.-]+", key), denied)
            path = prefix + canonical_property(key)
            require(not path.startswith(protected), denied)
            if isinstance(value, dict):
                walk(value, path)

    try:
        obj = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
        require(isinstance(obj, dict), denied)
        return checked_spring_properties(obj, binding, values, walk)
    except (ValueError, RecursionError):
        raise Held(denied) from None


def datasource(binding, config, *, predecessor):
    env = [v.split("=", 1) for v in config["Env"] if "=" in v]
    values = dict(env)
    require(len(env) == len(values), "FLYWAY_DATASOURCE_UNPROVEN")
    options = jvm_options(values, config["Cmd"])
    allowed = location_keys(binding, config["Env"], values, predecessor)
    args = config["Cmd"]
    if binding.get("effectiveDatasource") == "profile-env" or pinned_peer(binding, values):
        allowed.update(("SPRING_CONFIG_ADDITIONAL_LOCATION", "SPRING_APPLICATION_JSON"))
        if "SPRING_APPLICATION_JSON" in values:
            check_application_json(values["SPRING_APPLICATION_JSON"], binding, values)
        if values.get("SPRING_FLYWAY_ENABLED") in (("true", "false") if predecessor else ("true",)):
            allowed.add("SPRING_FLYWAY_ENABLED")
        if predecessor:
            args = [arg for arg in args if arg != "--spring.flyway.enabled=false"]
        # Reject aliases that Spring could resolve differently from the literal
        # environment keys used for the read-only PostgreSQL connection.
        names = (binding["urlEnv"], binding["userEnv"])
        direct = allowed | set(names) | {"SPRING_DATASOURCE_URL", "SPRING_DATASOURCE_USERNAME",
                                        "SPRING_DATASOURCE_PASSWORD"}
        sensitive = ("springdatasource", "springflyway", "springconfig", "springprofiles", "springapplicationjson",
                     *(canonical_property(k) for k in names))
        require(all(k in direct or not canonical_property(k).startswith(sensitive) for k in values),
                "FLYWAY_DATASOURCE_UNPROVEN")
        require(not any(canonical_property(arg.partition("=")[0].removeprefix("-D")).startswith(sensitive)
                        for arg in args), "FLYWAY_DATASOURCE_UNPROVEN")
        require(not any(prefix in canonical_property(option) for option in options for prefix in sensitive),
                "FLYWAY_DATASOURCE_UNPROVEN")
    selectors = ("SPRING_CONFIG_", "SPRING_PROFILES_", "SPRING_FLYWAY_")
    require(not any(v and k not in allowed and (k.startswith(selectors) or k == "SPRING_APPLICATION_JSON")
                    for k, v in values.items()) and not any("spring." in arg.lower() for arg in [*args, *options]),
            "FLYWAY_DATASOURCE_UNPROVEN")
    require(all(not key.startswith("SPRING_DATASOURCE_") or key in
                ("SPRING_DATASOURCE_URL", "SPRING_DATASOURCE_USERNAME", "SPRING_DATASOURCE_PASSWORD")
                for key in values), "FLYWAY_DATASOURCE_UNPROVEN")
    jdbc = values.get(binding["urlEnv"], "")
    user = values.get(binding["userEnv"], "")
    require(jdbc.startswith("jdbc:postgresql://") and matches(r"[a-z_][a-z0-9_]{0,62}", user)
            and values.get("SPRING_DATASOURCE_URL", jdbc) == jdbc
            and values.get("SPRING_DATASOURCE_USERNAME", user) == user, "FLYWAY_DATASOURCE_UNPROVEN")
    url = urlsplit(jdbc[5:])
    require(valid_query(binding, url.query) and not url.fragment and not url.username
            and not url.password and matches(r"/[a-z_][a-z0-9_]{0,62}", url.path)
            and binding.get("database", url.path[1:]) == url.path[1:], "FLYWAY_DATASOURCE_UNPROVEN")
    return url, user


def observe(rt, candidate, *, predecessor=False, binding=None, observer=None):
    binding = binding or rt.p["migration"].get("flyway")
    if binding is None:
        require(rt.p["module"] == "onboarding" and rt.flyway_peer, "FLYWAY_BINDING_UNPROVEN")
        binding = dict(rt.flyway_peer, urlEnv="OUF_ONB_DB_URL", userEnv="OUF_ONB_DB_USER", schema="ouf_onboarding")
    url, user, observer = reader(binding, candidate["Config"], predecessor, observer)
    pg = rt.inspect(binding["postgresCid"])
    nets = {ep["NetworkID"] for ep in candidate["NetworkSettings"]["Networks"].values()}
    require(pg["Id"] == binding["postgresCid"] and pg["State"]["Running"] and any(
        ep["NetworkID"] in nets and url.hostname in
        [pg["Name"].lstrip("/"), ep["IPAddress"], *(ep.get("Aliases") or [])]
        for ep in pg["NetworkSettings"]["Networks"].values()), "FLYWAY_POSTGRES_CHANGED")
    args = ["/usr/bin/docker", "--host", "unix://" + rt.p["dockerSocket"], "exec", "-i", *(["-u", "postgres"] if observer == "postgres" else []), pg["Id"],
            "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-h", binding["socket"], "-p", str(url.port or 5432),
            "-v", "schema=" + binding["schema"], "-U", observer or user, "-d", url.path[1:]]
    result = subprocess.run(args, input=SQL.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=12)
    require(result.returncode == 0 and 0 < len(result.stdout) <= 1 << 20, "FLYWAY_READ_FAILED")
    facts = json.loads(result.stdout)
    rows = facts["history"]
    require(facts["databaseOid"] and isinstance(rows, list) and len(rows) <= 256
            and all(r["success"] is True and r["type"] in ("SCHEMA", "BASELINE", "SQL") for r in rows),
            "FLYWAY_HISTORY_UNPROVEN")
    return {"peer": pg["Id"], "db": facts["databaseOid"], "history": rows}


def baseline(current):
    rows = current["history"]
    return {"peer": current["peer"], "db": current["db"], "count": len(rows), "before": digest(rows)}


def checkpoint(rt, candidate):
    jars = [] if rt.p.get("sameSchema") and rt.p["module"] == "semantic" else None
    expected = reviewed_inventory(candidate, rt.p["migration"].get("flyway", {}), jar_digest=jars)
    current = observe(rt, candidate)
    rows = current["history"]
    sql = [r for r in rows if r["type"] == "SQL"]
    require(sql == expected[:len(sql)], "FLYWAY_BASELINE_CHANGED")
    pending = expected[len(sql):]
    proof = {**baseline(current), "after": digest(rows + pending)}
    if jars is not None:
        proof["jarSha256"], = jars
    if "flyway" in rt.p["migration"]:
        proof["pending"] = pending
    return proof


def verify(rt, candidate, proof, *, predecessor=False):
    current = observe(rt, candidate, predecessor=predecessor)
    rows = current["history"]
    require(current["peer"] == proof["peer"] and current["db"] == proof["db"] and
            digest(rows[:proof["count"]]) == proof["before"] and digest(rows) == proof["after"],
            "FLYWAY_HISTORY_UNPROVEN")


MAX_JAR_BYTES = 512 << 20
MAX_MANIFEST_MAIN_BYTES = 1 << 20


def jvm_options(values, command):
    def checked(source):
        # JVM option parsing joins quoted fragments even inside a key.
        # Check conservatively without expanding files or invoking a shell.
        plain = source.replace('"', "").replace("'", "")
        for token in plain.split():
            require(not token.startswith("@") and token.partition("=")[0] not in
                    ("-XX:VMOptionsFile", "-XX:Flags"), "FLYWAY_DATASOURCE_UNPROVEN")
        return plain

    for arg in command:
        checked(arg)
    return [checked(values.get(k, ""))
            for k in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JAVA_OPTS")]


def classpath_roots(locations):
    """Only literal, disjoint directories below the packaged application classes."""
    denied = "FLYWAY_DATASOURCE_UNPROVEN"
    require(isinstance(locations, str), denied)
    entries = locations.split(",")
    require(len(entries) <= 256, denied)
    roots = set()
    for entry in entries:
        require(matches(r"classpath:[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", entry), denied)
        root = entry.removeprefix("classpath:")
        require(root not in roots and not any(root.startswith(other + "/") or other.startswith(root + "/")
                                              for other in roots), denied)
        roots.add(root)
    return roots


def location_keys(binding, env, values, predecessor):
    key = "SPRING_FLYWAY_LOCATIONS"
    denied = "FLYWAY_DATASOURCE_UNPROVEN"
    require(key not in env, denied)  # A bare key removes an image default.
    if "locations" not in binding:
        require(key not in values, denied)
        return set()
    require(binding.get("effectiveDatasource") == "profile-env", denied)
    classpath_roots(binding["locations"])
    # The retained container may still use the original classpath default.
    if not predecessor or key in values:
        require(values.get(key) == binding["locations"], denied)
    return {key}


def manifest_references(archive, member, origin):
    # Only the main section affects the class path. Bound decompression even
    # for signed JARs with large per-entry sections after the first blank line.
    with archive.open(member) as stream:
        data = stream.read(MAX_MANIFEST_MAIN_BYTES + 1)
    main, separator, _ = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").partition(b"\n\n")
    require(separator or len(data) <= MAX_MANIFEST_MAIN_BYTES, "FLYWAY_JAR_UNPROVEN")
    # The first space of a continuation line is not part of the value.
    directory = origin[:origin.rfind("/") + 1]
    references = set()
    for line in main.replace(b"\n ", b"").split(b"\n"):
        name, _, value = line.partition(b":")
        if name.lower() != b"class-path":
            continue
        for token in value.split():
            # Only literal relative URL paths. No scheme, authority, escapes,
            # traversal, query or fragment. Canonicalize ./ before cycle checks.
            parts = token.split(b"/")
            require(all(re.fullmatch(rb"[A-Za-z0-9._+~-]+", p) and p != b".." for p in parts)
                    and parts[-1] != b".", "FLYWAY_INVENTORY_CHANGED")
            relative = "/".join(p.decode("ascii") for p in parts if p != b".")
            references.add(directory + relative)
    return references


def open_relative(app, name):
    """Walk validated components under the pinned application, never a host path."""
    directory = app
    try:
        *folders, leaf = name.split("/")
        for folder in folders:
            child = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            if directory != app:
                os.close(directory)
            directory = child
        fd = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        return os.fdopen(fd, "rb")
    finally:
        if directory != app:
            os.close(directory)


def check_cycles(graph):
    from graphlib import CycleError, TopologicalSorter
    try:
        TopologicalSorter(graph).prepare()
    except CycleError:
        raise Held("FLYWAY_INVENTORY_CHANGED") from None


class MigrationInventory:
    """Share script and archive budgets across the entire class path."""

    def __init__(self, locations):
        self.paths = classpath_roots(locations)
        self.roots = {path: path for path in self.paths}
        self.roots.update({"BOOT-INF/classes/" + path: path for path in self.paths})
        self.prefixes = tuple(root + "/" for root in self.roots)
        self.plain = tuple(path + "/" for path in self.paths)
        self.found = set()
        self.members = []
        self.sql_bytes = 0
        self.remaining = MAX_JAR_BYTES

    def scan(self, archive, origin, *, executable=False):
        references = set()
        for member in archive.infolist():
            if member.is_dir():
                continue
            path = member.filename
            if path.upper() == "META-INF/MANIFEST.MF":
                references.update(manifest_references(archive, member, origin))
            if path.startswith("META-INF/versions/"):
                logical = re.sub(r"^META-INF/versions/[0-9]+/", "", path)
                require(not logical.startswith(self.prefixes), "FLYWAY_INVENTORY_CHANGED")
            if not path.startswith(self.prefixes):
                continue
            require(not (executable and path.startswith(self.plain)), "FLYWAY_INVENTORY_CHANGED")
            parent = path.rpartition("/")[0]
            require(parent in self.roots, "FLYWAY_INVENTORY_CHANGED")
            self.found.add(self.roots[parent])
            self.sql_bytes += member.file_size
            require(len(self.members) < 256 and self.sql_bytes <= 8388608, "BOUNDED_PACKAGED_MIGRATIONS_REQUIRED")
            # Libraries close immediately. Defer executable reads to the legacy
            # reader, preserving its I/O diagnostics for unchanged releases.
            self.members.append((member, None if executable else archive.read(member)))
        return references

    def dependency(self, stream, size, name):
        self.remaining -= size
        require(size > 0 and self.remaining >= 0, "FLYWAY_JAR_UNPROVEN")
        with zipfile.ZipFile(stream) as archive:
            return self.scan(archive, name)

    def boot_libraries(self, archive):
        # A nested JAR's siblings live in the enclosing ZIP, not on disk.
        graph = {}
        referenced = set()
        contributors = set()
        for member in archive.infolist():
            name = member.filename
            if member.is_dir() or not name.startswith("BOOT-INF/lib/"):
                continue
            require(name not in graph, "FLYWAY_INVENTORY_CHANGED")
            before = len(self.members)
            with archive.open(member) as stream:
                graph[name] = self.dependency(stream, member.file_size, name)
            if len(self.members) != before:
                contributors.add(name)
        # References resolve only inside this ZIP. Libraries still name versions that
        # the build replaced: an entry that is not there cannot bring migrations.
        for name in graph:
            graph[name] &= graph.keys()
            referenced.update(graph[name])
        # Retain the existing prohibition on implicit extra Boot resources.
        require(contributors <= referenced, "FLYWAY_INVENTORY_CHANGED")
        if referenced:
            check_cycles(graph)

    def collect(self, archive, source):
        try:
            with ExitStack() as stack:
                filename = archive.filename if isinstance(archive.filename, str) else ""
                app, origin = source or (None, os.path.basename(filename))
                pending = self.scan(archive, origin, executable=True)
                self.boot_libraries(archive)
                if not pending:
                    return
                if app is None:
                    require(filename and hasattr(os, "O_NOFOLLOW"), "FLYWAY_INVENTORY_CHANGED")
                    app = os.open(os.path.dirname(filename) or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    stack.callback(os.close, app)
                require(origin not in pending, "FLYWAY_INVENTORY_CHANGED")
                graph = {origin: pending.copy()}
                while pending:
                    name = pending.pop()
                    with open_relative(app, name) as stream:
                        info = os.fstat(stream.fileno())
                        require(stat.S_ISREG(info.st_mode), "FLYWAY_JAR_UNPROVEN")
                        graph[name] = self.dependency(stream, info.st_size, name)
                    pending.update(graph[name] - graph.keys())
                check_cycles(graph)
        except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, EOFError, zlib.error):
            raise Held("FLYWAY_JAR_UNPROVEN") from None


def version_key(version):
    # Flyway compares numeric components and ignores trailing zero components.
    parts = [int(n) for n in version.split(".")]
    while len(parts) > 1 and not parts[-1]:
        parts.pop()
    return tuple(parts)


def reviewed_inventory(candidate, binding, *, jar_digest=None):
    options = {} if jar_digest is None else dict(jar_digest=jar_digest)
    rows = inventory(candidate, locations=binding.get("locations", "classpath:db/migration"), **options)
    if "expectedTail" in binding:
        tail = binding["expectedTail"]
        require(isinstance(tail, list) and 0 < len(tail) <= len(rows), "FLYWAY_INVENTORY_CHANGED")
        for pin, row in zip(tail, rows[-len(tail):]):
            require(isinstance(pin, dict) and set(pin) in ({"version"}, {"version", "checksum"})
                    and pin["version"] == row["version"] and ("checksum" not in pin or
                    type(pin["checksum"]) is int and pin["checksum"] == row["checksum"]),
                    "FLYWAY_INVENTORY_CHANGED")
    return rows


def valid_query(binding, query):
    schema = "currentSchema=" + binding["schema"]
    if binding.get("generationPeer"):
        return query in ("sslmode=verify-full", schema + "&sslmode=verify-full")
    return query in ("", schema, "sslmode=verify-full", schema + "&sslmode=verify-full")


def spring_properties(binding, values):
    url = values[binding["urlEnv"]]
    user = values[binding["userEnv"]]
    # In file mode all three properties are exact configtree leaves.
    key = binding.get("passwordEnv", binding["urlEnv"][:-3] + "PASSWORD")
    files = binding.get("passwordFiles", False)
    require(type(files) is bool and files == (key not in values), "FLYWAY_DATASOURCE_UNPROVEN")
    auth = {} if files else {"password": values[key]}
    pool = {"jdbc-url": url, "username": user, **auth}
    return {"datasource": dict(url=url, username=user, hikari=pool, **auth),
            "flyway": dict(url=url, user=user, **auth)}


def checked_spring_properties(obj, binding, values, walk):
    # A subsequent ordinary release may inherit exactly the two generated
    # sections. All other JSON, including dotted aliases, follows the old rules.
    spring = obj.get("spring")
    pinned = bool(values and isinstance(spring, dict) and spring.keys() >= {"datasource", "flyway"})
    if pinned:
        url = values.get(binding["urlEnv"], "")
        require("sslmode=verify-full" in url.partition("?")[2].split("&")
                and binding["userEnv"] in values, "FLYWAY_DATASOURCE_UNPROVEN")
        for key, expected in spring_properties(binding, values).items():
            require(spring.pop(key) == expected, "FLYWAY_DATASOURCE_UNPROVEN")
    walk(obj, "")
    return obj, pinned


def pinned_peer(binding, values):
    raw = values.get("SPRING_APPLICATION_JSON")
    if not raw or "sslmode=verify-full" not in values.get(binding["urlEnv"], "").partition("?")[2].split("&"):
        return False
    # Reject duplicates, aliases and any partial or altered pin first.
    _, pinned = check_application_json(raw, binding, values)
    return pinned


def reader(binding, config, predecessor, observer):
    url, user = datasource(binding, config, predecessor=predecessor)
    values = dict(item.split("=", 1) for item in config["Env"] if "=" in item)
    if observer is None and pinned_peer(binding, values):
        # The dedicated cluster permits only postgres via local peer. SQL
        # remains the fixed read-only history query on the bound CID.
        observer = "postgres"
    return url, user, observer
