"""Offline provenance. Only locked inputs and recomputed digests can exempt payloads."""
import base64
import hashlib
import json
from pathlib import PurePosixPath
import re
import tarfile
import zipfile
import zlib

from . import gitproof

HEX = re.compile("[0-9a-f]{64}")
ALGORITHMS = {"sha256", "sha384", "sha512"}
GO_CACHE = "cache/download/"


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def json_object(data):
    try:
        value = json.loads(data)
        if isinstance(value, dict):
            return value
    except ValueError:
        pass
    return {}


def go_sums(data):
    sums = {}
    for line in data.decode(errors="replace").splitlines():
        fields = line.split()
        if len(fields) != 3 or not fields[2].startswith("h1:"):
            continue
        module, version, expected = fields
        mod = version.endswith("/go.mod")
        version = version.removesuffix("/go.mod")
        key = module + "/@v/" + version + (".mod" if mod else ".zip")
        escaped = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), key)
        sums[GO_CACHE + escaped] = (module + "@" + version + "/", expected)
    return sums


def hash1(entries):
    # golang.org/x/mod/sumdb/dirhash.Hash1. A .mod is a single virtual file.
    h = hashlib.sha256()
    for name in sorted(entries):
        h.update(f"{entries[name]}  {name}\n".encode())
    return "h1:" + base64.b64encode(h.digest()).decode()


def go_zip(path, prefix, expected):
    entries = {}
    sizes = {}
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                name = info.filename
                if (not name.startswith(prefix) or name in entries or "\n" in name
                        or name != info.orig_filename or ".." in name.split("/")):
                    return {}
                with archive.open(info) as member:
                    entries[name] = hashlib.file_digest(member, "sha256").hexdigest()
                    sizes[name] = info.file_size
    except (ValueError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error):
        return {}
    if hash1(entries) != expected:
        return {}
    escaped = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), prefix)
    return {escaped + n[len(prefix):]: (sizes[n], h) for n, h in entries.items()}


def npm_sums(data):
    packages = json_object(data).get("packages")
    if not isinstance(packages, dict):
        return
    for package in packages.values():
        if not isinstance(package, dict) or not str(package.get("resolved", "")).startswith("https://registry.npmjs.org/"):
            continue
        algorithm, _, encoded = str(package.get("integrity", "")).partition("-")
        if algorithm not in ALGORITHMS:
            continue
        try:
            key = base64.b64decode(encoded, validate=True).hex()
        except ValueError:
            continue
        yield (f"_cacache/content-v2/{algorithm}/{key[:2]}/{key[2:4]}/{key[4:]}",
               algorithm, key, package)


def normalized(name):
    return re.sub("[-_.]+", "-", name).lower()


def wheel_sums(data):
    hashes = {}
    for line in re.sub(rb"\\\r?\n", b" ", data).decode(errors="replace").splitlines():
        line = line.partition("#")[0]
        req = re.match(r"\s*([\w.-]+)\s*==\s*([\w.+!-]+)(?=\s|;|$)", line)
        if req:
            key = normalized(req[1]), req[2].lower()
            hashes.setdefault(key, set()).update(re.findall(
                r"(?:^|\s)--hash[= ](sha256|sha384|sha512):([0-9a-f]+)(?=\s|$)", line))
    return hashes


def maven_artifact(rel):
    # Strict Central layout. Never send arbitrary filenames, queries or local state.
    parts = rel.split("/")
    if len(parts) < 4 or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]*", p) for p in parts):
        return False
    artifact, version, file = parts[-3:]
    return (not version.endswith("-SNAPSHOT") and file.endswith((".jar", ".pom"))
            and (PurePosixPath(file).stem == artifact + "-" + version
                 or file.startswith(artifact + "-" + version + "-")))


def public_images(lock):
    refs = dict(lock.get("images", {}))
    if postgres := lock.get("sha256", {}).get("postgres"):
        refs["postgres"] = "postgis/postgis@sha256:" + postgres
    return refs


def sha_id(value):
    if isinstance(value, str) and value.startswith("sha256:") and HEX.fullmatch(value[7:]):
        return value[7:]


def platform_manifest(index):
    for desc in index.get("manifests", []):
        platform = desc.get("platform", {})
        if platform.get("os") == "linux" and platform.get("architecture") == "amd64":
            return sha_id(desc.get("digest"))


def image_layers(lock, objects, bases=()):
    """Traverse registry index -> platform manifest -> compressed blobs and config diff_ids."""
    raw, expanded = set(), set()
    pins = set(public_images(lock).values())
    # Public build tags are resolved in acquisition and frozen separately from docker-save.
    frozen = json_object(objects.get("proofs/images/bases.json", b""))
    for ref, pin in bases:
        if (isinstance(pin, str) and frozen.get(ref) == pin
                and (pin == ref if "@" in ref else pin.startswith(ref + "@sha256:"))):
            pins.add(pin)

    def document(key):
        if key:
            data = objects.get(f"proofs/images/{key}.json")
            if data and hashlib.sha256(data).hexdigest() == key:
                return json_object(data)
        return {}

    for pin in pins:
        try:
            manifest = document(sha_id(pin.partition("@")[2]))
            if "manifests" in manifest:
                manifest = document(platform_manifest(manifest))
            if manifest.get("schemaVersion") != 2:
                continue
            keys = [sha_id(desc.get("digest")) for desc in manifest["layers"]]
            if not keys or None in keys:
                continue
            raw.update(keys)
            config = document(sha_id(manifest["config"]["digest"]))
            root = config.get("rootfs", {})
            diffs = [sha_id(d) for d in root.get("diff_ids", [])]
            if root.get("type") == "layers" and len(diffs) == len(keys) and None not in diffs:
                expanded.update(diffs)
        except (TypeError, KeyError, AttributeError):
            continue
    return raw, expanded


def package_files(path, source):
    """Only original regular files from a fully authenticated distribution."""
    try:
        if source == "requirements":
            with zipfile.ZipFile(path) as wheel:
                for info in wheel.infolist():
                    if not info.is_dir():
                        with wheel.open(info) as member:
                            yield info.file_size, hashlib.file_digest(member, "sha256").hexdigest()
        elif source == "package-lock.json":
            with tarfile.open(path, "r|gz") as archive:
                for info in archive:
                    if info.isfile():
                        with archive.extractfile(info) as member:
                            yield info.size, hashlib.file_digest(member, "sha256").hexdigest()
    except (ValueError, RuntimeError, EOFError, zipfile.BadZipFile, tarfile.TarError, zlib.error):
        return


class Proofs:
    """Row privileges stay local. Members may reuse only authenticated bytes."""

    def __init__(self, rows, path, plan):
        self.public = {}
        self.members = {}
        self.git_blobs = {}
        self.layers = (set(), set())
        self.add(rows, path, plan)

    def remember(self, size, sha):
        self.members.setdefault(size, set()).add(sha)

    def sources(self, module, own, path, plan):
        deploy = module == "installation"
        if deploy:
            repo, rev = "ouf-deploy", plan.get("deploy")
            prefix = "deploy-sources/"
        else:
            run = plan.get("lock", {}).get("runs", {}).get(module)
            if not run:
                return
            repo, rev = run[:2]
            prefix = f"sources/{module}/"
        evidence = own.get(f"proofs/{module}/git.json")
        if not evidence or evidence["commit"] != rev or evidence["origin"] != repo:
            return
        blobs = gitproof.verify(json_object(path(evidence).read_bytes()), repo, rev)
        for size, oid in blobs.values():
            self.git_blobs.setdefault(size, set()).add(oid)
        for name, row in own.items():
            if row["commit"] != rev or row["origin"] != repo:
                continue
            if name.startswith(prefix):
                rel = name[len(prefix):]
            elif deploy and name == "OUF_KIT_VERSIONE.md":
                rel = "docs/" + name
            else:
                continue
            expected = blobs.get(rel.encode())
            if expected:
                with path(row).open("rb") as stream:
                    if (row["size"], gitproof.blob_id(stream, row["size"])) == expected:
                        self.public[name] = "git"

    def add(self, rows, path, plan):
        # Called only after store.validate, including on checkpoint resume.
        lock = plan.get("lock", {})
        docs = {r["name"]: path(r).read_bytes() for r in rows
                if r["module"] == "images" and r["name"].startswith("proofs/images/")}
        bases = [(r["origin"], r.get("pinned")) for r in rows if r["module"] == "images"
                 and re.fullmatch(r"images/base-[0-9]+\.tar", r["name"]) and r["phase"] == "costruzione"]
        if docs:
            self.layers = image_layers(lock, docs, bases)
        for module in {r["module"] for r in rows}:
            own = {r["name"]: r for r in rows if r["module"] == module}
            self.sources(module, own, path, plan)
            if "runs" in lock and module not in lock["runs"]:
                continue
            commit = lock.get("runs", {}).get(module, [None, None])[1]

            def read(name):
                row = own.get(name)
                if row and (not commit or row["commit"] == commit):
                    return path(row).read_bytes()
                return b""

            src = f"sources/{module}/"
            deps = f"dependencies/{module}/"
            for rel, (prefix, expected) in go_sums(read(src + "go.sum")).items():
                name = deps + "go/" + rel
                if name not in own:
                    continue
                if rel.endswith(".mod"):
                    if hash1({"go.mod": own[name]["sha256"]}) == expected:
                        self.public[name] = "go.sum"
                    continue
                entries = go_zip(path(own[name]), prefix, expected)
                if entries:
                    self.public[name] = "go.sum:zip"
                    for member, (size, h) in entries.items():
                        self.remember(size, h)
                        key = deps + "go/" + member
                        if key in own and own[key]["sha256"] == h:
                            self.public[key] = "go.sum"

            for rel, algorithm, key, _ in npm_sums(read(src + "tooling/package-lock.json")):
                name = deps + "npm/" + rel
                if name in own and digest(path(own[name]), algorithm) == key:
                    self.public[name] = "package-lock.json"

            wheels = wheel_sums(read(src + "deploy/authority/requirements-authority.txt"))
            central = json_object(read(f"proofs/{module}/central.json"))
            for name, row in own.items():
                if name.startswith(deps + "wheels/") and name.endswith(".whl"):
                    rel = name.removeprefix(deps + "wheels/")
                    parts = rel.split("-")
                    if "/" not in rel and len(parts) >= 5:
                        for algo, h in wheels.get((normalized(parts[0]), parts[1].lower()), ()):
                            if digest(path(row), algo) == h:
                                self.public[name] = "requirements"
                if name.startswith(deps + "maven/"):
                    rel = name.removeprefix(deps + "maven/")
                    fixed = lock.get("maven", {})
                    if maven_artifact(rel) and row["sha256"] == fixed.get(rel, central.get(rel)):
                        self.public[name] = "maven" if rel in fixed else "central"

        for row in rows:
            source = self.public.get(row["name"])
            # h1 covers file contents and paths, never the ZIP envelope.
            if source and source not in ("go.sum:zip", "git"):
                self.remember(row["size"], row["sha256"])
                for size, sha in package_files(path(row), source):
                    self.remember(size, sha)
