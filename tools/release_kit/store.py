"""Atomic module checkpoints and an exact, content-addressed distribution."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile

from .safety import check_file, check_bytes


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Invalid(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def regular(path):
    require(path.is_file() and not path.is_symlink(), "File assente o non regolare")


def relative(name):
    p = PurePosixPath(name)
    require(p.parts and not p.is_absolute() and ".." not in p.parts and str(p) == name
            and not re.search(r"[:\\\x00-\x1f]", name), "Percorso non ammesso")
    return p


def files(root):
    require(root.is_dir() and not root.is_symlink(), "Cartella mancante")
    for p in sorted(root.rglob("*")):
        require(not p.is_symlink(), "Link non ammesso")
        if not p.is_dir():
            regular(p)
            yield p


def atomic(path, data):
    tmp = path.with_suffix(".part")
    tmp.write_bytes(data)
    tmp.replace(path)


def location(row):
    if row["name"] in ("ouf-kit.pyz", "OUF_KIT_VERSIONE.md"):
        return row["name"]
    return "objects/" + row["sha256"]


def checksums(manifest):
    hashes = {location(r): r["sha256"] for r in manifest["files"]}
    hashes["manifest.json"] = hashlib.sha256(encode(manifest)).hexdigest()
    return "".join(f"{h}  {p}\n" for p, h in sorted(hashes.items())).encode()


def validate(root, rows, *, scan=False):
    seen = set()
    scanned = set()
    for r in rows:
        name = r["name"]
        relative(name)
        require(name not in seen and r["phase"] in ("costruzione", "installazione", "esercizio", "verifica")
                and r["platform"] == "linux/amd64" and r["origin"] and r["module"]
                and re.fullmatch("[a-f0-9]{40}", r["commit"]) and re.fullmatch("[a-f0-9]{64}", r["sha256"])
                and type(r["size"]) is int and r["size"] >= 0 and type(r["executable"]) is bool
                and "license" in r and "version" in r, "Riga non valida o duplicata")
        seen.add(name)
        path = root / location(r)
        regular(path)
        require(path.stat().st_size == r["size"] and sha(path) == r["sha256"],
                "Impronta o dimensione discordante " + r["sha256"])
        key = (r["sha256"], PurePosixPath(name).name)
        if scan and key not in scanned:
            try:
                check_file(path, name)
            except ValueError as exc:
                raise Invalid("Contenuto non distribuibile " + r["module"] + " " + r["sha256"]) from exc
            scanned.add(key)


class Record:
    def __init__(self, work, module, commit, origin):
        self.work, self.module, self.commit, self.origin = work, module, commit, origin
        self.rows = []

    def add(self, path, name, phase="costruzione", **metadata):
        regular(path)
        relative(name)
        row = dict(name=name, module=self.module, origin=self.origin, commit=self.commit,
                   version=None, license=None, platform="linux/amd64", phase=phase,
                   executable=bool(path.stat().st_mode & stat.S_IXUSR),
                   size=path.stat().st_size, sha256=sha(path))
        row.update(metadata)
        target = self.work / location(row)
        if not target.exists():
            tmp = target.with_suffix(".part")
            shutil.copyfile(path, tmp)
            tmp.replace(target)
        self.rows.append(row)

    def tree(self, directory, prefix, phase="costruzione", **metadata):
        for p in files(directory):
            self.add(p, prefix + "/" + p.relative_to(directory).as_posix(), phase, **metadata)


def record(work, plan, specs, capture):
    work.mkdir(parents=True, exist_ok=True)
    (work / "objects").mkdir(exist_ok=True)
    pin = work / "plan.json"
    if not pin.exists():
        atomic(pin, encode(plan))
    require(pin.read_bytes() == encode(plan), "Versione o ricette cambiate, usare una nuova cartella")
    for module, (commit, origin) in specs.items():
        marker = work / (module + ".json")
        if marker.exists():
            validate(work, json.loads(marker.read_bytes()))
            continue
        print("Registra", module, flush=True)
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            entry = Record(work, module, commit, origin)
            capture(entry, Path(tmp))
            require(entry.rows, "Modulo vuoto")
            validate(work, entry.rows)
            atomic(marker, encode(entry.rows))


def close(work, dest, specs, completeness):
    plan = json.loads((work / "plan.json").read_bytes())
    rows = []
    for module in specs:
        marker = work / (module + ".json")
        require(marker.is_file(), "Registrazione incompleta " + module)
        batch = json.loads(marker.read_bytes())
        require(batch and all(r["module"] == module for r in batch), "Modulo incoerente")
        rows.extend(batch)
    rows.sort(key=lambda r: r["name"])
    manifest = dict(plan=plan, files=rows)
    check_bytes(encode(manifest))
    completeness(manifest)
    if dest.exists():
        require(read(dest, completeness) == manifest, "Destinazione diversa")
        return
    validate(work, rows, scan=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp) / "kit"
        (stage / "objects").mkdir(parents=True)
        for key in sorted({location(r) for r in rows}):
            try:
                os.link(work / key, stage / key)
            except OSError:
                shutil.copyfile(work / key, stage / key)
        (stage / "manifest.json").write_bytes(encode(manifest))
        (stage / "SHA256SUMS").write_bytes(checksums(manifest))
        stage.rename(dest)


def read(root, completeness):
    actual = {p.relative_to(root).as_posix() for p in files(root)}
    require({"manifest.json", "SHA256SUMS"} <= actual, "Kit non chiuso")
    raw = (root / "manifest.json").read_bytes()
    manifest = json.loads(raw)
    require(isinstance(manifest, dict) and set(manifest) == {"plan", "files"} and
            isinstance(manifest["files"], list) and manifest["files"], "Formato distinta non valido")
    require(raw == encode(manifest) and (root / "SHA256SUMS").read_bytes() == checksums(manifest),
            "Distinta o SHA256SUMS alterati")
    require(actual == {"manifest.json", "SHA256SUMS"} | {location(r) for r in manifest["files"]},
            "Kit incompleto o file estranei")
    validate(root, manifest["files"])
    completeness(manifest)
    return manifest


def restore(root, rows, dest, prefix):
    for r in rows:
        if r["name"].startswith(prefix + "/"):
            path = dest / relative(r["name"][len(prefix)+1:])
            path.parent.mkdir(parents=True, exist_ok=True)
            with (root / location(r)).open("rb") as src, path.open("xb") as out:
                shutil.copyfileobj(src, out)
            path.chmod(0o755 if r["executable"] else 0o644)
