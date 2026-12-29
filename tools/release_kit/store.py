"""Atomic module checkpoints and an exact, content-addressed distribution."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile

from . import proof, safety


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


def validate(root, rows):
    seen = set()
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


def audit(root, rows, plan, *, proofs=None):
    # All object digests must have been checked before consulting any evidence.
    if proofs is None:
        proofs = proof.Proofs(rows, lambda r: root / location(r), plan)
    problems = []

    def report(module, name, trail, rule):
        inside = " > ".join(map(safety.label, trail)) or "-"
        problems.append(f"modulo={safety.label(module)} file={safety.label(name)} interno={inside} regola={rule}")

    for rule in sorted(safety.rules(encode(plan))):
        report("kit", "manifest.json", ("plan",), rule)
    for row in rows:
        module, name = row["module"], row["name"]
        for rule in sorted(safety.rules(encode(row))):
            report(module, name, ("manifest.json",), rule)
        source = proofs.public.get(name)
        if source and source != "go.sum:zip":
            continue
        # A second top-level use of the very same object still needs its
        # own evidence. Inspect such aliases independently, as before.
        members = proofs.members
        if row["sha256"] in members.get(row["size"], ()):
            members = None
        layers = proofs.layers if module in ("installation", "images") and "imageId" in row else ((), ())
        git_blobs = None if name.startswith(("installation/", "data/")) else proofs.git_blobs
        for trail, rule in safety.findings(root / location(row), name, layers,
                                           proven_members=bool(source), members=members, git_blobs=git_blobs):
            report(module, name, trail, rule)
    if problems:
        raise Invalid("Contenuto non distribuibile\n" + "\n".join(problems))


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


def record(work, plan, specs, capture, repeat=None):
    work.mkdir(parents=True, exist_ok=True)
    (work / "objects").mkdir(exist_ok=True)
    pin = work / "plan.json"
    if not pin.exists():
        atomic(pin, encode(plan))
    require(pin.read_bytes() == encode(plan), "Versione o ricette cambiate, usare una nuova cartella")
    def path(row):
        return work / location(row)

    proofs = proof.Proofs([], path, plan)
    seen = set()
    deferred = []
    if repeat is not None:
        require(repeat in specs and (work / (repeat + ".pending.json")).is_file(),
                "Si può ripetere solo il modulo fermo")
    for module, (commit, origin) in specs.items():
        marker = work / (module + ".json")
        pending = work / (module + ".pending.json")
        if marker.exists():
            batch = json.loads(marker.read_bytes())
        else:
            if not pending.exists() or repeat == module:
                print("Registra", module, flush=True)
                with tempfile.TemporaryDirectory(dir=work) as tmp:
                    entry = Record(work, module, commit, origin)
                    capture(entry, Path(tmp))
                    require(entry.rows, "Modulo vuoto")
                    atomic(pending, encode(entry.rows))
            batch = json.loads(pending.read_bytes())
        require(batch and all(r["module"] == module for r in batch), "Modulo incoerente")
        validate(work, batch)
        require(not seen.intersection(r["name"] for r in batch), "Riga duplicata")
        seen.update(r["name"] for r in batch)
        proofs.add(batch, path, plan)
        if not marker.exists():
            # Keep collection order and its atomic checkpoint. Public bases
            # are needed immediately for builds. Our deliveries need all locks.
            if module == "installation" or (module == "images" and any(
                    "imageId" in r and "pinned" not in r for r in batch)):
                deferred.append((pending, marker, batch))
                continue
            print("Controlla", module, flush=True)
            audit(work, batch, plan, proofs=proofs)
            pending.replace(marker)
    if deferred:
        rows = [r for _, _, batch in deferred for r in batch]
        for _, marker, _ in deferred:
            print("Controlla", marker.stem, flush=True)
        audit(work, rows, plan, proofs=proofs)
        for pending, marker, _ in deferred:
            pending.replace(marker)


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
    completeness(manifest)
    if dest.exists():
        require(read(dest, completeness) == manifest, "Destinazione diversa")
        return
    validate(work, rows)
    audit(work, rows, plan)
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
    audit(root, manifest["files"], manifest["plan"])
    return manifest


def restore(root, rows, dest, prefix):
    for r in rows:
        if r["name"].startswith(prefix + "/"):
            path = dest / relative(r["name"][len(prefix)+1:])
            path.parent.mkdir(parents=True, exist_ok=True)
            with (root / location(r)).open("rb") as src, path.open("xb") as out:
                shutil.copyfileobj(src, out)
            path.chmod(0o755 if r["executable"] else 0o644)
