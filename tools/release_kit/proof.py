"""Offline checks for whole files. The caller has already hashed every object."""
import json
import re

from . import gitproof


def public_images(lock):
    refs = dict(lock.get("images", {}))
    if postgres := lock.get("sha256", {}).get("postgres"):
        refs["postgres"] = "postgis/postgis@sha256:" + postgres
    return refs


def deliveries(plan):
    """ZIPs pinned by the lock. The v2 Gateway publication is checked by replay.server_files."""
    lock = plan.get("lock", {})
    for module, (repo, rev, *_) in lock.get("runs", {}).items():
        keys = ["m8"] if module == "gateway" else [module]
        if module == "mcp":
            keys.append("evidence")
        for key in keys:
            pin = lock.get("sha256", {}).get(key)
            if pin:
                name = "installation/m8.zip" if key == "m8" else f"installation/d213/new/inbox/{pin}.zip"
                yield name, (repo, rev, pin)
    if sea := plan.get("seaweed"):
        yield "installation/seaweed.zip", ("ouf-deploy", sea["producerCommit"],
                                            sea["producerArtifact"]["digest"].removeprefix("sha256:"))


def binding(row, digest):
    return [row["origin"], row.get("pinned"), row.get("imageId"), digest]


def public_files(rows, path, plan, check):
    """Bind each receipt to its own logical path, never to an alias of the object."""
    lock = plan.get("lock", {})
    runs = dict(lock.get("runs", {}), installation=("ouf-deploy", plan.get("deploy")))
    by_name = {r["name"]: r for r in rows}
    public = set()
    repositories = set()
    for module, (repo, rev, *_) in runs.items():
        evidence = by_name.get(f"proofs/{module}/git.json")
        if (not evidence or evidence["module"] != module
                or evidence["commit"] != rev or evidence["origin"] != repo):
            continue
        blobs = gitproof.verify(json.loads(path(evidence).read_bytes()), repo, rev)
        if not blobs:
            continue
        repositories.add(repo)
        deploy = module == "installation"
        prefix = "deploy-sources/" if deploy else f"sources/{module}/"
        for name, row in by_name.items():
            if row["module"] != module or row["commit"] != rev or row["origin"] != repo:
                continue
            if name.startswith(prefix):
                rel = name[len(prefix):]
            elif deploy and name in ("OUF_KIT_VERSIONE.md", "INSTALLARE_OUF.md"):
                rel = "docs/" + name
            else:
                continue
            expected = blobs.get(rel.encode())
            if expected:
                with path(row).open("rb") as stream:
                    if (row["size"], gitproof.blob_id(stream, row["size"])) == expected:
                        public.add(name)

    for name, (repo, rev, pin) in deliveries(plan):
        row = by_name.get(name)
        if row and row["module"] == "installation":
            check(row["sha256"] == pin, row)
            if row["origin"] == repo and row["commit"] == rev and repo in repositories:
                public.add(name)

    images = {"images/" + key + ".tar": pin for key, pin in public_images(lock).items()}
    for module in {r["module"] for r in rows}:
        receipt = by_name.get(f"proofs/{module}/registry.json")
        if not receipt or receipt["module"] != module:
            continue
        for name, expected in json.loads(path(receipt).read_bytes()).items():
            row = by_name.get(name)
            if not row or row["module"] != module:
                continue
            if module == "images":
                pin = row.get("pinned", "")
                if name in images:
                    check(row["origin"] == pin == images[name], row)
                elif re.fullmatch(r"images/base-[0-9]+\.tar", name):
                    check(row["origin"] in (pin, pin.partition("@")[0]), row)
                else:
                    continue
                check(re.fullmatch(r".+@sha256:[a-f0-9]{64}", pin) and row.get("imageId"), row)
            elif not name.startswith(f"dependencies/{module}/") or not row["origin"].startswith(
                    ("https://repo.maven.apache.org/maven2/", "https://proxy.golang.org/",
                     "https://registry.npmjs.org/", "https://pypi.org/pypi/")):
                continue
            check(expected == binding(row, row["sha256"]), row)
            public.add(name)
    # Only byte-identical copies at the corresponding A5 paths.
    for name in list(public):
        if name.startswith("installation/d213/new/inbox/"):
            alias = "server/inbox/" + name.rsplit("/", 1)[1]
        elif name == "installation/m8.zip":
            alias = "server/inbox/" + by_name[name]["sha256"] + ".zip"
        elif name.startswith("images/"):
            alias = "server/immagini/" + name.split("/",1)[1]
        else:
            continue
        if alias in by_name and by_name[alias]["module"] == "installation" and (
                by_name[alias]["sha256"] == by_name[name]["sha256"]):
            public.add(alias)
    return public
