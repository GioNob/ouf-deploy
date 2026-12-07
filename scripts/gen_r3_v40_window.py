#!/usr/bin/env python3
"""Seal the D-115 controller closure and render site-specific R3 v40 books."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import gen_r3_runbook_delivery as generation

OPERATE = "ops/vps/r3-operate.sh"
ISSUE = "scripts/issue-semantic-provider-operation-authorization.py"
UPGRADE = "scripts/upgrade-semantic-provider-r3.py"
TEMPLATE = "ops/vps/r3-v40-adapter-transition.sh.in"
LOCK_SOURCE = "a2efdf8268602e35bb97c31577e74ac28f6f9ff1"
LOCK_BOOK = "2df57942183078d68c1ad9af479ac80b1e815c13"
EXTRA = {
    "scripts/prepare-semantic-provider-a2-20261113.py",
    "tools/semantic_application_cutover/engine_creation.py",
}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pin(value, length=64):
    need(re.fullmatch(rf"[0-9a-f]{{{length}}}", value) and value != "0" * length, "FULL_DIGEST_REQUIRED")
    return value


def sha_manifest(source):
    return "".join(f"{digest(raw)}  {name}\n" for name, raw in sorted(source.items())).encode("ascii")


def book_binding(git, commit):
    raw = git.read(OPERATE)
    source, = generation.PIN.findall(raw.decode("utf-8"))
    pin(source, 40)
    return {"artifactCommit": commit, "sourceCommit": source, "sha256": digest(raw)}


def lock_pin():
    with generation.git_sources(LOCK_BOOK) as g:
        binding = book_binding(g, LOCK_BOOK)
    need(binding["sourceCommit"] == LOCK_SOURCE, "REVIEWED_STOP_BOOK_DRIFT")
    return binding


def delivery(checkout, output, hosted, use_lock, *, origin=39):
    """Use the ordinary book's exact fetch closure, overlaid with the reviewed D-115 blobs."""
    need(type(origin) is int and origin in (39, 41), "ORIGIN_SEQUENCE_DRIFT")
    preparer = "scripts/prepare-r3-v40-window.py"
    with generation.git_sources(checkout) as g:
        book = g.read(OPERATE).decode("utf-8")
        # Include the lock-fix source book even if protected main contains a
        # later book regeneration. Its fetches must belong to its own C= pin.
        if use_lock:
            with generation.git_sources(LOCK_BOOK) as lock:
                book = lock.read(OPERATE).decode("utf-8")
        source, = generation.PIN.findall(book)
        fetches = dict(generation.FETCH.findall(book))
        need(bool(fetches), "R3_CLOSURE_REQUIRED")
        with generation.git_sources(source) as git:
            files = {path: git.read(path) for path in fetches}
            need(all(digest(raw) == fetches[path] for path, raw in files.items()), "BOOK_SOURCE_PIN_DRIFT")
        files.update({path: g.read(path) for path in EXTRA})
        if origin == 41:
            path = "tools/semantic_provider_r3/semantic_t2.py"
            files[path] = g.read(path)
            files[preparer] = g.read(preparer)
    stager = runpy.run_path(str(ROOT / "scripts/stage-r3-v40-adapter-controllers.py"))
    overlay = stager["candidate_sources"]()
    # The historical ZIP predates the operator correction. The v42 producer
    # stages the same pinned bytes as this delivery.
    producer = json.loads(stager["PINS"].read_bytes())["producerControllerDigests"] if origin == 39 else {}
    need(producer.keys() <= overlay.keys()
         and all(digest((hosted / path).read_bytes()) == producer.get(path, digest(raw))
                 for path, raw in overlay.items()),
         "HOSTED_D115_CONTROLLER_DRIFT")
    files.update(overlay)
    need({ISSUE, UPGRADE, TEMPLATE, "tools/semantic_provider_r3/semantic_identity_v25.py"} <= files.keys(),
         "R3_D115_CLOSURE_INCOMPLETE")
    if origin == 39:
        files[preparer] = (ROOT / preparer).read_bytes().replace(b"\r\n", b"\n")
    manifest = sha_manifest(files)
    output.mkdir(mode=0o700)
    stager["write_sources"](output, files | {"SHA256SUMS": manifest})
    return {"status": "V40_DELIVERY_SEALED", "delivery": str(output), "sha256": digest(manifest),
            "controllerBaseCommit": source, "checkoutCommit": checkout, "files": len(files)}


def absolute(value):
    need(re.fullmatch(r"/[A-Za-z0-9_.+/-]+", value) and Path(value).as_posix() == value
         and ".." not in value.split("/"), "LITERAL_ABSOLUTE_PATH_REQUIRED")
    return value


def render(template, entry, python, delivery_root, manifest_sha, inputs, site_args):
    need(entry in (ISSUE, UPGRADE), "UNEXPECTED_BOOK_ENTRY")
    substitutions = {
        "ENTRYPOINT": entry, "PYTHON": absolute(python["path"]), "PYTHON_SHA256": pin(python["sha256"]),
        "DELIVERY_ROOT": absolute(delivery_root), "DELIVERY_MANIFEST_SHA256": pin(manifest_sha),
        "R3_INPUTS": absolute(inputs["path"]), "R3_INPUTS_SHA256": pin(inputs["sha256"]),
        "SITE_ARGUMENTS": shlex.join(site_args),
    }
    keys = re.findall(r"@([A-Z_0-9]+)@", template)
    need(len(keys) == len(substitutions) and set(keys) == substitutions.keys(), "TEMPLATE_SLOTS_DRIFT")
    return re.sub(r"@([A-Z_0-9]+)@", lambda m: substitutions[m[1]], template).encode("utf-8")


def flags(**arguments):
    return [word for key, value in arguments.items()
            for word in ("--" + key.replace("_", "-"), str(value))]


def bound_flags(key, binding):
    return flags(**{key: absolute(binding["path"]), key + "_sha256": pin(binding["sha256"])})


def books(site, root, manifest_sha, mode, issued_at, output, *, resume=False, origin=None):
    pin(manifest_sha)
    closure = root / "SHA256SUMS"
    need(digest(closure.read_bytes()) == manifest_sha, "DELIVERY_SHA_DRIFT")
    raw = (root / TEMPLATE).read_bytes()
    need(f"{digest(raw)}  {TEMPLATE}" in closure.read_text(encoding="ascii").splitlines(), "TEMPLATE_HASH_DRIFT")
    work = Path(site["work"])
    selected = site.get("originSequence", 39)
    origin = selected if origin is None else origin
    need(type(origin) is int and origin == selected and 1 <= origin <= 254, "ORIGIN_SEQUENCE_DRIFT")
    seq = origin + {"forward": 1, "return": 2}[mode]
    index = work / mode / "inputs.json"
    index_raw = index.read_bytes()
    if "originSequence" in site:
        transition = json.loads(index_raw)["files"]["adapterTransition"]
        transition_raw = Path(absolute(transition["path"])).read_bytes()
        need(digest(transition_raw) == pin(transition["sha256"])
             and json.loads(transition_raw)["origin"]["sequence"] == origin, "ORIGIN_SEQUENCE_DRIFT")
    inputs = {"path": str(index), "sha256": digest(index_raw)}
    tables = site["tableNames"]
    need(set(tables) == {"adapter", "southbound"}
         and all(re.fullmatch("[A-Za-z0-9_]+", v) for v in tables.values()), "EXACT_R3_TABLES_REQUIRED")
    common = ["--table-name", *[f"{role}={tables[role]}" for role in sorted(tables)],
              *flags(install_root=absolute(site["installRoot"]), issued_at=issued_at)]
    authority = site["authorityProfile"]
    authority_raw = Path(absolute(authority["path"])).read_bytes()
    need(digest(authority_raw) == pin(authority["sha256"]), "AUTHORITY_PROFILE_DRIFT")
    key_paths = sorted({absolute(row["path"]) for row in json.loads(authority_raw)["keyBindings"].values()})
    need(bool(key_paths), "AUTHORITY_KEY_PATH_EXCLUSIONS_REQUIRED")
    issue = [*common, *bound_flags("authority_profile", authority),
             *flags(output_directory=str(work / f"issue-{seq}")),
             *[word for path in key_paths for word in ("--private-key-path", path)]]
    upgrade = [*common, *bound_flags("docker", site["docker"]), *bound_flags("systemctl", site["systemctl"]),
               *flags(wrapper=absolute(site["wrapper"]), current_wrapper_sha256=pin(site["wrapperSha256"]),
                      lock=absolute(site["commonLock"]), docker_socket=site["docker"]["socket"],
                      output_directory=str(work / f"upgrade-{seq}"))]
    if resume:
        upgrade.append("--resume-adapter-switch")
    entries = [(f"upgrade-{seq}-resume.sh", UPGRADE, upgrade)] if resume else [
        (f"issue-{seq}.sh", ISSUE, issue), (f"upgrade-{seq}.sh", UPGRADE, upgrade)]
    files = {name: render(raw.decode("utf-8"), entry, site["python"], str(root), manifest_sha, inputs, args)
             for name, entry, args in entries}
    output.mkdir(mode=0o700)
    for name, content in (files | {"SHA256SUMS": sha_manifest(files)}).items():
        with (output / name).open("xb") as stream:
            stream.write(content)
    return {"status": "V40_BOOKS_RENDERED", "direction": mode, "sequence": seq, "inputs": inputs,
            "books": {key: digest(value) for key, value in files.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    stage = actions.add_parser("delivery")
    stage.add_argument("commit")
    stage.add_argument("hosted_controllers", type=Path)
    stage.add_argument("output", type=Path)
    stage.add_argument("--with-272", action="store_true")
    stage.add_argument("--origin", type=int, choices=(39, 41), default=39)
    profile = actions.add_parser("profile-pins")
    profile.add_argument("main_commit")
    profile.add_argument("--with-272", action="store_true")
    book = actions.add_parser("books")
    book.add_argument("site", type=Path)
    book.add_argument("site_sha256")
    book.add_argument("delivery", type=Path)
    book.add_argument("manifest_sha256")
    book.add_argument("direction", choices=("forward", "return"))
    book.add_argument("issued_at", type=int)
    book.add_argument("output", type=Path)
    book.add_argument("--resume", action="store_true")
    book.add_argument("--origin", type=int, help="Origin sequence bound by the site selection (historical default 39)")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "delivery":
            result = delivery(pin(args.commit, 40), args.output, args.hosted_controllers, args.with_272,
                              origin=args.origin)
        elif args.action == "profile-pins":
            result = {"commit": pin(args.main_commit, 40)}
            if args.with_272:
                result["runbooks"] = {"stop-38": lock_pin()}
        else:
            raw = args.site.read_bytes()
            need(digest(raw) == pin(args.site_sha256), "SITE_SELECTION_DRIFT")
            result = books(json.loads(raw), args.delivery, args.manifest_sha256, args.direction,
                           args.issued_at, args.output, resume=args.resume, origin=args.origin)
        print(json.dumps(result, sort_keys=True))
    except Exception as error:
        parser.exit(1, (str(error) if type(error) is ValueError and re.fullmatch(r"[A-Z0-9_]+", str(error))
                        else "V40_DELIVERY_OR_BOOK_INPUT_FAILED") + "\n")


if __name__ == "__main__":
    main()
