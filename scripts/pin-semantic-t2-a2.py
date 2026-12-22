#!/usr/bin/env python3
"""Compute A2 book pins for Semantic T2 or the D-107 quota window."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys


OPS = ("start", "stop", "probe", "issue", "upgrade")
ACTIVATION_BASE = 40
MAX_CHAIN = 256
RELEASE_BOOKS = {"delivery", "python", "site", "d042", "volatileSource"}
ROLES = {f"{op}-{head}": (op, head) for head in (40, 41, 42) for op in OPS
         if head != 40 or op in ("start", "stop", "probe")}
HISTORICAL = {f"{op}-{head}" for op in OPS
              for head in range(28 if op in ("issue", "upgrade") else 27, 41)}
ADAPTER_ROLES = {f"{op}-{head}": (op, head) for head in (42, 43) for op in ("start", "stop", "probe")}
ADAPTER_PROFILE_ROLES = (HISTORICAL | ROLES.keys() | ADAPTER_ROLES.keys()) - {"issue-42", "upgrade-42"}
QUOTA_ROLES = {f"{op}-{head}": (op, head) for head in (43, 44) for op in OPS if head == 44 or op in ("issue", "upgrade")}


class Held(ValueError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Held("PROFILE_PIN_ARGUMENTS_REQUIRED")


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
             "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"})


def commit(repo, value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{40}", value) or value == "0" * 40:
        raise Held("EXACT_COMMIT_REQUIRED")
    try:
        if git(repo, "cat-file", "-t", value).strip() != b"commit":
            raise Held("EXACT_COMMIT_REQUIRED")
    except subprocess.CalledProcessError:
        raise Held("COMMIT_NOT_AVAILABLE_LOCALLY") from None
    return value


def release_wrapper(body, revision, digest, op, head):
    wrapper = (body.replace("@SOURCE_COMMIT@", revision).replace("@MANIFEST_SHA256@", digest)
               .replace("@SEQUENCE@", str(head)).replace("@OPERATION@", op))
    if op == "issue":
        wrapper = wrapper.replace(
            "  1:plan) ;;\n", '  1:plan) ;;\n  4:adopt-plan) ;;\n', 1)
    return wrapper.encode("ascii")


def release_delivery(repo, revision, origin, generator, sources):
    """Render new dispatches over the existing sealed T2 delivery format."""
    roles = release_roles(origin)
    template = "ops/vps/r3-semantic-t2.sh.in"
    # Check the renderer and its working-tree inputs. Payload modules
    # come entirely from the pinned revision, including historical A.
    checked = ("scripts/gen_r3_runbook_delivery.py", "scripts/stage-r3-v40-adapter-controllers.py",
               "scripts/semantic_t2_book_sources.py", template, "ops/vps/r3-operate.sh",
               "ops/vps/r3-issue-v40.sh", "ops/vps/r3-upgrade-v40.sh")
    # Historical sealed releases are reproduced by the reviewed local
    # renderer in legacy mode. Never execute renderer code from a payload.
    legacy = b'def quota_pair_origin(' not in sources.read("tools/semantic_provider_r3/semantic_t2.py")
    # LF source hashes of the two historical renderers, independent of site pins.
    historical = {
        "scripts/gen_r3_runbook_delivery.py": "8a4adae6c23072d117b2add8c06d2239ddb0fefc69b0a2a551f4403c0c27e0f2",
        "scripts/semantic_t2_book_sources.py": "7ac654f2865570e0ffb656ed95aeb585f470853f0dcbb8b8eac21a1238cd5fc7",
    }
    for path in checked:
        pinned = sources.read(path)
        if legacy and path in historical and hashlib.sha256(pinned).hexdigest() == historical[path]:
            continue
        local = (repo / path).read_bytes().replace(b"\r\n", b"\n")
        if path == "ops/vps/r3-operate.sh" and local != pinned:
            # Keep the entire sealed shell and ordered list of paths. Only
            # the commit and hashes may advance. Read blobs, never execute a
            # composer selected by a working-tree book.
            pins = generator["PIN"].findall(local.decode("utf-8"))
            if len(pins) != 1:
                raise Held("SEMANTIC_T2_RELEASE_SOURCE_DRIFT")
            template = generator["replace_once"](generator["PIN"], "C=" + pins[0], pinned.decode("utf-8"))
            with generator["git_sources"](pins[0]) as current:
                def fetch(match):
                    name = match[1]
                    return f"  fetch {name} {hashlib.sha256(current.read(name)).hexdigest()}"
                pinned = generator["FETCH"].sub(fetch, template).encode()
        if local != pinned:
            raise Held("SEMANTIC_T2_RELEASE_SOURCE_DRIFT")
    delivery = generator["semantic_t2_delivery"](
        sources, {path: sources.read(path) for path in generator["HISTORICAL_T2"]}, release=True)
    return release_wrappers(sources, revision, roles, delivery), delivery


def release_wrappers(sources, revision, roles, delivery):
    body = sources.read("ops/vps/r3-semantic-t2.sh.in").decode("ascii")
    digest = hashlib.sha256(delivery["SHA256SUMS"]).hexdigest()
    return {f"r3-{op}-v{head}.sh": release_wrapper(body, revision, digest, op, head)
            for op, head in roles.values() if op in ("issue", "upgrade")}


def reviewed_delivery(repo, revision, origin):
    generator = runpy.run_path(str(repo / "scripts/gen_r3_runbook_delivery.py"))
    with generator["git_sources"](revision) as sources:
        return release_delivery(repo, revision, origin, generator, sources)


def render_release(argv):
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--origin", required=True, type=int)
    parser.add_argument("--books", required=True, type=Path)
    parser.add_argument("--delivery", required=True, type=Path)
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[1]
    revision = commit(repo, args.source_commit)
    books, delivery = args.books.resolve(), args.delivery.resolve()
    if (books.exists() or delivery.exists() or books.is_relative_to(delivery)
            or delivery.is_relative_to(books)):
        raise Held("SEMANTIC_T2_RELEASE_DIRECTORY_REQUIRED")
    generator = runpy.run_path(str(repo / "scripts/gen_r3_runbook_delivery.py"))
    with generator["git_sources"](revision) as sources:
        wrappers, files = release_delivery(repo, revision, args.origin, generator, sources)
    generator["write_delivery"](delivery, files)
    generator["write_delivery"](books, wrappers)
    print(json.dumps({"status": "SEMANTIC_T2_RELEASE_BOOKS_PREPARED",
                      "sha256": hashlib.sha256(files["SHA256SUMS"]).hexdigest()}))
    return 0


def release_roles(origin):
    if type(origin) is not int or not ACTIVATION_BASE < origin <= MAX_CHAIN - 2:
        raise Held("SEMANTIC_T2_RELEASE_ORIGIN_REQUIRED")
    return {f"{op}-{head}": (op, head) for head in (origin + 1, origin + 2) for op in OPS}


def pins(repo, profile, artifacts, deploy, *, quota=False, adapter_window=False,
         origin=None, release_books=None, retire_return=None, state=None):
    def check(ok, code):
        if not ok:
            raise Held(code)

    rules = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/privileged_executor/semantic_t2_install_books.py"))
    model = rules["row_profile"](profile, check)
    base = profile["semanticT2Base"]
    installed = profile["runbooks"]
    step = release_books.get("rowRoles") if isinstance(release_books, dict) else None
    replacing, activating = step == rules["STEP_A"], step == rules["STEP_B"]
    if step is not None:
        check((replacing or activating) and type(origin) is int and retire_return is not None, rules["ROW_DRIFT"])
    else:
        check(model is None, rules["ROW_DRIFT"])
    repeat_row = step is not None and f"retiredReturn{origin + 1}" in base
    if activating:
        prior = base["releases"].get(str(origin - 1), {})
        check(model is not None and model["enabled"] == repeat_row and f"retiredReturn{origin}" in base
              and prior.get("rowRoles") == rules["STEP_A"] and "rowModelReplacement" in prior, rules["HISTORY"])
    if replacing:
        check(repeat_row or model is None, rules["ROW_DRIFT"])
    release = origin is not None
    if retire_return is not None and not release:
        raise Held("SEMANTIC_T2_RETIREMENT_PROFILE")
    retired_roles = set()
    retirement = {}
    if release:
        roles = release_roles(origin)
        required_books = RELEASE_BOOKS | ({"rowRoles"} if step else set())
        if isinstance(release_books, dict) and "quotaPair" in release_books:
            check(activating, rules["ROW_DRIFT"])
            required_books = required_books | {"quotaPair"}
        if retire_return is not None:
            key = f"retiredReturn{origin + 1}"
            retired_roles = {f"{op}-{origin + 1}" for op in ("issue", "upgrade")}
            if activating and "quotaPair" in release_books:
                retired_roles.add(f"start-{origin + 1}")
            required = retired_roles | {f"{op}-{origin}" for op in ("issue", "upgrade")}
            stamps = {"completedForwardSha256", "authorizationSha256", "signatureSha256"}
            if (not isinstance(retire_return, dict) or set(retire_return) != stamps | {"inputs", "metadata"}
                    or not all(isinstance(retire_return[k], str) and re.fullmatch("[0-9a-f]{64}", retire_return[k])
                               for k in stamps)
                    or origin <= ACTIVATION_BASE + 1 or str(origin - 1) not in base.get("releases", {})
                    or (not repeat_row and (str(origin) in base["releases"] or key in base))
                    or not required <= installed.keys()):
                raise Held("SEMANTIC_T2_RETIREMENT_PROFILE")
            if repeat_row and activating:
                displaced = base["releases"][str(origin)]["retiredPins"]
                check(base["releases"][str(origin)] == {**release_books, "retiredPins": displaced} and base[key] == retire_return
                      and profile["commit"] == deploy and roles.keys() <= installed.keys(), rules["HISTORY"])
            elif repeat_row:
                prior = base["releases"].get(str(origin), {})
                proof = prior.get("rowModelReplacement")
                check(model is not None and type(proof) is dict and type(release_books) is dict
                      and prior == {**release_books, "rowModelReplacement": proof}
                      and base[key] == retire_return and profile["commit"] == deploy
                      and roles.keys() <= installed.keys(), rules["HISTORY"])
            retirement[key] = retire_return
        check(step is not None or origin not in rules["LEGACY_EXCLUDED"], rules["ROW_DRIFT"])
        expected = set(installed)
        if (not {f"{op}-{origin}" for op in ("start", "stop", "probe")} <= expected
                or not isinstance(release_books, dict)
                or set(release_books) != required_books):
            raise Held("SEMANTIC_T2_RELEASE_PROFILE_REQUIRED")
    elif quota:
        roles, expected = QUOTA_ROLES, ADAPTER_PROFILE_ROLES
    elif adapter_window:
        roles, expected = ADAPTER_ROLES, HISTORICAL | ROLES.keys()
    else:
        roles, expected = ROLES, HISTORICAL
    reuse = {role for role, (op, _) in roles.items()
             if release and role in installed and op in ("start", "stop", "probe")}
    if not set(roles) - reuse <= set(artifacts) <= set(roles) or set(installed) != expected:
        raise Held("R3_QUOTA_BOOK_SET_REQUIRED" if quota else "SEMANTIC_T2_BOOK_SET_REQUIRED")
    historical = {f"retiredReturn{n + 1}" for n in range(ACTIVATION_BASE + 2, MAX_CHAIN - 1)
                  if str(n - 1) in base.get("releases", {}) and str(n) in base["releases"]}
    if set(base) - {"books", "releases"} - historical != {
        "authoritySha256", "returnArchiveSha256", "wrapper", "upgradeReceipt", "startReceipt",
        "d042", "volatileSource",
    } or not profile.get("nextSuccessorImage") or not profile.get("semanticDatabase"):
        raise Held("SEMANTIC_T2_PROFILE_REQUIRED")
    if replacing or activating:
        binding = release_books["site"]
        raw = Path(binding["path"]).read_bytes()
        check(hashlib.sha256(raw).hexdigest() == binding["sha256"], "SEMANTIC_ROW_MODEL_DRIFT")
        site = json.loads(raw, object_pairs_hook=rules["unique"])
        rules["row_commitment"](site.get("rowModel"), check)
        rules["quota_pair"](release_books, origin, site, check)
        check(site["rowModel"]["origin"] == origin and site["rowModel"]["roles"] == step, rules["ROW_DRIFT"])
        def safe(path):
            check(path.is_absolute() and path.resolve(strict=True) == path, rules["HISTORY"])

        first = None
        if activating:
            prior = base["releases"][str(origin - 1)]["site"]
            raw = Path(prior["path"]).read_bytes()
            check(hashlib.sha256(raw).hexdigest() == prior["sha256"], rules["HISTORY"])
            first = json.loads(raw, object_pairs_hook=rules["unique"])
            if not repeat_row:
                check(state is not None and state.is_absolute(), rules["HISTORY"])
                if "imageChange" in site["rowModel"]:
                    pair = site["rowModel"]["imageChange"]
                    profile = dict(profile, nextSuccessorImage=rules["successor_spec"](profile["nextSuccessorImage"], pair, check),
                                   semantic=dict(profile["semantic"], imageChange=pair))
                rules["check_activation"](first, site, retire_return, profile["nextSuccessorImage"], state, check, safe)
                inputs = retire_return["inputs"]
                profile = {
                    **profile,
                    "probe": {**profile["probe"], "C_R3_INPUTS": inputs["path"], "C_R3_INPUTS_SHA256": inputs["sha256"]},
                    "semantic": {**profile["semantic"], "rowModel": site["rowModel"]["after"],
                                 "discoveryDrain": site["rowModel"]["discoveryDrain"],
                                 "ontopia": site["rowModel"]["ontopia"], "additions": site["rowModel"]["additions"]},
                }
        elif model is None:
            profile = {**profile, "semantic": {**profile.get("semantic", {}), "rowModel": site["rowModel"]["after"],
                                               "discoveryDrain": site["rowModel"]["discoveryDrain"]}}
        rules["check_row_site"](site, profile, check)
        chain = Path(profile["installRoot"]) / "authorization"
        rules["check_signed_origin"](site, retire_return, chain, check, safe, previous=first)
        if not repeat_row:
            rules["vacant_pair"](chain, origin, check)
            if "quotaPair" in release_books:
                rules["unused_start"](state, first, site, origin, check, safe)
        custody = Path(site["custody"])
        manifest = (custody / "ontopia-manifest.json").read_bytes() if activating else None
        rules["qualification"]((custody / "qualification.json").read_bytes(), site["rowModel"], check, manifest=manifest)
    if release:
        commit(repo, profile["commit"])
    elif profile["commit"] != commit(repo, deploy):
        raise Held("DEPLOY_COMMIT_DRIFT")
    if not release and (quota != ("r3QuotaBooks" in profile) or "releases" in base):
        raise Held("R3_QUOTA_PROFILE_MODE_DRIFT")
    # The draft may come from the installed profile. The installer
    # derives its own paths from the reviewed roles on each installation.
    selected = {role: {k: v for k, v in pin.items() if k != "path"} if quota or release else pin
                for role, pin in installed.items()}
    if adapter_window:
        # D-115 issue and upgrade use the private site-bound books.
        del selected["issue-42"], selected["upgrade-42"]
    for role, (op, head) in sorted(roles.items()):
        if role not in artifacts:
            continue
        artifact = commit(repo, artifacts[role])
        name = {"start": "r3-operate.sh", "stop": "r3-operate.sh", "probe": "c-probe.sh"}.get(
            op, f"r3-{op}-v{head}.sh")
        try:
            raw = git(repo, "cat-file", "blob", f"{artifact}:ops/vps/{name}")
        except subprocess.CalledProcessError:
            raise Held("RUNBOOK_BLOB_MISSING/" + role) from None
        if release and op in ("issue", "upgrade"):
            dispatch = ('exec "$python" -I -B scripts/semantic-t2-r3-book.py --site "$site" '
                        f'--site-sha256 "$site_sha256" {head} {op} "$@"').encode("ascii")
            if (dispatch not in raw.splitlines()
                    or b'# Generated by gen_r3_runbook_delivery.py --semantic-t2.' not in raw):
                raise Held("SEMANTIC_T2_RELEASE_BOOK_REQUIRED/" + role)
            if role in selected and role not in retired_roles and not repeat_row:
                raise Held("SEMANTIC_T2_RELEASE_BOOK_OCCUPIED/" + role)
        if b'Generated by gen_r3_runbook_delivery.py --semantic-t2.' in raw:
            books = release_books if release else base.get("books")
            if not isinstance(books, dict) or set(books) != (required_books if release else {"delivery", "python", "site"}):
                raise Held("SEMANTIC_T2_BOOK_BINDINGS_REQUIRED")
        if quota and op in ("issue", "upgrade"):
            dispatch = f'set -- {op} {head} "$@"'.encode("ascii")
            if dispatch not in raw.splitlines() or not re.search(
                    rb"^OUF_R3_QUOTA_MANIFEST_SHA256=[0-9a-f]{64}$", raw, re.M):
                raise Held("R3_QUOTA_BOOK_REQUIRED/" + role)
        src = re.findall(rb"^C=([0-9a-f]{40})$", raw, re.M)
        if len(src) != 1:
            raise Held("RUNBOOK_SOURCE_PIN_MISSING/" + role)
        source = commit(repo, src[0].decode("ascii"))
        pin = {"artifactCommit": artifact, "sourceCommit": source,
               "sha256": hashlib.sha256(raw).hexdigest()}
        if release and role in selected:
            previous = selected[role]
            if role in retired_roles and not repeat_row:
                previous = {**previous, "artifactCommit": artifact}
            if previous != pin and not (step and not repeat_row and role in retired_roles):
                raise Held("SEMANTIC_T2_RELEASE_BOOK_OCCUPIED/" + role)
        selected[role] = pin
    if release:
        if replacing:
            before = proof["before"] if repeat_row else installed
            replacement = rules["row_replacement"](
                origin, before, selected, release_books, base["releases"][str(origin - 1)],
                lambda rev, path: git(repo, "cat-file", "blob", rev + ":" + path),
                lambda rev: reviewed_delivery(repo, rev, origin), check)
            check(not repeat_row or replacement == proof, rules["HISTORY"])
            release_books = {**release_books, "rowModelReplacement": replacement}
        if activating:
            if not repeat_row:
                displaced = rules["retired_pins"](origin, installed, release_books)
            release_books = {**release_books, "retiredPins": displaced}
            rules["activation_pins"](origin, site["rowModel"]["programs"], release_books, selected,
                                     lambda rev, path: git(repo, "cat-file", "blob", rev + ":" + path),
                                     lambda rev: reviewed_delivery(repo, rev, origin), check)
        releases = {**base.get("releases", {}), str(origin): release_books}
        return {**profile, "commit": commit(repo, deploy), "runbooks": selected,
                "semanticT2Base": {**base, **retirement, "releases": releases}}
    return {**profile, "runbooks": selected}


def installed_profile(receipt_path, receipt_sha256, path):
    reason = "A2_INSTALLATION_RECEIPT_DRIFT"
    raw = receipt_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != receipt_sha256:
        raise Held(reason)
    manifest, separator, status = raw.rstrip(b"\r\n").rpartition(b"\n")
    if not separator or status != b"OUF_A2_INSTALLED":
        raise Held(reason)
    receipt = json.loads(manifest)
    spec = receipt["files"]
    if hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest() != receipt["planSha256"]:
        raise Held(reason)
    if not path.is_absolute() or path.resolve(strict=True) != path or path.name != "profile.json":
        raise Held(reason)
    approved = spec[str(path)]["after"]
    if not isinstance(approved, dict) or approved.keys() not in ({"mode", "sha256"}, {"mode", "hmacSha256"}):
        raise Held(reason)
    raw, mode = read_installed_profile(path, reason)
    if "hmacSha256" in approved:
        # Match the installer's private manifest binding. The key stays with
        # its installed owner and neither it nor the profile goes to stdout.
        tools = Path(__file__).resolve().parents[1] / "tools/module_release"
        fingerprints = runpy.run_path(str(tools / "fingerprints.py"))
        source = path.parent / "lib/module_release/contract.py"
        files = {path: (raw, mode), source: ((tools / "contract.py").read_bytes(), 0o600)}
        binding = fingerprints["manifest_binding"](path.parent, files, public_fingerprint, set(), None)
        current = binding(path, raw, mode)
    else:
        current = public_fingerprint(raw, mode)
    if current != approved:
        raise Held(reason)
    return json.loads(raw, object_pairs_hook=unique_keys)


def read_installed_profile(path, reason):
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise Held(reason)
    flags = os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            mode = stat.S_IMODE(info.st_mode)
            if (not stat.S_ISREG(info.st_mode) or
                    (os.name == "posix" and (mode & 0o077 or info.st_uid != os.geteuid()))):
                raise Held(reason)
            raw = stream.read(info.st_size + 1)
            selected = path.lstat()
            if (len(raw) != info.st_size
                    or identity(info) != identity(os.fstat(stream.fileno()))
                    or not os.path.samestat(info, selected) or info.st_mode != selected.st_mode):
                raise Held(reason)
    except OSError:
        raise Held(reason) from None
    return raw, mode


def public_fingerprint(raw, mode):
    return {"sha256": hashlib.sha256(raw).hexdigest(), "mode": oct(mode)}


def unique_keys(pairs):
    if len(dict(pairs)) != len(pairs):
        raise Held("DUPLICATE_PROFILE_KEY")
    return dict(pairs)


def private_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique_keys)


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    for name in ("repo", "artifacts", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    base = parser.add_mutually_exclusive_group(required=True)
    base.add_argument("--draft", type=Path)
    base.add_argument("--installed-receipt", type=Path)
    parser.add_argument("--installed-receipt-sha256")
    parser.add_argument("--installed-profile", type=Path)
    parser.add_argument("--deploy-commit", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--adapter-window", action="store_true")
    mode.add_argument("--quota", action="store_true", help="extend the adapter-window profile for D-107 roles 43 and 44")
    mode.add_argument("--origin", type=int, help="append Semantic release books after this head")
    parser.add_argument("--release-books", type=Path,
                        help="private bindings for the Semantic release")
    parser.add_argument("--retire-return", type=Path,
                        help="private evidence for the retained issuance (forward-A for D-140 activation)")
    try:
        if sys.argv[1:2] == ["render"]:
            return render_release(sys.argv[2:])
        args = parser.parse_args()
        repo = Path(os.fsdecode(git(args.repo, "rev-parse", "--show-toplevel").strip())).resolve()
        output = args.output.resolve()
        if output.is_relative_to(repo):
            raise Held("PRIVATE_PROFILE_OUTPUT_REQUIRED")
        if (args.origin is None) != (args.release_books is None):
            raise Held("SEMANTIC_T2_RELEASE_PROFILE_REQUIRED")
        if any((args.installed_receipt is None) != (value is None)
               for value in (args.installed_receipt_sha256, args.installed_profile)):
            raise Held("A2_INSTALLATION_RECEIPT_BINDING_REQUIRED")
        books = private_json(args.release_books) if args.release_books else None
        retirement = private_json(args.retire_return) if args.retire_return else None
        if args.retire_return and retirement is None:
            raise Held("SEMANTIC_T2_RETIREMENT_PROFILE")
        draft = (installed_profile(args.installed_receipt, args.installed_receipt_sha256, args.installed_profile)
                 if args.installed_receipt else private_json(args.draft))
        profile = pins(repo, draft, private_json(args.artifacts),
                       args.deploy_commit, quota=args.quota, adapter_window=args.adapter_window,
                       origin=args.origin, release_books=books, retire_return=retirement,
                       state=args.installed_profile.parent / "state" if args.installed_profile else None)
        data = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
        with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        result = {"status": "PROFILE_PREPARED"}
        if args.draft:
            result["sha256"] = hashlib.sha256(data).hexdigest()
        print(json.dumps(result))
        return 0
    except Held as exc:
        print(json.dumps({"status": "HELD", "reason": str(exc)}))
    except FileExistsError:
        print(json.dumps({"status": "HELD", "reason": "PROFILE_OUTPUT_EXISTS"}))
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError):
        print(json.dumps({"status": "HELD", "reason": "PROFILE_INPUT_UNPROVEN"}))
    return 2


if __name__ == "__main__":
    sys.exit(main())
