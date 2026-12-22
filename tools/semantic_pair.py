"""Prepare reviewed Semantic D-080 inputs and R3 wrappers offline, in a new directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
from zipfile import BadZipFile, ZipFile

from tools import semantic_d080 as d080
from tools.module_release.contract import Held, matches, package, require
from tools.module_release.flyway import java_migrations
from tools.privileged_executor.semantic_t2_install_books import ci_inventory, unique


ROOT = Path(__file__).resolve().parents[1]
PIN = runpy.run_path(str(ROOT / "scripts/pin-semantic-t2-a2.py"))
JAVA = "tools/semantic_discovery_digest/DiscoveryDigest.java"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def inventory(app):
    scripts = {}
    rows = java_migrations(app, scripts=scripts)
    return [dict(name=r["script"], sha256=sha(scripts[r["script"]]), checksum=r["checksum"]) for r in rows]


def compile_digest(app, source, dest):
    """Match frames.sh. Only the reviewed source is compiled, without annotation processors."""
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        classes, libs, out = root / "classes", root / "lib", root / "digest"
        for path in (classes, libs, out):
            path.mkdir()
        with ZipFile(app) as jar:
            for entry in jar.infolist():
                if entry.is_dir():
                    continue
                name = entry.filename
                if name.startswith("BOOT-INF/classes/") and name.endswith(".class"):
                    relative = name.removeprefix("BOOT-INF/classes/")
                    require(matches(r"[\w$.-]+(?:/[\w$.-]+)*", relative)
                            and not {".", ".."}.intersection(relative.split("/")), "PAIR_CLASS_PATH")
                    path = classes / relative
                elif name.startswith("BOOT-INF/lib/") and name.endswith(".jar"):
                    relative = name.removeprefix("BOOT-INF/lib/")
                    require(matches(r"[\w.+-]+\.jar", relative), "PAIR_LIB_PATH")
                    path = libs / relative
                else:
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(jar.read(entry))
        (root / "DiscoveryDigest.java").write_bytes(source)
        env = {k: v for k, v in os.environ.items() if k not in {
            "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JDK_JAVAC_OPTIONS", "CLASSPATH"}}
        subprocess.run(["javac", "--release", "21", "-proc:none", "-parameters", "-g:none",
                        "-cp", "classes" + os.pathsep + "lib/*", "-d", "digest", "DiscoveryDigest.java"],
                       check=True, cwd=root, env=env)
        subprocess.run(["jar", "--create", "--no-manifest", "--date=2026-01-01T00:00:00Z",
                        "--file", str(dest), "-C", "digest", "."], check=True, cwd=root, env=env)


def bind(obj, key, value):
    require(obj[key] is None or obj[key] == value, "PAIR_DRIFT/" + key)
    obj[key] = value


def publisher(folder, side):
    ci = side["ci"]
    profile = {"ci": ci, "inbox": folder}
    facts = package(profile, transport=True, migrations_field="flywayMigrations")
    # Discovery alone is unordered. Recheck the two identities in their exact roles.
    runtime = set(facts["verifiedImageIds"]) - {facts["publisherImageId"]}
    require(len(runtime) == 1, "PAIR_RUNTIME_REQUIRED")
    bind(ci, "imageId", runtime.pop())
    package(profile, semantic_pair=True)
    for key in ("testedCommit", "archiveSha256"):
        bind(side, key, facts[key])
    app = folder / "application.jar"
    require((folder / "SHA256SUMS").read_text(encoding="ascii") == d080.sha256(app) + "  application.jar\n",
            "PAIR_JAR_DIGEST")
    bind(side, "migrations", inventory(app))
    require(ci_inventory(side) == facts["migrations"], "PAIR_JAR_INVENTORY")
    return facts["publisherImageId"]


def books(stage, deploy, origin, artifact):
    wrappers, delivery = PIN["reviewed_delivery"](ROOT, deploy, origin)
    generator = runpy.run_path(str(ROOT / "scripts/gen_r3_runbook_delivery.py"))
    pins = {}
    for role, (op, seq) in PIN["release_roles"](origin).items():
        if op not in ("issue", "upgrade"):
            continue
        name = f"r3-{op}-v{seq}.sh"
        raw = wrappers[name]
        if artifact:
            require(PIN["git"](ROOT, "cat-file", "blob", f"{artifact}:ops/vps/{name}") == raw,
                    "PAIR_BOOK_DRIFT")
        pins[role] = dict(sourceCommit=deploy, artifactCommit=artifact, sha256=sha(raw))
    generator["write_delivery"](stage / "books", wrappers)
    generator["write_delivery"](stage / "delivery", delivery)
    d080.dump(stage / "pins.json", dict(sourceCommit=deploy, manifestSha256=sha(delivery["SHA256SUMS"]),
                                        runbooks=pins))
    if artifact:
        # Only start is displaced on the retained return. Keep its stop and probe.
        roles = set(pins) | {f"start-{origin+1}"} | {f"{op}-{origin+2}" for op in ("start", "stop", "probe")}
        d080.dump(stage / "artifacts.json", dict.fromkeys(roles, artifact))


def prepare(args, stage):
    spec = json.loads(args.spec.read_bytes(), object_pairs_hook=unique)
    pair = spec["imageChange"]
    for role in ("source", "target"):
        ci = pair[role]["ci"]
        require(matches(d080.SHA, ci["zipSha256"]) and ci["zipSha256"] != "0"*64
                and all(type(ci[k]) is int and ci[k] > 0 for k in ("pullRequest", "runId", "runAttempt", "artifactId")),
                "PAIR_CI_REQUIRED")
    require(all(matches(r"[a-zA-Z0-9_./-]+", spec["baseBranches"][role]) for role in ("source", "target")),
            "PAIR_BASE_BRANCH_REQUIRED")
    d080.check_drain_limits(spec["drain"], False)
    publisher_ids = {key: publisher(args.ci / key, pair[key]) for key in ("source", "target")}
    require(publisher_ids["source"] != publisher_ids["target"], "D080_IMAGES_MUST_DIFFER")
    history = pair["source"]["migrations"]
    require(len(history) == d080.SCENARIOS[d080.STEP_B][-1][1]
            and history[-1]["name"] == "V33__discovery_frame.sql", "PAIR_FIXTURE_HISTORY")
    deploy = PIN["commit"](ROOT, args.deploy_commit)
    if args.artifact_commit is not None:
        PIN["commit"](ROOT, args.artifact_commit)
    source = PIN["git"](ROOT, "cat-file", "blob", f"{deploy}:{JAVA}")
    for role in ("source", "target"):
        jar = stage / f"{role}-discovery-digest.jar"
        compile_digest(args.ci / role / "application.jar", source, jar)
        bind(pair[role], "harnessSha256", d080.sha256(jar))

    validated = d080.validate_change(spec, {})
    ci = pair["target"]["ci"]
    dispatch = dict(predecessor_pr="pair", candidate_commit=ci["sourceCommit"], candidate_run=str(ci["runId"]),
                    candidate_artifact=str(ci["artifactId"]), candidate_zip_sha256=ci["zipSha256"],
                    candidate_image_id=publisher_ids["target"], rebuild_expired=False,
                    predecessor_tested_commit=pair["source"]["testedCommit"],
                    candidate_tested_commit=pair["target"]["testedCommit"])
    d080.candidate_pins({"D080_" + k.upper(): str(v) for k, v in dispatch.items()}, validated)
    books(stage, deploy, args.origin, args.artifact_commit)
    if args.artifact_commit:
        raw = PIN["git"](ROOT, "cat-file", "blob", args.artifact_commit + ":config/semantic-d080/pair.json")
        require(json.loads(raw, object_pairs_hook=unique) == spec, "PAIR_COMMITTED_PROFILE_DRIFT")
    d080.dump(stage / "pair.json", spec)
    d080.dump(stage / "dispatch.json", dispatch)
    d080.dump(stage / "row_model_ci.json", dict(imageChange=pair))
    for role, side in pair.items():
        d080.dump(stage / f"{role}-inventory.json", side["migrations"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("spec", "ci", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--deploy-commit", required=True)
    parser.add_argument("--origin", type=int, required=True)
    parser.add_argument("--artifact-commit", help="Reviewed Git commit containing the four rendered wrappers")
    args = parser.parse_args(argv)
    try:
        output = args.output.resolve()
        require(not args.output.is_symlink() and not output.exists()
                and not output.is_relative_to(ROOT / "ops/vps"), "PAIR_NEW_DIRECTORY_REQUIRED")
        PIN["release_roles"](args.origin)
        with tempfile.TemporaryDirectory(dir=output.parent) as work:
            stage = Path(work) / "prepared"
            stage.mkdir(mode=0o700)
            prepare(args, stage)
            require(not output.exists(), "PAIR_NEW_DIRECTORY_REQUIRED")
            stage.rename(output)
        print(json.dumps(dict(status="PREPARED_OFFLINE", artifactVerified=args.artifact_commit is not None)))
        return 0
    except (Held, PIN["Held"]) as error:
        reason = str(error)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, BadZipFile, tarfile.TarError,
            subprocess.CalledProcessError):
        reason = "PAIR_INPUT_UNPROVEN"
    print(json.dumps(dict(status="HELD", reason=reason)), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
