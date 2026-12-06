"""Verify the Semantic release inputs and seal a complete hosted D-080 result."""

import argparse
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from zipfile import ZipFile

from tools.module_release.contract import SEMANTIC_SCHEMA, checksum, matches, package, require
from tools.module_release.provenance import verify_tested_tree
from tools.module_release.transport import github


REPOSITORY = "GioNob/ouf-semantic-registry"
FIXTURE_COMMIT = "f7c04b61854a818109eef5ad2a32d015a8752c14"
RELEASE_BRANCH = "release/d091-t2-semantic"
CANDIDATE_PR_NUMBER = 68
CANDIDATE_BASE_BRANCH = "release/d090-t1-semantic"
PREDECESSOR_PR_NUMBER = 75
WORKFLOW = ".github/workflows/module-ci.yml"
SHA = r"[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
IMAGE = r"sha256:" + SHA
PREDECESSOR = {
    "sourceCommit": "ffa81696d91c917e8d81a4762888cc4da3ae8196",
    "runId": 46394630601,
    "artifactId": 15365885230,
    "zipSha256": "4bfdfa6d6e7e088856b71b7a349a63ab305047d3c66ec6d32c260e6e3dc8fa02",
    "imageId": "sha256:6fdacf8def465ee7188b636c4c74967cfe5de7d19f143d18395c6b7648dba025",
    "deployedManifestDigest": "sha256:c204472a477d8f09893ffb88c45176938929b52a9d8e894720e23f69c0ebfa65",
}
PHASES = (
    ("migrate-v26", 26, None),
    ("baseline", 26, "predecessor"),
    ("migrate-v27", 27, None),
    ("v27", 27, "predecessor"),
    ("slot-v27", 27, None),
    ("candidate-v27", 27, "candidate"),
    ("migrate-v28", 28, None),
    ("candidate", 28, "candidate"),
    ("return", 28, "predecessor"),
)


def sha256(path):
    with path.open("rb") as stream:
        return checksum(stream)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def dump(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def candidate_pins(env):
    fields = {
        "sourceCommit": ("COMMIT", COMMIT),
        "runId": ("RUN", r"[1-9][0-9]*"),
        "artifactId": ("ARTIFACT", r"[1-9][0-9]*"),
        "zipSha256": ("ZIP_SHA256", SHA),
        "imageId": ("IMAGE_ID", IMAGE),
    }
    pins = {}
    for key, (suffix, pattern) in fields.items():
        value = env.get("D080_CANDIDATE_" + suffix)
        require(matches(pattern, value), "D080_INVALID_CANDIDATE_" + suffix)
        pins[key] = int(value) if key in {"runId", "artifactId"} else value
    require(pins["imageId"] != PREDECESSOR["imageId"], "D080_IMAGES_MUST_DIFFER")
    return pins


def select_release(role, pins, get):
    run = get(f"/actions/runs/{pins['runId']}")
    event = run["event"]
    release_commit = pins["sourceCommit"]
    require(run["id"] == pins["runId"] and run["status"] == "completed"
            and run["conclusion"] == "success" and run["path"] == WORKFLOW
            and all(run[key]["full_name"] == REPOSITORY for key in ("repository", "head_repository"))
            and type(run["run_attempt"]) is int and run["run_attempt"] >= 1
            and matches(COMMIT, run["head_sha"]), "D080_PUBLISHER_RUN")
    if role == "predecessor":
        pr = get(f"/pulls/{PREDECESSOR_PR_NUMBER}")
        require(event == "pull_request" and pr["number"] == PREDECESSOR_PR_NUMBER and pr["merged"] is True
                and run["head_branch"] == pr["head"]["ref"] == "release/train-sem"
                and pr["head"]["sha"] == pins["sourceCommit"]
                and pr["base"]["ref"] == "main"
                and all(pr[key]["repo"]["full_name"] == REPOSITORY for key in ("head", "base")),
                "D080_PUBLISHER_PR")
        release_commit = pr["merge_commit_sha"]
    elif event == "pull_request":
        pr = get(f"/pulls/{CANDIDATE_PR_NUMBER}")
        require(pr["number"] == CANDIDATE_PR_NUMBER, "D080_PUBLISHER_PR")
        require(pr["merged"] is not True, "D080_CANDIDATE_PR_MERGED_REQUALIFICATION_REQUIRED")
        require(pr["state"] == "open" and pr["merged"] is False
                and run["head_branch"] == pr["head"]["ref"] == RELEASE_BRANCH
                and pr["head"]["sha"] == pins["sourceCommit"]
                and pr["base"]["ref"] == CANDIDATE_BASE_BRANCH
                and all(pr[key]["repo"]["full_name"] == REPOSITORY for key in ("head", "base")),
                "D080_PUBLISHER_PR")
    else:
        require(event in {"push", "workflow_dispatch"} and run["head_branch"] == RELEASE_BRANCH
                and run["head_sha"] == pins["sourceCommit"], "D080_CANDIDATE_RELEASE_BRANCH")
    source = get(f"/git/commits/{pins['sourceCommit']}")
    tree = source["tree"]["sha"]
    require(source["sha"] == pins["sourceCommit"] and matches(COMMIT, tree)
            and matches(COMMIT, release_commit), "D080_SOURCE_TREE")
    artifact = get(f"/actions/artifacts/{pins['artifactId']}")
    name = f"semantic-registry-candidate-{pins['runId']}-{run['run_attempt']}"
    admitted_names = {name} if role == "candidate" else set()
    if event == "pull_request":
        admitted_names.add(f"semantic-registry-governed-image-{pins['runId']}")
    require(artifact["id"] == pins["artifactId"] and artifact["name"] in admitted_names
            and artifact["workflow_run"]["id"] == run["id"]
            and artifact["workflow_run"]["head_sha"] == run["head_sha"]
            and artifact["digest"] == "sha256:" + pins["zipSha256"]
            and type(artifact["expired"]) is bool, "D080_PUBLISHER_ARTIFACT")
    if run["run_attempt"] > 1:
        require(artifact["created_at"] >= run["run_started_at"], "D080_PUBLISHER_ARTIFACT_ATTEMPT")
    return pins | {
        "repository": REPOSITORY, "sourceTree": tree, "workflow": WORKFLOW, "runHead": run["head_sha"],
        "runAttempt": run["run_attempt"], "artifactName": artifact["name"], "expired": artifact["expired"],
        "releaseCommit": release_commit, "manifestSchema": SEMANTIC_SCHEMA, "imageName": "ouf-semantic-registry",
    }


def verify_package(ci, staging, destination, get):
    zip_path = staging / (ci["zipSha256"] + ".zip")
    with (destination / "image.tar.gz").open("xb") as archive:
        facts = package({"ci": ci, "inbox": staging}, target=archive, migrations_field="flywayMigrations")
    verify_tested_tree(ci, facts, get)
    require(facts["publisherImageId"] == ci["imageId"], "D080_PUBLISHER_CONFIG_ID")
    if "deployedManifestDigest" in ci:
        require(ci["deployedManifestDigest"] in facts["verifiedImageIds"], "D080_DEPLOYED_MANIFEST")
    with ZipFile(zip_path) as z:
        (destination / "manifest.json").write_bytes(z.read("manifest.json"))
    return facts


def rebuild(ci, tested, staging, destination, get):
    require(matches(COMMIT, tested), "D080_REBUILD_TESTED_COMMIT_REQUIRED")
    verify_tested_tree(ci, {"testedCommit": tested}, get)
    source = staging / "source"
    subprocess.run(["git", "init", "-q", source], check=True)
    git = ["git", "-C", source]
    subprocess.run([*git, "fetch", "--no-tags", "--depth=1", f"https://github.com/{REPOSITORY}.git", tested], check=True)
    subprocess.run([*git, "checkout", "--detach", tested], check=True)
    tree = subprocess.check_output([*git, "rev-parse", "HEAD^{tree}"], text=True).strip()
    require(tree == ci["sourceTree"], "D080_REBUILD_TREE")
    # Dockerfile supplies the release packaged-app stage when CI's tested JAR is absent.
    tag = ci["imageName"] + ":" + tested
    subprocess.run(["docker", "build", "--platform=linux/amd64",
                    "--label", f"org.opencontainers.image.revision={tested}",
                    "--label", f"org.opencontainers.image.source=https://github.com/{REPOSITORY}",
                    "--tag", tag, "."], cwd=source, check=True)
    observed = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", tag], text=True).strip()
    require(observed == ci["imageId"], "D080_REBUILD_IMAGE_ID_CHANGED")
    archive = staging / "image.tar.gz"
    migrations = [
        {"name": file.name, "sha256": sha256(file)}
        for file in sorted((source / "src/main/resources/db/migration").glob("V*.sql"))
    ]
    with archive.open("xb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as compressed:
        with subprocess.Popen(["docker", "save", tag], stdout=subprocess.PIPE) as save:
            shutil.copyfileobj(save.stdout, compressed)
            require(save.wait() == 0, "D080_REBUILD_IMAGE_SAVE")
    archive_hash = sha256(archive)
    manifest = {
        "schema": SEMANTIC_SCHEMA, "repository": REPOSITORY, "reviewedSourceCommit": ci["sourceCommit"],
        "testedCommit": tested, "testedTree": tree, "workflowRunId": str(ci["runId"]),
        "workflowRunAttempt": str(ci["runAttempt"]), "imageId": observed, "imageTag": tag,
        "imageRevisionLabel": tested, "archiveName": archive.name, "archiveSha256": archive_hash,
        "archiveBytes": archive.stat().st_size, "flywayMigrations": migrations, "qualifiedInCiOnly": True,
        "targetApplyAuthorized": False, "humanBudgetGranted": False, "releaseAcceptance": False,
    }
    zip_path = staging / "rebuilt.zip"
    with ZipFile(zip_path, "x") as z:
        z.write(archive, archive.name)
        z.writestr("manifest.json", json.dumps(manifest))
        z.writestr("SHA256SUMS", archive_hash + "  image.tar.gz\n")
    rebuilt_zip_hash = sha256(zip_path)
    zip_path.rename(staging / (rebuilt_zip_hash + ".zip"))
    return verify_package(ci | {"zipSha256": rebuilt_zip_hash}, staging, destination, get) | {
        "rebuiltZipSha256": rebuilt_zip_hash, "rebuildDockerfileSha256": sha256(source / "Dockerfile"),
    }


def acquire(target, env):
    def get(path):
        return github("repos/" + REPOSITORY + path)

    pins = {"predecessor": PREDECESSOR, "candidate": candidate_pins(env)}
    for role, expected in pins.items():
        ci = select_release(role, expected, get)
        destination = target / ("predecessor" if role == "predecessor" else "governed-image")
        destination.mkdir(parents=True)
        with tempfile.TemporaryDirectory() as work:
            staging = Path(work)
            if ci["expired"]:
                require(env.get("D080_REBUILD_EXPIRED") == "true", "D080_ORIGINAL_ARTIFACT_EXPIRED")
                tested = env.get(f"D080_{role.upper()}_TESTED_COMMIT")
                facts = rebuild(ci, tested, staging, destination, get)
                mode = "reconstructed-exact-image"
            else:
                with (staging / (ci["zipSha256"] + ".zip")).open("xb") as archive:
                    github(f"repos/{REPOSITORY}/actions/artifacts/{ci['artifactId']}/zip", archive)
                facts = verify_package(ci, staging, destination, get)
                mode = "verified-original-zip"
        dump(target / (role + ".json"),
             ci | facts | {"acquisition": mode, "originalZipVerified": not ci["expired"]})
        print(f"{role}: {mode}, {facts['publisherImageId']}")


def parse_history(path, inventory, target):
    history = []
    for version, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = line.split(":")
        require(len(fields) == 4, "D080_HISTORY_ROW")
        actual, script, check, status = fields
        require(actual == str(version) and script.startswith(f"V{version}__") and script in inventory
                and matches(r"-?[0-9]+", check) and -(2**31) <= int(check) < 2**31
                and status == "true", "D080_HISTORY_ROW")
        history.append({"version": version, "script": script, "checksum": int(check),
                        "sqlSha256": inventory[script], "success": True})
    require(len(history) == target, "D080_HISTORY_TARGET")
    return history


def verify_http(steps):
    observed = {step["step"]: step["http"]["checks"] for step in steps if "http" in step}
    baseline, v27, t2_v27, t2, returned = (observed[phase] for phase in
                                          ("baseline", "v27", "candidate-v27", "candidate", "return"))
    require(all(checks["readiness"] == "UP" for checks in observed.values()), "D080_HTTP_READINESS")
    require(v27["baselineReplay"] == baseline["publication"]
            and t2_v27["predecessorRead"] == v27["publication"]
            and t2["v27ReadBack"] == returned["v27ReadBack"] == [v27["publication"], t2_v27["publication"]]
            and returned["candidateReplay"] == t2["publication"]
            and returned["reviewWrite"]["revisionId"] not in
            {baseline["publication"]["revisionId"], t2["publication"]["revisionId"]}
            and bool(returned["reviewWrite"]["challengeId"])
            and t2["candidateWrites"] == ["review batches", "datatype", "value map", "OntoPiA adoption"]
            and t2["retryAfterReplay"] is True and returned["retryAfterReplay"] is True, "D080_HTTP_CONTINUITY")
    for checks in (baseline, v27, t2, returned):
        discovery = checks["discovery"]
        require(discovery["state"] == "SUCCEEDED" and discovery["requestId"] == discovery["replayRequestId"]
                and bool(discovery["candidateId"]), "D080_HTTP_DISCOVERY")
    for checks in (v27, returned):
        require(checks["discovery"]["rateLimited"] is True and checks["discovery"]["attempts"] > 1,
                "D080_PREDECESSOR_WORKER_RETRY")


def make_receipt(target, trace, env):
    images = {role: load(target / (role + ".json")) for role in ("predecessor", "candidate")}
    inventory = {role: {entry["name"]: entry["sha256"] for entry in facts["migrations"]}
                 for role, facts in images.items()}
    require(len(inventory["predecessor"]) == 26 and len(inventory["candidate"]) == 28
            and all(inventory["candidate"].get(name) == digest
                    for name, digest in inventory["predecessor"].items()), "D080_IMAGE_MIGRATION_PREFIX")
    support = (trace / "support").read_text(encoding="utf-8").split()
    require(len(support) == 2 and all(matches(IMAGE, item) for item in support), "D080_SUPPORT_IMAGES")
    steps = []
    database = None
    cids = {}
    for phase, version, role in PHASES:
        db_container, system_id, oid = (trace / (phase + ".db")).read_text(encoding="utf-8").split()
        observed_db = {"containerId": db_container, "systemIdentifier": system_id, "oid": int(oid)}
        require(matches(SHA, db_container) and system_id.isdecimal() and observed_db["oid"] > 0
                and (database is None or observed_db == database), "D080_DATABASE_CHANGED")
        database = observed_db
        history = parse_history(trace / (phase + ".history"), inventory["candidate"], version)
        if steps:
            previous = steps[-1]["history"]
            require(history[:len(previous)] == previous, "D080_HISTORY_REWRITTEN")
        population = load(trace / (phase + ".population.json"))
        require(set(population) == {"artifacts", "revisions", "discoveryRequests"}
                and all(type(value) is int and value >= (0 if phase == "migrate-v26" else 1)
                        for value in population.values()), "D080_DATABASE_POPULATION")
        if phase in {"migrate-v27", "slot-v27", "migrate-v28"}:
            require(population == steps[-1]["population"], "D080_FIXTURE_ROWS_CHANGED")
        step = {"step": phase, "result": "PASS", "database": database, "history": history,
                "population": population}
        if role:
            cid, image = (trace / (phase + ".app")).read_text(encoding="utf-8").split()
            require(matches(SHA, cid) and image == images[role]["imageId"], "D080_RUNTIME_IMAGE")
            if role == "predecessor":
                require(cids.setdefault(role, cid) == cid, "D080_PREDECESSOR_REPLACED")
            step |= {"containerId": cid, "imageId": image, "http": load(trace / (phase + ".http.json"))}
            require(step["http"]["phase"] == phase, "D080_HTTP_PHASE")
        if phase == "slot-v27":
            slot = load(trace / "slot-v27.json")
            require(len(slot) == 3 and slot[0]["admission"] == "ACQUIRED"
                    and slot[1]["admission"] == "WAIT" and slot[1]["remainingMs"] > 0
                    and slot[0]["requestId"] != slot[1]["requestId"]
                    and slot[0]["reservationId"] != slot[1]["reservationId"]
                    and slot[2] == {"occupancy": 1, "firstReservation": slot[0]["reservationId"]},
                    "D080_V27_SLOT_EVIDENCE")
            step["slot"] = slot
        if phase in {"candidate", "return"}:
            incident = load(trace / (phase + ".incident.json"))
            require(incident["attempts"] == 1 and incident["code"] == "PROVIDER_HTTP_429"
                    and incident["state"] == "OPEN" and incident["retryNotBefore"] == "infinity"
                    and incident["legacyNextAttemptAt"] == incident["budgetDeadline"]
                    and incident["budgetDeadline"] not in (None, "infinity", "-infinity")
                    and incident["requestId"] == step["http"]["retryAfterRequestId"],
                    "D080_V28_INCIDENT_EVIDENCE")
            step["incident"] = incident
            if phase == "return":
                require(incident == steps[-1]["incident"], "D080_V28_INCIDENT_CHANGED")
        steps.append(step)
    verify_http(steps)
    return {
        "schema": "ouf.semantic-t2-d080.v1", "result": "PASS", "fixtureCommit": FIXTURE_COMMIT,
        "job": {key: env["GITHUB_" + suffix] for key, suffix in {
            "repository": "REPOSITORY", "workflowRef": "WORKFLOW_REF", "commit": "SHA",
            "runId": "RUN_ID", "runAttempt": "RUN_ATTEMPT",
        }.items()},
        "images": images, "supportImages": {"postgresql": support[0], "node": support[1]},
        "database": database, "steps": steps,
    }


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("acquire").add_argument("target", type=Path)
    seal = commands.add_parser("receipt")
    for field in ("target", "trace", "output"):
        seal.add_argument(field, type=Path)
    args = parser.parse_args()
    if args.command == "acquire":
        acquire(args.target, os.environ)
    else:
        dump(args.output, make_receipt(args.target, args.trace, os.environ))


if __name__ == "__main__":
    main()
