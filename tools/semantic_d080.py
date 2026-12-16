"""Verify the Semantic release inputs and seal a complete hosted D-080 result."""

import argparse
import hashlib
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
from tools.privileged_executor.semantic_t2_install_books import ci_inventory, image_pair, sql_rows, unique


REPOSITORY = "GioNob/ouf-semantic-registry"
PIN_DIR = Path(__file__).resolve().parents[1] / "config/semantic-d080"
RELEASE_BRANCH = "release/d091-t2-semantic"
CANDIDATE_PR_NUMBER = 68
CANDIDATE_BASE_BRANCH = "release/d090-t1-semantic"
WORKFLOW = ".github/workflows/module-ci.yml"
SHA = r"[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
IMAGE = r"sha256:" + SHA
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
ROW_MODEL_PHASES = (
    ("migrate-v29", 29, None),
    ("baseline", 29, "predecessor"),
    ("slot-v29", 29, None),
    ("migrate-v32", 32, None),
    ("candidate", 32, "candidate"),
    ("return", 32, "predecessor"),
)
SWITCH_SCENARIO = "v32-switch"
SWITCHES = ("OUF_SEM_ROW_MODEL_ENABLED", "OUF_SEM_ROW_MODEL_REMOTE_ENABLED", "OUF_SEM_ROW_MODEL_V2_ENABLED")
SWITCH_PHASES = (
    ("migrate-v32", 32, None),
    ("baseline", 32, "predecessor"),
    ("candidate", 32, "candidate"),
    ("return", 32, "predecessor"),
)
STEP_A, STEP_B = "v33-46-47", "v33-48-49"
FRAME_PROFILES = {"88a": STEP_A, "88b": STEP_B}
AUTO = (SWITCH_SCENARIO, STEP_A, STEP_B)
SCENARIOS = {
    "v27-v28": PHASES, "v29-v32": ROW_MODEL_PHASES, SWITCH_SCENARIO: SWITCH_PHASES,
    STEP_A: (("migrate-v32", 32, None), ("baseline", 32, "predecessor"), ("migrate-v33", 33, None),
             ("candidate", 33, "candidate"), ("return", 33, "predecessor")),
    STEP_B: (("migrate-v32", 32, None), ("seed", 32, "predecessor"), ("migrate-v33", 33, None),
             ("baseline", 33, "candidate"), ("candidate", 33, "candidate"), ("return", 33, "candidate")),
}


def sha256(path):
    with path.open("rb") as stream:
        return checksum(stream)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def dump(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def job_subject(actor):
    # SemanticDiscoveryDelegation.jobSubject over the fixture's delegated principal.
    identity = json.dumps(["https://127.0.0.1:9443", "tenant-a", actor], separators=(",", ":"), ensure_ascii=False)
    return "mcp-discovery-v1:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()


def check_drain_limits(drain, urgent):
    limits = {"maxSeconds", "testTimeoutSeconds", "recoveryBudgetSeconds",
              "discoveryRetryAfterSeconds", "retryAfterSeconds"}
    if urgent:
        limits.update(("urgentDrainSeconds", "urgentTestTimeoutSeconds", "retryObservationSeconds", "reconcileSeconds"))
    require(type(drain) is dict and drain.keys() == limits
            and all(type(v) is int and 0 < v < 10**9 for v in drain.values()), "D080_TIMEOUT")
    budget = drain["recoveryBudgetSeconds"]
    retry = drain["retryAfterSeconds"]
    # discover() polls for 60 s. pending_retry needs >5 s left to prove the fence.
    require(budget <= 86400 and drain["discoveryRetryAfterSeconds"] < min(60, budget)
            and 5 < retry < budget and retry < drain["maxSeconds"] < drain["testTimeoutSeconds"],
            "D080_TIMEOUT")
    if urgent:
        # Observe DRAIN_FAILED before the retry, then check for sends until due + 2 s.
        require(drain["urgentDrainSeconds"] <= 3
                and drain["urgentDrainSeconds"] < drain["urgentTestTimeoutSeconds"] < retry
                and retry + 2 < drain["retryObservationSeconds"], "D080_TIMEOUT")


def change_profile(env):
    # This file lives only on a reviewed Deploy ref. Dispatch cannot supply paths or arbitrary pins.
    def complete(pairs):
        obj = unique(pairs)
        require(None not in obj.values(), "D080_PAIR_INCOMPLETE")
        return obj

    spec = json.loads((PIN_DIR / "pair.json").read_bytes(), object_pairs_hook=complete)
    return validate_change(spec, env)


def validate_change(spec, env):
    require(spec.keys() == {"fixture", "imageChange", "baseBranches", "drain"}
            and FRAME_PROFILES.get(spec["fixture"]) == STEP_B
            and spec["baseBranches"].keys() == {"source", "target"}, "D080_PROFILE")
    pair = spec["imageChange"]
    image_pair(pair, require)
    check_drain_limits(spec["drain"], False)
    fixture = profile(dict(env, D080_PREDECESSOR_PR=spec["fixture"], D080_PREDECESSOR_TESTED_COMMIT=""))
    require(all(pair["source"]["ci"].get(k, pair["source"].get(k)) == v
                for k, v in fixture["candidate"].items() if k != "baseBranch")
            and spec["baseBranches"]["source"] == fixture["candidate"]["baseBranch"], "D080_RELEASE_PIN")
    for role, key in (("baseline", "source"), ("candidate", "target")):
        side = pair[key]
        pins = dict(side["ci"])
        pins.pop("workflow")
        base = spec["baseBranches"][key]
        require(matches(r"[a-zA-Z0-9_./-]+", base), "D080_RELEASE_PIN")
        fixture[role] = dict(pins, runtimeImageId=pins.pop("imageId"), sourceBranch=side["sourceBranch"],
                             baseBranch=base, testedCommit=side["testedCommit"], archiveSha256=side["archiveSha256"])
        tested = env.get("D080_" + ("PREDECESSOR" if role == "baseline" else "CANDIDATE") + "_TESTED_COMMIT")
        require(not tested or tested == side["testedCommit"], "D080_TESTED_COMMIT")
    return dict(fixture, imageChange=pair, drain=spec["drain"])


def profile(env):
    number = env.get("D080_PREDECESSOR_PR", "75")
    if number == "pair":
        return change_profile(env)
    frame = number in FRAME_PROFILES
    require(frame or matches(r"[1-9][0-9]{0,8}", number), "D080_PREDECESSOR_PR")
    path = PIN_DIR / (number + ".json")
    require(path.is_file(), "D080_PREDECESSOR_PR")
    spec = load(path)
    require(spec.get("scenario") in SCENARIOS and matches(COMMIT, spec.get("fixtureCommit")),
            "D080_FIXTURE")
    switch = spec["scenario"] in AUTO
    pinned_pair = switch or spec["scenario"] == "v29-v32"
    roles = {"predecessor", "candidate"} if pinned_pair else {"predecessor"}
    keys = roles | {"scenario", "fixtureCommit"} | ({"switches"} if switch else set())
    require(set(spec) == keys | ({"drain"} if frame else set()), "D080_PROFILE")
    if frame:
        candidate = spec["candidate"]
        drain = spec["drain"]
        require(spec["scenario"] == FRAME_PROFILES[number]
                and spec["predecessor"] == load(PIN_DIR / "81.json")["candidate"]
                and candidate["pullRequest"] == 88
                and candidate["baseBranch"] == load(PIN_DIR / "85.json")["candidate"]["sourceBranch"]
                and candidate["sourceBranch"] == "sprint-05/task-80-idempotenza-discovery"
                and matches(COMMIT, candidate["sourceTree"]), "D080_RELEASE_PIN")
        require(spec["switches"] == {"predecessor": "000", "candidate": "000" if number == "88a" else "111"},
                "D080_SWITCHES")
        check_drain_limits(drain, number == "88a")
        roles = {"predecessor"}
    elif switch:
        require(spec["switches"] == {"predecessor": "000", "candidate": "111"}, "D080_SWITCHES")
        require(number == "85" and spec["predecessor"] == load(PIN_DIR / "81.json")["candidate"]
                and spec["candidate"]["pullRequest"] == 87
                and spec["candidate"]["baseBranch"] == spec["predecessor"]["sourceBranch"]
                and matches(r"[a-zA-Z0-9_./-]+", spec["candidate"]["sourceBranch"]), "D080_RELEASE_PIN")
        roles = {"predecessor"}
    for role in roles:
        pins = spec[role]
        ids = ["pullRequest", "runId", "artifactId"]
        if pinned_pair:
            ids.append("runAttempt")
            require(matches(COMMIT, pins.get("testedCommit")), "D080_TESTED_COMMIT")
        require(all(type(pins.get(k)) is int and pins[k] > 0 for k in ids)
                and matches(r"[a-zA-Z0-9_./-]+", pins.get("sourceBranch"))
                and matches(COMMIT, pins.get("sourceCommit")) and matches(COMMIT, pins.get("sourceTree"))
                and matches(SHA, pins.get("zipSha256")) and matches(IMAGE, pins.get("imageId"))
                and matches(IMAGE, pins.get("deployedManifestDigest"))
                and pins["imageId"] != pins["deployedManifestDigest"], "D080_RELEASE_PIN")
        tested = env.get(f"D080_{role.upper()}_TESTED_COMMIT")
        if tested:
            require(matches(COMMIT, tested) and tested == pins.get("testedCommit", tested), "D080_TESTED_COMMIT")
    require(spec["predecessor"]["pullRequest"] == (85 if frame else int(number)), "D080_PREDECESSOR_PR")
    if pinned_pair:
        require(matches(r"[a-zA-Z0-9_./-]+", spec["candidate"].get("baseBranch"))
                and spec["fixtureCommit"] == spec["candidate"]["sourceCommit"], "D080_RELEASE_PIN")
        require(env.get("D080_REBUILD_EXPIRED", "false") == "false", "D080_ORIGINAL_ZIPS_REQUIRED")
    return spec


def candidate_pins(env, spec):
    fields = {
        "sourceCommit": ("COMMIT", COMMIT),
        "runId": ("RUN", r"[1-9][0-9]*"),
        "artifactId": ("ARTIFACT", r"[1-9][0-9]*"),
        "zipSha256": ("ZIP_SHA256", SHA),
        "imageId": ("IMAGE_ID", IMAGE),
    }
    if "imageChange" in spec:
        pins = spec["candidate"]
        for key, (suffix, pattern) in fields.items():
            value = env.get("D080_CANDIDATE_" + suffix)
            if key == "imageId":
                require(matches(pattern, value) and value != pins["runtimeImageId"], "D080_PUBLISHER_CONFIG_ID")
                pins = dict(pins, publisherImageId=value)
            else:
                require(value == str(pins[key]) and matches(pattern, value), "D080_CANDIDATE_PIN")
        return pins
    if spec["scenario"] in AUTO:
        require(env.get("D080_CANDIDATE_COMMIT") == spec["fixtureCommit"], "D080_CANDIDATE_PIN")
        tested = env.get("D080_CANDIDATE_TESTED_COMMIT")
        reviewed = spec["candidate"]
        if tested:
            require(matches(COMMIT, tested), "D080_TESTED_COMMIT")
            reviewed = reviewed | {"testedCommit": tested}
        if all(env.get("D080_CANDIDATE_" + field) == "auto" for field in ("RUN", "ARTIFACT", "ZIP_SHA256", "IMAGE_ID")):
            return reviewed
    pins = {}
    for key, (suffix, pattern) in fields.items():
        value = env.get("D080_CANDIDATE_" + suffix)
        require(matches(pattern, value), "D080_INVALID_CANDIDATE_" + suffix)
        pins[key] = int(value) if key in {"runId", "artifactId"} else value
    require(pins["imageId"] != spec["predecessor"]["imageId"], "D080_IMAGES_MUST_DIFFER")
    if spec["scenario"] in AUTO:
        return reviewed | pins
    if "candidate" in spec:
        require(all(spec["candidate"][k] == v for k, v in pins.items()), "D080_CANDIDATE_PIN")
        pins = spec["candidate"]
    return pins


def resolve_candidate(pins, runs, get):
    """Select exactly one successful publisher and one governed archive for the reviewed head."""
    require(runs["total_count"] == len(runs["workflow_runs"]) == 1, "D080_UNIQUE_RUN_REQUIRED")
    run = runs["workflow_runs"][0]
    run_id = run["id"]
    require(type(run_id) is int and run_id > 0 and run["head_sha"] == pins["sourceCommit"]
            and run["head_branch"] == pins["sourceBranch"], "D080_PUBLISHER_RUN")
    listing = get(f"/actions/runs/{run_id}/artifacts")
    require(listing["total_count"] == len(listing["artifacts"]), "D080_ARTIFACT_LIST")
    archives = [a for a in listing["artifacts"] if a["name"] == f"semantic-registry-governed-image-{run_id}"]
    require(len(archives) == 1 and type(archives[0]["id"]) is int and archives[0]["id"] > 0
            and matches(IMAGE, archives[0]["digest"]), "D080_UNIQUE_ARTIFACT_REQUIRED")
    return pins | {"runId": run_id, "runAttempt": run["run_attempt"], "artifactId": archives[0]["id"],
                   "zipSha256": archives[0]["digest"][7:]}


def select_release(role, pins, get):
    run = get(f"/actions/runs/{pins['runId']}")
    event = run["event"]
    release_commit = pins["sourceCommit"]
    require(run["id"] == pins["runId"] and run["status"] == "completed"
            and run["conclusion"] == "success" and run["path"] == WORKFLOW
            and all(run[key]["full_name"] == REPOSITORY for key in ("repository", "head_repository"))
            and type(run["run_attempt"]) is int and run["run_attempt"] >= 1
            and matches(COMMIT, run["head_sha"]), "D080_PUBLISHER_RUN")
    require(run["run_attempt"] == pins.get("runAttempt", run["run_attempt"]), "D080_RUN_ATTEMPT")
    if "testedCommit" in pins:
        require(run["head_sha"] in (pins["sourceCommit"], pins["testedCommit"]), "D080_TESTED_COMMIT")
    if role == "predecessor" or "pullRequest" in pins:
        number = pins["pullRequest"]
        pr = get(f"/pulls/{number}")
        # The deployed #85 is a stacked release PR, pinned as the candidate of #81.
        merged_predecessor = role == "predecessor" and number != 85
        paired = "runtimeImageId" in pins
        require(event == "pull_request" and pr["number"] == number
                and ((pr["merged"] is True or (pr["merged"] is False and pr["state"] == "open")) if paired
                     else pr["merged"] is True if merged_predecessor
                     else pr["merged"] is False and pr["state"] == "open")
                and run["head_branch"] == pr["head"]["ref"] == pins["sourceBranch"]
                and pr["head"]["sha"] == pins["sourceCommit"]
                and pr["base"]["ref"] == ("main" if merged_predecessor else pins["baseBranch"])
                and all(pr[key]["repo"]["full_name"] == REPOSITORY for key in ("head", "base")),
                "D080_PUBLISHER_PR")
        require(not run.get("pull_requests") or any(p["number"] == number for p in run["pull_requests"]),
                "D080_PUBLISHER_PR")
        if merged_predecessor:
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
            and tree == pins.get("sourceTree", tree) and matches(COMMIT, release_commit), "D080_SOURCE_TREE")
    artifact = get(f"/actions/artifacts/{pins['artifactId']}")
    name = f"semantic-registry-candidate-{pins['runId']}-{run['run_attempt']}"
    admitted_names = {name} if role == "candidate" and "pullRequest" not in pins else set()
    if event == "pull_request":
        admitted_names.add(f"semantic-registry-governed-image-{pins['runId']}")
    require(artifact["id"] == pins["artifactId"] and artifact["name"] in admitted_names
            and artifact["workflow_run"]["id"] == run["id"]
            and artifact["workflow_run"]["head_sha"] == run["head_sha"]
            and artifact["digest"] == "sha256:" + pins["zipSha256"]
            and type(artifact["expired"]) is bool, "D080_PUBLISHER_ARTIFACT")
    if "runAttempt" in pins or pins.get("pullRequest") in (87, 88):
        require(not artifact["expired"], "D080_ORIGINAL_ARTIFACT_EXPIRED")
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
        facts = package({"ci": ci, "inbox": staging}, target=archive, migrations_field="flywayMigrations",
                        semantic_pair="runtimeImageId" in ci,
                        transport="imageId" not in ci and ("runtimeImageId" in ci or ci.get("pullRequest") in (87, 88)))
    require(facts["testedCommit"] == ci.get("testedCommit", facts["testedCommit"]), "D080_TESTED_COMMIT")
    verify_tested_tree(ci, facts, get)
    if "runtimeImageId" in ci:
        require(facts["publisherImageId"] == ci.get("publisherImageId", facts["publisherImageId"]),
                "D080_PUBLISHER_CONFIG_ID")
        require(facts["archiveSha256"] == ci["archiveSha256"], "D080_RECEIPT_PIN")
    if "runtimeImageId" in ci or ci.get("pullRequest") in (87, 88):
        config = facts["publisherImageId"]
        manifests = set(facts["verifiedImageIds"]) - {config}
        require(len(manifests) == 1 and config == ci.get("imageId", config), "D080_PUBLISHER_CONFIG_ID")
        facts.update(imageId=config, deployedManifestDigest=manifests.pop())
    else:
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

    spec = profile(env)
    pins = {"predecessor": spec["predecessor"], "candidate": candidate_pins(env, spec)}
    if spec["scenario"] in AUTO and "runId" not in pins["candidate"]:
        query = (f"repos/{REPOSITORY}/actions/workflows/module-ci.yml/runs?"
                 f"head_sha={spec['fixtureCommit']}&event=pull_request&status=success")
        runs = json.loads(subprocess.check_output(["gh", "api", query], text=True))
        pins["candidate"] = resolve_candidate(pins["candidate"], runs, get)
    if "imageChange" in spec:
        pins["baseline"] = spec["baseline"]
    for role, expected in pins.items():
        tested = env.get(f"D080_{role.upper()}_TESTED_COMMIT")
        if tested and "imageChange" not in spec:
            require(matches(COMMIT, tested), "D080_TESTED_COMMIT")
            expected = expected | {"testedCommit": tested}
        ci = select_release(role, expected, get)
        if ci["expired"]:
            require("candidate" not in spec and env.get("D080_REBUILD_EXPIRED") == "true",
                    "D080_ORIGINAL_ARTIFACT_EXPIRED")
        destination = target / ("governed-image" if role == "candidate" else role)
        destination.mkdir(parents=True)
        with tempfile.TemporaryDirectory() as work:
            staging = Path(work)
            if ci["expired"]:
                facts = rebuild(ci, tested, staging, destination, get)
                mode = "reconstructed-exact-image"
            else:
                with (staging / (ci["zipSha256"] + ".zip")).open("xb") as archive:
                    github(f"repos/{REPOSITORY}/actions/artifacts/{ci['artifactId']}/zip", archive)
                facts = verify_package(ci, staging, destination, get)
                mode = "verified-original-zip"
        if "runtimeImageId" in ci:
            side = spec["imageChange"]["source" if role == "baseline" else "target"]
            require(facts["migrations"] == ci_inventory(side), "D080_IMAGE_MIGRATION_PREFIX")
        if role == "candidate" and spec["scenario"] in AUTO:
            require(set(facts["verifiedImageIds"]).isdisjoint(load(target / "predecessor.json")["verifiedImageIds"]),
                    "D080_IMAGES_MUST_DIFFER")
        dump(target / (role + ".json"),
             ci | facts | {"acquisition": mode, "originalZipVerified": not ci["expired"]})
        if "runtimeImageId" in ci:
            print(f"{role}: {mode}, Docker config ID {facts['publisherImageId']}, "
                  f"runtime manifest {facts['deployedManifestDigest']}")
        else:
            print(f"{role}: {mode}, {facts['publisherImageId']}")


def parse_history(path, inventory, target, *, signed=None):
    history = []
    lines = path.read_text(encoding="utf-8").splitlines()
    require(len(lines) == target and (signed is None or target <= len(signed)), "D080_HISTORY_TARGET")
    for index, line in enumerate(lines):
        version = index + 1 if signed is None else int(signed[index]["version"])
        fields = line.split(":")
        require(len(fields) == 4, "D080_HISTORY_ROW")
        actual, script, check, status = fields
        require(actual == str(version) and script.startswith(f"V{version}__") and script in inventory
                and matches(r"-?[0-9]+", check) and -(2**31) <= int(check) < 2**31
                and status == "true", "D080_HISTORY_ROW")
        if signed is not None:
            require(script == signed[index]["script"] and int(check) == signed[index]["checksum"], "D080_HISTORY_PIN")
        history.append({"version": version, "script": script, "checksum": int(check),
                        "sqlSha256": inventory[script], "success": True})
    return history


def verify_http(steps):
    observed = {step["step"]: step["http"]["checks"] for step in steps if "http" in step}
    baseline, t2, returned = (observed[phase] for phase in ("baseline", "candidate", "return"))
    require(all(checks["readiness"] == "UP" for checks in observed.values()), "D080_HTTP_READINESS")
    if "v27" in observed:
        v27, t2_v27 = observed["v27"], observed["candidate-v27"]
        require(v27["baselineReplay"] == baseline["publication"]
                and t2_v27["predecessorRead"] == v27["publication"]
                and t2["v27ReadBack"] == returned["v27ReadBack"] == [v27["publication"], t2_v27["publication"]],
                "D080_HTTP_CONTINUITY")
        discovery_checks = (baseline, v27, t2, returned)
        retries = (v27, returned)
    else:
        require(t2["baselineRead"] == returned["baselineRead"] == baseline["publication"]
                and all(pub["revisionId"] and pub["publicationSetId"]
                        for pub in (baseline["publication"], t2["publication"]))
                and baseline["publication"]["revisionId"] != t2["publication"]["revisionId"]
                and bool(returned["reviewWrite"]["revisionId"]), "D080_HTTP_READBACK")
        discovery_checks = (baseline, t2, returned)
        retries = (returned,)
    require(returned["candidateReplay"] == t2["publication"]
            and returned["reviewWrite"]["revisionId"] not in
            {baseline["publication"]["revisionId"], t2["publication"]["revisionId"]}
            and bool(returned["reviewWrite"]["challengeId"])
            and t2["candidateWrites"] == ["review batches", "datatype", "value map", "OntoPiA adoption"]
            and t2["retryAfterReplay"] is True and returned["retryAfterReplay"] is True, "D080_HTTP_CONTINUITY")
    for checks in discovery_checks:
        discovery = checks["discovery"]
        require(discovery["state"] == "SUCCEEDED" and bool(discovery["requestId"])
                and discovery["requestId"] == discovery["replayRequestId"]
                and bool(discovery["candidateId"]), "D080_HTTP_DISCOVERY")
    for checks in retries:
        require(checks["discovery"]["rateLimited"] is True and checks["discovery"]["attempts"] > 1,
                "D080_PREDECESSOR_WORKER_RETRY")


def check_observation(row, state, generation, digest, urgent, deadline):
    require(type(row) is dict and set(row) - {"deadline"} == {"state", "generation", "configurationDigest", "urgent"}
            and row["state"] == state and type(row["generation"]) is int and row["generation"] == generation
            and matches(SHA, digest) and row["configurationDigest"] == digest
            and row["urgent"] is urgent and row.get("deadline") == deadline, "D080_FRAME_OBSERVATION")


def check_drain_timing(record, limits, failed):
    timing = record.get("timing")
    timeout = limits["urgentTestTimeoutSeconds" if failed else "testTimeoutSeconds"]
    fields = {"beforeUs", "afterUs", "deadlineUs", "firstUs", "secondUs", "testTimeoutSeconds"}
    if failed:
        fields.update(("failedUs", "dueCheckedUs", "retryObservationSeconds", "reconcileStartUs", "reconcileSeconds"))
    require(type(timing) is dict and timing.keys() == fields
            and all(type(v) is int and v > 0 for v in timing.values())
            and timing["testTimeoutSeconds"] == timeout, "D080_FRAME_TIMING")
    start, end = timing["beforeUs"], timing["afterUs"]
    deadline, first = timing["deadlineUs"], timing["firstUs"]
    duration = record["maxSeconds"] * 1_000_000
    limit = start + timeout * 1_000_000
    require(start <= deadline - duration <= end < deadline
            and deadline // 1000 == record["deadline"] and end <= first <= timing["secondUs"],
            "D080_FRAME_TIMING")
    if failed:
        retry = record.get("retry")
        require(type(retry) is dict and type(retry.get("dueUs")) is int, "D080_FRAME_RETRY")
        require(deadline <= timing["failedUs"] <= limit and timing["failedUs"] < retry["dueUs"]
                and timing["retryObservationSeconds"] == limits["retryObservationSeconds"]
                and timing["dueCheckedUs"] <= timing["failedUs"] + limits["retryObservationSeconds"] * 1_000_000
                and retry["dueUs"] + 2_000_000 <= timing["dueCheckedUs"] <= timing["reconcileStartUs"]
                and timing["reconcileSeconds"] == limits["reconcileSeconds"]
                and timing["reconcileStartUs"] <= first <= timing["reconcileStartUs"] + limits["reconcileSeconds"] * 1_000_000,
                "D080_FRAME_TIMING")
    else:
        require(first <= deadline and timing["secondUs"] <= limit, "D080_FRAME_TIMING")


def check_freeze(record, generation, digest, discovery):
    freeze = record.get("freeze")
    timing = record["timing"]
    require(type(freeze) is dict and freeze.get("requestId") == discovery["requestId"]
            and freeze.get("keyHash") == discovery["keyHash"] and freeze.get("changedIntent") == 409
            and freeze.get("refused") == "SEM_DISCOVERY_FRAME_NOT_DRAINED"
            and type(freeze.get("checkedUs")) is int
            and timing["afterUs"] <= freeze["checkedUs"] <= timing["firstUs"], "D080_FRAME_FREEZE")
    for side in ("before", "after"):
        check_observation(freeze.get(side), "DRAINING", generation, digest, False, record["deadline"])
    if generation:
        retry = record.get("retry")
        require(type(retry) is dict and type(retry.get("dueUs")) is int
                and freeze["checkedUs"] < retry["dueUs"] <= timing["firstUs"], "D080_FRAME_RETRY")


def verify_transitions(trace, spec, steps, urgent):
    by_phase = {step["step"]: step for step in steps}
    changing = "imageChange" in spec
    roles = ("46", "47") if spec["scenario"] == STEP_A else (("46", "47", "48") if changing else ("46", "48", "49"))
    result = {}
    source = "LEGACY"
    for generation, role in enumerate(roles):
        record = load(trace / (role + ".json"))
        failed = urgent and role == "47"
        seconds = spec["drain"]["urgentDrainSeconds" if failed else "maxSeconds"]
        deadline = record["deadline"]
        target = record["target"]
        outgoing = record["initial"]["configurationDigest"] if role == "46" else source
        incoming = outgoing if role == "47" and not changing else target
        require(record["source"] == source and type(deadline) is int and deadline > 0
                and type(record["maxSeconds"]) is int and record["maxSeconds"] == seconds
                and matches(SHA, record["stopped"]) and target != source, "D080_FRAME_TRANSITION")
        require(matches(SHA, record["control"]) and record["control"] != record["stopped"]
                and all(record["control"] != step.get("containerId") for step in steps), "D080_FRAME_CONTROL")
        if role == "46":
            phase = "seed" if "seed" in by_phase else "baseline"
            require(target == outgoing, "D080_FRAME_BOOT")
        else:
            phase = "baseline" if generation == 1 and len(roles) == 3 else "candidate"
            require(record["stopped"] == by_phase[phase]["containerId"], "D080_FRAME_STOP")
        if role == roles[-1]:
            require(target == ("LEGACY" if len(roles) == 2 else result["46"]["target"]), "D080_FRAME_RETURN")
        check_observation(record["initial"], "ACTIVE", generation, outgoing, False, None)
        check_observation(record["first"], "DRAINED", generation, outgoing, failed, deadline)
        check_observation(record["second"], "DRAINED", generation, incoming, failed, deadline)
        check_drain_timing(record, spec["drain"], failed)
        events = dict(BEGIN="ci-" + role, ACTIVATE="ci-" + role)
        if failed:
            failure = load(trace / "failure.json")
            require(record["retry"].get("requestId") == failure["requestId"], "D080_FRAME_RETRY")
            check_observation(failure["failure"], "DRAIN_FAILED", generation, outgoing, False, deadline)
            stop = f"ci-only:{generation}:{deadline}:{source}:{record['stopped']}:{failure['requestId']}"
            require(failure["stopProof"] == hashlib.sha256(stop.encode()).hexdigest(), "D080_FRAME_STOP")
            require(type(failure["callsBefore"]) is int
                    and type(record["callsAfter"]) is int and record["callsAfter"] == failure["callsBefore"] > 0,
                    "D080_URGENT_SEND")
            events["URGENT"] = failure["stopProof"]
            record["urgentReturn"] = failure
        else:
            require(record["callsAfter"] is None, "D080_FRAME_UNEXPECTED_URGENT")
            check_freeze(record, generation, outgoing, by_phase[phase]["http"]["checks"]["discovery"])
        require(record["events"] == events, "D080_FRAME_EVENTS")
        sql = dict(state="DRAINED", generation=generation, urgent=failed, deadlineUs=record["timing"]["deadlineUs"],
                   databaseConfigurationDigest=source, beginDecision=events["BEGIN"], urgentEvent=events.get("URGENT"))
        require(all(json.dumps(record.get(key), sort_keys=True) == json.dumps(sql, sort_keys=True)
                    for key in ("firstSQL", "secondSQL")), "D080_SQL_OBSERVATION")
        calc = record.get("calculation")
        activation = spec["scenario"] == STEP_B and phase == "baseline"
        fields = {"cid", "image", "harnessSha256", "materialsSha256", "localConfigurationDigest"}
        expected_image = by_phase["candidate" if not changing or activation else "baseline"]["imageId"]
        if changing:
            side = spec["imageChange"]["target" if activation else "source"]
            require(type(calc) is dict and calc.get("harnessSha256") == side["harnessSha256"], "D080_HARNESS")
        require(type(calc) is dict and calc.keys() == fields | ({"projection"} if activation else set())
                and calc["cid"] == record["control"] and calc["image"] == expected_image
                and matches(SHA, calc["harnessSha256"]) and matches(SHA, calc["materialsSha256"])
                and calc["localConfigurationDigest"] == incoming, "D080_LOCAL_DIGEST")
        if activation:
            proof = calc["projection"]
            require(type(proof) is dict and proof.keys() == {
                    "profileSha256", "sourceCid", "targetCid", "targetMaterialsSha256"}
                    and matches(SHA, proof["profileSha256"]) and matches(SHA, proof["targetMaterialsSha256"])
                    and proof["sourceCid"] == record["stopped"]
                    and proof["targetCid"] == by_phase["candidate"]["containerId"], "D080_PROJECTION")
        result[role] = record
        source = target
    return result


def verify_jobs(trace, steps, transitions, urgent):
    previous = load(trace / "candidate.jobs.json")
    jobs = load(trace / "return.jobs.json")
    phases = {step["step"]: step for step in steps if "http" in step}
    checks = {phase: step["http"]["checks"] for phase, step in phases.items()}
    seed = next(iter(phases))
    b = len(transitions) == 3
    forward, back = ("47", "48") if b and "47" in transitions else ("48", "49")
    frames = {1: transitions["46"]["target"]}
    if b:
        frames.update({2: transitions[forward]["target"], 3: transitions[back]["target"]})
    expected = {}
    replays = {}
    batches = set()
    for phase, http in checks.items():
        discovery = http["discovery"]
        key = discovery["keyHash"]
        request = discovery["requestId"]
        require(discovery["state"] == "SUCCEEDED" and request == discovery["replayRequestId"]
                and discovery["rateLimited"] is True and discovery["attempts"] > 1
                and matches(SHA, key) and http["replays"] == replays, "D080_FRAME_REPLAY")
        replays[phase] = dict(requestId=request, keyHash=key, changedIntent=409)
        generation = {"seed": None, "baseline": 1 if b else None, "candidate": 2 if b else 1,
                      "return": 3 if b else None}[phase]
        expected[request] = ("agent", "punto di interesse", generation)
        require(jobs[request]["keyHash"] == key and jobs[request]["attempts"] == discovery["attempts"]
                and jobs[request]["state"] == "SUCCEEDED", "D080_FRAME_JOB")
        require(http["batchId"] and http["batchId"] not in batches, "D080_FRAME_BATCH")
        batches.add(http["batchId"])
    require(checks["return"]["batchReplay"] == checks["candidate"]["batchId"], "D080_FRAME_BATCH")
    limited = phases["candidate"]["incident"]
    for request, actor, generation in (
        (phases[seed]["http"]["legacyPause"], "legacy-agent", None),
        (limited["requestId"], "retry-after-agent", 2 if b else 1),
    ):
        expected[request] = (actor, "retryafterd080", generation)
        row = jobs[request]
        terminal = row["terminal"]
        require(row["state"] == "FAILED" and row["recovery"] == "PAUSED_EXHAUSTED"
                and row["attempts"] == 1 and terminal and terminal["from"] == "PAUSED_EXHAUSTED"
                and terminal["generation"] == (generation or 0) and terminal["provider"] == "SCHEMA_GOV_IT"
                and terminal["code"] == "PROVIDER_HTTP_429"
                and (generation is None or terminal["incidentId"] == limited["incidentId"]), "D080_FRAME_PAUSE")
    returned = checks["return"]["discovery"]["requestId"]
    before_return = set(expected) - {returned}
    for role, record in transitions.items():
        if role == "46":
            continue
        generation = record["initial"]["generation"]
        retry = record["retry"]
        request = retry.get("requestId")
        actor = "urgent-agent" if "urgentReturn" in record else "agent"
        require(request in jobs and request not in expected and retry.get("state") == "PENDING"
                and retry.get("subject") == job_subject(actor) == jobs[request]["subject"]
                and type(retry.get("budgetUs")) is int and retry["dueUs"] < retry["budgetUs"]
                and retry.get("recovery") == "RETRY_WAIT" and retry.get("code") == "PROVIDER_HTTP_429"
                and type(retry.get("attempts")) is int and retry["attempts"] == 1, "D080_FRAME_RETRY")
        if "urgentReturn" not in record:
            row = jobs[request]
            require(row["state"] == "SUCCEEDED" and row["attempts"] > 1, "D080_FRAME_RETRY")
            expected[request] = ("agent", "punto di interesse", generation)
        before_return.add(request)
        ids = before_return if role != forward else {
            checks[seed]["discovery"]["requestId"], phases[seed]["http"]["legacyPause"],
            checks["baseline"]["discovery"]["requestId"], request}
        snapshot = record.get("preDrain")
        require(type(snapshot) is dict and snapshot.get("state") == "ACTIVE"
                and snapshot.get("generation") == generation and type(snapshot.get("atUs")) is int
                and transitions["46" if generation == 1 else forward]["timing"]["secondUs"]
                <= snapshot["atUs"] <= record["timing"]["beforeUs"]
                and snapshot.get("jobs") == {k: {field: jobs[k][field] for field in
                    ("keyHash", "legacy", "v2", "rollback", "generation", "digest")} for k in ids},
                "D080_FRAME_PRE_DRAIN")
    if urgent:
        request = transitions["47"]["urgentReturn"]["requestId"]
        expected[request] = ("urgent-agent", "urgentd080", 1)
        row = jobs[request]
        terminal = row["terminal"]
        require(row["state"] == "FAILED" and row["recovery"] == "BLOCKED" and row["attempts"] == 1
                and terminal and terminal["generation"] == 1 and terminal["from"] == "RETRY_WAIT"
                and terminal["provider"] == "SCHEMA_GOV_IT" and terminal["code"] == "PROVIDER_HTTP_429",
                "D080_URGENT_RECONCILIATION")
    require(len(expected) == len(phases) + 2 + len(transitions) - 1 and jobs.keys() == expected.keys()
            and previous == {k: v for k, v in jobs.items() if k != returned}
            and len(previous) == phases["candidate"]["population"]["discoveryRequests"]
            and len(jobs) == phases["return"]["population"]["discoveryRequests"], "D080_FRAME_JOBS_CHANGED")

    def fingerprint(args):
        return hashlib.sha256(json.dumps(args, separators=(",", ":")).encode()).hexdigest()

    national = ["SCHEMA_GOV_IT"]
    for request, (actor, intent, generation) in expected.items():
        row = jobs[request]
        args = ["CLASS", intent, ["it"]]
        modern = generation is not None
        providers = ["ONTOPIA_MIRROR", *national] if generation == 2 else national
        require(row["subject"] == job_subject(actor) and row["intent"] == intent and matches(SHA, row["keyHash"])
                and matches(SHA, row["rowHash"]) and row["legacy"] == fingerprint([*args, national])
                and row["generation"] == generation and row["digest"] == frames.get(generation)
                and row["providers"] == (providers if modern else None)
                and row["mirrorResult"] == ("NO_CREDIBLE_CANDIDATE" if generation == 2 else None)
                and row["rollback"] == (national if modern else None)
                and row["v2"] == (dict(version=2, sha256=fingerprint(args)) if modern else None),
                "D080_FRAME_FINGERPRINT")
    return jobs


def switch_evidence(trace, phase, role, spec, step, previous):
    observed = load(trace / (phase + ".env.json"))
    bits = spec["switches"][role if phase == "candidate" else "predecessor"]
    expected = {key: "true" if bit == "1" else "false" for key, bit in zip(SWITCHES, bits)}
    if spec["scenario"] in FRAME_PROFILES.values():
        expected.update(OUF_SEM_REVIEW_BATCH_ENABLED="true", OUF_DISCOVERY_WORKER_ENABLED="true",
                        OUF_SCHEMA_GOV_ENABLED="true", OUF_SEM_DISCOVERY_SOURCE_POLICY="MIRROR_THEN_NATIONAL",
                        OUF_ONTOPIA_MIRROR_ENABLED="true" if spec["scenario"] == STEP_B and phase == "candidate" else "false")
    require(observed == expected, "D080_SWITCHES")
    step["environment"] = observed
    if spec["scenario"] == STEP_A or phase == "seed":
        return
    calls = load(trace / (phase + ".callbacks.json"))
    require(set(calls) == {"requests", "events"} and type(calls["requests"]) is int, "D080_CALLBACKS")
    step["callbacks"] = calls
    if phase == "baseline":
        require(calls == {"requests": 0, "events": []}, "D080_CALLBACKS")
        return
    state = load(trace / (phase + ".row-model.json"))
    digests = {"catalog", "outbox", "proof", "csv", "revocations", "pages", "recovery", "flyway"}
    require(set(state) == digests | {"pendingEvent", "attempts", "due", "counts"}
            and all(matches(SHA, state[k]) for k in digests)
            and state["counts"] == dict(baseline=1, pending=1, revoked=1, paused=1, proof=1, pages=1)
            and all(type(n) is int for n in state["counts"].values())
            and matches(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", state["pendingEvent"])
            and state["due"] is True and type(state["attempts"]) is int and 1 <= state["attempts"] <= 128,
            "D080_ROW_MODEL")
    if phase == "return":
        require(state == previous["rowModel"], "D080_ROW_MODEL_CHANGED")
        require(calls == previous["callbacks"], "D080_CALLBACK_ON_RETURN")
    else:
        require(calls["events"] == [state["pendingEvent"]] * state["attempts"]
                and calls["requests"] > state["attempts"], "D080_CALLBACK_CONTROL")
    step["rowModel"] = state


def make_receipt(target, trace, env):
    receipt = qualify(target, trace, env, urgent=False)
    if receipt["scenario"] == STEP_A:
        emergency = qualify(target, trace / "urgent", env, urgent=True)
        require(emergency["images"] == receipt["images"] and emergency["supportImages"] == receipt["supportImages"]
                and emergency["database"]["containerId"] != receipt["database"]["containerId"], "D080_URGENT_RUN")
        receipt["urgent47"] = {key: emergency[key] for key in ("database", "steps", "transitions", "jobs")}
    if "imageChange" in receipt:
        corrupt = qualify(target, trace / "corrupt", env, urgent=False)
        require(receipt["materials"] == "missing" and corrupt["materials"] == "corrupt"
                and corrupt["images"] == receipt["images"] and corrupt["supportImages"] == receipt["supportImages"]
                and corrupt["database"]["containerId"] != receipt["database"]["containerId"], "D080_MATERIALS")
        receipt["corrupt"] = {key: corrupt[key] for key in ("materials", "database", "steps", "transitions", "jobs")}
    return receipt


def qualify(target, trace, env, *, urgent):
    images = {role: load(target / (role + ".json")) for role in ("predecessor", "candidate")}
    spec = profile(env)
    phases = SCENARIOS[spec["scenario"]]
    pair = spec.get("imageChange")
    if pair:
        images["baseline"] = load(target / "baseline.json")
        source, target_side = pair["source"], pair["target"]
        before, after = len(source["migrations"]), len(target_side["migrations"])
        require(before == phases[-1][1] and set(images["baseline"]["verifiedImageIds"]).isdisjoint(
                images["candidate"]["verifiedImageIds"] + images["predecessor"]["verifiedImageIds"]), "D080_IMAGES_MUST_DIFFER")
        phases = (*phases[:3], ("baseline", before, "baseline"), ("migrate-target", after, None),
                  ("candidate", after, "candidate"), ("return", after, "baseline"))
        for role, side in (("baseline", source), ("candidate", target_side)):
            facts = images[role]
            require(facts["migrations"] == ci_inventory(side) and facts["runtimeImageId"] == facts["deployedManifestDigest"]
                    and facts["runtimeImageId"] != facts["publisherImageId"]
                    and facts["repository"] == REPOSITORY and facts["workflow"] == WORKFLOW
                    and facts["artifactName"] == f"semantic-registry-governed-image-{facts['runId']}"
                    and facts["expired"] is False and facts["runHead"] in (facts["sourceCommit"], facts["testedCommit"]),
                    "D080_RECEIPT_PIN")
    switch = spec["scenario"] in AUTO
    if switch:
        candidate = images["candidate"]
        require(all(candidate.get(k) == v for k, v in candidate_pins(env, spec).items())
                and all(type(candidate[k]) is int and candidate[k] > 0 for k in ("artifactId", "runId", "runAttempt"))
                and candidate["repository"] == REPOSITORY and candidate["workflow"] == WORKFLOW
                and candidate["artifactName"] == f"semantic-registry-governed-image-{candidate['runId']}"
                and candidate["runHead"] in (candidate["sourceCommit"], candidate["testedCommit"])
                and candidate["expired"] is False
                and set(candidate["verifiedImageIds"]).isdisjoint(images["predecessor"]["verifiedImageIds"])
                and matches(SHA, candidate["zipSha256"]) and matches(COMMIT, candidate["sourceTree"])
                and matches(IMAGE, candidate["imageId"]) and matches(IMAGE, candidate["deployedManifestDigest"])
                and candidate["imageId"] != candidate["deployedManifestDigest"], "D080_RECEIPT_PIN")
    require(images["predecessor"]["imageId"] != images["candidate"]["imageId"], "D080_IMAGES_MUST_DIFFER")
    for role, facts in images.items():
        if role in spec:
            require(all(facts.get(k) == v for k, v in spec[role].items()), "D080_RECEIPT_PIN")
        if "candidate" in spec:
            require(facts["originalZipVerified"] is True and facts["acquisition"] == "verified-original-zip"
                    and facts["publisherImageId"] == facts["imageId"]
                    and matches(COMMIT, facts["testedCommit"])
                    and set(facts["verifiedImageIds"]) == {facts["imageId"], facts["deployedManifestDigest"]},
                    "D080_RECEIPT_PIN")
    inventory = {role: {entry["name"]: entry["sha256"] for entry in facts["migrations"]}
                 for role, facts in images.items()}
    require(len(inventory["predecessor"]) == phases[0][1] and len(inventory["candidate"]) == phases[-1][1]
            and all(inventory["candidate"].get(name) == digest
                    for name, digest in inventory["predecessor"].items()), "D080_IMAGE_MIGRATION_PREFIX")
    support = (trace / "support").read_text(encoding="utf-8").split()
    require(len(support) == 2 and all(matches(IMAGE, item) for item in support), "D080_SUPPORT_IMAGES")
    steps = []
    database = None
    predecessor = None
    for phase, version, role in phases:
        db_container, system_id, oid = (trace / (phase + ".db")).read_text(encoding="utf-8").split()
        observed_db = {"containerId": db_container, "systemIdentifier": system_id, "oid": int(oid)}
        require(matches(SHA, db_container) and system_id.isdecimal() and observed_db["oid"] > 0
                and (database is None or observed_db == database), "D080_DATABASE_CHANGED")
        database = observed_db
        history = parse_history(trace / (phase + ".history"), inventory["candidate"], version,
                                signed=sql_rows(target_side) if pair else None)
        if steps:
            previous = steps[-1]["history"]
            require(history[:len(previous)] == previous, "D080_HISTORY_REWRITTEN")
        population = load(trace / (phase + ".population.json"))
        require(set(population) == {"artifacts", "revisions", "discoveryRequests"}
                and all(type(value) is int and value >= (1 if steps else 0)
                        for value in population.values()), "D080_DATABASE_POPULATION")
        if steps and role is None:
            require(population == steps[-1]["population"], "D080_FIXTURE_ROWS_CHANGED")
        if role and "candidate" in spec:
            require(all(population[k] > steps[-1]["population"][k] for k in population), "D080_WRITES_MISSING")
        step = {"step": phase, "result": "PASS", "database": database, "history": history,
                "population": population}
        if role:
            cid, image = (trace / (phase + ".app")).read_text(encoding="utf-8").split()
            allowed = {images[role]["imageId"]}
            if "candidate" in spec:
                allowed.add(images[role]["deployedManifestDigest"])
            if pair and role != "predecessor":
                allowed = {images[role]["runtimeImageId"]}
            require(matches(SHA, cid) and image in allowed, "D080_RUNTIME_IMAGE")
            if role == "predecessor":
                if predecessor is None:
                    predecessor = (cid, image)
                require(predecessor == (cid, image), "D080_PREDECESSOR_REPLACED")
            else:
                require(cid != predecessor[0], "D080_CANDIDATE_CONTAINER")
            step |= {"containerId": cid, "imageId": image, "http": load(trace / (phase + ".http.json"))}
            require(step["http"]["phase"] == phase, "D080_HTTP_PHASE")
        if phase.startswith("slot-"):
            slot = load(trace / (phase + ".json"))
            require(len(slot) == 3 and slot[0]["admission"] == "ACQUIRED"
                    and slot[1]["admission"] == "WAIT" and slot[1]["remainingMs"] > 0
                    and slot[0]["requestId"] != slot[1]["requestId"]
                    and slot[0]["reservationId"] != slot[1]["reservationId"]
                    and slot[2] == {"occupancy": 1, "firstReservation": slot[0]["reservationId"]},
                    f"D080_V{version}_SLOT_EVIDENCE")
            step["slot"] = slot
        if switch and role:
            switch_evidence(trace, phase, role, spec, step, steps[-1])
        if phase in {"candidate", "return"}:
            if "candidate" in spec and not switch:
                state = load(trace / (phase + ".row-model.json"))
                require(set(state) == {"catalog", "proof", "csv"}
                        and all(matches(SHA, digest) for digest in state.values()), "D080_ROW_MODEL")
                if phase == "return":
                    require(state == steps[-1]["rowModel"], "D080_ROW_MODEL_CHANGED")
                step["rowModel"] = state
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
    frame = {}
    if spec["scenario"] in FRAME_PROFILES.values():
        if spec["scenario"] == STEP_B:
            baseline, candidate, returned = steps[-4 if pair else -3], steps[-2], steps[-1]
            require(baseline["containerId"] == returned["containerId"] != candidate["containerId"]
                    and baseline["imageId"] == returned["imageId"] and (baseline["imageId"] == candidate["imageId"]) == (not pair), "D080_FRAME_CONTAINER")
        transitions = verify_transitions(trace, spec, steps, urgent)
        frame = {"transitions": transitions, "jobs": verify_jobs(trace, steps, transitions, urgent)}
    if pair:
        frame.update(imageChange=pair, materials=(trace / "materials").read_text().strip())
        images = {"seed": images["predecessor"], "predecessor": images["baseline"], "candidate": images["candidate"]}
    return {
        **frame,
        "schema": "ouf.semantic-t2-d080.v1", "result": "PASS", "fixtureCommit": spec["fixtureCommit"],
        "scenario": "image-change" if pair else spec["scenario"],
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
    commands.add_parser("profile")
    commands.add_parser("acquire").add_argument("target", type=Path)
    seal = commands.add_parser("receipt")
    for field in ("target", "trace", "output"):
        seal.add_argument(field, type=Path)
    args = parser.parse_args()
    if args.command == "profile":
        spec = profile(os.environ)
        candidate_pins(os.environ, spec)
        scenario = spec["scenario"]
        print("commit=" + spec["fixtureCommit"])
        if scenario in FRAME_PROFILES.values():
            print("patch=patches/semantic-t2-d080-v33.patch")
            print("frames=true")
            print("pending_subject=" + job_subject("agent"))
            print("urgent_subject=" + job_subject("urgent-agent"))
            print("recovery_budget=" + str(spec["drain"]["recoveryBudgetSeconds"]))
            print("discovery_retry_after=" + str(spec["drain"]["discoveryRetryAfterSeconds"]))
            print("retry_after=" + str(spec["drain"]["retryAfterSeconds"]))
            print("seconds=" + str(spec["drain"]["maxSeconds"]))
            print("timeout=" + str(spec["drain"]["testTimeoutSeconds"]))
            print("urgent=" + str(spec["drain"].get("urgentDrainSeconds", "")))
            print("urgent_timeout=" + str(spec["drain"].get("urgentTestTimeoutSeconds", "")))
            print("retry_observation=" + str(spec["drain"].get("retryObservationSeconds", "")))
            print("reconcile=" + str(spec["drain"].get("reconcileSeconds", "")))
            return
        if scenario == SWITCH_SCENARIO:
            # Reuse the reviewed HTTP scenario and image loader, replace the V29 driver tail.
            print("patch=patches/semantic-t2-d080-v29-v32.patch")
            print("switch=true")
            return
        print(f"patch=patches/semantic-t2-d080-{scenario}.patch")
        print(f"slot=tests/fixtures/semantic-d080-{scenario.split('-')[0]}-slot.sql")
    elif args.command == "acquire":
        acquire(args.target, os.environ)
    else:
        dump(args.output, make_receipt(args.target, args.trace, os.environ))


if __name__ == "__main__":
    main()
