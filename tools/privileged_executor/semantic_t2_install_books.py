"""Validate the configured Semantic T2 release pairs before A2 installation."""

import hashlib
import json
import os
from pathlib import Path
import re


RETIREMENT = "retiredReturn44"
OCCUPIED = "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"
HISTORY = "SEMANTIC_T2_RETIREMENT_HISTORY_DRIFT"


def digest(document):
    return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def private_file(path, check, safe):
    safe(path)
    check(path.is_file() and not path.stat().st_mode & 0o077, HISTORY)
    return path.read_bytes()


def validate_retirement(cfg, previous, state, check, safe, book_file):
    base = cfg.get("semanticT2Base", {})
    installed = previous.get("semanticT2Base", {})
    releases, old_releases = base.get("releases", {}), installed.get("releases", {})
    if RETIREMENT not in base:
        check(RETIREMENT not in installed, HISTORY)
        check(not ("42" in old_releases and "43" in releases and "42" not in releases),
              OCCUPIED)
        return

    evidence = base[RETIREMENT]
    check(isinstance(evidence, dict) and set(evidence) == {
        "completedForwardSha256", "authorizationSha256", "signatureSha256", "inputs", "metadata",
    } and all(isinstance(evidence[key], str) and re.fullmatch(r"[0-9a-f]{64}", evidence[key])
              for key in ("completedForwardSha256", "authorizationSha256", "signatureSha256")),
          "SEMANTIC_T2_RETIREMENT_PROFILE")
    check("42" in old_releases and "43" in releases and releases.get("42") == old_releases["42"]
          and cfg["installRoot"] == previous["installRoot"], HISTORY)
    for role in ("issue-43", "upgrade-43", "start-43", "stop-43", "probe-43"):
        pin = previous["runbooks"][role]
        check(cfg["runbooks"][role] == {key: value for key, value in pin.items() if key != "path"}, HISTORY)
    for role in ("issue-44", "upgrade-44"):
        check(all(cfg["runbooks"][role][key] == previous["runbooks"][role][key]
                  for key in ("sha256", "sourceCommit")), HISTORY)
    if RETIREMENT in installed:
        check(evidence == installed[RETIREMENT] and releases["43"] == old_releases.get("43"), HISTORY)

    chain = Path(cfg["installRoot"]) / "authorization"
    versions = chain.parent / "versions"
    old_site = json.loads(Path(releases["42"]["site"]["path"]).read_bytes())
    new_site = json.loads(Path(releases["43"]["site"]["path"]).read_bytes())
    work = Path(old_site["custody"]) / "semantic-t2-43"
    for name in ("inputs", "metadata"):
        binding = evidence[name]
        book_file(binding, HISTORY)
        check(Path(binding["path"]) == work / (name + ".json"), HISTORY)
    inputs = private_file(work / "inputs.json", check, safe)
    meta = json.loads(private_file(work / "metadata.json", check, safe))
    payload = private_file(chain / "43.json", check, safe)
    signature = private_file(chain / "43.signature.json", check, safe)
    head = json.loads(payload)
    authorization = {"path": str(chain / "43.json"), "sha256": evidence["authorizationSha256"]}
    check(head["sequence"] == 43 and head["decision"] == "OPERATE"
          and type(head["issuedAt"]) is int and head["issuedAt"] == meta["issuedAt"]
          and meta["siteSha256"] == releases["42"]["site"]["sha256"]
          and meta["inputsSha256"] == evidence["inputs"]["sha256"] == hashlib.sha256(inputs).hexdigest()
          and hashlib.sha256(payload).hexdigest() == authorization["sha256"]
          and signature and hashlib.sha256(signature).hexdigest() == evidence["signatureSha256"]
          and new_site["baseAuthorization"] == authorization
          and new_site["baseInputs"] == evidence["inputs"], HISTORY)
    if RETIREMENT in installed:
        return

    check("43" not in old_releases and cfg["probe"]["C_R3_INPUTS"] == evidence["inputs"]["path"]
          and cfg["probe"]["C_R3_INPUTS_SHA256"] == evidence["inputs"]["sha256"], HISTORY)
    for directory in (chain, versions, state):
        safe(directory)
        check(directory.is_dir(), HISTORY)
    check(not any(os.path.lexists(state / name)
                  for name in ("forward", "forward-stage", "return", "return-stage")),
          "SEMANTIC_T2_RETIREMENT_RUN_ACTIVE")
    for sequence in (44, 45):
        check(not any(os.path.lexists(path) for path in (
            chain / f"{sequence}.json", chain / f"{sequence}.signature.json",
            versions / str(sequence),
        )), OCCUPIED)
    check({path.name for path in chain.iterdir()} == {
        f"{n}.{suffix}" for n in range(1, 44) for suffix in ("json", "signature.json")
    }, HISTORY)
    validate_completed_forward(state, evidence, check, safe)


def validate_completed_forward(state, evidence, check, safe):
    def document(path):
        return json.loads(private_file(path, check, safe))

    def run(number):
        check(isinstance(number, str) and re.fullmatch(r"[1-9][0-9]{0,20}", number), HISTORY)
        return state / number

    pointer = document(state / "completed-forward")
    check(pointer.keys() == {"run", "archive"}, HISTORY)
    stage_run = run(pointer["run"])
    archive = document(stage_run / "closed-forward")
    result = document(stage_run / "result")
    forward = archive["pointers"]["forward"]
    plan = document(run(forward["run"]) / "plan")
    check(archive["head"] == 43 and pointer["archive"] == evidence["completedForwardSha256"] == digest(archive)
          and archive["result"] == digest(result) and result["probe"] == "C_PROBE_PASSED"
          and forward["plan"] == digest(plan) and plan["head"] == 42 and plan["sequence"] == 43,
          HISTORY)
    stage_owner = run(archive["pointers"]["forward-stage"]["run"])
    stage_plan = document(stage_owner / "plan")
    issuing = run(stage_plan.get("committedFrom", stage_owner.name))
    stage = document(issuing / "stage")
    issue = stage["issue"]
    stamp = issue["planSha256"]
    check(issue["payload"]["sequence"] == 43 and issue["payloadSha256"] == evidence["authorizationSha256"]
          and document(issuing / "sign.review")["request"]["digest"] == stamp
          and document(issuing / "issue.claim") == {"parent": digest(stage), "plan": stamp}, HISTORY)


def validate(cfg, roles, last, stamps, families, manifests, check, safe, book_file, delivery_pin, root, existing):
    wait = cfg.get("r3RenewalWaitSeconds", 15)
    check(type(wait) is int and 1 <= wait <= 60, "R3_RENEWAL_WAIT_PROFILE")
    semantic = cfg.get("semantic", {})
    check(type(semantic) is dict and semantic.keys() <= {"reviewBatch"}, "SEMANTIC_REVIEW_BATCH_PROFILE")
    if "reviewBatch" in semantic:
        batch = semantic["reviewBatch"]
        check(type(batch) is dict and batch.keys() == {"enabled"} and type(batch["enabled"]) is bool,
              "SEMANTIC_REVIEW_BATCH_PROFILE")
    base = cfg["semanticT2Base"]
    quota_window = "r3QuotaBooks" in cfg
    releases = base.get("releases", {})
    check(isinstance(releases, dict), "SEMANTIC_T2_RELEASE_PROFILE")
    legacy_last = last
    if releases:
        legacy_return = "issue-42" in roles and "41" not in releases
        legacy_last = 44 if quota_window else (42 if legacy_return else 43)
    check(legacy_last == 44 if quota_window else legacy_last in (42, 43), "SEMANTIC_T2_PROFILE")
    check(all(isinstance(base[key], str) and re.fullmatch("[0-9a-f]{64}", base[key])
              for key in stamps), "SEMANTIC_T2_PROFILE")

    reserved = ({41, 42} if legacy_last == 42 else {41}) if "books" in base else set()
    if quota_window:
        reserved.update((43, 44))
    release_images = {}
    release_versions = set()
    for origin, books in releases.items():
        check(re.fullmatch(r"[1-9][0-9]{1,2}", origin) and 40 < int(origin) <= last - 2
              and isinstance(books, dict)
              and set(books) == {"site", "python", "delivery", "d042", "volatileSource"},
              "SEMANTIC_T2_RELEASE_PROFILE")
        for name in ("site", "python", "d042"):
            book_file(books[name], "SEMANTIC_T2_BOOK_BINDING")
        site = json.loads(Path(books["site"]["path"]).read_bytes())
        check(site["schema"] == "ouf.semantic-provider-r3-t2-book-site.v2"
              and re.fullmatch(r"sha256:[0-9a-f]{64}", site["image"]),
              "SEMANTIC_T2_RELEASE_SITE_DRIFT")
        release_images[int(origin)] = site["image"]
        book_file(site["baseAuthorization"], "SEMANTIC_T2_BOOK_BINDING")
        check(json.loads(Path(site["baseAuthorization"]["path"]).read_bytes())["sequence"]
              == int(origin), "SEMANTIC_T2_RELEASE_SITE_DRIFT")
        volatile = Path(books["volatileSource"])
        check(volatile.is_absolute() and volatile.is_dir(), "SEMANTIC_T2_VOLATILE_SOURCE")
        safe(volatile)
        family = "t2-release-" + origin
        manifests[family] = delivery_pin(books, "SEMANTIC_T2_BOOK_DELIVERY")
        pair = {int(origin) + 1, int(origin) + 2}
        if origin == "42" and RETIREMENT in base:
            pair.remove(44)
        check(not pair.intersection(reserved | release_versions)
              and (not quota_window or min(pair) > legacy_last), OCCUPIED)
        families.update(dict.fromkeys(pair, family))
        release_versions.update(pair)
    if release_images:
        check(release_images[max(release_images)] == cfg["nextSuccessorImage"]["ci"]["imageId"],
              "SEMANTIC_T2_RELEASE_SITE_DRIFT")
    installed = root / "profile.json"
    previous = json.loads(installed.read_bytes()) if existing(installed) else {}
    validate_retirement(cfg, previous, root / "state", check, safe, book_file)
    return legacy_last, release_versions


def review_profile_transition(spec, profile, previous, current, installation_lock, qualify):
    before = json.loads(previous).get("semanticT2Base", {}) if previous is not None else {}
    after = json.loads(current).get("semanticT2Base", {})
    if "42" in before.get("releases", {}) and "42" not in after.get("releases", {}):
        raise ValueError("SEMANTIC_T2_RETIREMENT_HISTORY_DRIFT")
    retirement = after.get("retiredReturn44")
    if retirement is None or "retiredReturn44" in before:
        return spec
    spec[str(profile)]["semanticT2Retirement"] = {
        "retired": {"origin": 42, "return": 44},
        "retainedIssuance": 43,
        "admitted": {"origin": 43, "forward": 44, "return": 45},
        "completedForwardSha256": retirement["completedForwardSha256"],
        "authorizationSha256": retirement["authorizationSha256"],
        "signatureSha256": retirement["signatureSha256"],
        "inputsSha256": retirement["inputs"]["sha256"],
        "metadataSha256": retirement["metadata"]["sha256"],
        "vacant": [44, 45],
        "activeRun": False,
    }
    if qualify is not None:
        try:
            with installation_lock(nonblocking=True):
                if qualify() != spec:
                    raise ValueError("INSTALL_PLAN_DRIFT")
        except BlockingIOError:
            raise ValueError("SEMANTIC_T2_RETIREMENT_RUN_ACTIVE") from None
    return spec
