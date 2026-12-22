"""Validate the configured Semantic T2 release pairs before A2 installation."""

import hashlib
import json
import mmap
import os
from pathlib import Path, PurePosixPath
import re
import stat


OCCUPIED = "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"
HISTORY = "SEMANTIC_T2_RETIREMENT_HISTORY_DRIFT"


ROW_SITE = "ouf.semantic-provider-r3-t2-book-site.v5"
STEP_A = {"forward": "forward-A", "return": "return-A-to-85"}
STEP_B = {"forward": "forward-B", "return": "return-B-to-A"}
# Keep the deployed D-136 head and its D-140 successors closed to legacy v2
# books even if all role fields were stripped. This fence never selects a role.
LEGACY_EXCLUDED = range(45, 48)
ROW_FIELDS = ("enabled", "remoteEnabled", "v2Enabled")
ROW_KEYS = tuple("OUF_SEM_ROW_MODEL_" + suffix for suffix in ("ENABLED", "REMOTE_ENABLED", "V2_ENABLED"))
ROW_DRIFT = "SEMANTIC_ROW_MODEL_DRIFT"
V33 = "V33__discovery_frame.sql"


def drain_profile(value, check):
    check(type(value) is dict and value.keys() == {
        "maxSeconds", "sourceDigest", "targetDigest", "sourceMaterialsSha256",
        "targetMaterialsSha256", "harnessSha256", "v33Sha256", "v33Checksum"}
        and type(value["maxSeconds"]) is int and 0 < value["maxSeconds"] < 2**31
        and type(value["v33Checksum"]) is int and -2**31 <= value["v33Checksum"] < 2**31
        and all(evidence_digest(value[k]) for k in value.keys() - {"maxSeconds", "v33Checksum"}), ROW_DRIFT)


def predecessor_migrations(spec, drain, legacy, check):
    # One reviewed CI inventory for both steps. V33 is already installed on the DB.
    rows = spec["predecessorMigrations"]
    pin = {"name": V33, "sha256": drain["v33Sha256"]}
    check(type(rows) is list and len(rows) >= 2 and rows.count(pin) == 1, ROW_DRIFT)
    return [row for row in rows if row != pin] if legacy else rows


def sql_rows(side):
    return [dict(version=item["name"].split("__")[0][1:], script=item["name"],
                 checksum=item["checksum"], success=True, type="SQL") for item in side["migrations"]]


def ci_inventory(side):
    # The publisher sorts resource names lexically. Flyway executes in numeric order.
    return sorted((dict(name=item["name"], sha256=item["sha256"]) for item in side["migrations"]),
                  key=lambda item: item["name"])


def image_pair(pair, check):
    check(type(pair) is dict and pair.keys() == {"source", "target"}, ROW_DRIFT)
    for side in pair.values():
        check(type(side) is dict and side.keys() == {
            "ci", "testedCommit", "sourceBranch", "archiveSha256", "harnessSha256", "migrations"}
            and all(evidence_digest(side[k]) for k in ("archiveSha256", "harnessSha256"))
            and type(side["sourceBranch"]) is str and re.fullmatch(r"[a-zA-Z0-9_./-]+", side["sourceBranch"])
            and type(side["migrations"]) is list and side["migrations"], ROW_DRIFT)
        ci = side["ci"]
        check(type(ci) is dict and ci.keys() == {
            "repository", "workflow", "imageName", "manifestSchema", "imageId", "pullRequest",
            "sourceCommit", "sourceTree", "zipSha256", "runId", "runAttempt", "artifactId"}
            and all(type(ci[k]) is int and ci[k] > 0 for k in ("pullRequest", "runId", "runAttempt", "artifactId"))
            and all(type(v) is str and re.fullmatch("[0-9a-f]{40}", v) and v != "0"*40
                    for v in (ci["sourceCommit"], ci["sourceTree"], side["testedCommit"]))
            and evidence_digest(ci["zipSha256"]) and type(ci["imageId"]) is str
            and ci["imageId"].startswith("sha256:") and evidence_digest(ci["imageId"][7:]), ROW_DRIFT)
        row_ci(ci, ci["pullRequest"], check)
        previous = 0
        for item in side["migrations"]:
            check(type(item) is dict and item.keys() == {"name", "sha256", "checksum"}
                  and evidence_digest(item["sha256"]) and type(item["name"]) is str
                  and type(item["checksum"]) is int and -2**31 <= item["checksum"] < 2**31, ROW_DRIFT)
            match = re.fullmatch(r"V([1-9][0-9]{0,8})__[A-Za-z0-9_-]+\.sql", item["name"])
            check(match and int(match[1]) > previous, ROW_DRIFT)
            previous = int(match[1])
    source, target = pair["source"], pair["target"]
    prefix, result = source["migrations"], target["migrations"]
    check(len(result) > len(prefix) and result[:len(prefix)] == prefix
          and all(source["ci"][key] != target["ci"][key] for key in
                  ("imageId", "sourceCommit", "sourceTree", "runId", "artifactId", "zipSha256"))
          and source["archiveSha256"] != target["archiveSha256"], ROW_DRIFT)


def check_image_change(model, check):
    pair = model["imageChange"]
    image_pair(pair, check)
    for key in ("source", "target"):
        side = pair[key]
        check(side["ci"]["imageId"] == model[key + "Image"]
              and digest(side["ci"]) == model["sourceCiSha256" if key == "source" else "ciSha256"]
              and side["archiveSha256"] == model["sourceArchiveSha256" if key == "source" else "archiveSha256"], ROW_DRIFT)
    drain = model["discoveryDrain"]
    last = pair["source"]["migrations"][-1]
    check(last["checksum"] == drain["v33Checksum"] and last["sha256"] == drain["v33Sha256"]
          and pair["source"]["harnessSha256"] == drain["harnessSha256"], ROW_DRIFT)
    env = model["additions"]["env"]
    required = ("TENANT", "ONBOARDING_CLIENT", "RELEASE_FILE", "CATALOG_FILE", "ATTEST_URI",
                "INVALIDATE_URI", "TOKEN_ENDPOINT", "CLIENT_ID", "CLIENT_SECRET_FILE", "CSV_KEY_FILE")
    names = {"OUF_SEM_ROW_MODEL_" + suffix for suffix in required}
    check(names <= env.keys() and model["programs"]["binding"] not in names
          and all(env[k].strip() for k in names)
          and env["OUF_SEM_ROW_MODEL_CLIENT_ID"] != env["OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT"], ROW_DRIFT)
    from urllib.parse import urlsplit
    endpoints = []
    for key in ("ATTEST_URI", "INVALIDATE_URI", "TOKEN_ENDPOINT"):
        uri = urlsplit(env["OUF_SEM_ROW_MODEL_" + key])
        check(uri.scheme == "https" and uri.hostname and uri.username is None and not uri.query and not uri.fragment
              and absolute_path(uri.path), ROW_DRIFT)
        endpoints.append(uri)
    attest, invalidate, token = endpoints
    check((attest.hostname, attest.port) == (invalidate.hostname, invalidate.port)
          and attest.path.endswith("/api/internal/v2/onboarding/row-model/attest")
          and invalidate.path.endswith("/api/internal/v2/onboarding/row-model/catalog-changed")
          and token not in (attest, invalidate), ROW_DRIFT)


def check_image_side(image, side, check):
    check(image["ci"] == side["ci"] and image.get("testedCommit") == side["testedCommit"]
          and image.get("archiveSha256") == side["archiveSha256"]
          and image["migrations"] == ci_inventory(side), ROW_DRIFT)


def successor_spec(previous, pair, check):
    check(previous["ci"] == pair["source"]["ci"]
          and previous["predecessorMigrations"] == ci_inventory(pair["source"]), HISTORY)
    return dict(previous, ci=pair["target"]["ci"])


def unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("DUPLICATE_PROFILE_KEY")
    return value


def triple(value):
    return (type(value) is dict and value.keys() == set(ROW_FIELDS)
            and all(type(v) is bool for v in value.values()))


def row_profile(cfg, check, *, projection=False):
    semantic = cfg.get("semantic", {})
    check(type(semantic) is dict and semantic.keys() <= {"reviewBatch", "rowModel", "ontopia", "additions", "discoveryDrain", "imageChange"}, "SEMANTIC_REVIEW_BATCH_PROFILE")
    if "imageChange" in semantic:
        check(triple(semantic.get("rowModel")) and semantic["rowModel"]["enabled"], ROW_DRIFT)
        image_pair(semantic["imageChange"], check)
    if not projection:
        check(("discoveryDrain" in semantic) == ("rowModel" in semantic), ROW_DRIFT)
        if "discoveryDrain" in semantic:
            drain_profile(semantic["discoveryDrain"], check)
    if "rowModel" in semantic:
        model = semantic["rowModel"]
        check("ontopia" not in semantic or semantic["ontopia"] is not None, UNQUALIFIED)
        check("additions" not in semantic or semantic["additions"] is not None, ROW_DRIFT)
        row_settings(model, semantic.get("ontopia"), semantic.get("additions"), check)
        return model
    check(not {"ontopia", "additions"}.intersection(semantic), ROW_DRIFT)


ROW_IMAGES = {"sourceImage", "targetImage"}
ROW_HASHES = {"sourceSha256", "targetSha256", "sourceCiSha256", "sourceArchiveSha256", "ciSha256", "archiveSha256"}
ROW_BRANCH = "sprint-05/task-80-idempotenza-discovery"
MIRROR_KEYS = ("OUF_ONTOPIA_MIRROR_ENABLED", "OUF_ONTOPIA_SNAPSHOT_DIRECTORY", "OUF_ONTOPIA_MANIFEST_SHA256")
SOURCE_POLICY = "OUF_SEM_DISCOVERY_SOURCE_POLICY"


UNQUALIFIED = "SEMANTIC_ROW_MODEL_UNQUALIFIED_SWITCHES_OR_MIRROR"


def absolute_path(value):
    return (type(value) is str and re.fullmatch(r"/[A-Za-z0-9_./-]+", value)
            and PurePosixPath(value).root == "/" and str(PurePosixPath(value)) == value
            and ".." not in PurePosixPath(value).parts)


def row_settings(flags, mirror, additions, check):
    check(triple(flags) and len(set(flags.values())) == 1, UNQUALIFIED)
    if not flags["enabled"]:
        check(mirror is None and additions is None, UNQUALIFIED)
        return
    check(type(mirror) is dict and mirror.get("enabled") is True, UNQUALIFIED)
    check(mirror.keys() == {"enabled", "snapshotDirectory", "manifestSha256"}
          and absolute_path(mirror["snapshotDirectory"]) and evidence_digest(mirror["manifestSha256"]), ROW_DRIFT)
    check(type(additions) is dict and additions.keys() == {"env", "mounts"}
          and type(additions["env"]) is dict and type(additions["mounts"]) is list, ROW_DRIFT)
    for key, value in additions["env"].items():
        check(type(key) is str and re.fullmatch("[A-Z][A-Z0-9_]*", key)
              and type(value) is str and value and all(c.isprintable() for c in value)
              and not any(token in value for token in ("${", "#{")), ROW_DRIFT)
        # Reject relaxed aliases of the switches and competing launch channels.
        name = key.replace("_", "")
        if key == "JDK_JAVA_OPTIONS":
            check(value.startswith("@") and absolute_path(value[1:]), ROW_DRIFT)
            continue
        check(not name.startswith(("OUFSEMREVIEWBATCH", "OUFSCHEMAGOV", "OUFDISCOVERYWORKER", "SPRING", "LD"))
              and not re.fullmatch(r"OUFSEM(?:ANTIC)?ROWMODEL(?:REMOTE|V2)?ENABLED", name)
              and (not competing_property(key) or key.startswith(("OUF_SEM_ROW_MODEL_", "OUF_SEMANTIC_ROWMODEL_")))
              and not key.endswith(("_PASSWORD", "_SECRET", "_TOKEN", "_KEY", "_CREDENTIAL")), ROW_DRIFT)
        if key.endswith(("_FILE", "_DIRECTORY")):
            check(absolute_path(value), ROW_DRIFT)
    targets = set()
    for mount in additions["mounts"]:
        check(type(mount) is dict and mount.keys() == {"source", "target", "readOnly", "sha256"}
              and mount["readOnly"] is True and evidence_digest(mount["sha256"])
              and absolute_path(mount["source"]) and absolute_path(mount["target"]), ROW_DRIFT)
        target = PurePosixPath(mount["target"])
        check(target not in targets and target.parts[1] not in ("dev", "proc", "sys"), ROW_DRIFT)
        targets.add(target)
    check(all(targets.isdisjoint(path.parents) for path in targets), ROW_DRIFT)


def program_stamp(model, original_cid):
    """Commit the B delivery and site delta through the signed R3 Config.Env."""
    programs, additions = model["programs"], model["additions"]
    env = {k: v for k, v in additions["env"].items() if k != programs["binding"]}
    change = {}
    if "imageChange" in model:
        # targetMaterialsSha256 covers this ENV binding and is sealed later in the site.
        drain = {k: v for k, v in model["discoveryDrain"].items() if k != "targetMaterialsSha256"}
        change = dict(imageChange=model["imageChange"], discoveryDrain=drain)
    return digest(dict(**change, programs=programs, originalCid=original_cid, sourceSha256=model["sourceSha256"],
                       after=model["after"], ontopia=model["ontopia"], env=env, mounts=additions["mounts"]))


def row_commitment(model, check, *, original_cid=None):
    check(type(model) is dict and type(model.get("origin")) is int and 40 < model["origin"] <= 254
          and model.get("roles") in (STEP_A, STEP_B), ROW_DRIFT)
    origin = model["origin"]
    activate = model["roles"] == STEP_B
    drain = model.get("discoveryDrain")
    drain_profile(drain, check)
    check(triple(model.get("before")) and not any(model["before"].values())
          and triple(model.get("after")) and all(v == activate for v in model["after"].values()), UNQUALIFIED)
    check((drain["sourceDigest"] != drain["targetDigest"]) == activate
          and drain["sourceMaterialsSha256"] != drain["targetMaterialsSha256"], ROW_DRIFT)
    row_settings(model.get("after"), model.get("ontopia"), model.get("additions"), check)
    if activate:
        programs = model.get("programs")
        check(type(programs) is dict and programs.keys() == {"sourceCommit", "manifestSha256", "binding"}
              and type(programs["binding"]) is str
              and evidence_digest(model["additions"]["env"].get(programs["binding"]))
              and type(programs["sourceCommit"]) is str and re.fullmatch("[0-9a-f]{40}", programs["sourceCommit"])
              and programs["sourceCommit"] != "0"*40 and evidence_digest(programs["manifestSha256"]), HISTORY)
    changing = "imageChange" in model
    check(not changing or activate, ROW_DRIFT)
    same = activate and not changing
    hashes = ROW_HASHES | {"qualificationSha256"}
    check(model.keys() == hashes | ROW_IMAGES | ({"imageChange"} if changing else set()) | ({"ontopia", "programs", "additions"} if activate else set()) | {
        "operation", "roles", "origin", "forward", "return", "before", "after", "present", "discoveryDrain"}
        and model["operation"] == "rowModel"
        and all(type(model[k]) is int and model[k] == n for k, n in
                (("forward", origin + 1), ("return", origin + 2)))
        and triple(model["present"])
        and all(type(model[k]) is str and re.fullmatch("[0-9a-f]{64}", model[k]) for k in hashes)
        and all(type(model[k]) is str and re.fullmatch("sha256:[0-9a-f]{64}", model[k]) for k in ROW_IMAGES)
        and (model["sourceImage"] == model["targetImage"]) == same
        and (model["sourceCiSha256"] == model["ciSha256"]) == same
        and (model["sourceArchiveSha256"] == model["archiveSha256"]) == same
        and model["sourceSha256"] != model["targetSha256"], ROW_DRIFT)
    if changing:
        check_image_change(model, check)
    if activate and original_cid is not None:
        check(model["additions"]["env"][programs["binding"]] == program_stamp(model, original_cid), HISTORY)


def row_ci(ci, pr, check):
    check(type(ci.get("pullRequest")) is int and (ci["pullRequest"] > 87 if pr is None else ci["pullRequest"] == pr)
          and ci.get("repository") == "GioNob/ouf-semantic-registry"
          and ci.get("workflow") == "module-ci.yml" and ci.get("imageName") == "ouf-semantic-registry"
          and ci.get("manifestSchema") == "ouf.semantic-tested-image.v1", ROW_DRIFT)


def row_candidate(model, spec, check):
    ci = spec["ci"]
    if "imageChange" in model:
        pair = model["imageChange"]
        check(ci == pair["target"]["ci"] and spec["predecessorMigrations"] == ci_inventory(pair["source"]), ROW_DRIFT)
    else:
        row_ci(ci, None, check)
    check(spec.get("migrationsField") == "flywayMigrations" and ci["imageId"] == model["targetImage"]
          and digest(ci) == model["ciSha256"], ROW_DRIFT)


def row_origin(model, image, spec, check):
    ci = image["ci"]
    activate = model["roles"] == STEP_B
    if "imageChange" in model:
        check_image_side(image, model["imageChange"]["source"], check)
        row_candidate(model, spec, check)
        return
    row_ci(ci, None if activate else 85, check)
    check(ci["imageId"] == model["sourceImage"] and digest(ci) == model["sourceCiSha256"]
          and image.get("archiveSha256") == model["sourceArchiveSha256"]
          and (ci == spec["ci"] if activate else ci["zipSha256"] != spec["ci"]["zipSha256"])
          and image["migrations"] == predecessor_migrations(spec, model["discoveryDrain"], not activate, check), ROW_DRIFT)


def competing_property(key):
    # Apply the same relaxed spelling rules to ENV, configtree paths and JVM properties.
    name = re.sub("[^A-Z0-9]", "", key.upper())
    return (name in {"SPRINGAPPLICATIONJSON", "JAVATOOLOPTIONS", "JDKJAVAOPTIONS", "JAVAOPTIONS", "JAVAOPTS"}
            or name.startswith(("SPRINGCONFIG", "OUFSEMROWMODEL", "OUFSEMANTICROWMODEL"))
            or re.fullmatch(r"OUF(?:SEM(?:ANTIC)?)?(?:DISCOVERY)?ONTOPIA(?:MIRROR.*|SNAPSHOTDIRECTORY|MANIFESTSHA256)",
                            name) is not None
            or name in {"OUFSEMDISCOVERYSOURCEPOLICY", "OUFSEMANTICDISCOVERYSOURCEPOLICY"})


def channel_source(value, tree, mounts, check):
    # Only a single literal container path, never a host path supplied by ENV.
    pattern = r"configtree:(/[A-Za-z0-9_./-]+)/" if tree else r"@(/[A-Za-z0-9_./-]+)"
    match = re.fullmatch(pattern, value)
    check(match, ROW_DRIFT)
    target = PurePosixPath(match[1])
    check(str(target) == match[1] and target.root == "/" and ".." not in target.parts, ROW_DRIFT)
    bindings = []
    for mount in mounts:
        dest = PurePosixPath(mount["Destination"])
        check(target not in dest.parents, ROW_DRIFT)  # a child mount would mask host names
        if dest == target or dest in target.parents:
            bindings.append((mount, dest))
    check(len(bindings) == 1, ROW_DRIFT)
    mount, dest = bindings[0]
    check(mount["Type"] == "bind" and mount.get("RW") is False, ROW_DRIFT)
    source = Path(mount["Source"]).joinpath(*target.relative_to(dest).parts)
    check(source.is_absolute() and ".." not in source.parts and source.resolve(strict=True) == source, ROW_DRIFT)
    return source


def check_configtree(directory, check, prefix="", *, names=None):
    # Spring flattens subdirectories into dotted keys. Never open a configtree leaf.
    before = directory.lstat()
    check(stat.S_ISDIR(before.st_mode), ROW_DRIFT)
    for child in directory.iterdir():
        name = prefix + child.name
        info = child.lstat()
        if stat.S_ISDIR(info.st_mode):
            check_configtree(child, check, name + ".", names=names)
        else:
            check(stat.S_ISREG(info.st_mode) and not competing_property(name), ROW_DRIFT)
            if names is not None:
                names.add(name)
    after = directory.lstat()
    check(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns, ROW_DRIFT)


JAVA_SPACE = b" \t\r\n\f"
JAVA_ESCAPES = dict(zip(b"nrtf", b"\n\r\t\f"))


def check_java_arguments(data, check, *, inspect_property=None):
    """Keep only keys for admission. D-144 also checks decoded -D values in memory."""
    check(data.find(b"\0") < 0, ROW_DRIFT)
    if inspect_property is not None:
        check(data.find(b"#{") < 0, ROW_DRIFT)
    pos = 0
    while pos < len(data):
        if data[pos] in JAVA_SPACE:
            pos += 1
            continue
        if data[pos] == ord("#"):
            while pos < len(data) and data[pos] not in b"\r\n":
                pos += 1
            continue

        name = bytearray()
        decoded = bytearray()
        value = False
        quote = None
        while pos < len(data):
            char = data[pos]
            pos += 1
            # A physical newline ends even an open quote, unless continued.
            if char in b"\r\n" or (quote is None and char in JAVA_SPACE):
                break
            if char == quote:
                quote = None
                continue
            if quote is None and char in b"\"'":
                quote = char
                continue
            # The launcher joins the pieces of a token around a mid-token
            # comment in ways that depend on its read buffer: refuse them.
            check(quote is not None or char != ord("#"), ROW_DRIFT)
            if quote is not None and char == ord("\\"):
                check(pos < len(data), ROW_DRIFT)
                char = data[pos]
                pos += 1
                if char in b"\r\n":
                    while pos < len(data) and data[pos] in JAVA_SPACE:
                        pos += 1
                    continue
                char = JAVA_ESCAPES.get(char, char)
            if value:
                if inspect_property is not None:
                    decoded.append(char)
            elif char == ord("="):
                value = True
            else:
                name.append(char)
        check(re.fullmatch(rb"-D[A-Za-z0-9_.-]+", name), ROW_DRIFT)
        key = name[2:].decode("ascii")
        check(not competing_property(key), ROW_DRIFT)
        if inspect_property is not None:
            inspect_property(key, decoded.decode("utf-8", "surrogateescape"))


def check_java_keys(path, check, *, inspect_property=None):
    before = path.lstat()
    # One launcher read buffer (4096 bytes): no token can straddle a refill.
    check(stat.S_ISREG(before.st_mode) and 0 < before.st_size < 4096, ROW_DRIFT)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        check(os.path.samestat(before, os.fstat(fd)), ROW_DRIFT)
        with mmap.mmap(fd, before.st_size, access=mmap.ACCESS_READ) as data:
            check_java_arguments(data, check, inspect_property=inspect_property)
        after = path.lstat()
        check(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns
              and before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns, ROW_DRIFT)
    finally:
        os.close(fd)


def credential_file(key):
    return key.endswith(("_TOKEN_FILE", "_SECRET_FILE", "_CREDENTIAL_FILE")) or key == "OUF_SEM_ROW_MODEL_CSV_KEY_FILE"


def check_credential_paths(protected, argfiles, tree, check):
    # A second hard link could expose a credential under a different name.
    for path in protected:
        check(path not in argfiles and (tree is None or not path.is_relative_to(tree)), ROW_DRIFT)
        info = path.lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, ROW_DRIFT)


def check_row_channel(key, value, mounts, check, *, credentials=(), credential_mounts=None, protected=()):
    tree = key == "SPRING_CONFIG_IMPORT"
    try:
        path = channel_source(value, tree, mounts, check)
        bindings = mounts if credential_mounts is None else credential_mounts
        secrets = {channel_source("@" + secret, False, bindings, check) for secret in credentials}
        check_credential_paths(secrets.union(protected), () if tree else {path}, path if tree else None, check)
        if tree:
            check_configtree(path, check)
        else:
            check_java_keys(path, check)
        return
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        pass
    # Drop the exception context, including paths, before reporting a denial.
    check(False, ROW_DRIFT)


def row_environment(env, check, *, origin=None, flags=None, mirror=None, additions=None, protected=()):
    """Only callers that verified the signed frame may provide origin. Image defaults never do."""
    if origin is not None:
        check(env == origin["Config"]["Env"], ROW_DRIFT)
    changes = {}
    if flags is not None or mirror is not None or additions is not None:
        row_settings(flags, mirror, additions, check)
    if mirror is not None:
        changes = {key: str(flags[field]).lower() for key, field in zip(ROW_KEYS, ROW_FIELDS)}
        changes.update(zip(MIRROR_KEYS, (str(mirror["enabled"]).lower(), mirror["snapshotDirectory"], mirror["manifestSha256"])))
    result = list(env)
    seen = set()
    for pos, entry in enumerate(env):
        key, sep, value = entry.partition("=")
        check(sep and key and key not in seen, ROW_DRIFT)
        seen.add(key)
        if key in ROW_KEYS or key == MIRROR_KEYS[0]:
            check(value == "false", ROW_DRIFT)
        elif key == SOURCE_POLICY:
            check(value == "MIRROR_THEN_NATIONAL", ROW_DRIFT)
        elif key in ("SPRING_CONFIG_IMPORT", "JDK_JAVA_OPTIONS"):
            check(origin is not None, ROW_DRIFT)
        elif key not in MIRROR_KEYS:
            check(not competing_property(key), ROW_DRIFT)
        if key in changes:
            result[pos] = key + "=" + changes.pop(key)
    if additions is not None:
        check(seen.isdisjoint(additions["env"]), ROW_DRIFT)
        changes.update(sorted(additions["env"].items()))
    result.extend(key + "=" + value for key, value in changes.items())
    entries = dict(entry.split("=", 1) for entry in result)
    if "SPRING_CONFIG_IMPORT" in entries or "JDK_JAVA_OPTIONS" in entries:
        check(origin is not None, ROW_DRIFT)
        mounts = row_mounts(origin, additions, check)[1] if additions and additions["mounts"] else origin["Mounts"]
        credentials = [v for k, v in entries.items() if credential_file(k)]
        # Validate the tree before opening Java arguments. An inherited
        # channel must still resolve on A, even if B supplies a new bind.
        for key in ("SPRING_CONFIG_IMPORT", "JDK_JAVA_OPTIONS"):
            if key in entries:
                check_row_channel(key, entries[key], origin["Mounts"] if key in seen else mounts, check,
                                  credentials=credentials, credential_mounts=mounts, protected=protected)
    return result, dict(zip(ROW_FIELDS, (key in seen for key in ROW_KEYS)))


def row_mounts(origin, additions, check):
    """Project the exact API 1.44 Binds request and its inspect representation."""
    host, mounts = origin["HostConfig"], origin["Mounts"]
    if not additions or not additions["mounts"]:
        return host, mounts
    binds = list(host.get("Binds") or [])
    mounts = list(mounts)
    occupied = {PurePosixPath(m["Destination"]) for m in mounts}
    occupied.update(map(PurePosixPath, host.get("Tmpfs") or {}))
    for item in additions["mounts"]:
        source, target = item["source"], item["target"]
        path = PurePosixPath(target)
        check(all(not (path.is_relative_to(p) or p.is_relative_to(path)) for p in occupied), ROW_DRIFT)
        occupied.add(path)
        binds.append(f"{source}:{target}:ro")
        mounts.append(dict(Type="bind", Source=source, Destination=target, Mode="ro", RW=False, Propagation="rprivate"))
    return dict(host, Binds=binds), mounts


def row_target(origin, image, flags, mirror, additions, check):
    env, present = row_environment(origin["Config"]["Env"], check, origin=origin,
                                   flags=flags, mirror=mirror, additions=additions)
    host, mounts = row_mounts(origin, additions, check)
    return dict(origin, Config=dict(origin["Config"], Image=image, Env=env), HostConfig=host, Mounts=mounts), present


def row_projection(frame):
    """Keep the signed R3 frame intact. Only the current Engine short alias is allocation-specific."""
    short = frame["Id"][:12]
    networks = {}
    for name, endpoint in frame["NetworkSettings"]["Networks"].items():
        aliases = endpoint.get("Aliases") or ()
        networks[name] = ({**endpoint, "Aliases": [a for a in aliases if a != short]}
                          if short in aliases else endpoint)
    return {**frame, "NetworkSettings": {**frame["NetworkSettings"], "Networks": networks}}


def qualification(raw, model, check, *, manifest=None, returning=False):
    shared = ROW_HASHES | ROW_IMAGES | {"discoveryDrain"}
    reports = {"defaultsSha256", "startupSha256", "returnV33Sha256", "prerequisitesSha256"}
    reports.update({"idempotencySha256", "drainSha256", "urgentReturnSha256", "batchOnRetriesSha256"})
    if model["roles"] == STEP_B:
        shared = shared | {"ontopia", "programs", "additions"}
        reports.add("mirrorMaterialsSha256")
        if "imageChange" in model:
            shared.add("imageChange")
            reports.remove("returnV33Sha256")
            reports.update({"returnAdvancedSha256", "d080Sha256", "missingMaterialsSha256", "corruptMaterialsSha256"})
        if not returning:
            check(manifest and hashlib.sha256(manifest).hexdigest() == model["ontopia"]["manifestSha256"], ROW_DRIFT)
    check(hashlib.sha256(raw).hexdigest() == model["qualificationSha256"], ROW_DRIFT)
    evidence = json.loads(raw, object_pairs_hook=unique)
    check(type(evidence) is dict and evidence.keys() == shared | reports
          and all(canonical(evidence[k]) == canonical(model[k]) for k in shared)
          and all(type(evidence[k]) is str and re.fullmatch("[0-9a-f]{64}", evidence[k]) and evidence[k] != "0"*64 for k in reports),
          ROW_DRIFT)


def check_row_site(site, cfg, check, *, active=True):
    model = site.get("rowModel")
    row_commitment(model, check, original_cid=site.get("originalCid"))
    spec = cfg["nextSuccessorImage"]
    if not active and "imageChange" in cfg["semantic"]:
        spec = dict(spec, ci=cfg["semantic"]["imageChange"]["source"]["ci"])
    row_candidate(model, spec, check)
    if "imageChange" not in model:
        predecessor_migrations(spec, model["discoveryDrain"], model["roles"] == STEP_A, check)
    extra = {"closedA"} if model["roles"] == STEP_B else set()
    check(site.keys() == extra | {"schema", "custody", "image", "rowModel", "baseAuthorization", "baseInputs",
                          "originalCid", "authorityProfile", "wrapper", "docker", "systemctl"}
          and site["schema"] == ROW_SITE and site["image"] == model["targetImage"]
          and (not active or (row_profile(cfg, check) == model["after"]
                               and cfg["semantic"].get("imageChange") == model.get("imageChange")
                               and cfg["semantic"].get("discoveryDrain") == model["discoveryDrain"]
                               and cfg["semantic"].get("additions") == model.get("additions")
                               and cfg["semantic"].get("ontopia") == model.get("ontopia")))
          and re.fullmatch("[0-9a-f]{64}", site["originalCid"]), ROW_DRIFT)


def row_replacement(origin, before, selected, books, old_books, blob, render, check):
    """Prove both displaced pins and the entire newly sealed pair."""
    def manifest(release):
        return hashlib.sha256((Path(release["delivery"]) / "SHA256SUMS").read_bytes()).hexdigest()

    old_manifest, new_manifest = manifest(old_books), manifest(books)
    check(old_manifest != new_manifest, HISTORY)
    roles = (f"issue-{origin + 1}", f"upgrade-{origin + 1}")
    source = selected[roles[0]]["sourceCommit"]
    check(re.fullmatch("[0-9a-f]{40}", source) and source != "0"*40, HISTORY)
    wrappers, delivery = render(source)
    for name, raw in delivery.items():
        check((Path(books["delivery"]) / name).read_bytes() == raw, HISTORY)
    saved = {}
    for role in roles:
        op = role.split("-")[0]
        pin = saved[role] = {k: v for k, v in before[role].items() if k != "path"}
        check(pin.keys() == {"artifactCommit", "sourceCommit", "sha256"}
              and all(re.fullmatch("[0-9a-f]{40}", pin[k]) for k in ("artifactCommit", "sourceCommit"))
              and source != pin["sourceCommit"], HISTORY)
        raw = blob(pin["artifactCommit"], f"ops/vps/r3-{op}-v{origin + 1}.sh")
        check(hashlib.sha256(raw).hexdigest() == pin["sha256"]
              and re.findall(rb"^C=([0-9a-f]{40})$", raw, re.M) == [pin["sourceCommit"].encode()]
              and re.findall(rb"^manifest=([0-9a-f]{64})$", raw, re.M) == [old_manifest.encode()], HISTORY)
        for version in (origin + 1, origin + 2):
            name = f"r3-{op}-v{version}.sh"
            new = selected[f"{op}-{version}"]
            check(new["sourceCommit"] == source and re.fullmatch("[0-9a-f]{40}", new["artifactCommit"]), HISTORY)
            wrapper = blob(new["artifactCommit"], "ops/vps/" + name)
            check(wrapper == wrappers[name] and hashlib.sha256(wrapper).hexdigest() == new["sha256"]
                  and re.findall(rb"^manifest=([0-9a-f]{64})$", wrapper, re.M) == [new_manifest.encode()], HISTORY)
    return {"before": saved, "after": {role: dict(selected[role]) for role in roles},
            "oldManifest": old_manifest, "newManifest": new_manifest, "family": f"t2-release-{origin}"}


def retired_pins(origin, installed, books):
    roles = [f"issue-{origin + 1}", f"upgrade-{origin + 1}"]
    if "quotaPair" in books:
        roles.append(f"start-{origin + 1}")
    return {role: {k: v for k, v in installed[role].items() if k != "path"} for role in roles}


def activation_pins(origin, programs, books, selected, blob, render, check):
    source = programs["sourceCommit"]
    wrappers, delivery = render(source)
    check(hashlib.sha256(delivery["SHA256SUMS"]).hexdigest() == programs["manifestSha256"], HISTORY)
    for name, raw in delivery.items():
        check((Path(books["delivery"]) / name).read_bytes() == raw, HISTORY)
    if "quotaPair" in books:
        role = f"start-{origin + 1}"
        old, new = books["retiredPins"][role], selected[role]
        check(old.keys() == {"artifactCommit", "sourceCommit", "sha256"}
              and all(re.fullmatch("[0-9a-f]{40}", old[k]) for k in ("artifactCommit", "sourceCommit"))
              and old["sha256"] != new["sha256"] and old["sourceCommit"] != source
              and new["sourceCommit"] == source and new == selected[f"start-{origin + 2}"], HISTORY)
        for pin in (old, new):
            raw = blob(pin["artifactCommit"], "ops/vps/r3-operate.sh")
            check(hashlib.sha256(raw).hexdigest() == pin["sha256"]
                  and re.findall(rb"^C=([0-9a-f]{40})$", raw, re.M) == [pin["sourceCommit"].encode()], HISTORY)
        for name in ("tools/semantic_provider_r3/operate.py", "tools/semantic_provider_routes/quota_migration.py"):
            pattern = rb"^  fetch " + re.escape(name.encode()) + rb" (\S+)$"
            check(re.findall(pattern, raw, re.M) == [hashlib.sha256(delivery[name]).hexdigest().encode()], HISTORY)
    for op in ("issue", "upgrade"):
        for n in (origin + 1, origin + 2):
            pin = selected[f"{op}-{n}"]
            name = f"r3-{op}-v{n}.sh"
            check(pin["sourceCommit"] == source and re.fullmatch("[0-9a-f]{40}", pin["artifactCommit"]), HISTORY)
            raw = blob(pin["artifactCommit"], "ops/vps/" + name)
            check(raw == wrappers[name] and hashlib.sha256(raw).hexdigest() == pin["sha256"], HISTORY)


def retirements(base):
    """Index the #309 evidence keys by completed issuance N (41 < N <= MAX_CHAIN - 2)."""
    return {n: base[f"retiredReturn{n + 1}"] for n in range(42, 255)
            if f"retiredReturn{n + 1}" in base}


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(document):
    return hashlib.sha256(canonical(document)).hexdigest()


def private_file(path, check, safe):
    safe(path)
    check(path.is_file() and not path.stat().st_mode & 0o077, HISTORY)
    return path.read_bytes()


def check_activation(first, site, evidence, spec, state, check, safe):
    """Bind B to the completed forward A, including its allocated Docker frame."""
    prior, model = first["rowModel"], site["rowModel"]
    row_commitment(prior, check)
    row_commitment(model, check, original_cid=site["originalCid"])
    check_drain_chain(prior, model, check)
    check(first["schema"] == ROW_SITE and prior["roles"] == STEP_A and model["roles"] == STEP_B
          and prior["forward"] == model["origin"]
          and prior["targetImage"] == model["sourceImage"] == first["image"]
          and prior["ciSha256"] == model["sourceCiSha256"]
          and prior["archiveSha256"] == model["sourceArchiveSha256"]
          and prior["present"] == model["present"] and first["originalCid"] != site["originalCid"], HISTORY)
    plan, stage = validate_completed_forward(state, evidence, check, safe, model["origin"], require_a=True)
    pointer = json.loads(private_file(state / "completed-forward", check, safe))
    check(site["closedA"] == {"path": str(state / pointer["run"] / "closed-forward"),
                               "sha256": evidence["completedForwardSha256"]}, HISTORY)
    check(plan["rowModel"] == prior and plan["old"] == first["originalCid"]
          and plan["target"]["configurationSha256"] == prior["targetSha256"]
          and stage["cid"] == site["originalCid"] and stage["profile"]["image"] == model["sourceImage"]
          and stage["profile"]["configurationSha256"] == model["sourceSha256"], HISTORY)
    row_origin(model, plan["successorImage"], spec, check)
    if "imageChange" in model:
        check(plan["rowDatabase"]["rows"] == sql_rows(model["imageChange"]["source"]), HISTORY)


def check_signed_origin(site, evidence, chain, check, safe, *, previous=None):
    n = site["rowModel"]["origin"]
    path = chain / f"{n}.json"
    raw = private_file(path, check, safe)
    head = json.loads(raw, object_pairs_hook=unique)
    signature = private_file(chain / f"{n}.signature.json", check, safe)
    check(site["baseAuthorization"] == {"path": str(path), "sha256": evidence["authorizationSha256"]}
          and hashlib.sha256(raw).hexdigest() == evidence["authorizationSha256"]
          and head["sequence"] == n and head["decision"] == "OPERATE"
          and site["baseInputs"] == evidence["inputs"]
          and (previous is None or head["supersedes"] == previous["baseAuthorization"]["sha256"])
          and signature and hashlib.sha256(signature).hexdigest() == evidence["signatureSha256"], HISTORY)


def vacant_pair(chain, n, check):
    versions = chain.parent / "versions"
    for sequence in (n + 1, n + 2):
        check(not any(os.path.lexists(path) for path in (
            chain / f"{sequence}.json", chain / f"{sequence}.signature.json",
            versions / str(sequence),
        )), OCCUPIED)
    check({path.name for path in chain.iterdir()} == {
        f"{v}.{suffix}" for v in range(1, n + 1) for suffix in ("json", "signature.json")
    }, HISTORY)


def attempt_files(directory, *, effects_only=False):
    """Common journal inventory for retirement and dispatch recovery."""
    for path in directory.iterdir():
        if path.suffix in (".claim", ".receipt", ".failure"):
            yield path
        elif not effects_only and (path.suffix == ".review"
                                   or path.name in {"approvals", "plan", "stage", "result", "start.reconciliation"}
                                   or path.name.startswith(("book-", "quota-"))):
            yield path


def unused_start(state, previous, current, n, check, safe):
    """Both T2 owners and the A2 journal must agree with the vacant chain."""
    for site in (previous, current):
        home = Path(site["custody"])
        safe(home)
        check(home.is_dir(), HISTORY)
        for seq in (n + 1, n + 2):
            check(not os.path.lexists(home / f"semantic-t2-{seq}"), OCCUPIED)
    safe(state)
    for run in state.iterdir():
        if not run.name.isdecimal():
            continue
        safe(run)
        files = {path.name for path in attempt_files(run)}

        def document(name):
            return json.loads(private_file(run / name, check, safe), object_pairs_hook=unique)

        def historical(version):
            check(type(version) is int and 0 < version <= n, OCCUPIED)

        # Other mandates share the numeric run namespace. A gateway run
        # can only explain its own prefixed entries, never a stray A2 claim.
        if ("gateway.plan.review" in files
                and all(name == "approvals" or name.startswith("gateway.") for name in files)
                and document("gateway.plan.review")["request"].get("operation") == "gateway-release"):
            continue
        plan = document("plan") if "plan" in files else {}
        review = document("plan.review")["request"] if "plan.review" in files else {}
        if ("sequence" not in plan and review.get("operation") and "direction" not in review
                and not any(attempt_files(run, effects_only=True))
                and not any(name.startswith(("book-", "quota-")) for name in files)):
            continue
        check("plan" in files, OCCUPIED)
        # Recovery plans refer to an existing head instead of issuing a
        # sequence. Never infer that a forward or return is such a recovery.
        direction = review.get("direction")
        if direction == "compensate":
            historical(plan.get("scope", {}).get("head"))
        if "head" in plan or direction == "retry-probe":
            historical(plan.get("head"))
        if "sequence" in plan or direction not in ("compensate", "retry-probe"):
            historical(plan.get("sequence"))
        if "apply.review" in files:
            check(document("apply.review")["request"].get("digest") == digest(plan), OCCUPIED)
        for name in files:
            if name.startswith("book-"):
                historical(document(name).get("version"))
            if name.startswith("quota-"):
                checkpoint = re.fullmatch(r"quota-([1-9][0-9]*)-.+", name)
                check(checkpoint, OCCUPIED)
                historical(int(checkpoint[1]))
        if "stage" in files:
            issue = document("stage").get("issue")
            if issue:
                historical(issue["payload"].get("sequence"))
        if "start.claim" in files:
            historical(document("start.claim")["plan"]["observation"]["authorization"].get("sequence"))
        if "start.receipt" in files:
            historical(document("start.receipt")["result"]["lastObservation"]["authorization"].get("sequence"))
        if "issue.receipt" in files:
            historical(document("issue.receipt")["result"].get("sequence"))
        if "upgrade.claim" in files:
            historical(document("upgrade.claim")["plan"].get("versionAfter"))
        if "reconcile-upgrade.claim" in files:
            historical(document("reconcile-upgrade.claim").get("versionAfter"))
        for name in files & {"upgrade.receipt", "reconcile-upgrade.receipt"}:
            historical(document(name)["result"].get("versionAfter"))



def validate_retirement(cfg, previous, state, check, safe, book_file):
    base = cfg.get("semanticT2Base", {})
    installed = previous.get("semanticT2Base", {})
    releases, old_releases = base.get("releases", {}), installed.get("releases", {})
    current, prior = retirements(base), retirements(installed)
    check(all(n in current and current[n] == proof for n, proof in prior.items()), HISTORY)
    added = current.keys() - prior.keys()
    check(len(added) <= 1, HISTORY)
    for origin in old_releases:
        check(origin in releases or str(int(origin) + 1) not in releases, OCCUPIED)
        check(origin in releases, HISTORY)
    if added:
        n, = added
        check(releases.keys() - old_releases.keys() == {str(n)} and max(map(int, releases)) == n, HISTORY)
    for n, evidence in current.items():
        validate_issuance(cfg, previous, state, check, safe, book_file, n, evidence, n in added)


def validate_issuance(cfg, previous, state, check, safe, book_file, n, evidence, fresh):
    releases = cfg["semanticT2Base"].get("releases", {})
    old_releases = previous.get("semanticT2Base", {}).get("releases", {})
    origin, retained = str(n - 1), str(n)
    check(isinstance(evidence, dict) and set(evidence) == {
        "completedForwardSha256", "authorizationSha256", "signatureSha256", "inputs", "metadata",
    } and all(isinstance(evidence[key], str) and re.fullmatch(r"[0-9a-f]{64}", evidence[key])
              for key in ("completedForwardSha256", "authorizationSha256", "signatureSha256")),
          "SEMANTIC_T2_RETIREMENT_PROFILE")
    check(origin in old_releases and retained in releases and releases.get(origin) == old_releases[origin]
          and cfg["installRoot"] == previous["installRoot"], HISTORY)
    for op in ("issue", "upgrade", "start", "stop", "probe"):
        role = f"{op}-{n}"
        pin = previous["runbooks"].get(role)
        check(pin and cfg["runbooks"].get(role) == {k: v for k, v in pin.items() if k != "path"}, HISTORY)
    replacement = releases[retained].get("rowModelReplacement")
    roles = releases[retained].get("rowRoles")
    activation = roles == STEP_B
    check((roles == STEP_A) == (replacement is not None), ROW_DRIFT)
    if activation and fresh:
        check(releases[retained]["retiredPins"] == retired_pins(n, previous["runbooks"], releases[retained]), HISTORY)
    for op in ("issue", "upgrade"):
        role = f"{op}-{n + 1}"
        if activation and fresh:
            continue  # Both B roles are re-rendered against the signed programs below.
        if replacement is not None:
            check(cfg["runbooks"][role] == replacement["after"][role], HISTORY)
            continue
        check(role in cfg["runbooks"] and role in previous["runbooks"]
              and all(cfg["runbooks"][role][key] == previous["runbooks"][role][key]
                      for key in ("sha256", "sourceCommit")), HISTORY)
    if not fresh:
        check(releases[retained] == old_releases.get(retained), HISTORY)

    chain = Path(cfg["installRoot"]) / "authorization"
    versions = chain.parent / "versions"
    old_site = json.loads(Path(releases[origin]["site"]["path"]).read_bytes())
    new_site = json.loads(Path(releases[retained]["site"]["path"]).read_bytes())
    work = Path(old_site["custody"]) / f"semantic-t2-{n}"
    for name in ("inputs", "metadata"):
        binding = evidence[name]
        book_file(binding, HISTORY)
        check(Path(binding["path"]) == work / (name + ".json"), HISTORY)
    inputs = private_file(work / "inputs.json", check, safe)
    meta = json.loads(private_file(work / "metadata.json", check, safe))
    payload = private_file(chain / f"{n}.json", check, safe)
    signature = private_file(chain / f"{n}.signature.json", check, safe)
    head = json.loads(payload)
    authorization = {"path": str(chain / f"{n}.json"), "sha256": evidence["authorizationSha256"]}
    check(head["sequence"] == n and head["decision"] == "OPERATE"
          and type(head["issuedAt"]) is int and head["issuedAt"] == meta["issuedAt"]
          and meta["siteSha256"] == releases[origin]["site"]["sha256"]
          and meta["inputsSha256"] == evidence["inputs"]["sha256"] == hashlib.sha256(inputs).hexdigest()
          and hashlib.sha256(payload).hexdigest() == authorization["sha256"]
          and signature and hashlib.sha256(signature).hexdigest() == evidence["signatureSha256"]
          and new_site["baseAuthorization"] == authorization and new_site["baseInputs"] == evidence["inputs"], HISTORY)
    if roles:
        for op in ("start", "stop", "probe"):
            role = f"{op}-{n + 1}"
            if fresh and activation and op == "start" and "quotaPair" in releases[retained]:
                unused_start(state, old_site, new_site, n, check, safe)
                continue
            check(cfg["runbooks"][role] == {k: v for k, v in previous["runbooks"][role].items()
                                            if k != "path"}, HISTORY)
        custody = Path(new_site["custody"])
        check(custody.is_absolute() and custody != Path(old_site["custody"]), HISTORY)
        manifest = private_file(custody / "ontopia-manifest.json", check, safe) if activation else None
        qualification(private_file(custody / "qualification.json", check, safe), new_site["rowModel"], check,
                      manifest=manifest)
        if fresh:
            check(not any(os.path.lexists(custody / f"semantic-t2-{v}") for v in (n + 1, n + 2)), OCCUPIED)
    if activation:
        book_file(new_site["closedA"], HISTORY)
        check(new_site["closedA"]["sha256"] == evidence["completedForwardSha256"]
              and old_site["rowModel"]["roles"] == STEP_A
              and head["supersedes"] == old_site["baseAuthorization"]["sha256"], HISTORY)
        expected = previous["nextSuccessorImage"]
        if fresh and "imageChange" in new_site["rowModel"]:
            expected = successor_spec(expected, new_site["rowModel"]["imageChange"], check)
        check(cfg["nextSuccessorImage"] == expected
              and new_site["originalCid"] != old_site["originalCid"], HISTORY)
        if fresh:
            check_activation(old_site, new_site, evidence, cfg["nextSuccessorImage"], state, check, safe)
    if replacement is not None:
        if not fresh:
            expected = previous["nextSuccessorImage"]
            if "imageChange" in cfg["semantic"] and str(n + 1) not in old_releases:
                check(releases.get(str(n + 1), {}).get("rowRoles") == STEP_B, HISTORY)
                expected = successor_spec(expected, cfg["semantic"]["imageChange"], check)
            check(expected == cfg["nextSuccessorImage"], HISTORY)
        check(cfg.get("semantic", {}).get("reviewBatch") == previous.get("semantic", {}).get("reviewBatch"), HISTORY)
    if not fresh:
        return

    check(retained not in old_releases and cfg["probe"]["C_R3_INPUTS"] == evidence["inputs"]["path"]
          and cfg["probe"]["C_R3_INPUTS_SHA256"] == evidence["inputs"]["sha256"], HISTORY)
    for directory in (chain, versions, state):
        safe(directory)
        check(directory.is_dir(), HISTORY)
    check(not any(os.path.lexists(state / name)
                  for name in ("forward", "forward-stage", "return", "return-stage")),
          "SEMANTIC_T2_RETIREMENT_RUN_ACTIVE")
    vacant_pair(chain, n, check)
    if activation:
        return
    plan, stage = validate_completed_forward(state, evidence, check, safe, n)
    if replacement is not None:
        image = plan["successorImage"]
        spec = cfg["nextSuccessorImage"]
        model = new_site["rowModel"]
        row_origin(model, image, spec, check)
        check(stage["cid"] == new_site["originalCid"] and stage["profile"]["image"] == model["sourceImage"]
              and stage["profile"]["configurationSha256"] == model["sourceSha256"]
              and image["ci"] == previous["nextSuccessorImage"]["ci"], HISTORY)


def validate_completed_forward(state, evidence, check, safe, n, *, require_a=False):
    def document(path):
        return json.loads(private_file(path, check, safe), object_pairs_hook=unique)

    pointer = document(state / "completed-forward")
    check(pointer.keys() == {"run", "archive"} and pointer["archive"] == evidence["completedForwardSha256"], HISTORY)
    return verify_closed_forward(state, pointer["run"], pointer["archive"], evidence["authorizationSha256"],
                                 n, document, check, require_a=require_a)


def verify_closed_forward(state, closed_run, archive_hash, authorization_hash, n, document, check, *, require_a):
    """Check the pinned closure, including the original issuance across start retries."""
    def run(number):
        check(isinstance(number, str) and re.fullmatch(r"[1-9][0-9]{0,20}", number), HISTORY)
        return state / number

    stage_run = run(closed_run)
    archive = document(stage_run / "closed-forward")
    result = document(stage_run / "result")
    forward = archive["pointers"]["forward"]
    plan = document(run(forward["run"]) / "plan")
    check(archive["head"] == n and archive_hash == digest(archive)
          and archive["result"] == digest(result) and result["probe"] == "C_PROBE_PASSED"
          and forward["plan"] == digest(plan) and plan["head"] == n - 1 and plan["sequence"] == n,
          HISTORY)
    if require_a:
        check("restoredImage" not in archive and plan["rowModel"]["roles"] == STEP_A, HISTORY)
        check(result["worker"] == "on" and result["readiness"] == "UP" and result["ingress"] == "VERIFIED", HISTORY)
    stage_owner = run(archive["pointers"]["forward-stage"]["run"])
    stage_plan = document(stage_owner / "plan")
    issuing = run(stage_plan.get("committedFrom", stage_owner.name))
    stage = document(issuing / "stage")
    issue = stage["issue"]
    stamp = issue["planSha256"]
    check(isinstance(stamp, str) and re.fullmatch("[0-9a-f]{64}", stamp)
          and issue["payload"]["sequence"] == n and issue["payloadSha256"] == authorization_hash
          and document(issuing / "issue.claim") == {"parent": digest(stage), "plan": stamp}, HISTORY)
    if require_a:
        approved = stage_plan if issuing == stage_owner else document(issuing / "plan")
        check(digest(issue["payload"]) == authorization_hash
              and "committedFrom" not in approved and stage_owner in (issuing, stage_run)
              and (issuing.name == forward["run"] or approved["resume"]["origin"] == forward["run"]), HISTORY)
        verify_a_stage(issuing, approved, stage, plan, stamp, document, check)
        if issuing != stage_run:
            closing = stage_plan if stage_owner == stage_run else document(stage_run / "plan")
            verify_a_retries(issuing, stage_run, closing, stage, plan, run, document, check)
    else:
        check(document(issuing / "sign.review")["request"]["digest"] == stamp, HISTORY)
    return plan, stage


def evidence_digest(value):
    return type(value) is str and value != "0"*64 and re.fullmatch("[0-9a-f]{64}", value)


def verify_a_stage(owner, approved, stage, plan, signed, document, check):
    def reviewed(phase):
        record = document(owner / (phase + ".review"))
        check(type(record) is dict and record.keys() == {"request", "review"}
              and evidence_digest(record["review"]) and type(record["request"]) is dict, HISTORY)
        return record["request"]

    request = reviewed("sign")
    parent = digest(approved)
    fields = {"commit", "run", "attempt", "direction", "queue", "release", "phase", "digest"}
    check(request.keys() in (fields, fields | {"confirmNoReturn"})
          and type(request.get("confirmNoReturn", False)) is bool
          and type(request["commit"]) is str and re.fullmatch("[0-9a-f]{40}", request["commit"])
          and request["release"] == "next" and request["queue"] == "empty"
          and request["run"] == owner.name and request["phase"] == "sign"
          and request["direction"] == "forward" and request["attempt"] == "1"
          and request["digest"] == signed
          and approved["intent"] == digest({k: v for k, v in request.items() if k not in ("phase", "digest")})
          and all(approved[k] == plan[k] for k in ("head", "sequence", "rowModel", "old"))
          and stage.get("parent") == parent, HISTORY)
    check(canonical(reviewed("apply")) == canonical(dict(request, phase="apply", digest=parent)), HISTORY)


def verify_a_retries(issuing, closed, closing, stage, plan, run, document, check):
    """The published forward-stage may already point at the last committed resume."""
    def resumed(owner, approved):
        check(approved["committedFrom"] == issuing.name, HISTORY)
        frozen = document(owner / "stage")
        check(frozen == {**stage, "parent": digest(approved), "issue": None}, HISTORY)
        verify_a_stage(owner, approved, frozen, plan, digest(frozen), document, check)
        return approved["checkpoint"]

    receipt = "start.reconciliation"
    checkpoint = resumed(closed, closing)
    # A resume after signing may only finish the effects of an earlier start.
    # In that case the resume itself has no incoming start-retry claim.
    tip = closed
    if receipt not in checkpoint:
        check(not {"startRecoveryRun", "startReconciliationRun"}.intersection(checkpoint), HISTORY)
        tip = run(checkpoint.get("effectRun", issuing.name))
        check(tip != closed, HISTORY)

    current = issuing
    visited = {current.name}
    while current != tip:
        claim = document(current / "start-retry.claim")
        child = run(claim["run"])
        check(child.name not in visited, HISTORY)
        approved = closing if child == closed else document(child / "plan")
        link = checkpoint if child == closed else resumed(child, approved)
        # A crash before a new start claim can reuse an earlier reconciliation.
        owner = link["startReconciliationRun"]
        check(owner in visited and link["startRecoveryRun"] == current.name
              and link.get("effectRun", issuing.name) == current.name, HISTORY)
        reconciliation = document(run(owner) / receipt)
        check(reconciliation.keys() == {"status", "run", "planSha256", "scope", "authority", "cleanup", "review"}
              and reconciliation["status"] == "RECONCILED"
              and type(reconciliation["run"]) is str and re.fullmatch(r"[1-9][0-9]{0,19}", reconciliation["run"])
              and all(evidence_digest(reconciliation[k]) for k in ("planSha256", "authority", "review"))
              and reconciliation["cleanup"] is not None, HISTORY)
        scope = reconciliation["scope"]
        check(type(scope) is dict and scope.get("run") == owner and scope.get("head") == plan["sequence"]
              and evidence_digest(scope.get("claimSha256")) and ("zeroEffects" in scope) != ("namespaceCleanup" in scope)
              and link[receipt] == digest(reconciliation)
              and claim == {"run": child.name, "planSha256": digest(approved),
                            "reconciliation": link[receipt]}, HISTORY)
        visited.add(child.name)
        current = child


def check_drain_chain(prior, model, check):
    a, b = prior["discoveryDrain"], model["discoveryDrain"]
    check(a["targetDigest"] == b["sourceDigest"]
          and a["targetMaterialsSha256"] == b["sourceMaterialsSha256"]
          and all(a[k] == b[k] for k in ("harnessSha256", "v33Sha256", "v33Checksum")), HISTORY)


def verify_activation_source(site, authorization_hash, document, check):
    """Both B roles use the pinned A run, even after completed-forward advances to B."""
    model, pin = site["rowModel"], site["closedA"]
    row_commitment(model, check, original_cid=site["originalCid"])
    path = Path(pin["path"])
    check(model["roles"] == STEP_B and pin.keys() == {"path", "sha256"} and path.name == "closed-forward", HISTORY)
    plan, stage = verify_closed_forward(path.parent.parent, path.parent.name, pin["sha256"],
                                        authorization_hash, model["origin"], document, check, require_a=True)
    prior = plan["rowModel"]
    row_commitment(prior, check)
    check_drain_chain(prior, model, check)
    if "imageChange" in model:
        source = model["imageChange"]["source"]
        check_image_side(plan["successorImage"], source, check)
        check(plan["rowDatabase"]["rows"] == sql_rows(source), HISTORY)
    check(plan["head"] == prior["origin"] and prior["forward"] == model["origin"]
          and plan["old"] != site["originalCid"] == stage["cid"]
          and stage["profile"]["image"] == prior["targetImage"] == model["sourceImage"]
          and stage["profile"]["configurationSha256"] == model["sourceSha256"]
          and prior["ciSha256"] == model["sourceCiSha256"] and prior["archiveSha256"] == model["sourceArchiveSha256"]
          and prior["present"] == model["present"], HISTORY)


def row_bytes(path, check, *, limit=131072, private=True, allow_empty=False):
    """Use native.custody for private modes and the R3 Reader mode for public settings."""
    check(path.is_absolute() and ".." not in path.parts, ROW_DRIFT)
    for parent in path.parents:
        info = os.lstat(parent)
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
              and not info.st_mode & 0o022, ROW_DRIFT)

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        check(stat.S_ISREG(before.st_mode)
              and (stat.S_IMODE(before.st_mode) == 0o600 if private else not before.st_mode & 0o022)
              and before.st_uid == before.st_gid == 0 and before.st_nlink == 1
              and (allow_empty or before.st_size > 0) and before.st_size <= limit, ROW_DRIFT)
        raw = os.read(fd, before.st_size + 1)
        check(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd))
              == identity(os.lstat(path)), ROW_DRIFT)
        return raw
    finally:
        os.close(fd)


def verify_preparation_delivery(root, expected, check):
    """Direct prepare has no wrapper. Check its own sealed tree before publication."""
    manifest = root / "SHA256SUMS"
    raw = row_bytes(manifest, check, private=False)
    check(hashlib.sha256(raw).hexdigest() == expected, HISTORY)
    files = {}
    for path in root.rglob("*"):
        info = os.lstat(path)
        check(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022, HISTORY)
        if stat.S_ISDIR(info.st_mode) or path == manifest:
            continue
        check(stat.S_ISREG(info.st_mode), HISTORY)
        files[path.relative_to(root).as_posix()] = path
    check("scripts/semantic-t2-r3-book.py" in files and len(files) == raw.count(b"\n"), HISTORY)
    for name, line in zip(sorted(files), raw.splitlines(), strict=True):
        pin, sep, entry = line.partition(b"  ")
        check(sep and entry == name.encode("ascii"), HISTORY)
        data = row_bytes(files[name], check, private=False, limit=8388608, allow_empty=True)
        check(hashlib.sha256(data).hexdigest().encode() == pin, HISTORY)


def row_stamp(site_sha256, base, model):
    stamp = {"siteSha256": site_sha256, "originSha256": digest(base), "rowModel": model}
    if model["roles"] == STEP_B:
        stamp["preparedManifestSha256"] = model["programs"]["manifestSha256"]
    return stamp


ROW_COMMON = frozenset({"site", "baseAuthorization", "baseInputs", "settings", "qualification.json", "origin.json"})
ROW_RETRY = frozenset({"start-retry.claim", "start.reconciliation"})
ROW_ACTIVATION = ROW_COMMON | ROW_RETRY | {
    "ontopia-manifest.json", "closed-forward", "result", "plan", "stage", "issue.claim", "sign.review", "apply.review"}
ROW_PREREQUISITES = {
    STEP_A["forward"]: ROW_COMMON,
    STEP_A["return"]: ROW_COMMON,
    STEP_B["forward"]: ROW_ACTIVATION | {"completed-forward"},
    STEP_B["return"]: ROW_ACTIVATION - {"ontopia-manifest.json"},
}


def drained_file(role):
    return "drained-" + role + ".json"


def check_drain_observation(proof, role, model, site_hash, state, check):
    drain = model["discoveryDrain"]
    source = "source" if role == model["roles"]["forward"] else "target"
    check(type(proof) is dict and proof.keys() == {"role", "siteSha256", "state", "generation",
          "localConfigurationDigest", "databaseConfigurationDigest", "materialsSha256", "deadlineUs",
          "urgentEvent", "urgent", "observedAtNs", "decision", "run"}
          and type(proof["run"]) is str and re.fullmatch("[1-9][0-9]{0,20}", proof["run"])
          and proof["role"] == role and proof["siteSha256"] == site_hash
          and proof["state"] == state and type(proof["urgent"]) is bool
          and (not proof["urgent"] or (state == "DRAINED" and role == STEP_A["return"]))
          and type(proof["generation"]) is int and 0 <= proof["generation"] < 2**63 - 1
          and type(proof["observedAtNs"]) is int and proof["observedAtNs"] > 0
          and evidence_digest(proof["decision"])
          and (evidence_digest(proof["urgentEvent"]) if proof["urgent"] else proof["urgentEvent"] is None)
          and (proof["deadlineUs"] is None if state == "ACTIVE"
               else type(proof["deadlineUs"]) is int and proof["deadlineUs"] > 0)
          and proof["localConfigurationDigest"] == drain[source + "Digest"]
          and proof["materialsSha256"] == drain[source + "MaterialsSha256"]
          and (proof["databaseConfigurationDigest"] == drain[source + "Digest"]
               or (role == STEP_A["forward"] and proof["databaseConfigurationDigest"] == "LEGACY")
               # An unactivated forward may lend its original BEGIN to the return.
               or (role == model["roles"]["return"] and state == "DRAINED" and not proof["urgent"]
                   and proof["databaseConfigurationDigest"] in
                   (drain["sourceDigest"], "LEGACY" if model["roles"] == STEP_A else drain["sourceDigest"]))), ROW_DRIFT)


def row_prerequisites(role, *, preparing=False, installed=False, drained=False):
    """Journal names repeat per run. Retry links exist only for actual start retries."""
    required = ROW_PREREQUISITES[role]
    if drained:
        required = required | {drained_file(role)}
    if installed and role == STEP_A["forward"]:
        required = required | {"completed-forward", "closed-forward"}
    return required - {"origin.json"} if preparing else required


# The standalone A2 package cannot import the R3 controller. The book checks
# these names against its live compose contract before using the index.
ROW_FILES = {"settings", "coordinator", "coordinationJournal", "a2Manifest", "successors", "semanticPeer",
             "rootfs", "acceptance"} | {role + "/" + key for role in ("adapter", "southbound")
                                       for key in ("historicalTemplate", "template", "launch", "context", "policy")}
ROW_SOURCES = {"tools/semantic_authority_mandates/mandates.py", "tools/semantic_provider_operation/authorization.py"}


def check_row_index(index, check):
    check(index.keys() == {"schema", "files", "sources"} and index["schema"] == "ouf.semantic-provider-r3-inputs.v1",
          ROW_DRIFT)
    for group, keys in (("files", ROW_FILES), ("sources", ROW_SOURCES)):
        entries = index[group]
        check(type(entries) is dict and keys <= entries.keys(), ROW_DRIFT)
        for key in keys:
            pin = entries[key]
            check(type(pin) is dict and pin.keys() == {"path", "sha256"}
                  and type(pin["path"]) is str and Path(pin["path"]).is_absolute() and ".." not in Path(pin["path"]).parts
                  and type(pin["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", pin["sha256"]), ROW_DRIFT)


def verify_row_transition(role, site, binding, install, check, *, head, sequence,
                          preparing=False, hashes=None, installed=None, archive=None, drained=False, reconciling=False):
    """Common admission for A2 plan/pre-stop and book prepare/plan/apply."""
    model = site["rowModel"]
    row_commitment(model, check, original_cid=site["originalCid"])
    origin = model["origin"]
    forward = role == model["roles"]["forward"]
    check(site["schema"] == ROW_SITE and site["image"] == model["targetImage"], ROW_DRIFT)
    if forward:
        check(head == origin, ROW_DRIFT)
        expected = model["forward"]
    else:
        check(role == model["roles"]["return"] and head in (origin, model["forward"]), ROW_DRIFT)
        expected = origin if head == origin else model["return"]
    check((forward and sequence == origin) if preparing else sequence in (None, expected), ROW_DRIFT)

    required = row_prerequisites(role, preparing=preparing, installed=installed is not None, drained=drained)
    if reconciling:
        check(role == STEP_B["forward"] and drained and not preparing and sequence == model["forward"], ROW_DRIFT)
        required = required - {"ontopia-manifest.json"}
    seen = set()

    def read(path, limit=131072, *, name=None, pin=None):
        key = name or path.name
        check(key in required, ROW_DRIFT)
        raw = row_bytes(path, check, limit=limit, private=key != "settings")
        stamp = hashlib.sha256(raw).hexdigest()
        if pin is not None:
            check(pin == {"path": str(path), "sha256": stamp}, ROW_DRIFT)
        # Register the same bytes for the book's later Reader.verify() pass.
        if hashes is not None:
            check(hashes.setdefault(str(path), stamp) == stamp, ROW_DRIFT)
        seen.add(key)
        return raw

    def decode(raw):
        body = raw.removesuffix(b"\n")
        value = json.loads(body, object_pairs_hook=unique)
        check(type(value) is dict and canonical(value) == body, ROW_DRIFT)
        return value

    def document(path):
        return decode(read(path, pin=site.get("closedA") if path.name == "closed-forward" else None))

    def bound(key, pin):
        check(type(pin) is dict and pin.keys() == {"path", "sha256"} and type(pin["path"]) is str, ROW_DRIFT)
        return read(Path(pin["path"]), 8388608, name=key, pin=pin)

    check(bound("site", binding).removesuffix(b"\n") == canonical(site), ROW_DRIFT)
    index = decode(bound("baseInputs", site["baseInputs"]))
    check_row_index(index, check)
    settings = decode(bound("settings", index["files"]["settings"]))
    root = Path(settings["installRoot"])
    check(root.is_absolute() and (install is None or root == install), ROW_DRIFT)
    raw_base = bound("baseAuthorization", site["baseAuthorization"])
    base = decode(raw_base)
    check(base["sequence"] == origin and base["decision"] == "OPERATE"
          and site["baseAuthorization"] == {"path": str(root / "authorization" / f"{origin}.json"),
                                            "sha256": digest(base)}, ROW_DRIFT)

    # The book is sealed to the site. A2 additionally binds it to the installed
    # retirement and local state, which are outside the book's delivery.
    if installed is not None:
        releases, state = installed
        proof = releases[f"retiredReturn{origin + 1}"]
        check(site["baseAuthorization"]["sha256"] == proof["authorizationSha256"]
              and site["baseInputs"] == proof["inputs"], ROW_DRIFT)
        if archive is not None:
            check(forward and "restoredImage" not in archive
                  and digest(archive) == proof["completedForwardSha256"], ROW_DRIFT)
        if role == STEP_A["forward"]:
            pointer = document(state / "completed-forward")
            check(pointer["archive"] == proof["completedForwardSha256"]
                  and re.fullmatch(r"[1-9][0-9]{0,20}", pointer["run"]), ROW_DRIFT)
            current = document(state / pointer["run"] / "closed-forward")
            check(pointer.keys() == {"run", "archive"} and current["head"] == origin
                  and "restoredImage" not in current and digest(current) == pointer["archive"], ROW_DRIFT)
        if model["roles"] == STEP_B:
            check(base["supersedes"] == releases[f"retiredReturn{origin}"]["authorizationSha256"]
                  and site["closedA"]["sha256"] == proof["completedForwardSha256"]
                  and Path(site["closedA"]["path"]).parent.parent == state, ROW_DRIFT)

    home = Path(site["custody"])
    if drained:
        check_drain_observation(document(home / drained_file(role)), role, model, binding["sha256"], "DRAINED", check)
    activate = "ontopia-manifest.json" in required
    manifest = read(home / "ontopia-manifest.json", 8388608) if activate else None
    qualification(read(home / "qualification.json", 8388608), model, check,
                  manifest=manifest, returning=not forward or reconciling)
    if model["roles"] == STEP_B:
        pin = site["closedA"]
        path = Path(pin["path"])
        if "completed-forward" in required:
            check(document(path.parent.parent / "completed-forward") == {
                "run": path.parent.name, "archive": pin["sha256"]}, ROW_DRIFT)
        verify_activation_source(site, digest(base), document, check)
    if "origin.json" in required:
        check(read(home / "origin.json") == canonical(row_stamp(binding["sha256"], base, model)), ROW_DRIFT)
    check(seen == required or (not seen.intersection(ROW_RETRY) and seen == required - ROW_RETRY), ROW_DRIFT)
    return index, raw_base, settings


def legacy_quota_heads(last):
    return {last - 1, last}


def check_quota_reservation(base, check):
    releases = base.get("releases", {})
    for origin, release in releases.items():
        if "quotaPair" in release:
            check(str(int(origin) + 1) not in releases, "R3_QUOTA_RETURN_RESERVED")


def quota_pair(books, origin, site, check):
    if "quotaPair" not in books:
        return
    pair = books["quotaPair"]
    code = "R3_QUOTA_PAIR_DRIFT"
    check(books.get("rowRoles") == STEP_B and "imageChange" in site["rowModel"]
          and type(pair) is dict and pair.keys() == {"origin", "headSha256", "source", "target", "window"}
          and type(pair["origin"]) is int and pair["origin"] == origin
          and pair["headSha256"] == site["baseAuthorization"]["sha256"]
          and pair["source"] != pair["target"], code)
    for side in ("source", "target"):
        rate = pair[side]
        check(type(rate) is dict and rate.keys() == {"count", "timeWindowSeconds"}
              and all(type(rate[k]) is int and 0 < rate[k] <= cap
                      for k, cap in (("count", 1000), ("timeWindowSeconds", 3600))), code)


def validate(cfg, roles, last, stamps, families, manifests, check, safe, book_file, delivery_pin, root, existing):
    wait = cfg.get("r3RenewalWaitSeconds", 15)
    check(type(wait) is int and 1 <= wait <= 60, "R3_RENEWAL_WAIT_PROFILE")
    semantic = cfg.get("semantic", {})
    row_profile(cfg, check)
    if "reviewBatch" in semantic:
        batch = semantic["reviewBatch"]
        check(type(batch) is dict and batch.keys() == {"enabled"} and type(batch["enabled"]) is bool,
              "SEMANTIC_REVIEW_BATCH_PROFILE")
    base = cfg["semanticT2Base"]
    quota_window = "r3QuotaBooks" in cfg
    releases = base.get("releases", {})
    check(isinstance(releases, dict), "SEMANTIC_T2_RELEASE_PROFILE")
    retired = retirements(base)
    row_steps = {int(k): b["rowRoles"] for k, b in releases.items() if isinstance(b, dict) and "rowRoles" in b}
    check(bool(row_steps) == ("rowModel" in semantic), ROW_DRIFT)
    if row_steps:
        db = cfg.get("semanticDatabase")
        # The site reads the queue with the same role that owns ouf_sem: the drain
        # does not depend on distinct roles (see SEMANTIC_ROW_MODEL_SWITCHES).
        check(isinstance(db, dict) and db.get("schema") == "ouf_sem", "SEMANTIC_DATABASE_PROFILE_REQUIRED")
        first = min(row_steps)
        check(row_steps in ({first: STEP_A}, {first: STEP_A, first + 1: STEP_B})
              and row_steps.keys() <= retired.keys() and max(row_steps) == max(map(int, releases)), ROW_DRIFT)
        proof = releases[str(first)].get("rowModelReplacement")
        pins = {f"{op}-{first + 1}" for op in ("issue", "upgrade")}
        check(isinstance(proof, dict) and proof.keys() == {"before", "after", "oldManifest", "newManifest", "family"}
              and all(isinstance(proof[k], dict) and proof[k].keys() == pins for k in ("before", "after")), ROW_DRIFT)
    legacy_last = last
    if releases:
        legacy_return = "issue-42" in roles and "41" not in releases
        legacy_last = 44 if quota_window else (42 if legacy_return else 43)
    check(legacy_last == 44 if quota_window else legacy_last in (42, 43), "SEMANTIC_T2_PROFILE")
    check(all(isinstance(base[key], str) and re.fullmatch("[0-9a-f]{64}", base[key])
              for key in stamps), "SEMANTIC_T2_PROFILE")

    reserved = ({41, 42} if legacy_last == 42 else {41}) if "books" in base else set()
    if quota_window:
        reserved.update(legacy_quota_heads(legacy_last))
    check_quota_reservation(base, check)
    release_images = {}
    release_versions = set()
    for origin, books in releases.items():
        check(re.fullmatch(r"[1-9][0-9]{1,2}", origin) and 40 < int(origin) <= last - 2
              and isinstance(books, dict)
              and ("retiredPins" in books) == (books.get("rowRoles") == STEP_B)
              and set(books) - {"rowModelReplacement", "rowRoles", "retiredPins", "quotaPair"} == {"site", "python", "delivery", "d042", "volatileSource"},
              "SEMANTIC_T2_RELEASE_PROFILE")
        for name in ("site", "python", "d042"):
            book_file(books[name], "SEMANTIC_T2_BOOK_BINDING")
        site = json.loads(Path(books["site"]["path"]).read_bytes(), object_pairs_hook=unique)
        quota_pair(books, int(origin), site, check)
        if "quotaPair" in books:
            book_file(books["quotaPair"]["window"], "R3_QUOTA_WINDOW_DRIFT")
        row_site = int(origin) in row_steps
        check(("rowModelReplacement" in books) == (books.get("rowRoles") == STEP_A)
              and (row_site or int(origin) not in LEGACY_EXCLUDED), ROW_DRIFT)
        if row_site:
            check_row_site(site, cfg, check, active=int(origin) == max(row_steps))
            check(site["rowModel"]["origin"] == int(origin) and site["rowModel"]["roles"] == books["rowRoles"],
                  ROW_DRIFT)
            if books["rowRoles"] == STEP_A:
                source_image = site["rowModel"]["sourceImage"]
        check(site["schema"] == (ROW_SITE if row_site else "ouf.semantic-provider-r3-t2-book-site.v2")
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
        if int(origin) + 1 in retired:
            pair.remove(int(origin) + 2)
        check(not pair.intersection(reserved | release_versions)
              and (not quota_window or min(pair) > legacy_last), OCCUPIED)
        families.update(dict.fromkeys(pair, family))
        release_versions.update(pair)
    if row_steps:
        check(release_images.get(first - 1) == source_image, ROW_DRIFT)
    if release_images:
        check(release_images[max(release_images)] == cfg["nextSuccessorImage"]["ci"]["imageId"],
              "SEMANTIC_T2_RELEASE_SITE_DRIFT")
    installed = root / "profile.json"
    previous = json.loads(installed.read_bytes(), object_pairs_hook=unique) if existing(installed) else {}
    validate_retirement(cfg, previous, root / "state", check, safe, book_file)
    return legacy_last, release_versions


def review_profile_transition(spec, profile, previous, current, installation_lock, qualify):
    before = json.loads(previous).get("semanticT2Base", {}) if previous is not None else {}
    after = json.loads(current).get("semanticT2Base", {})
    prior, current_retirements = retirements(before), retirements(after)
    if (before.get("releases", {}).keys() - after.get("releases", {}).keys()
            or prior.keys() - current_retirements.keys()):
        raise ValueError(HISTORY)
    added = current_retirements.keys() - prior.keys()
    if not added:
        return spec
    n, = added
    retirement = current_retirements[n]
    spec[str(profile)]["semanticT2Retirement"] = {
        "retired": {"origin": n - 1, "return": n + 1},
        "retainedIssuance": n,
        "admitted": {"origin": n, "forward": n + 1, "return": n + 2},
        "completedForwardSha256": retirement["completedForwardSha256"],
        "authorizationSha256": retirement["authorizationSha256"],
        "signatureSha256": retirement["signatureSha256"],
        "inputsSha256": retirement["inputs"]["sha256"],
        "metadataSha256": retirement["metadata"]["sha256"],
        "vacant": [n + 1, n + 2],
        "activeRun": False,
    }
    books = after["releases"][str(n)]
    if "rowRoles" in books:
        spec[str(profile)]["semanticT2Retirement"]["rowRoles"] = books["rowRoles"]
    if books.get("rowRoles") == STEP_B:
        spec[str(profile)]["semanticT2Retirement"]["retiredPins"] = books["retiredPins"]
        pair = json.loads(current)["semantic"].get("imageChange")
        if pair:
            spec[str(profile)]["semanticT2Retirement"]["imageChangeSha256"] = digest(pair)
    replacement = books.get("rowModelReplacement")
    if replacement:
        spec[str(profile)]["semanticT2Retirement"]["rowModelReplacement"] = replacement
    if qualify is not None:
        try:
            with installation_lock(nonblocking=True):
                if qualify() != spec:
                    raise ValueError("INSTALL_PLAN_DRIFT")
        except BlockingIOError:
            raise ValueError("SEMANTIC_T2_RETIREMENT_RUN_ACTIVE") from None
    return spec


def verify_row_books(previous, cfg, blob, render, check):
    releases = cfg["semanticT2Base"]["releases"]
    origin, = (int(k) for k, b in releases.items() if b.get("rowRoles") == STEP_A)
    books = releases[str(origin)]
    proof = books["rowModelReplacement"]
    fresh = str(origin) not in previous["semanticT2Base"]["releases"]
    before = previous["runbooks"] if fresh else proof["before"]
    active = releases.get(str(origin + 1))
    original = cfg["runbooks"]
    if active:
        retired = active["retiredPins"]
        ops = ("issue", "upgrade", "start") if "quotaPair" in active else ("issue", "upgrade")
        check(retired.keys() == {f"{op}-{origin + 2}" for op in ops}, HISTORY)
        original = {**original, **retired}
    check(row_replacement(origin, before, original, books, releases[str(origin - 1)], blob,
                          lambda source: render(source, origin), check) == proof, HISTORY)
    if active:
        site = json.loads(Path(active["site"]["path"]).read_bytes(), object_pairs_hook=unique)
        activation_pins(origin + 1, site["rowModel"]["programs"], active, cfg["runbooks"], blob,
                        lambda source: render(source, origin + 1), check)
