"""Private installation profile and public, content-addressed CI identity."""

import hashlib
import ipaddress
import json
import os
import re
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath


class Held(Exception):
    """Only stable reason codes may cross the executor boundary."""


def diagnostic(prefix, exc):
    # Only code locations inside the installed executor may cross this boundary.
    directories = {Path(__file__).resolve().parent, Path(__file__).resolve().parent.parent}
    directories.add(Path(__file__).resolve().parent.parent / "privileged_executor")
    tb = exc.__traceback__
    location = "unknown:0"
    while tb:
        source = Path(tb.tb_frame.f_code.co_filename).resolve()
        if source.parent in directories:
            location = f"{source.name}:{tb.tb_lineno}"
        tb = tb.tb_next
    return f"{prefix}/{type(exc).__name__}@{location}"


def require(condition, code):
    if not condition:
        raise Held(code)


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def install_networks(batch, profile, receipt):
    primary = batch["instance"]["network"]
    expected = {primary: {"NetworkID": receipt["networkId"]}}
    storage = batch.get("recovery", {}).get("services", {}).get("storage", {})
    if "networkId" in storage and profile["module"] in ("onboarding", "udp"):
        require(storage["network"] != primary and matches(SHA, storage["networkId"])
                and storage["networkId"] != receipt["networkId"], "NETWORK_CHANGED")
        expected[storage["network"]] = {"NetworkID": storage["networkId"]}
    require(expected.keys() == profile["networks"].keys(), "NETWORK_SET_CHANGED")
    return expected


def ordinary_batch(batch):
    """The first-install contract never accepts a cutover profile or its materials."""
    try:
        profile = batch["modules"]["semantic"]
        artifact = batch["inventories"]["semantic"]["artifact"]
        return "install" in profile and all(
            isinstance(row, dict) and {"r3", "semanticR3"}.isdisjoint(row)
            for row in (batch, profile, artifact))
    except (KeyError, TypeError):
        return False


def checksum(stream, copy_to=None):
    value = hashlib.sha256()
    while chunk := stream.read(1 << 20):
        value.update(chunk)
        if copy_to is not None:
            copy_to.write(chunk)
    return value.hexdigest()


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def valid_semantic_database(db):
    return (isinstance(db, dict) and set(db) == {"postgresCid", "socket", "user", "database", "schema"}
            and matches(r"[a-f0-9]{64}", db["postgresCid"])
            and matches(r"/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+", db["socket"])
            and all(matches(r"[a-z_][a-z0-9_]{0,62}", db[k]) for k in ("user", "database", "schema")))


NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}"
SHA = r"[0-9a-f]{64}"
IMAGE = "sha256:" + SHA
SEMANTIC_SCHEMA = "ouf.semantic-tested-image.v1"
VERTICAL_MOCK_SCHEMA = "ouf.vertical-mock-tested-image.v1"
COMMON_CI_COORDINATES = ("repository", "workflow", "pullRequest", "runId", "runAttempt", "artifactId", "zipSha256",
                         "sourceCommit", "sourceTree", "imageName", "imageId")
CI_COORDINATES = COMMON_CI_COORDINATES + ("manifestSchema",)
MCP_CI_COORDINATES = COMMON_CI_COORDINATES + ("publisherFormat", "artifactPrefix", "sourceBranch", "publisherCommit", "tag")
# Historical retention floor for T2 and unclassified MCP histories.
MCP_T2_RETENTION_MIN_SCHEMA = 31
GATE = ('OUF_APPLICATION_GATE=0; trap "OUF_APPLICATION_GATE=1" USR1; '
        'while [ "$OUF_APPLICATION_GATE" = 0 ]; do sleep 1 & wait "$!"; done; exec "$@"')
ENTRY = ["/bin/sh", "-c", GATE, "ouf-gated-application"]
INGESTION_STARTUP_FLAGS = ("--spring.flyway.enabled=false", "--ouf.ingestion.startup.schema-mode=VALIDATE_ONLY")


def argv(value):
    return isinstance(value, list) and value and all(isinstance(v, str) and v and "\0" not in v for v in value)


def candidate_command(command, candidate):
    removed = candidate.get("removeArgs", [])
    return [arg for arg in command if arg not in removed]


def validate(p):
    require(p["schema"] == "ouf.module-release.v1", "PROFILE_VERSION")
    for name in ("module", "container", "retainedName", "failedName"):
        require(matches(NAME, p[name]), "INVALID_NAME")
    require(len({p[k] for k in ("container", "retainedName", "failedName")}) == 3, "NAME_COLLISION")
    require(matches(IMAGE, p["oldImage"]), "PREDECESSOR_IMAGE_REQUIRED")
    if "receiptSigning" in p:
        signer = p["receiptSigning"]
        require(isinstance(signer, dict) and set(signer) == {"publicKey", "privateKey"}
                and isinstance(signer["publicKey"], dict) and set(signer["publicKey"]) == {"path", "sha256"}
                and matches(SHA, signer["publicKey"]["sha256"])
                and all(isinstance(path, str) and Path(path).is_absolute() and ".." not in Path(path).parts
                        for path in (signer["publicKey"]["path"], signer["privateKey"])), "MODULE_RECEIPT_SIGNER_PROFILE")
    for key in ("inbox", "journal", "dockerSocket", "nsenter"):
        # Offline admission on Windows must also understand the Linux target.
        path = Path(p[key])
        require((path.is_absolute() or PurePosixPath(p[key]).is_absolute())
                and ".." not in path.parts, "ABSOLUTE_PATH_REQUIRED")
    require(p["networks"] and all(matches(NAME, n) for n in p["networks"]), "NETWORKS_REQUIRED")
    for binding in p["networks"].values():
        ipaddress.IPv4Address(binding["ipv4"])
        require(isinstance(binding["aliases"], list) and all(matches(NAME, a) for a in binding["aliases"]),
                "INVALID_NETWORK_ALIASES")
    require(argv(p["gate"]["command"]), "APPLICATION_COMMAND_REQUIRED")
    executable = p["gate"].get("executable", p["gate"]["command"][0])
    require(isinstance(executable, str) and executable and "\0" not in executable, "INVALID_EXECUTABLE")
    ready = p["readiness"]
    require(ready["path"].startswith("/") and not ready["path"].startswith("//")
            and 0 < ready["port"] < 65536 and 0 < ready["attempts"] <= 300
            and ready["acceptStatus"] and all(type(s) is int and 200 <= s < 300 for s in ready["acceptStatus"])
            and ("jsonStatus" not in ready or isinstance(ready["jsonStatus"], str)), "INVALID_READINESS")
    if "tls" in ready:
        tls = ready["tls"]
        required = {"address", "serverName", "caFile"}
        client = {"clientCertFile", "clientKeyFile"}
        require(isinstance(tls, dict) and set(tls) in (required, required | client), "INVALID_READINESS_TLS")
        label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        require(isinstance(tls["address"], str)
                and any(tls["address"] == net["ipv4"] for net in p["networks"].values())
                and matches(rf"{label}(?:\.{label})*", tls["serverName"]) and len(tls["serverName"]) <= 253
                and all(isinstance(tls[k], str) and "\0" not in tls[k]
                        and (Path(tls[k]).is_absolute() or PurePosixPath(tls[k]).is_absolute())
                        and ".." not in Path(tls[k]).parts for k in tls.keys() & ({"caFile"} | client)),
                "INVALID_READINESS_TLS")
    migration = p["migration"]
    if "candidate" in p:
        candidate = p["candidate"]
        require(migration["mode"] == "spring-flyway"
                and isinstance(candidate, dict) and candidate and set(candidate) <= {"removeArgs", "enableFlyway"},
                "INVALID_CANDIDATE_PROFILE")
        removed = candidate.get("removeArgs", [])
        command = p["gate"]["command"]
        jar_name(command)
        options = command[command.index("-jar") + 2:]
        require(isinstance(removed, list) and ("removeArgs" not in candidate or removed)
                and all(matches(r"--[a-z][a-z0-9.-]*=[^\x00\r\n]+", arg) and arg in options
                        and removed.count(arg) == command.count(arg) == 1 for arg in removed)
                and candidate.get("enableFlyway", True) is True, "INVALID_CANDIDATE_PROFILE")
    require(migration["mode"] in ("none", "spring-flyway", "dedicated")
            and type(migration["rollbackCompatible"]) is bool, "INVALID_MIGRATION")
    require(("command" in migration) == (migration["mode"] == "dedicated")
            and ("command" not in migration or argv(migration["command"])), "INVALID_MIGRATION_COMMAND")
    ci = p["ci"]
    if p["module"] == "vertical-mock":
        validate_vertical_mock_ci(ci)
        require(isinstance(p.get("persistentPathEnv"), list) and "OUF_MOCK_DATA_DIR" in p["persistentPathEnv"],
                "PERSISTENT_PATH_PROFILE_REQUIRED")
        require(migration["mode"] == "none" and set(migration) == {"mode", "rollbackCompatible"},
                "VERTICAL_MOCK_MIGRATION_PROFILE")
    validate_ci(ci)
    if "flyway" in migration or p["module"] in ("udp", "ingestion"):
        db = migration.get("flyway", {})
        ident = r"[a-z_][a-z0-9_]{0,62}"
        require(migration["mode"] == "spring-flyway" and "database" not in migration
                and matches(SHA, db.get("postgresCid")) and matches(r"/[a-zA-Z0-9_./-]+", db.get("socket"))
                and ".." not in db["socket"].split("/")
                and all(matches(ident, db.get(k)) for k in ("database", "schema"))
                and all(matches(r"[A-Z_][A-Z_0-9]*", db.get(k)) for k in ("urlEnv", "userEnv"))
                and db["urlEnv"] != db["userEnv"], "INVALID_FLYWAY_BINDING")
        require("effectiveDatasource" not in db or db["effectiveDatasource"] == "profile-env",
                "INVALID_FLYWAY_BINDING")
        jar_name(p["gate"]["command"])
    if p["module"] in ("udp", "ingestion"):
        require(matches(NAME, ci.get("artifactPrefix")) and matches(NAME, ci.get("manifestSchema"))
                and "publisherFormat" not in ci and matches(NAME, ci.get("workflow"))
                and type(ci.get("pullRequest")) is int and ci["pullRequest"] > 0, "JAVA_PUBLISHER_PINS_REQUIRED")
    labels = p.get("provenanceLabels", {})
    require(isinstance(labels, dict) and all(matches(NAME, key) and field in ("publisherCommit", "sourceCommit")
            and field in ci for key, field in labels.items()), "INVALID_PROVENANCE_LABELS")
    if ci.get("publisherFormat") == "acquisition-mcp":
        require(matches(r"[0-9a-f]{40}", ci["publisherCommit"]) and matches(NAME, ci["tag"])
                and matches(NAME, ci["artifactPrefix"]) and matches(SHA, ci["transportSha256"])
                and matches(r"[a-zA-Z0-9_./-]+", ci["sourceBranch"]), "MCP_PUBLISHER_PINS_REQUIRED")
    else:
        require("publisherFormat" not in ci, "UNKNOWN_PUBLISHER_FORMAT")
    if ci.get("publisherFormat") == "acquisition-mcp" or "database" in migration:
        db = migration["database"]
        require(matches(SHA, db["postgresCid"]) and matches(r"/[a-zA-Z0-9_./-]+", db["socket"])
                and ".." not in db["socket"].split("/") and matches(r"[A-Z_][A-Z_0-9]*", db["urlEnv"])
                and valid_source_version(p, db["version"]), "INVALID_DATABASE_PROFILE")
        items = migration["migrations"]
        require(isinstance(items, list) and all(set(item) == {"version", "checksum"}
                and type(item["version"]) is int and item["version"] == i and matches(SHA, item["checksum"])
                for i, item in enumerate(items, 1 if "generation" in p else db["version"] + 1)), "INVALID_MIGRATION_LIST")
        require(migration["mode"] == ("dedicated" if items else "none")
                and (not items or matches(SHA, migration.get("targetSchemaSha256"))), "MIGRATION_MODE_MISMATCH")
        if "generation" not in p and p["module"] == "mcp" and mcp_retention_required(ci, db["version"], items):
            require("retentionAdmin032" in migration, "RETENTION_PROFILE_REQUIRED")
    if "retentionAdmin032" in migration:
        spec = migration["retentionAdmin032"]
        require(p["module"] == "mcp" and ci.get("publisherFormat") == "acquisition-mcp"
                and mcp_retention_required(ci, db["version"], items)
                and isinstance(spec, dict) and spec.keys() - {"adminUrlEnv", "maintenanceUrlEnv"} == {
                    "functionName", "functionSha256", "sqlSha256", "ownerAclSha256",
                    "adminRole", "maintenanceRole", "maintenanceLogin", "adminPassfile", "maintenancePassfile"}
                and all(matches(SHA, spec[k]) for k in ("sqlSha256", "ownerAclSha256", "functionSha256"))
                and spec["functionName"] == "purge_analysis_run_history"
                and all(matches(r"[a-z_][a-z0-9_]{0,62}", spec[k])
                        for k in ("functionName", "adminRole", "maintenanceRole", "maintenanceLogin"))
                and spec["maintenanceLogin"] not in (spec["adminRole"], "ouf_mcp_retention_owner")
                and all(matches(r"[A-Z_][A-Z_0-9]*", spec[key]) and spec[key] != "PGPASSFILE"
                        for key in ("adminUrlEnv", "maintenanceUrlEnv") if key in spec)
                and len({spec["adminRole"], spec["maintenanceRole"], "ouf_mcp_retention_owner"}) == 3
                and all(Path(spec[k]).is_absolute() and ".." not in Path(spec[k]).parts
                        for k in ("adminPassfile", "maintenancePassfile"))
                and spec["adminPassfile"] != spec["maintenancePassfile"], "INVALID_RETENTION_PROFILE")


def jar_name(command):
    require(command.count("-jar") == 1, "FLYWAY_JAR_UNPROVEN")
    tail = command[command.index("-jar") + 1:]
    require(tail and matches(r"/app/[A-Za-z0-9_-][A-Za-z0-9._-]*\.jar", tail[0]), "FLYWAY_JAR_UNPROVEN")
    return tail[0].split("/")[-1]


def valid_repository(value):
    return matches(NAME + "/" + NAME, value) and ".." not in value


def validate_ci(ci):
    require(valid_repository(ci.get("repository")) and matches(NAME, ci["imageName"])
            and matches(r"[0-9a-f]{40}", ci["sourceCommit"]) and matches(r"[0-9a-f]{40}", ci["sourceTree"])
            and all(type(ci[k]) is int and ci[k] > 0 for k in ("runId", "runAttempt", "artifactId"))
            and matches(SHA, ci["zipSha256"]) and matches(IMAGE, ci["imageId"]), "CI_PINS_REQUIRED")


def validate_vertical_mock_ci(ci):
    require(isinstance(ci, dict) and set(CI_COORDINATES).issubset(ci)
            and valid_repository(ci["repository"])
            and ci["workflow"] == "module-ci.yml"
            and ci.get("artifactPrefix") == "vertical-mock-governed-image"
            and ci["manifestSchema"] == VERTICAL_MOCK_SCHEMA and ci["imageName"] == "ouf-vertical-mock"
            and type(ci["pullRequest"]) is int and ci["pullRequest"] > 0 and "publisherFormat" not in ci,
            "VERTICAL_MOCK_PUBLISHER_PINS_REQUIRED")


def image_metadata(archive, verify_blobs):
    metadata, blob_sizes = {}, {}
    total = expanded = 0
    with tarfile.open(fileobj=archive, mode="r|gz") as tar:
        for index, member in enumerate(tar):
            if verify_blobs:
                expanded += member.size
                require(index < 512 and expanded <= 160 << 20 and (member.isfile() or member.isdir())
                        and matches(r"[A-Za-z0-9_./-]+", member.name) and not member.name.startswith("/")
                        and ".." not in member.name.split("/"), "INVALID_IMAGE_MEMBERS")
            if not member.isfile():
                continue
            blob = matches(r"blobs/sha256/[0-9a-f]{64}", member.name)
            checked = verify_blobs and blob
            if checked:
                ident = "sha256:" + member.name.rsplit("/", 1)[1]
                require(ident not in blob_sizes, "INVALID_IMAGE_METADATA")
                blob_sizes[ident] = member.size
            if member.size > 1 << 20:
                if checked:
                    require(checksum(tar.extractfile(member)) == ident[7:], "OCI_BLOB_CHANGED")
                continue
            if not (blob or member.name in ("manifest.json", "index.json") or matches(r"[a-f0-9]{64}\.json", member.name)):
                continue
            total += member.size
            require(total <= 16 << 20 and member.name not in metadata, "INVALID_IMAGE_METADATA")
            raw = tar.extractfile(member).read()
            if checked:
                require(hashlib.sha256(raw).hexdigest() == ident[7:], "OCI_BLOB_CHANGED")
            metadata[member.name] = raw
    return metadata, blob_sizes


def image_ids(archive, tag, repository, tested, *, publisher_config=None, image_defaults=None):
    """Bind both Docker store identities to the single CI image, without extracting files."""
    metadata, blob_sizes = image_metadata(archive, verify_blobs=publisher_config is not None)
    entry, = json.loads(metadata["manifest.json"])
    require(entry["RepoTags"] in ([tag], ["docker.io/library/" + tag]), "IMAGE_TAG_CHANGED")
    raw = metadata[entry["Config"]]
    config_hash = hashlib.sha256(raw).hexdigest()
    require(entry["Config"] in ("blobs/sha256/" + config_hash, config_hash + ".json"), "IMAGE_CONFIG_DIGEST_CHANGED")
    config = json.loads(raw)["config"]
    if image_defaults is not None:
        image_defaults.update(config)
    labels = config.get("Labels") or {}
    verify_labels(labels, repository, tested, optional=publisher_config is not None)
    if publisher_config is not None:
        require(all(publisher_config.get(k) == v for k, v in config.items() if v), "ARCHIVED_DEFAULTS_CHANGED")
    ids = {"sha256:" + config_hash}
    if "index.json" in metadata:
        descriptor, = json.loads(metadata["index.json"])["manifests"]
        ident = descriptor["digest"]
        require(matches(IMAGE, ident), "INVALID_OCI_DESCRIPTOR")
        raw = metadata["blobs/sha256/" + ident[7:]]
        require(len(raw) == descriptor["size"] and hashlib.sha256(raw).hexdigest() == ident[7:]
                and json.loads(raw)["config"]["digest"] in ids, "IMAGE_MANIFEST_DIGEST_CHANGED")
        if publisher_config is not None:
            manifest = json.loads(raw)
            require(all(blob_sizes.get(d["digest"]) == d["size"] for d in [manifest["config"], *manifest["layers"]])
                    and entry["Layers"] == ["blobs/sha256/" + layer["digest"][7:] for layer in manifest["layers"]]
                    and descriptor.get("annotations", {}).get("io.containerd.image.name")
                    in (None, "docker.io/library/" + tag), "IMAGE_MANIFEST_DIGEST_CHANGED")
        ids.add(ident)
    elif publisher_config is not None:
        raise Held("MCP_OCI_MANIFEST_REQUIRED")
    return ids


def github_repository(repository):
    return "https://github.com/" + repository


def verify_labels(labels, repository, tested, *, optional):
    expected = {"org.opencontainers.image.revision": tested,
                "org.opencontainers.image.source": github_repository(repository)}
    require(all(labels.get(k) == v for k, v in expected.items() if not optional or k in labels),
            "IMAGE_LABELS_CHANGED")


def vertical_mock_manifest(raw):
    # The v1 manifest is a flat object. Preserve key multiplicity when decoding.
    def unique_fields(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), "VERTICAL_MOCK_MANIFEST_FIELDS")
        return fields

    try:
        manifest = json.loads(raw, object_pairs_hook=unique_fields)
    except (UnicodeError, ValueError):
        raise Held("VERTICAL_MOCK_MANIFEST_FIELDS") from None
    flags = {"targetApplyAuthorized", "humanBudgetGranted", "releaseAcceptance"}
    fields = {"schema", "repository", "reviewedSourceCommit", "testedCommit", "testedTree",
              "workflowRunId", "workflowRunAttempt", "imageTag", "imageRevisionLabel", "imageId",
              "archiveName", "archiveSha256", "archiveBytes", "qualifiedInCiOnly", "contract", "journalFormat"}
    require(isinstance(manifest, dict) and set(manifest) == fields | flags, "VERTICAL_MOCK_MANIFEST_FIELDS")
    require(manifest["schema"] == VERTICAL_MOCK_SCHEMA and manifest["contract"] == "ouf.vertical-mock.v1"
            and manifest["journalFormat"] == "ouf.vertical-mock-journal.v1"
            and manifest["qualifiedInCiOnly"] is True and all(manifest[k] is False for k in flags),
            "VERTICAL_MOCK_MANIFEST_CONTRACT")
    require(matches(r"[0-9a-f]{40}", manifest["testedCommit"]) and type(manifest["archiveBytes"]) is int,
            "CI_PROVENANCE_CHANGED")
    return manifest


def package(p, target=None, *, transport=False, migrations_field=None, image_defaults=None):
    """Hash the exact open ZIP and inner payload. Only copy verified bytes to private custody."""
    ci = p["ci"]
    path = Path(p["inbox"]) / (ci["zipSha256"] + ".zip")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "REGULAR_ARTIFACT_REQUIRED")
        require(checksum(stream) == ci["zipSha256"], "ARTIFACT_DIGEST_CHANGED")
        with zipfile.ZipFile(stream) as z:
            if ci.get("publisherFormat") == "acquisition-mcp":
                from .mcp_artifact import verify
                receipt = verify(z, ci, target, transport, image_defaults=image_defaults)
                require(os.fstat(stream.fileno()).st_ctime_ns == info.st_ctime_ns, "ARTIFACT_CHANGED_DURING_READ")
                return receipt
            require(sorted(z.namelist()) == ["SHA256SUMS", "image.tar.gz", "manifest.json"]
                    and z.getinfo("manifest.json").file_size <= 65536
                    and z.getinfo("SHA256SUMS").file_size <= 256, "ARTIFACT_LAYOUT")
            raw_manifest = z.read("manifest.json")
            manifest = (vertical_mock_manifest(raw_manifest) if ci["manifestSchema"] == VERTICAL_MOCK_SCHEMA
                        else json.loads(raw_manifest))
            tested = manifest["testedCommit"]
            tag = ci["imageName"] + ":" + tested
            expected = {
                "schema": ci["manifestSchema"], "repository": ci["repository"],
                "reviewedSourceCommit": ci["sourceCommit"], "testedTree": ci["sourceTree"],
                "workflowRunId": str(ci["runId"]), "workflowRunAttempt": str(ci["runAttempt"]),
                "imageRevisionLabel": tested, "imageTag": tag, "archiveName": "image.tar.gz",
                "archiveBytes": z.getinfo("image.tar.gz").file_size,
            }
            require(matches(r"[0-9a-f]{40}", tested) and matches(IMAGE, manifest["imageId"])
                    and all(manifest[k] == v for k, v in expected.items()), "CI_PROVENANCE_CHANGED")
            if ci["manifestSchema"] == SEMANTIC_SCHEMA:
                require(manifest.get("qualifiedInCiOnly") is True and all(manifest.get(key) is False for key in
                        ("targetApplyAuthorized", "humanBudgetGranted", "releaseAcceptance")), "CI_PROVENANCE_CHANGED")
                entries = manifest.get("flywayMigrations")
                require(isinstance(entries, list) and entries and all(
                    isinstance(row, dict) and set(row) == {"name", "sha256"} and
                    matches(r"V[^/]*\.sql", row["name"]) and matches(SHA, row["sha256"]) for row in entries)
                    and len({row["name"] for row in entries}) == len(entries), "MIGRATION_INVENTORY_REQUIRED")
            with z.open("image.tar.gz") as archive:
                archive_hash = checksum(archive, target)
            require(manifest["archiveSha256"] == archive_hash and
                    z.read("SHA256SUMS") == (archive_hash + "  image.tar.gz\n").encode(), "IMAGE_ARCHIVE_DIGEST_CHANGED")
            with z.open("image.tar.gz") as archive:
                ids = image_ids(archive, tag, ci["repository"], tested, image_defaults=image_defaults)
            require(manifest["imageId"] in ids and (transport or ci["imageId"] in ids), "IMAGE_ID_CHANGED")
            require(os.fstat(stream.fileno()).st_ctime_ns == info.st_ctime_ns, "ARTIFACT_CHANGED_DURING_READ")
            facts = {"archiveSha256": archive_hash, "imageTag": tag, "testedCommit": tested,
                    "publisherImageId": manifest["imageId"], "verifiedImageIds": sorted(ids)}
            if migrations_field is not None:
                require(isinstance(manifest.get(migrations_field), list), "MIGRATION_INVENTORY_REQUIRED")
                facts["migrations"] = manifest[migrations_field]
            return facts


_validate = validate
_package = package


# Credential-bearing productions accepted by the supported clients. Keep this
# in the standalone contract: the installer loads this exact Git blob.
from urllib.parse import unquote


_delta_literal = re.compile(
    r"://[^/?#@\s]*:[^/?#@\s]+@|(?i:oracle:thin:)[^/@\s]+/[^@\s]+@"
    r"|(?:^|[=\s?&;'\"])(?i:password|sslpassword|PGPASSWORD|FLYWAY_PASSWORD|(?:-D)?flyway\.password)\s*=\s*[^\s&;]+"
    r"|(?:^|[\s'\"])-{1,2}(?:password|secret|token)=[^\s]+"
    r"|(?:^|[\s'\"])-p[^\s=]+")
_value_flags = {"--password", "--secret", "--token"}


def delta_literal(text):
    return bool(_delta_literal.search(text))


def credential_words(words):
    for i, word in enumerate(words):
        if not isinstance(word, str):
            continue
        if delta_literal(word):
            return True
        if word in _value_flags and i + 1 < len(words):
            value = words[i + 1]
            if isinstance(value, str) and value and not value.startswith("-"):
                if not (word == "--password" and isinstance(words[0], str) and words[0].rsplit("/", 1)[-1] == "psql"):
                    return True
    return False


_credential_parts = frozenset("PASSWORD PASSWD PWD SECRET TOKEN APIKEY ACCOUNTKEY PRIVATEKEY "
                              "CREDENTIAL CREDENTIALS SAS SIGNATURE CONNECTIONSTRING DSN".split())
_credential_pairs = {("API", "KEY"), ("ACCOUNT", "KEY"), ("PRIVATE", "KEY"), ("CONNECTION", "STRING")}
# These clients have established names which do not follow the component convention.
_client_credentials = {"PGPASSWORD", "SSLPASSWORD", "SNMP_COMMUNITY", "REDISCLI_AUTH", "DOCKER_AUTH_CONFIG"}
_literal = re.compile(r"://[^/\s?#]*:[^/\s?#]*@|\b(?:basic|bearer)\s+\S+|-----BEGIN [^\n]*PRIVATE KEY|"
                      r"\boracle:thin:[^@\s]+/[^@\s]+@", re.I)
_assignment = re.compile(r"(?<![\w.-])(--?)?([\w.][\w.-]*)\s*=")
_long_option = re.compile(r"""(?:^|[\s'"])--([a-zA-Z][\w.-]*)(?=$|[\s='"])""")


def credential_name(name):
    if not isinstance(name, str):
        return False
    words = re.sub(r"([A-Z])([A-Z][a-z])", r"\1_\2", name)
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", words)
    parts = re.split(r"[_.-]+", words.upper())
    return parts[-1] != "FILE" and (name.upper() in _client_credentials or parts[-1] == "KEY"
            or bool(_credential_parts.intersection(parts))
            or any(pair in _credential_pairs for pair in zip(parts, parts[1:])))


def json_properties(pairs):
    # Keep duplicate keys so a later property cannot hide an earlier credential.
    return [{key: value} for key, value in pairs]


def env_reference(key, value):
    return (isinstance(key, str) and key.endswith("Env") and isinstance(value, str)
            and re.fullmatch(r"[A-Z_][A-Z0-9_]*", value) is not None)


def inline_secret(value):
    """Recognize credential-bearing fields, argv and nested JSON in release inputs."""
    if isinstance(value, dict):
        for key, item in value.items():
            if env_reference(key, item):
                continue
            if credential_name(key) or inline_secret(key) or inline_secret(item):
                return True
        return False
    if isinstance(value, list):
        for flag, operand in zip(value, value[1:]):
            if (isinstance(flag, str) and flag.startswith("--") and flag != "--password"
                    and credential_name(flag[2:])
                    and isinstance(operand, str) and operand and not operand.startswith("-")):
                return True
        return credential_words(value) or any(inline_secret(item) for item in value)
    if not isinstance(value, str):
        return False
    raw = value.strip()
    decoded = unquote(raw)
    if _literal.search(decoded) or delta_literal(decoded):
        return True
    if any(credential_name(m[1]) and raw[m.end():].strip().lstrip("= ")
           and not (m[1] == "password" and raw[m.end():].startswith(" ")
                    and re.match(r"^(?:[^\s]*/)?psql(?:\s|$)", raw))
           for m in _long_option.finditer(raw)):
        return True
    if raw.startswith("--"):
        _, equals, argument = raw.partition("=")
        if equals and inline_secret(argument):
            return True
    for field in _assignment.finditer(decoded):
        if credential_name(field[2]) or field[2].lower() == "sig":
            return True
    for representation in dict.fromkeys((raw, decoded)):
        if representation.startswith(("{", "[", '"')):
            try:
                parsed = json.loads(representation, object_pairs_hook=json_properties)
            except ValueError:
                continue  # Non-JSON inputs, including IPv6 addresses, follow the usual field validation.
            if inline_secret(parsed):
                return True
    return False


DEDICATED_MIGRATION_COMMANDS = {"mcp": (["/usr/local/bin/ouf-mcp", "migrate"],)}


def validate_migration_command(profile, *, check=require):
    migration = profile.get("migration")
    if isinstance(migration, dict) and migration.get("mode") == "dedicated":
        module = profile.get("module")
        check(isinstance(module, str) and migration.get("command") in DEDICATED_MIGRATION_COMMANDS.get(module, ()),
              "MIGRATION_COMMAND_NOT_ALLOWED")


def validate_profile_options(profile, *, check=require):
    if __package__:
        try:
            from .profile_options import validate_profile_options as admit
        except ImportError:
            pass
        else:
            return admit(profile, check=check)
    # The installer also executes this module directly from its verified Git blob.
    if isinstance(profile, dict):
        check("configDelta" not in profile or isinstance(profile["configDelta"], dict) and profile["configDelta"], "INVALID_DELTA")
        validate_migration_command(profile, check=check)


def validate(p):
    validate_profile_options(p)
    return _validate(p)


def package(p, target=None, *, transport=False, migrations_field=None, image_defaults=None):
    validate_profile_options(p)
    return _package(p, target, transport=transport, migrations_field=migrations_field, image_defaults=image_defaults)


def structured_secret(value):
    """Recognise declared credential fields and client argument/assignment grammars."""
    if isinstance(value, dict):
        for key, item in value.items():
            if private_field(key) or structured_secret(item):
                return True
        return False
    if isinstance(value, list):
        if value and isinstance(value[0], str) and value[0].rsplit("/", 1)[-1] == "psql":
            # -p is the PostgreSQL port and --password requests a prompt.
            return any(structured_secret(arg) for arg in value[1:]
                       if isinstance(arg, str) and not re.fullmatch(r"-p[0-9]+|--password", arg))
        return any(isinstance(arg, str) and arg.startswith("--") and private_field(arg[2:])
                   and isinstance(operand, str) and operand
                   for arg, operand in zip(value, value[1:])) or any(structured_secret(arg) for arg in value)
    if not isinstance(value, str):
        return False
    raw = unquote(value.strip())
    if raw.startswith(("{", "[", '"')):
        try:
            return structured_secret(json.loads(raw, object_pairs_hook=json_properties))
        except ValueError:
            # A bracketed IPv6 endpoint is a separate, public input grammar.
            endpoint = re.fullmatch(r"\[([^\]]+)\](?::[0-9]+)?", raw)
            try:
                return endpoint is None or not isinstance(ipaddress.ip_address(endpoint[1]), ipaddress.IPv6Address)
            except ValueError:
                return True
    if re.match(r"^(?:[^ ]*/)?psql\s", raw):
        import shlex
        try:
            return structured_secret(shlex.split(raw))
        except ValueError:
            return True
    # These productions have named credential slots, regardless of their values.
    for match in _assignment.finditer(raw):
        argument = raw[match.end():].lstrip()
        if private_field(match[2]) or match[2].lower() == "sig":
            return True
        if argument.startswith(("{", "[", '"')) and structured_secret(argument):
            return True
    for option in _long_option.finditer(raw):
        if private_field(option[1]):
            operand = re.match(r"""['"]?\s+(\S+)""", raw[option.end():])
            if operand and operand[1] not in ("''", '""'):
                return True
    return (bool(re.search(r"://[^/\s?#]*:[^/\s?#]*@|\boracle:thin:[^/@\s]+/[^@\s]+@", raw, re.I))
            or bool(re.fullmatch(r"-p[^\s=]+", raw)))


def private_field(name):
    return (credential_name(name) or name.upper().endswith("_FILE")
            or name.lower() in ("authorization", "proxy-authorization"))


def private_profile(profile):
    # A reference to a key file or to an ENV name does not contain its bytes.
    inputs = {k: v for k, v in profile.items() if k not in
              ("receiptSigning", "fingerprintKeyFile", "install", "configDelta")}
    install = profile.get("install", {})
    delta = profile.get("configDelta", {})
    if not isinstance(delta, dict) or not isinstance(install, dict):
        return True
    # A pin in an operator-supplied mount has no CI provenance.
    return (structured_secret(inputs) or structured_secret(install) or structured_secret(delta)
            or bool(delta.get("binds"))
            or any(private_field(row["name"]) for row in delta.get("env", []))
            or any("sha256" in row for row in install.get("binds", []))
            or any(private_field(row["name"]) for row in install.get("env", [])))


MCP_T2_SOURCE_BRANCH = "release/d091-t2-mcp"
MCP_T2_MIGRATIONS = (
    (30, "1f54d7306bd28614d1cadb812600380c2ae102c9ce807bff63746e2024e38480"),
    (31, "eb1b417b71d970758666621496a1dc14d3d365b5df9ba537dbbbdc9fb74e81d0"),
)
MCP_D129_MIGRATIONS = (
    (30, "1967fcda39e506d09fac3d3b78565a1daf6eb39d512642541c4a63c182535ccc"),
    (31, "be8660f6f526943ed6c5bbe0ec718477ad30e5e6945195c6a1c3553efac71319"),
)


def mcp_retention_required(ci, base_version, items):
    if base_version + len(items) < MCP_T2_RETENTION_MIN_SCHEMA:
        return False
    inventory = [(item["version"], item["checksum"]) for item in items]
    if ci.get("sourceBranch") == MCP_T2_SOURCE_BRANCH or any(row in MCP_T2_MIGRATIONS for row in inventory):
        return True
    if base_version >= MCP_T2_RETENTION_MIN_SCHEMA:
        # Past 031 without T2: the D-129 history (T2 must be renumbered above it).
        return False
    # Crossing 031 needs the D-129 publisher pins for 030/031.
    crossing = [row for row in inventory if row[0] <= MCP_T2_RETENTION_MIN_SCHEMA]
    return not (ci.get("publisherFormat") == "acquisition-mcp"
                and crossing == [row for row in MCP_D129_MIGRATIONS if row[0] > base_version])


def is_java(command):
    return command[0].rsplit("/", 1)[-1] == "java"


def validate_resilience(p):
    """Closed grammar of the opt-in restart and memory section. See resilience.py."""
    if "resilience" not in p:
        return
    spec = p["resilience"]
    seconds = ("delaySeconds", "maxDelaySeconds", "stableSeconds")
    require(isinstance(spec, dict) and {"restart", "memory"} <= set(spec) <= {"restart", "memory", *seconds}
            and type(spec["restart"]) is bool, "INVALID_RESILIENCE")
    require(all(type(spec[k]) is int and 1 <= spec[k] <= 86400 for k in seconds if k in spec)
            and spec.get("delaySeconds", 1) <= spec.get("maxDelaySeconds", 60)
            and (spec["restart"] or not set(seconds) & set(spec)), "INVALID_RESILIENCE")
    memory = spec["memory"]
    if memory is None:
        return
    java = is_java(p["gate"]["command"])
    require(isinstance(memory, dict) and set(memory) == {"limitBytes"} | ({"maxRamPercentage"} if java else set())
            and type(memory["limitBytes"]) is int and 32 << 20 <= memory["limitBytes"] <= 1 << 50, "INVALID_RESILIENCE")
    require(not java or type(memory["maxRamPercentage"]) is int and 1 <= memory["maxRamPercentage"] <= 90,
            "INVALID_RESILIENCE")


_validate_common = validate


def validate(p):
    _validate_common(p)
    validate_resilience(p)
    if "generation" in p:
        validate_generation(p)


def ordinary_release(policy, module):
    """Same database, launch and probes as the sealed D-213 installation."""
    installed = policy["modules"][module]
    spec = policy.get("moduleReleases", {}).get(module)
    if spec is None:
        return installed
    mcp = module == "mcp"
    publisher = "publisherFormat" if mcp else "manifestSchema"
    require("d213Gateway" in policy and module in ("udp", "ingestion", "onboarding", "semantic", "mcp")
            and installed["module"] == module
            and installed["schema"] == "ouf.module-install.v1" and "generation" in installed
            and set(spec) == {"retainedName", "failedName", "ci", "receiptSigning", "rollbackCompatible"}
            and spec["rollbackCompatible"] is True and ("database" if mcp else "flyway") in installed["migration"]
            and all(spec["ci"][key] == installed["ci"][key] for key in
                    ("repository", "workflow", publisher, "artifactPrefix")),
            "MODULE_PROFILE_DRIFT")
    profile = {k: v for k, v in installed.items() if k not in ("generation", "install")}
    profile.update({k: v for k, v in spec.items() if k != "rollbackCompatible"},
                   schema="ouf.module-release.v1", oldImage=installed["ci"]["imageId"],
                   migration=dict(installed["migration"], rollbackCompatible=True),
                   sameSchema=True)
    if mcp:
        original = installed["migration"]
        inventory = original["migrations"]
        require(original["mode"] == "dedicated" and original["database"]["version"] == 0
                and inventory and installed["install"]["user"] == "10005:10005"
                and installed["ci"][publisher] == "acquisition-mcp", "INVALID_GENERATION_MIGRATION")
        # The installation DDL is already committed. No migration or retention
        # grant may be replayed by an ordinary delivery.
        profile["migration"] = dict(mode="none", rollbackCompatible=True, migrations=[],
                                    database=dict(original["database"], version=len(inventory),
                                                  role=installed["generation"]["role"]),
                                    installedHistory=inventory, installedSchema=original["targetSchemaSha256"])
    validate(profile)
    return profile


def valid_source_version(p, value):
    return type(value) is int and (value > 0 or value == 0 and "generation" in p and "install" in p)


def validate_generation(p):
    g = p["generation"]
    m = p["migration"]
    optional = {"previousWritablePaths"}
    if p.get("module") == "mcp" and "install" in p and isinstance(g, dict) and "reprocessing" in g:
        option = g["reprocessing"]
        require(isinstance(option, dict) and set(option) == {"installation", "tenant", "option"}
                and all(matches(NAME, option[k]) for k in ("installation", "tenant"))
                and isinstance(option["option"], dict) and option["option"].get("enabled") is True,
                "REPROCESSING_APPROVAL")
        optional.add("reprocessing")
    require(isinstance(g, dict) and set(g) - optional == {
                "mode", "database", "role", "observer", "environment", "bootstrapSha256"}
            and matches(SHA, g["bootstrapSha256"])
            and g["mode"] == "new" and all(matches(r"[a-z_][a-z0-9_]{0,62}", g[k])
                                           for k in ("database", "role", "observer"))
            and g["observer"] != g["role"], "INVALID_GENERATION")
    if "previousWritablePaths" in g:
        require("install" in p and isinstance(g["previousWritablePaths"], list), "WRITABLE_INVENTORY_REQUIRED")
    java = "flyway" in m
    require((java and m["mode"] == "spring-flyway" and "database" not in m)
            or (not java and p["module"] == "mcp" and m["mode"] == "dedicated"
                and p["ci"].get("publisherFormat") == "acquisition-mcp" and "database" in m),
            "INVALID_GENERATION_MIGRATION")
    db = m["flyway" if java else "database"]
    if not java:
        require("retentionAdmin032" not in m, "GENERATION_ADMIN_STEP_SEPARATE")
    names = {db["urlEnv"]}
    if not java:
        require(db["urlEnv"] == "MCP_DATABASE_URL", "ARTIFACT_DATABASE_ENV_REQUIRED")
    if java:
        prefix = {"udp": "OUF_UDP_DB_", "ingestion": "OUF_ING_DB_", "semantic": "OUF_SEM_DB_",
                  "onboarding": "OUF_ONB_DB_"}.get(p["module"])
        require(prefix and db["urlEnv"] == prefix + "URL" and db["userEnv"] == prefix + "USER"
                and db.get("passwordEnv") == prefix + "PASSWORD",
                "ARTIFACT_DATABASE_ENV_REQUIRED")
        names.add(db["userEnv"])
    env = g["environment"]
    require(isinstance(env, dict) and set(env) == names and all(
        isinstance(v, str) and v and "\0" not in v for v in env.values())
        and not any(row["name"] in names | {db.get("passwordEnv")} for row in p.get("configDelta", {}).get("env", [])),
        "INVALID_GENERATION_ENV")
