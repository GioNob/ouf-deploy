"""Offline C4 compilation. No live readers, credential resolver or apply path."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import time

from tools.module_release import contract
from tools import site_profile
from . import Invalid, read_profile
from .projections import project, normalize
from .validate import check_source, check_routes
from . import consumers

# Importing the submodule also sets the package attribute. Keep the v1 reader API.
site_profile.validate = site_profile.schema.validate


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _require(condition, code, field):
    if not condition:
        raise Invalid(code, field)


def _fields(obj, keys, field):
    _require(isinstance(obj, dict) and obj.keys() == set(keys), "INVALID_FIELDS", field)


def _json(raw, field):
    def unique(pairs):
        obj = dict(pairs)
        _require(len(obj) == len(pairs), "DUPLICATE_KEY", field)
        return obj

    def invalid_number(_):
        raise Invalid("INVALID_NUMBER", field)

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_float=invalid_number, parse_constant=invalid_number)
    except Invalid:
        raise
    except (ValueError, RecursionError):
        pass
    raise Invalid("INVALID_JSON", field)


def _read(path, field):
    try:
        return _json(Path(path).read_bytes(), field)
    except (OSError, TypeError):
        pass
    raise Invalid("READ_FAILED", field)


def _publisher(ci, field):
    _require(contract.valid_repository(ci["repository"])
             and contract.matches(contract.NAME, ci["workflow"])
             and all(type(ci[k]) is int and ci[k] > 0
                     for k in ("pullRequest", "runId", "runAttempt", "artifactId"))
             and contract.matches(contract.SHA, ci["zipSha256"])
             and contract.matches("[a-f0-9]{40}", ci["sourceCommit"]),
             "INVALID_PROVENANCE", field)


def _package(package, module):
    field = "$.manifest.packages.*"
    _fields(package, ("module", "ci"), field)
    _require(package["module"] == module, "MODULE_MISMATCH", field + ".module")
    ci = package["ci"]
    field += ".ci"
    if module == "mcp":
        _fields(ci, (*contract.MCP_CI_COORDINATES, "transportSha256"), field)
        _require(ci["publisherFormat"] == "acquisition-mcp"
                 and contract.matches(contract.NAME, ci["tag"])
                 and contract.matches("[0-9a-f]{40}", ci["publisherCommit"])
                 and contract.matches("[a-zA-Z0-9_./-]+", ci["sourceBranch"])
                 and contract.matches(contract.SHA, ci["transportSha256"]),
                 "INVALID_MCP_PUBLISHER", field)
    else:
        keys = set(contract.CI_COORDINATES)
        if module != "onboarding" or isinstance(ci, dict) and "artifactPrefix" in ci:
            keys.add("artifactPrefix")
        _fields(ci, keys, field)
        _require(contract.matches(contract.NAME, ci["manifestSchema"])
                 and (module != "semantic" or ci["manifestSchema"] == contract.SEMANTIC_SCHEMA),
                 "INVALID_MANIFEST_SCHEMA", field + ".manifestSchema")
    if "artifactPrefix" in ci:
        _require(contract.matches(contract.NAME, ci["artifactPrefix"]), "INVALID_PREFIX", field)
    _publisher(ci, field)
    try:
        contract.validate_ci(ci)
    except contract.Held:
        raise Invalid("INVALID_CI", field) from None


def _manifest(profile, manifest, active):
    field = "$.manifest"
    _fields(manifest, ("contract", "manifestRef", "deployCommit", "packages", "gateways"), field)
    release = profile["release"]
    _require(manifest["contract"] == "ouf.site-ci.v1"
             and manifest["manifestRef"] == release["manifestRef"]
             and manifest["deployCommit"] == release["deployCommit"], "MANIFEST_SOURCE", field)
    _require(digest(manifest) == release["manifestSha256"], "MANIFEST_DIGEST",
             "$.release.manifestSha256")
    gateways = {k for k, mod in active.items() if mod["module"] == "gateway"}
    _fields(manifest["gateways"], gateways, field + ".gateways")
    _fields(manifest["packages"], active.keys() - gateways, field + ".packages")
    for key in sorted(manifest["packages"]):
        _package(manifest["packages"][key], active[key]["module"])
    for key in sorted(gateways):
        bundle = manifest["gateways"][key]
        path = field + ".gateways.*"
        _fields(bundle, ("source", "placeholders", "services"), path)
        _fields(bundle["source"], ("repository", "workflow", "pullRequest", "runId", "runAttempt",
                                   "artifactId", "zipSha256", "sourceCommit"), path + ".source")
        _publisher(bundle["source"], path + ".source")
        _require(bundle["source"]["repository"].endswith("/ouf-api-gateway")
                 and isinstance(bundle["services"], dict)
                 and all(contract.matches(contract.NAME, name) for name in bundle["services"])
                 and isinstance(bundle["placeholders"], list)
                 and bundle["placeholders"], "INVALID_BUNDLE", path)
        for item in bundle["placeholders"]:
            _fields(item, ("name", "type"), path + ".placeholders")
            _require(contract.matches(r"[A-Za-z][A-Za-z0-9_.-]{0,127}", item["name"])
                     and item["type"] in ("string", "url", "integer", "secret"),
                     "INVALID_PLACEHOLDER", path + ".placeholders")


def _observation(row, host_id, key, module):
    """Compare the exact native receipt with the independently pinned A2 observation."""
    path = "$.facts.instances.*"
    if isinstance(row, dict) and row.get("status") in ("ABSENT", "UNKNOWN"):
        _fields(row, ("status",), path)
        return row
    _fields(row, ("status", "hostId", "instanceId", "container", "planSha256",
                  "receiptSha256", "nativeReceipt", "observed"), path)
    _require(row["status"] == "READY" and row["hostId"] == host_id and row["instanceId"] == key
             and row["container"] == module["container"], "RECEIPT_IDENTITY", path)
    observed = row["observed"]
    _fields(observed, ("cid", "imageId", "frameSha256"), path + ".observed")
    _require(contract.matches(contract.SHA, observed["cid"])
             and contract.matches(contract.IMAGE, observed["imageId"])
             and contract.matches(contract.SHA, observed["frameSha256"])
             and contract.matches(contract.SHA, row["planSha256"])
             and isinstance(row["nativeReceipt"], str), "INVALID_RESOURCE", path)
    raw = row["nativeReceipt"].encode("utf-8")
    _require(hashlib.sha256(raw).hexdigest() == row["receiptSha256"], "RECEIPT_DIGEST", path)
    native = _json(raw, path + ".nativeReceipt")
    _fields(native, (*observed, "operation", "status", "planSha256", "readyHttp"), path)
    _require(native["operation"] == "module-install" and native["status"] == "READY"
             and type(native["readyHttp"]) is int and 200 <= native["readyHttp"] < 300
             and native["planSha256"] == row["planSha256"]
             and all(native[k] == v for k, v in observed.items()), "RECEIPT_MISMATCH", path)
    return {"status": "READY", **observed, "receiptSha256": row["receiptSha256"],
            "planSha256": row["planSha256"]}


def _read_facts(inputs, hosts):
    """Read each input once, before checking any host's provenance or instances."""
    documents, errors = [], set()
    for path, expected in inputs:
        try:
            documents.append((_read(path, "$.facts"), expected))
        except Invalid as error:
            errors.add(error.code)
    if errors:
        # Unreadable inputs take precedence, then JSON errors by public code.
        raise Invalid("READ_FAILED" if "READ_FAILED" in errors else min(errors), "$.facts")
    for doc, _ in documents:
        _fields(doc, ("contract", "installationId", "revision", "deployCommit", "hostId",
                      "a2Ref", "instances"), "$.facts")
    by_host = {}
    for doc, expected in documents:
        host = doc["hostId"]
        _require(isinstance(host, str) and host in hosts and host not in by_host,
                 "FACTS_HOST", "$.facts.hostId")
        by_host[host] = (doc, expected)
    return by_host


def _facts(profile, inputs, active):
    observations, pins = {}, {}
    seen_receipts, seen_cids = set(), set()
    site = profile["site"]
    documents = _read_facts(inputs, profile["hosts"])
    for host in sorted(documents):
        doc, expected = documents[host]
        _require(doc["contract"] == "ouf.site-facts.v1"
                 and doc["installationId"] == site["installationId"]
                 and type(doc["revision"]) is int and doc["revision"] == site["revision"]
                 and doc["deployCommit"] == profile["release"]["deployCommit"]
                 and doc["a2Ref"] == profile["hosts"][host]["a2Ref"], "FACTS_SOURCE", "$.facts")
        _require(digest(doc) == expected, "FACTS_DIGEST", "$.facts")
        pins[host] = expected
        local = {key for key, mod in active.items() if mod["hostId"] == host}
        _fields(doc["instances"], local, "$.facts.instances")
        for key in sorted(local):
            obs = _observation(doc["instances"][key], host, key, active[key])
            if obs["status"] == "READY":
                _require(obs["receiptSha256"] not in seen_receipts, "RECEIPT_REUSED",
                         "$.facts.instances.*.receiptSha256")
                _require(obs["cid"] not in seen_cids, "RESOURCE_REUSED", "$.facts.instances.*.observed.cid")
                seen_receipts.add(obs["receiptSha256"])
                seen_cids.add(obs["cid"])
            observations[key] = obs
    _require(pins.keys() == profile["hosts"].keys(), "MISSING_FACTS", "$.facts")
    return observations, pins


def _check_literals(value):
    if isinstance(value, dict):
        for key, item in value.items():
            _check_literals(key)
            _check_literals(item)
    elif isinstance(value, list):
        for item in value:
            _check_literals(item)
    elif isinstance(value, str) and contract.inline_secret(value):
        raise Invalid("INLINE_CREDENTIAL")


def _check_text_map(mapping, field):
    _require(not contract.inline_secret(mapping), "INLINE_CREDENTIAL", field)
    for key in mapping:
        if ":" in key:
            # Check compound names and standalone client names such as PGPASSWORD.
            if (contract.credential_name(key.replace(":", "_"))
                    or any(contract.credential_name(part) for part in key.split(":"))):
                raise Invalid("INLINE_CREDENTIAL", field)


def build(profile_path, manifest_path, facts, *, phase="preliminary", t2=None):
    """Read immutable inputs once. facts is an iterable of (file, trusted C4 digest)."""
    try:
        source = read_profile(profile_path)
        profile = normalize(source)
        _check_literals(profile)
        # In free-form text maps the key can identify a credential on its own.
        _check_text_map(profile["release"]["versions"], "$.release.versions")
        for client in profile["iam"]["clients"].values():
            _check_text_map(client["claims"], "$.iam.clients.*.claims")
        active = {k: m for k, m in profile["modules"].items() if m["enabled"]}
        order = check_source(profile, active)
        manifest = _read(manifest_path, "$.manifest")
        _manifest(profile, manifest, active)
        _check_literals(manifest)
        check_routes(profile, active, manifest, source["networks"])
        observed, pins = _facts(profile, facts, active)
        hosts = project(profile, active, manifest, observed)
        checks = consumers.check(profile, active, hosts, manifest, observed, t2)
        _require(phase == "preliminary", "PHASE_DEFERRED", "$.phase")
        hashes = {}
        for host, projections in hosts.items():
            hashes[host] = {
                name: ({key: digest(item) for key, item in value.items()}
                       if name in ("modules", "release", "restart", "gateway", "transport")
                       else digest(value))
                for name, value in projections.items()
            }
        inputs = {"profileSha256": digest(profile), "factsSha256": pins,
                  "manifestSha256": profile["release"]["manifestSha256"],
                  "deployCommit": profile["release"]["deployCommit"]}
        plan = {"contract": "ouf.site-plan.v1", "status": "PLANNED", "applicable": False,
                "inputs": inputs, "order": order, "checks": checks,
                "projectionsSha256": hashes, "configSha256": digest(hashes)}
        return {"plan": plan, "preliminarySha256": digest(plan), "hosts": hosts}
    except Invalid:
        raise
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
        pass
    raise Invalid("INVALID_INPUT")


def _write(path, value):
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(canonical(value))


def _publish(staging, target):
    # A Windows handle without delete sharing can briefly prevent directory rename.
    # Only retry this final step, with the same complete batch and a free destination.
    for delay in (0, 0.05, 0.1, 0.2):
        if delay:
            time.sleep(delay)
        if target.exists() or target.is_symlink():
            raise Invalid("OUTPUT_EXISTS", "$.output")
        try:
            staging.rename(target)
            return
        except PermissionError as error:
            if getattr(error, "winerror", None) not in (5, 32) or not staging.is_dir():
                raise
    raise Invalid("OUTPUT_FAILED", "$.output.publish")


def generate(profile_path, manifest_path, facts, output, *, phase="preliminary", t2=None):
    """Publish a new preliminary batch only after every byte has been written."""
    batch = build(profile_path, manifest_path, facts, phase=phase, t2=t2)
    field = "$.output"
    try:
        target = Path(output)
        if target.exists() or target.is_symlink():
            raise Invalid("OUTPUT_EXISTS", "$.output")
        staging = Path(tempfile.mkdtemp(dir=target.parent))
        try:
            field = "$.output.preliminary"
            _write(staging / "preliminary.json", batch)
            field = "$.output.transport"
            transport = staging / "transport"
            transport.mkdir(mode=0o700)
            for host in batch["hosts"].values():
                for package in host["transport"].values():
                    path = transport / (digest(package) + ".json")
                    if not path.exists():
                        _write(path, package)
            field = "$.output.publish"
            _publish(staging, target)
        except BaseException:
            shutil.rmtree(staging)
            raise
        return batch["preliminarySha256"]
    except Invalid:
        raise
    except (OSError, ValueError, TypeError):
        pass
    raise Invalid("OUTPUT_FAILED", field)
