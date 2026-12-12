"""Check a private preparation in memory. Return no deployable grants."""

import hmac
import os
import re
import stat
from pathlib import Path

from tools.analysis_mandate_deploy import profile as mandate
from . import H, ROOT, digest, fields, identifier, load, require
from .selection import UNITS

PROFILE = ROOT / "profiles/row-model/profile.json"
LEGACY = {
    "OUF_SEM_REVIEW_BATCH_ENABLED", "OUF_ANALYSIS_FILE_UNIT_BATCH_ENABLED",
    "OUF_ING_VERTICAL_ENABLED", "OUF_UDP_MATERIALIZATION_RECOVERY_ENABLED",
    "OUF_GATEWAY_INCLUDE_SOURCE_API", "OUF_GATEWAY_INCLUDE_SOURCE_API_CONVERSATION",
    "OUF_GATEWAY_INCLUDE_SCHEMA_CHANGE", "OUF_GATEWAY_INCLUDE_HANDOFF_OUTCOME_READ",
    "OUF_SEM_ROW_MODEL_ENABLED", "OUF_SEM_ROW_MODEL_REMOTE_ENABLED",
    "OUF_ONB_ROW_MODEL_ENABLED", "OUF_ANALYSIS_ROW_MODEL_ENABLED",
    "OUF_GATEWAY_INCLUDE_ROW_MODEL",
}


def switches(matrix):
    return {name for owners in matrix.values() for name in owners.values()
            if name.endswith(("_ENABLED", ".enabled")) or name.startswith("OUF_GATEWAY_INCLUDE_")}


def off(matrix, existing, supplied):
    """Delta for a fresh scope or preservation of exactly reviewed older settings."""
    require(existing.keys() <= LEGACY and supplied.keys() <= switches(matrix), "UNKNOWN_SWITCH")
    delta = {}
    for name in switches(matrix):
        old = existing.get(name, "false")
        require(old in ("true", "false") and supplied.get(name, old) == old, "SWITCH_CHANGE")
        if name not in existing:
            delta[name] = "false"
    actual = existing | delta
    chain = ("OUF_SEM_ROW_MODEL_ENABLED", "OUF_SEM_ROW_MODEL_REMOTE_ENABLED",
             "OUF_ONB_ROW_MODEL_ENABLED", "OUF_ANALYSIS_ROW_MODEL_ENABLED")
    for parent, child in zip(chain, chain[1:]):
        if actual[child] == "true":
            require(actual[parent] == "true", "PARTIAL_ROW")
    return delta


def gateway(settings, batch, bundle, manifest_pin):
    flags = load(PROFILE)["bindings"]["gateway"]
    require(type(batch) is bool and settings.keys() <= set(flags.values())
            and all(value in ("true", "false") for value in settings.values()), "GATEWAY_LITERAL")
    options = {flag for flag, name in flags.items() if settings.get(name) == "true"}
    if batch:
        options.add("--include-analysis-batch-start")
    require("--include-row-model" not in options or batch, "BATCH_SIGNATURE_REQUIRED")
    fields(bundle, "options publicManifestHash privateOnly grant")
    require(type(bundle["options"]) is list and sorted(options) == sorted(bundle["options"])
            and bundle["publicManifestHash"] == digest(manifest_pin)
            and bundle["privateOnly"] is True and bundle["grant"] is False, "GATEWAY_BUNDLE")


def render(profile, candidates, refs, existing, supplied):
    """candidates holds the independently extracted property -> binding matrix."""
    require(H(profile) == "sha256:79b7d8dde83f68318dce2f30065d742050ef90045ada286c1a53925c4bbf04cb",
            "OFF_PROFILE")
    matrix = profile["bindings"]
    require(candidates == matrix, "CANDIDATE_BINDINGS")
    require(refs.keys() == profile["installationRefs"].keys(), "REFERENCE_GROUPS")
    for group, keys in profile["installationRefs"].items():
        rows = refs[group]
        if group == "perHost":
            require(rows.keys() == matrix.keys() | {"vertical", "authorization", "iam"}, "HOSTS")
            rows = rows.values()
        else:
            rows = [rows]
        for row in rows:
            require(row.keys() == set(keys) and all(re.fullmatch("ref:[A-Za-z0-9._/-]+", identifier(v))
                                                    for v in row.values()), "REFERENCE_ONLY")
    require(refs["gateway"]["startKeyVersion"] != refs["semantic"]["csvKeyVersion"], "KEY_REUSE")
    delta = off(matrix, existing, supplied)
    return {owner: {prop: delta[name] for prop, name in bindings.items() if name in delta}
            for owner, bindings in matrix.items()}


def parameters(values, catalog_pin, selection, checksums):
    """Compare supplied private parameters with the pins of their respective owners."""
    matrix = load(PROFILE)["bindings"]
    required = {v for row in matrix.values() for v in row.values()} - switches(matrix)
    require(values.keys() == required, "PARAMETERS")
    for name, value in values.items():
        identifier(value)
        if name.endswith(("_URL", "_URI", "_ENDPOINT")):
            mandate.origin(value, name, "")
        if name.endswith(("_FILE", "_PATH", ".directory")):
            require(re.fullmatch(mandate.FILE_BINDING, value)
                    and all(p not in ("", ".", "..") for p in value[1:].split("/")), "BIND_PATH")
        if name.endswith((".poll-ms", ".max-partition-bytes")):
            require(re.fullmatch("[1-9][0-9]*", value) and int(value) < 2**63, "LIMIT")
    require(values["OUF_SEM_ROW_MODEL_TENANT"] == values["OUF_ONB_ROW_MODEL_WORKLOAD_TENANT"]
            and values["OUF_SEM_ROW_MODEL_CLIENT_ID"] == values["OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT"]
            and len({values[f"OUF_ONB_ROW_MODEL_{owner}_CLIENT"]
                     for owner in ("SEMANTIC", "INGESTION", "UDP")}) == 3, "IAM_BINDING")
    require(values["OUF_SEM_ROW_MODEL_CATALOG_HASH"] ==
            values["OUF_ANALYSIS_TABLE_CATALOG_HASH"] == digest(catalog_pin)
            and all(values[k] == selection[k] for k in (UNITS, UNITS + "_HASH")), "PIN")
    require(checksums and len(checksums) == len(set(checksums))
            and all(digest(s) for s in checksums)
            and values["ouf.ingestion.mapping-bundle.publication-checksums"].split(",") == checksums,
            "PUBLICATION_CHECKSUM")


def csv_mounts(mounts, replicas, version, start_key):
    """Use only with local synthetic files or an isolated mount verifier."""
    require(mounts and set(mounts) == set(replicas) and len(replicas) == len(mounts)
            and identifier(version) != identifier(start_key), "CSV_COVERAGE")
    previous = None
    for mount in mounts.values():
        fields(mount, "version readOnly path")
        require(mount["version"] == version and mount["readOnly"] is True, "CSV_MOUNT")
        path = Path(mount["path"])
        require(path.is_absolute() and not any(p.is_symlink() or
                getattr(p, "is_junction", lambda: False)() for p in (path, *path.parents)), "CSV_LINK")
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 32, "CSV_FILE")
        with path.open("rb") as stream:
            require(os.path.samestat(info, os.fstat(stream.fileno())), "CSV_RACE")
            data = stream.read(33)
        require(len(data) == 32 and (previous is None or hmac.compare_digest(previous, data)), "CSV_KEY")
        previous = data
