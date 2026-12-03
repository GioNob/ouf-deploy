"""Validate D-104 signing references and keep their file bindings distinct."""

import re


SIGNING_KEYS = ("startKey", "bindingKey", "semanticReadKey", "semanticDiscoveryKey")
SIGNING_ENV = {key + "Env" for key in SIGNING_KEYS}
SIGNING_FILES = {key + "File" for key in SIGNING_KEYS}
SIGNING_FIELDS = SIGNING_ENV | SIGNING_FILES
ENV_NAME = r"[A-Z][A-Z0-9_]{0,127}"


def validate_references(profile, contract, required_fields):
    if (not isinstance(profile, dict) or set(profile) != {"contract", "batchOptIn", "references"}
            or profile["contract"] != contract or type(profile["batchOptIn"]) is not bool):
        raise ValueError("invalid reference profile or opt-in")
    refs = profile["references"]
    if not isinstance(refs, dict) or set(refs) - SIGNING_FIELDS != required_fields:
        raise ValueError("reference fields must match the installation contract")
    for key in SIGNING_KEYS:
        if (key + "Env" in refs) == (key + "File" in refs):
            raise ValueError(f"{key} requires exactly one Env or File reference")
    for key, ref in refs.items():
        if not isinstance(ref, str) or re.fullmatch(ENV_NAME, ref) is None:
            raise ValueError(f"invalid {key}")
    if len(set(refs.values())) != len(refs):
        raise ValueError("references must have distinct names")
    return refs


def signing_fields(values):
    return (key for key in values if key in SIGNING_FIELDS)


def validate_signing_paths(values):
    signing_files = [values[key] for key in values.keys() & SIGNING_FILES]
    other_files = {value for key, value in values.items() if key.endswith("File") and key not in SIGNING_FILES}
    if len(set(signing_files)) != len(signing_files) or other_files.intersection(signing_files):
        raise ValueError("signing key file bindings must be distinct from all other file bindings")
