"""Reviewed, additive changes to a retained container's CREATE frame."""
from copy import deepcopy
import json
from pathlib import PurePosixPath
import re

from .contract import digest
from .public_output import fingerprint, run_fields
from .profile_options import INLINE_SECRET, credential_name, delta_has_inline_secret, inline_secret
from .contract import NAME, matches
from .frame_spec import directory_mount, SpecHeld, check_file_env, disjoint, validate_bind, validate_env


def check(ok, code):
    if not ok:
        raise SpecHeld(code)


def file_references(env, mounts, directories=()):
    refs = [f"{row['name']}={row['after']}" for row in env if row["after"] is not None]
    check_file_env(*renewable_refs(refs, mounts, directories))


def inspect_binds(mounts):
    return [{"Type": m["Type"], "Target": m["Destination"], "ReadOnly": m.get("RW") is False} for m in mounts]


def validate_value(name, value, allowlist=None):
    if value is not None:
        check(not credential_name(name) and not inline_secret(value), INLINE_SECRET)
        try:
            validate_env([{"name": name, "value": value}], allowlist)
        except SpecHeld as exc:
            if exc.code == "SECRET_ENV_DENIED":
                raise SpecHeld(INLINE_SECRET) from None
            raise
        if name == "SPRING_APPLICATION_JSON" or value.lstrip().startswith("{") or (
                value.lstrip().startswith("[") and not re.fullmatch(r"\[[0-9a-fA-F:.]+\]:[0-9]+", value)):
            try:
                json.loads(value)
            except (ValueError, RecursionError):
                raise SpecHeld("INVALID_ENV") from None


def validate_delta(delta, policy, module, *, predecessor_mounts=()):
    """policy is the installed profile for this module, outside configDelta."""
    check(policy.get("module") == module, "DELTA_POLICY_MODULE")
    check(not delta_has_inline_secret(dict(policy, configDelta=delta)), INLINE_SECRET)
    check(isinstance(delta, dict) and set(delta) <= {"env", "binds", "aliases", "directories"}, "INVALID_DELTA")
    env, binds, aliases = delta.get("env", []), delta.get("binds", []), delta.get("aliases", {})
    check(isinstance(env, list) and isinstance(binds, list) and isinstance(aliases, dict), "INVALID_DELTA")
    check(env or binds or delta.get("directories") or any(aliases.values()), "EMPTY_DELTA")
    allowed, shown = policy.get("envAllowlist", []), policy.get("showValues", [])
    check(all(isinstance(v, list) and all(matches(r"[A-Z_][A-Z0-9_]*", k) for k in v)
              for v in (allowed, shown)) and set(shown) <= set(allowed), "INVALID_ENV_ALLOWLIST")
    seen = set()
    for row in env:
        check(isinstance(row, dict) and set(row) == {"name", "before", "after"}, "INVALID_ENV")
        name = row["name"]
        check(isinstance(name, str) and name not in seen, "AMBIGUOUS_ENV")
        seen.add(name)
        for value in (row["before"], row["after"]):
            validate_value(name, value, allowed)
        check(row["before"] != row["after"], "EMPTY_DELTA")
    mounts = inspect_binds(predecessor_mounts)
    targets = [PurePosixPath(m["Target"]) for m in mounts]
    for bind in binds:
        check(isinstance(bind, dict) and bind.get("mode") == "ro" and "sha256" in bind, "DELTA_RO_BIND_REQUIRED")
        mount = validate_bind(bind, policy)
        target = PurePosixPath(mount["Target"])
        check(disjoint(target, targets), "MOUNT_TARGET_OVERLAP")
        targets.append(target)
        mounts.append(mount)
    validate_directories(delta, policy, predecessor_mounts, targets, mounts, env, binds)
    for network, additions in aliases.items():
        check(network in policy["networks"] and isinstance(additions, list) and additions
              and all(matches(NAME, alias) and not matches(r"[a-f0-9]{12}", alias) for alias in additions),
              "INVALID_DELTA_ALIAS")
        add_aliases(policy["networks"][network]["aliases"], additions)
    return delta


def add_aliases(existing, additions):
    names = {alias.lower() for alias in existing}
    for alias in additions:
        check(alias.lower() not in names, "DELTA_ALIAS_EXISTS")
        names.add(alias.lower())
    return [*existing, *additions]


def changed_env(entries, changes, predecessor):
    def values(items):
        found = {}
        for item in items or ():
            name, sep, value = item.partition("=")
            check(name not in found, "AMBIGUOUS_ENV")
            found[name] = value if sep else None
        return found

    old, effective = values(predecessor), values(entries)
    seen = set()
    for row in changes:
        name = row["name"]
        check(name not in seen, "AMBIGUOUS_ENV")
        seen.add(name)
        check(old.get(name) == row["before"], "DELTA_PRECONDITION_FAILED")
        if row["after"] is None:
            effective.pop(name, None)
        else:
            effective[name] = row["after"]
    return [name if value is None else f"{name}={value}" for name, value in effective.items()]


def overlay(create_body, delta, predecessor_env):
    """Apply CAS and additions to a private request. Leave its inputs untouched."""
    body = deepcopy(create_body)
    if delta.get("env"):
        body["Env"] = changed_env(body.get("Env"), delta["env"], predecessor_env)
    host = directory_overlay(body["HostConfig"], delta)
    if delta.get("binds"):
        existing = list(host.get("Binds") or ())
        host["Binds"] = existing + [f"{b['source']}:{b['target']}:ro" for b in delta["binds"]]
    endpoints = body["NetworkingConfig"]["EndpointsConfig"]
    for network, additions in delta.get("aliases", {}).items():
        check(network in endpoints, "INVALID_DELTA_ALIAS")
        ep = endpoints[network]
        ep["Aliases"] = add_aliases(ep.get("Aliases") or [], additions)
    return body


def expected_after(predecessor_inspect, delta):
    """Project only reviewed changes onto inspect, including realized bind mounts."""
    doc = deepcopy(predecessor_inspect)
    env = doc["Config"].get("Env")
    networks = doc["NetworkSettings"]["Networks"]
    projection = overlay({"Env": env, "HostConfig": doc["HostConfig"],
                          "NetworkingConfig": {"EndpointsConfig": networks}}, delta, env)
    if delta.get("env"):
        doc["Config"]["Env"] = projection["Env"]
    doc["HostConfig"] = projection["HostConfig"]
    for name, additions in delta.get("aliases", {}).items():
        ep = networks[name]
        ep["Aliases"] = projection["NetworkingConfig"]["EndpointsConfig"][name]["Aliases"]
        if ep.get("DNSNames") is not None:
            ep["DNSNames"] = list(dict.fromkeys(ep["DNSNames"] + additions))
    occupied = [PurePosixPath(m["Destination"]) for m in doc["Mounts"]]
    occupied.extend(map(PurePosixPath, doc["HostConfig"].get("Tmpfs") or {}))
    for bind in delta.get("binds", []):
        target = PurePosixPath(bind["target"])
        check(disjoint(target, occupied), "MOUNT_TARGET_OVERLAP")
        occupied.append(target)
        doc["Mounts"].append({"Type": "bind", "Source": bind["source"], "Destination": bind["target"],
                              "Mode": "ro", "RW": False, "Propagation": "rprivate"})
    project_directories(delta, doc, predecessor_inspect, occupied)
    return doc


def approval_lines(delta, show_values=()):
    profile = {"configDelta": delta, "showValues": list(show_values)}
    check(not delta_has_inline_secret(profile), INLINE_SECRET)
    env = delta.get("env", [])

    private = bool(run_fields() or delta.get("directories") or delta.get("binds") or any(r["name"].endswith("_FILE") for r in env))
    algorithm = "hmac-sha256" if private else "sha256"

    def mark(field, value):
        return fingerprint(field, value) if private else digest([field, value])

    def display(name, side, value):
        validate_value(name, value)
        if (side == "after" and len(env) == 1 and name == "SPRING_FLYWAY_ENABLED" and name in show_values
                and value in (None, "true", "false", "enabled", "disabled")):
            return "assente" if value is None else json.dumps(value)
        return algorithm + " " + mark(["env", name, side], value)

    lines = directory_lines(delta)
    for row in env:
        name = row["name"]
        check(matches(r"[A-Z_][A-Z0-9_]*", name), "INVALID_ENV")
        lines.append(f"ENV {name} da {display(name, 'before', row['before'])} a {display(name, 'after', row['after'])}")
    for bind in delta.get("binds", []):
        check(matches(r"[0-9a-f]{64}", bind["sha256"]), "INVALID_BIND_DIGEST")
        target = fingerprint("bind.target", bind["target"])
        content = fingerprint(["bind.content", bind["target"]], bind["sha256"])
        lines.append(f"Bind destinazione hmac-sha256 {target} · contenuto hmac-sha256 {content}")
    for network, additions in sorted(delta.get("aliases", {}).items()):
        net = mark("alias.network", network)
        for alias in additions:
            lines.append(f"Alias {algorithm} {mark(['alias', network], alias)} · rete {algorithm} {net}")
    return lines


def renewable_refs(refs, mounts, directories):
    # Only a direct child of an explicitly reviewed renewable directory.
    roots = {PurePosixPath(d["target"]) for d in directories if d["mode"] == "dirRo"}
    return ([ref for ref in refs if not roots or PurePosixPath(ref.partition("=")[2]).parent not in roots],
                   [mount for mount in mounts if PurePosixPath(mount["Target"]) not in roots])


def validate_directories(delta, policy, predecessor_mounts, targets, mounts, env, binds):
    directories = delta.get("directories", [])
    check(isinstance(directories, list), "INVALID_DIRECTORY")
    sources = [PurePosixPath(b["source"]) for b in binds]
    for row in directories:
        mount = directory_mount(row, policy)
        source, target = PurePosixPath(row["source"]), PurePosixPath(row["target"])
        check(disjoint(source, sources), "DIRECTORY_SOURCE_OVERLAP")
        sources.append(source)
        existing = [m for m in predecessor_mounts if m["Destination"] == row["target"]]
        if existing:
            check(len(existing) == 1 and same_directory(existing[0], row), "DIRECTORY_MOUNT_CHANGED")
            targets.remove(target)
        check(disjoint(target, targets), "MOUNT_TARGET_OVERLAP")
        targets.append(target)
        mounts.append(mount)
    file_references(env, mounts, directories)


def same_directory(mount, row):
    return (mount["Type"] == "bind" and mount.get("Source") == row["source"]
            and mount.get("RW") is (row["mode"] == "rw")
            and mount.get("Propagation") == "rprivate"
            and mount.get("Mode") in ("", "rw" if row["mode"] == "rw" else "ro"))


def directory_overlay(host, delta):
    for row in delta.get("directories", []):
        mounts = host.get("Mounts") or []
        expected = {"Type": "bind", "Source": row["source"], "Target": row["target"],
                    "ReadOnly": row["mode"] == "dirRo", "BindOptions": {"NonRecursive": True}}
        existing = [m for m in mounts if m["Target"] == row["target"]]
        if existing:
            check(len(existing) == 1 and {"ReadOnly": False, **existing[0]} == expected,
                  "DIRECTORY_MOUNT_CHANGED")
        else:
            host["Mounts"] = [*mounts, expected]
    return host


def project_directories(delta, doc, predecessor_inspect, occupied):
    directories = delta.get("directories", [])
    for row in directories:
        target = PurePosixPath(row["target"])
        existing = [m for m in doc["Mounts"] if m["Destination"] == str(target)]
        if existing:
            check(len(existing) == 1 and same_directory(existing[0], row)
                  and any(m["Target"] == str(target) for m in predecessor_inspect["HostConfig"].get("Mounts") or ()),
                  "DIRECTORY_MOUNT_CHANGED")
            occupied.remove(target)
        check(disjoint(target, occupied), "MOUNT_TARGET_OVERLAP")
        occupied.append(target)
        if not existing:
            doc["Mounts"].append({"Type": "bind", "Source": row["source"], "Destination": row["target"],
                                  "Mode": "", "RW": row["mode"] == "rw", "Propagation": "rprivate"})
    file_references(delta.get("env", []), inspect_binds(doc["Mounts"]), directories)


def directory_lines(delta):
    lines = []
    for row in delta.get("directories", []):
        check(row["mode"] in ("rw", "dirRo"), "INVALID_DIRECTORY")
        lines.append("Directory " + row["mode"] + " hmac-sha256 " + fingerprint("directory", row))
    return lines
