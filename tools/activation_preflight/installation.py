"""Read-only parts of the executor profile and Gateway installation contracts."""
from contextlib import contextmanager
import re

import gateway_bundle
import gateway_policy
import semantic_dns_policy
from mandate import Held
from module_release import contract

from .checks import Issue, documents
from .inputs import fields, inside, require


@contextmanager
def profile_section(name):
    try:
        yield
    except (contract.Held, KeyError, ValueError, TypeError, AttributeError, IndexError) as exc:
        raise Issue("PROFILE_INVALID", name) from exc


def profile_valid(profile):
    for key in ("successorImage", "nextSuccessorImage"):
        with profile_section(key):
            image = profile[key]
            fields(image, ["ci", "inbox", "migrationsField", "predecessorMigrations"])
            fields(image["ci"], contract.CI_COORDINATES)
            contract.validate_ci(image["ci"])
    with profile_section("modules"):
        for name, module in profile["modules"].items():
            contract.validate(module)
            require(module["module"] == name)
    if "semanticDatabase" in profile:
        with profile_section("semanticDatabase"):
            require(contract.valid_semantic_database(profile["semanticDatabase"]))
    with profile_section("gateway"):
        require(gateway_policy.valid_profile(profile["gateway"]))
    if "semanticBackendAliases" in profile:
        with profile_section("semanticBackendAliases"):
            semantic_dns_policy.profile_binding(profile)
    with profile_section("runbooks"):
        validate_runbooks(profile["runbooks"], semantic_t2="semanticT2Base" in profile,
                          quota="r3QuotaBooks" in profile, releases=profile.get("semanticT2Base", {}).get("releases"))


def validate_runbooks(bindings, *, semantic_t2=False, quota=False, releases=None):
    require(isinstance(bindings, dict))
    versions = {op: set() for op in ("start", "stop", "probe", "issue", "upgrade")}
    for key in bindings:
        match = re.fullmatch(r"(start|stop|probe|issue|upgrade)-([1-9][0-9]*)", key)
        require(match)
        versions[match[1]].add(int(match[2]))
    base = versions["start"]
    require(base and len(base) == max(base) - min(base) + 1)
    require(versions["stop"] == versions["probe"] == base)
    legacy_return = 42 in versions["issue"] and "41" not in (releases or {})
    require(versions["issue"] == versions["upgrade"] == issuance_heads(
        base, semantic_t2, quota, releases, legacy_return))


def installation_values(bundle, profile):
    values = profile["gateway"]["values"]
    require(isinstance(values, dict))
    types = {}
    require(isinstance(bundle["placeholders"], list))
    for declaration in bundle["placeholders"]:
        fields(declaration, ["name", "type"])
        name, kind = declaration["name"], declaration["type"]
        require(gateway_bundle.matches(gateway_bundle.NAME, name) and name not in types)
        require(kind in ("string", "url", "integer", "secret"))
        types[name] = kind
    missing = types.keys() - values.keys()
    if missing:
        raise Issue("GATEWAY_VALUES_MISSING", ", ".join(f"{n} ({types[n]})" for n in sorted(missing)))
    if values.keys() - types.keys():
        raise Issue("GATEWAY_VALUES_UNUSED", "Il profilo contiene valori non dichiarati.")

    used = set()
    require(isinstance(bundle["resources"], list))
    routes = set()
    for row in bundle["resources"]:
        require(row["kind"] in gateway_policy.KINDS and isinstance(row["body"], dict))
        if row["kind"] == "routes":
            require(row["id"] not in routes)
            routes.add(row["id"])
        try:
            gateway_bundle.substitute(row["body"], types, values, used)
        except (ValueError, Held):
            # Identify the failing declaration using the same type checks, without
            # serializing a substituted body, a profile value or exception text.
            for name, kind in types.items():
                try:
                    gateway_bundle.substitute({"$installation": name}, types, values, set())
                except (ValueError, Held):
                    raise Issue("GATEWAY_VALUE_INVALID", f"{name} ({kind})") from None
            raise Issue("GATEWAY_PLACEHOLDER_INVALID", "Riferimento a placeholder non valido.") from None
    if used != types.keys():
        raise Issue("GATEWAY_VALUES_UNUSED", "Il bundle non usa tutti i placeholder dichiarati.")
    return routes


def gateway_installation(cap, root, bundle, profile):
    routes = installation_values(bundle, profile)
    gateway = cap["gateway"]
    path = inside(root, root / gateway["capabilityFile"])
    descriptor, = documents(path)
    if (descriptor["metadata"]["id"] != cap["capabilityId"]
            or descriptor["spec"]["operationType"] != cap["operation"]
            or descriptor["spec"]["scope"] != cap["requiredScope"]):
        raise Issue("GATEWAY_CAPABILITY_MISMATCH", "Identità, operazione o scope discordanti.")
    missing = set(gateway["routeIds"]) - routes
    if missing:
        raise Issue("GATEWAY_ROUTE_MISSING", ", ".join(sorted(missing)))


def issuance_heads(base, semantic_t2, quota, releases=None, legacy_return=False):
    expected = base - {min(base)}
    if semantic_t2 and releases:
        require(isinstance(releases, dict))
        # D-115 supplies its own issue/upgrade. Only an explicit release
        # can supply those roles on a later adapter head.
        heads = {n for n in expected if n < 42}
        if legacy_return and not quota:
            heads.add(42)
        if quota:
            heads.update((43, 44))
        for origin in checked_quota_origins(releases):
            require(re.fullmatch(r"[1-9][0-9]{1,2}", origin) and 40 < int(origin) <= 254)
            require(not quota or int(origin) >= 44)
            heads.update((int(origin) + 1, int(origin) + 2))
        require(heads <= expected and all(int(origin) in base for origin in releases))
        return heads
    if quota:
        require(semantic_t2 and max(base) == 44)
        return expected - {42}
    if semantic_t2 and max(base) == 43:
        return expected - {42, 43}
    return expected


def checked_quota_origins(releases):
    for origin, books in releases.items():
        if isinstance(books, dict) and "quotaPair" in books:
            require(str(books["quotaPair"]["origin"]) == origin and str(int(origin) + 1) not in releases)
    return releases
