"""Module profile admission, shared with the isolated bootstrap."""
from collections.abc import Mapping
from .contract import credential_name, env_reference, inline_secret, validate_migration_command


INLINE_SECRET = "CONFIG_DELTA_INLINE_SECRET"
def delta_has_inline_secret(profile):
    delta = profile.get("configDelta")
    if not isinstance(delta, dict):
        return False
    shown = profile.get("showValues")
    rows = delta.get("env")
    try:
        if isinstance(shown, list) and any(map(credential_name, shown)):
            return True
        if isinstance(rows, list) and any(isinstance(row, dict) and credential_name(row.get("name")) for row in rows):
            return True
        return inline_secret(delta)
    except RecursionError:
        return True


class UnsupportedOption(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise UnsupportedOption(code)


def validate_readiness(module, ready, *, check=require):
    check(isinstance(ready, dict) and "functionsPath" in ready, "FUNCTIONS_DECLARATION_REQUIRED")
    path = ready["functionsPath"]
    if module == "mcp":
        check(path is None and ready.get("path") == "/health/ready"
              and ready.get("acceptStatus") == [204] and "jsonStatus" not in ready, "INVALID_READINESS")
    else:
        check(ready.get("path") == "/actuator/health/readiness" and ready.get("acceptStatus") == [200]
              and ready.get("jsonStatus") == "UP" and (path == "/actuator/health/functions"
              or (module != "onboarding" and path is None)), "INVALID_READINESS")


def validate_profile_options(profile, *, check=require):
    """Common to full release profiles and the smaller transport profiles."""
    if not isinstance(profile, Mapping):
        return  # The entry point owns malformed profile diagnostics.
    if "configDelta" in profile:
        delta = profile["configDelta"]
        check(isinstance(delta, dict), "INVALID_DELTA")
        check(bool(delta), "EMPTY_DELTA")
        check(not delta_has_inline_secret(profile), INLINE_SECRET)
    if "readyReturn" in profile:
        check(type(profile["readyReturn"]) is bool, "INVALID_READY_RETURN")
    if "generation" in profile:
        validate_readiness(profile.get("module"), profile.get("readiness"), check=check)
    validate_migration_command(profile, check=check)


def reviewed(profile):
    if not isinstance(profile, Mapping):
        return False
    migration = profile.get("migration")
    return "generation" in profile or "configDelta" in profile or "resilience" in profile or (profile.get("readyReturn") is True and isinstance(migration, Mapping)
            and migration.get("mode") == "none" and not {"database", "flyway"}.intersection(migration))


def reviewed_return_allowed(profile):
    migration = profile.get("migration")
    return reviewed(profile) and isinstance(migration, Mapping) and migration.get("mode") in ("none", "spring-flyway", "dedicated")


def validate_request_profiles(req, policy, *, check=require):
    if not isinstance(req, dict) or req.get("operation") not in ("module-release", "module-install"):
        return
    validate_module_profiles(req.get("module"), policy, release=req.get("operation") == "module-release", check=check)


def validate_module_profiles(name, policy, *, release, check=require):
    modules = policy.get("modules") if isinstance(policy, dict) else None
    if isinstance(name, str) and isinstance(modules, dict):
        names = (name, "mcp") if release and name == "onboarding" else (name,)
        for key in names:
            profile = modules.get(key)
            if isinstance(profile, Mapping):
                validate_profile_options(profile, check=check)


def validate_policy_profiles(policy, *, check=require):
    modules = policy.get("modules") if isinstance(policy, dict) else None
    if isinstance(modules, dict):
        for profile in modules.values():
            if isinstance(profile, Mapping):
                validate_profile_options(profile, check=check)
