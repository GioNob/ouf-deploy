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


def validate_profile_options(profile, *, check=require, forward=True, installed=False):
    """Common to full release profiles and the smaller transport profiles."""
    if not isinstance(profile, Mapping):
        return  # The entry point owns malformed profile diagnostics.
    spec = None
    if "configDelta" in profile:
        delta = profile["configDelta"]
        check(isinstance(delta, dict), "INVALID_DELTA")
        check(bool(delta), "EMPTY_DELTA")
        check(not delta_has_inline_secret(profile), INLINE_SECRET)
        if forward:
            from . import dossier
            settings = list(dossier.environment(delta))
            binds = delta.get("binds")
            if isinstance(binds, list):
                from .frame_spec import SpecHeld, validate_bind
                for entry in binds:
                    if not isinstance(entry, dict) or "sha256" not in entry:
                        continue
                    if installed or any(str(entry.get(k)).lower().endswith(".properties") for k in ("source", "target")):
                        try:
                            validate_bind(entry, profile, settings=settings)
                        except SpecHeld as exc:
                            check(False, exc.code)
            spec = dossier.admit(profile, settings, check)
    if "readyReturn" in profile:
        check(type(profile["readyReturn"]) is bool, "INVALID_READY_RETURN")
    validate_migration_command(profile, check=check)
    return spec


def reviewed(profile):
    if not isinstance(profile, Mapping):
        return False
    migration = profile.get("migration")
    return "configDelta" in profile or "resilience" in profile or (profile.get("readyReturn") is True and isinstance(migration, Mapping)
            and migration.get("mode") == "none" and not {"database", "flyway"}.intersection(migration))


def reviewed_return_allowed(profile):
    migration = profile.get("migration")
    return reviewed(profile) and isinstance(migration, Mapping) and migration.get("mode") in ("none", "spring-flyway", "dedicated")


def validate_request_profiles(req, policy, *, check=require):
    if not isinstance(req, dict) or req.get("operation") not in ("module-release", "module-install"):
        return
    validate_module_profiles(req.get("module"), policy, release=req.get("operation") == "module-release",
                             forward=req.get("phase") in ("plan", "apply", "migrate"), check=check)


def validate_module_profiles(name, policy, *, release, check=require, forward=True):
    modules = policy.get("modules") if isinstance(policy, dict) else None
    if isinstance(name, str) and isinstance(modules, dict):
        names = (name, "mcp") if release and name == "onboarding" else (name,)
        for key in names:
            profile = modules.get(key)
            if isinstance(profile, Mapping):
                spec = validate_profile_options(profile, check=check, forward=release and forward and key == name,
                                                installed=True)
                if spec:
                    from . import dossier
                    dossier.verify(spec, check)


def validate_policy_profiles(policy, *, check=require):
    modules = policy.get("modules") if isinstance(policy, dict) else None
    if isinstance(modules, dict):
        for profile in modules.values():
            if isinstance(profile, Mapping):
                validate_profile_options(profile, check=check)
