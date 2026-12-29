"""PermissionValidity and the stored Onboarding PolicyBundle (SDK a55c7f25)."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
import time

from tools.row_model_profiles import require

UNTIL_REVOKED = "UNTIL_REVOKED"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SECOND = 1_000_000_000
_DATE = re.compile(r"(\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?"
                   r"([Zz]|[+-](?:(?:0\d|1[0-7]):[0-5]\d|18:00))", re.ASCII)


def instant(value):
    """Nanoseconds since the epoch, without rounding through a float or microseconds."""
    match = isinstance(value, str) and _DATE.fullmatch(value)
    require(match, "Invalid permission instant")
    seconds, fraction, zone = match.groups()
    zone = "+00:00" if zone.upper() == "Z" else zone
    elapsed = datetime.fromisoformat(seconds + zone) - _EPOCH
    return (elapsed.days * 86400 + elapsed.seconds) * _SECOND + int((fraction or "").ljust(9, "0"))


_RESERVED = instant("2099-01-01T00:00:00Z")


def effective(start, eligible):
    return instant(start) == instant(eligible) <= time.time_ns()


def window(item):
    start = instant(item.get("validFrom"))
    end = None if item.get("validUntil") == UNTIL_REVOKED else instant(item.get("validUntil"))
    require(start < _RESERVED and (end is None or start < end < _RESERVED), "Invalid permission window")
    return start, end


def stamp(value):
    """Instant.toString emits zero, three, six or nine fractional digits."""
    seconds, nanos = divmod(instant(value), _SECOND)
    utc = _EPOCH + timedelta(seconds=seconds)
    fraction = f"{nanos:09d}"
    while fraction.endswith("000"):
        fraction = fraction[:-3]
    return utc.replace(tzinfo=None).isoformat() + ("." + fraction if fraction else "") + "Z"


def policy_hash(bundle):
    """Rebuild CanonicalHash.of(PolicyBundle) from jsonb, never from SQL key order.

    AuthorizationPolicy.java writes records in declaration order. The only map
    is resourceAttributes. Arrays already have their published order in jsonb.
    Reject unexpected fields rather than leaving them out of the digest.
    """
    def record(row, names, optional=None):
        keys = names.split()
        if optional and optional in row:
            keys.append(optional)
        require(type(row) is dict and row.keys() == set(keys), "Invalid policy record")
        return {key: row[key] for key in keys}

    value = record(bundle, "bundleId version publishedAt capabilities grants")
    value["publishedAt"] = stamp(value["publishedAt"])
    value["capabilities"] = [
        record(c, "capabilityId operation requiredScope allowedActors", "revision")
        for c in bundle["capabilities"]]
    value["grants"] = []
    for grant in bundle["grants"]:
        row = record(grant, "grantId capabilityId tenantId subjectId servicePrincipalId organizationId "
                            "validFrom validUntil", "constraints")
        row["validFrom"] = stamp(row["validFrom"])
        if row["validUntil"] != UNTIL_REVOKED:
            row["validUntil"] = stamp(row["validUntil"])
        if "constraints" in row:
            limits = record(row["constraints"], "effect externalRoleRef resourceType resourceId resourceAttributes "
                            "allowedDataLabels allowedDetailLevels requiredAcr requiredAmr maxAuthenticationAgeSeconds")
            attrs = limits["resourceAttributes"]
            limits["resourceAttributes"] = {k: attrs[k] for k in sorted(attrs, key=lambda k: k.encode("utf-16-be"))}
            row["constraints"] = limits
        value["grants"].append(row)
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    # Jackson uses uppercase hex in control escapes. Leave literal escaped backslashes intact.
    text = re.sub(r"\\\\|\\u00[01][a-f]", lambda m: m[0][:-1] + m[0][-1].upper(), text)
    return sha256(text.encode("utf-8")).hexdigest()
