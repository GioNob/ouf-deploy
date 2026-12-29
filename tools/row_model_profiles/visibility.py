"""Settings of the visibility after publication, compared across modules before any change.

The results carry codes and setting names, never values.
"""

from datetime import datetime, timezone
import re
from zoneinfo import available_timezones

from . import ROOT, load, require

SETTINGS = ROOT / "profiles/row-model/visibility-settings.json"
GATEWAY = ("OUF_GATEWAY_INCLUDE_ROW_MODEL_V2", "OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE",
           "OUF_GATEWAY_INCLUDE_PUBLISHED_DATA")
PUBLISHED = GATEWAY[2]
LOTS, UDP_READ, UDP = ("OUF_UDP_DEFERRED_VISIBILITY_ENABLED", "ouf.udp.published-data.enabled",
                       "OUF_UDP_VISIBILITY_ENABLED")
ROWS = ("OUF_ONB_ROW_MODEL_ENABLED", "OUF_ONB_ROW_MODEL_V2_ENABLED")
CONTROL, THS = "OUF_ONB_ROW_CONTROL_ENABLED", "ouf.authorization.ths.enabled"
PAGE, ONBOARDING = "ouf.onboarding.published-data.enabled", "OUF_ONB_ROW_MODEL_VISIBILITY_ENABLED"
UDP_DATE, ONBOARDING_DATE = "OUF_UDP_PERMITS_NOT_BEFORE", "OUF_ONB_ROW_MODEL_PERMITS_NOT_BEFORE"
ZONE = "OUF_DISPLAY_TIME_ZONE"
# Parameters that a module replaces with its own default when they are absent.
OPTIONAL = (UDP_DATE, ONBOARDING_DATE, ZONE)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
# UDP also gives the text to PostgreSQL, which refuses the offsets from 16 hours that Java accepts.
DATE = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-](0[0-9]|1[0-4]):[0-9]{2})"
SCOPE = "ouf.udp.onboarding.visibility.write"

# reason, any of these is in use, all of these must be on
RULES = (
    ("EXCHANGE_REQUIRES_V2", GATEWAY[1:2], GATEWAY[:1]),
    ("UDP_LOTS_OFF", (UDP, UDP_READ), (LOTS,)),
    ("UDP_PUBLISHED_DATA_OFF", (PUBLISHED, PAGE), (UDP_READ,)),
    ("GATEWAY_PUBLISHED_DATA_OFF", (PAGE,), (PUBLISHED,)),
    ("GATEWAY_VISIBILITY_ROUTES_OFF", (UDP, ONBOARDING, ONBOARDING_DATE), GATEWAY),
    ("UDP_VISIBILITY_OFF", (ONBOARDING, ONBOARDING_DATE), (UDP,)),
    ("ONBOARDING_CONTROL_OFF", (ONBOARDING, ONBOARDING_DATE), (CONTROL,)),
    ("ONBOARDING_PAGE_OFF", (PAGE,), (*ROWS, THS)),
    ("ONBOARDING_VISIBILITY_INCOMPLETE", (ONBOARDING,), (PAGE, "OUF_ONB_ROW_MODEL_CSV_COLUMN_ACCESS_V1")),
)


def moment(value):
    """None when the text is not one that both modules can read."""
    if type(value) is not str or not re.fullmatch(DATE, value):
        return None
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def zone(value):
    if value == "":
        return None
    known = available_timezones()
    if not known:
        return "TIME_ZONE_DATABASE_REQUIRED"
    # Both names depend on the host and the module, or its own zone files, refuses them.
    return None if value in known - {"Local", "localtime"} else "TIME_ZONE_UNKNOWN"


def exposed(routes, row):
    """Require one private POST of the exchange vector, exactly once in the bundle."""
    matched = [r for r in routes if r.get("uri") == row["uri"]]
    require(len(matched) == 1, "MISSING_EXCHANGE_ROUTE")
    route = matched[0]
    require(route["methods"] == ["POST"] and route["labels"]["ouf-exposure"] == "internal"
            and route["upstream"]["scheme"] == "https" and route["upstream"]["retries"] == 0
            and route["plugins"]["openid-connect"]["required_scopes"] == [row["scope"]], "EXCHANGE_ROUTE")


def served(bundle):
    channels = load(ROOT / "profiles/row-model/row-model-exchange.json")["channels"]
    routes = [r["body"] for r in bundle["resources"] if r["kind"] == "routes"]
    try:
        for row in channels:
            if row["scope"] == SCOPE:
                exposed(routes, row)
    except (KeyError, ValueError):
        return False
    return True


def combination(values):
    """values holds every setting of SETTINGS as the modules would receive it. Return (reason, names)."""
    defaults = load(SETTINGS)
    names = sorted(values.keys() ^ defaults.keys())
    if names:
        return [("SETTINGS_NAMES", names)]
    literal = [k for k, v in defaults.items() if v == "false" and values[k] not in ("true", "false")]
    if literal:
        return [("SETTINGS_LITERAL", literal)]
    found = []
    reason = zone(values[ZONE])
    if reason:
        found.append((reason, [ZONE]))
    # UDP leaves the date out with an empty text, Onboarding with the epoch.
    dates = {name: EPOCH if name == UDP_DATE and values[name] == "" else moment(values[name])
             for name in (UDP_DATE, ONBOARDING_DATE)}
    wrong = [name for name, date in dates.items() if date is None]
    if wrong:
        found.append(("PERMITS_NOT_BEFORE_FORMAT", wrong))
    elif len(set(dates.values())) != 1:
        found.append(("PERMITS_NOT_BEFORE_DIFFERENT", list(dates)))
    used = {k for k, v in values.items() if v == "true"}
    # With a date Onboarding asks UDP for the state in force, whatever its own switch says.
    if dates[ONBOARDING_DATE] not in (None, EPOCH):
        used.add(ONBOARDING_DATE)
    for reason, users, needed in RULES:
        missing = [name for name in needed if values[name] != "true"]
        if missing and used & set(users):
            found.append((reason, missing))
    return found


def sends(values):
    """Onboarding sends decisions, or asks for the state in force, with these accepted settings."""
    return values[ONBOARDING] == "true" or moment(values[ONBOARDING_DATE]) != EPOCH


def problems(values, bundle=None):
    """The same, plus the routes in the Gateway bundle once UDP accepts decisions."""
    found = combination(values)
    if values.get(UDP) == "true" and not found:
        if bundle is None:
            found.append(("GATEWAY_BUNDLE_REQUIRED", [UDP]))
        elif not served(bundle):
            found.append(("GATEWAY_BUNDLE_WITHOUT_VISIBILITY", [UDP]))
    return found


class Refused(ValueError):
    """One line for each reason: codes and setting names only, safe to print."""


def refuse(found):
    if found:
        raise Refused(*(f"{reason}: {', '.join(names)}" for reason, names in found))
