"""Closed dispatch payloads and one governed call to the mock's admin API."""

import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import stat

from module_release.contract import NAME, VERTICAL_MOCK_SCHEMA, matches


OPERATION = "vertical-mock-admin"
SCHEMA = "ouf.vertical-mock-admin.v1"
COMMANDS = ("status", "schema", "inject", "outage")
FIELD_NAME = r"[a-z][a-z0-9_-]{0,62}"
VERSION = r"[^\s\x00-\x1f\x7f]{1,128}"
DURATION = re.compile(r"PT(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)(?:\.([0-9]+))?S)?")
BEARER = rb"[A-Za-z0-9._~+/-]+=*"
LIMIT = 64 * 1024
TIMEOUT = 4


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def duration(value, minimum=0, maximum=None, *, positive=False):
    match = DURATION.fullmatch(value) if isinstance(value, str) else None
    if not match or not any(match.groups()):
        return False
    hours, minutes, seconds, fraction = match.groups()
    whole = int(hours or 0) * 3600 + int(minutes or 0) * 60 + int(seconds or 0)
    fractional = bool(fraction and fraction.strip("0"))
    return whole >= minimum and (not positive or bool(whole or fractional)) and (
        maximum is None or whole < maximum or (whole == maximum and not fractional))


SCHEMAS = {
    "status": (set(), {}),
    "schema": ({"collection", "action"}, {
        "collection": lambda v: matches(FIELD_NAME, v),
        "action": lambda v: v in ("add", "remove", "rename", "type", "nullable", "describe", "revert"),
        "name": lambda v: matches(FIELD_NAME, v),
        "newName": lambda v: matches(FIELD_NAME, v),
        "type": lambda v: v in ("string", "integer", "decimal", "boolean", "date", "datetime", "geometry"),
        "nullable": lambda v: type(v) is bool,
        "description": lambda v: isinstance(v, str) and len(v) <= 200,
        "generator": lambda v: matches(r"[A-Za-z0-9_.:-]{1,64}", v),
        "version": lambda v: matches(VERSION, v),
    }),
    "inject": ({"collection", "kind"}, {
        "collection": lambda v: matches(FIELD_NAME, v),
        "kind": lambda v: v in ("create", "update", "delete", "duplicate", "late"),
        "id": lambda v: matches(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", v),
        "count": lambda v: integer(v, 1, 100),
        "lateness": lambda v: duration(v, 1, 600),
    }),
    "outage": ({"kind", "duration"}, {
        "collection": lambda v: matches(FIELD_NAME, v),
        "kind": lambda v: v in ("UNAVAILABLE", "RATE_LIMITED"),
        "duration": lambda v: duration(v, maximum=3600),
        "retryAfter": lambda v: integer(v, 1, 3600) or duration(v, positive=True),
    }),
}


def object_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("DUPLICATE_JSON_FIELD")
    return obj


def invalid_constant(_):
    raise ValueError("INVALID_JSON_NUMBER")


def decode(raw):
    return json.loads(raw, object_pairs_hook=object_fields, parse_constant=invalid_constant)


def valid_payload(command, payload):
    if command not in COMMANDS or not isinstance(payload, dict):
        return False
    required, fields = SCHEMAS[command]
    return (required <= payload.keys() <= fields.keys()
            and all(fields[key](value) for key, value in payload.items())
            and (payload.get("action") != "revert" or "version" in payload))


def dispatch_payload(module, command, raw):
    if not matches(NAME, module):
        raise ValueError("INVALID_MODULE")
    if command not in COMMANDS:
        raise ValueError("INVALID_COMMAND")
    try:
        if len(raw) > 4096:
            raise ValueError
        payload = {} if command == "status" and raw == "" else decode(raw)
        if valid_payload(command, payload):
            return payload
    except (ValueError, RecursionError):
        pass
    raise ValueError("INVALID_PAYLOAD")


def validate_request(req, common):
    from mandate import intent, need

    need(req.keys() == common | {"operation", "schema", "module", "command", "payload"}
         and req["schema"] == SCHEMA and matches(NAME, req["module"])
         and req["phase"] == ("status" if req["command"] == "status" else "apply"),
         "MOCK_ADMIN_REQUEST_SCOPE")
    try:
        valid = valid_payload(req["command"], req["payload"]) and intent(req) == req["digest"]
    except (ValueError, RecursionError):
        valid = False
    need(valid, "MOCK_ADMIN_INTENT_INVALID")


def module_profile(policy, module):
    from mandate import need

    profile = policy["modules"].get(module)
    need(isinstance(profile, dict) and profile.get("module") == module
         and profile.get("ci", {}).get("manifestSchema") == VERTICAL_MOCK_SCHEMA, "MOCK_ADMIN_MODULE_REQUIRED")
    return profile


def destination(profile):
    from mandate import need

    ready = profile["readiness"]
    addresses = {str(ipaddress.IPv4Address(binding["ipv4"])) for binding in profile["networks"].values()}
    need(integer(ready["port"], 1, 65535), "MOCK_ADMIN_DESTINATION")
    if "tls" in ready:
        tls = ready["tls"]
        need(isinstance(tls, dict) and tls.get("address") in addresses, "MOCK_ADMIN_DESTINATION")
        return tls["address"], ready["port"], tls
    need(len(addresses) == 1, "MOCK_ADMIN_DESTINATION")
    return next(iter(addresses)), ready["port"], None


def read_token(profile):
    from mandate import Held, need
    from store import trusted

    code = "MOCK_ADMIN_TOKEN_UNAVAILABLE"
    try:
        admin = profile.get("admin")
        need(isinstance(admin, dict) and admin.keys() == {"tokenFile"}
             and isinstance(admin["tokenFile"], str), code)
        path = trusted(admin["tokenFile"], private=True)
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077
                 and info.st_nlink == 1 and 0 < info.st_size <= 4096, code)
            raw = stream.read(4097)
            need(len(raw) <= 4096, code)
        token = raw.removesuffix(b"\n").removesuffix(b"\r")
        need(re.fullmatch(BEARER, token), code)
        return token.decode("ascii")
    except (Held, OSError, ValueError):
        pass
    raise Held(code)


def connection(address, port, tls):
    if tls is None:
        return http.client.HTTPConnection(address, port, timeout=TIMEOUT)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cafile=tls["caFile"])
    if "clientCertFile" in tls:
        context.load_cert_chain(tls["clientCertFile"], tls["clientKeyFile"], password=b"")
    conn = http.client.HTTPSConnection(tls["serverName"], port, timeout=TIMEOUT, context=context)
    with socket.create_connection((address, port), timeout=TIMEOUT) as raw:
        conn.sock = context.wrap_socket(raw, server_hostname=tls["serverName"])
    return conn


def deadline(_signum, _frame):
    raise TimeoutError


def exchange(target, command, payload, token):
    from mandate import canonical

    status = None
    # Bound the whole exchange, including a peer that trickles response bytes.
    previous = signal.signal(signal.SIGALRM, deadline)
    signal.setitimer(signal.ITIMER_REAL, TIMEOUT)
    try:
        conn = connection(*target)
        try:
            headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
            body = None
            if command != "status":
                headers["Content-Type"] = "application/json"
                body = canonical(payload)
            conn.request("GET" if command == "status" else "POST", "/admin/" + command, body, headers)
            response = conn.getresponse()
            try:
                status = response.status
                raw = response.read(LIMIT + 1)
            finally:
                response.close()
            if len(raw) <= LIMIT:
                body = decode(raw)
                if isinstance(body, dict):
                    return status, body, None
            return status, {}, "MOCK_ADMIN_RESPONSE_INVALID"
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        return status, {}, "MOCK_ADMIN_HTTP_UNPROVEN"
    except (ValueError, RecursionError):
        return status, {}, "MOCK_ADMIN_RESPONSE_INVALID"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def receipt(command, payload, status, body, token):
    result = {"command": command}
    if "collection" in payload:
        result["collection"] = payload["collection"]
    if status is not None:
        result["httpStatus"] = status
    for key, pattern in (("schemaVersion", VERSION), ("previousSchemaVersion", VERSION),
                         ("fieldsSha256", r"[0-9a-f]{64}")):
        value = body.get(key)
        if matches(pattern, value) and token not in value:
            result[key] = value
    if isinstance(body.get("rows"), list):
        result["expectedRowCount"] = len(body["rows"])
    if type(body.get("nextSince")) is int and body["nextSince"] >= 0:
        result["nextSince"] = body["nextSince"]
    # Final guard on the serialized form: no field, numeric ones included, may carry the bearer.
    for key in [k for k in result if k != "command" and token in json.dumps(result[k])]:
        del result[key]
    return result


def journal_directory(profile):
    from mandate import Held, need

    code = "MOCK_ADMIN_JOURNAL"
    journal = Path(profile["journal"])
    try:
        need(journal.is_absolute() and journal.resolve(strict=True) == journal, code)
        for path in (*journal.parents, journal):
            info = path.lstat()
            need(info.st_uid == 0 and not info.st_mode & 0o022 and stat.S_ISDIR(info.st_mode), code)
        need(stat.S_IMODE(info.st_mode) == 0o700, code)
    except OSError:
        raise Held(code) from None
    return journal


class VerticalMockAdmin:
    def __init__(self, policy, req):
        self.req = req
        self.profile = module_profile(policy, req["module"])

    def execute(self, review):
        from mandate import need
        from module_release.operation import record

        req, profile = self.req, self.profile
        journal = journal_directory(profile)
        name = f"{OPERATION}-{req['run']}.json"
        need(not (journal / name).exists(), "MOCK_ADMIN_ALREADY_RECORDED")
        target = destination(profile)
        token = read_token(profile)
        status, body, reason = exchange(target, req["command"], req["payload"], token)
        result = receipt(req["command"], req["payload"], status, body, token)
        if reason is None and not 200 <= status < 300:
            reason = "MOCK_ADMIN_HTTP_REJECTED"
        response = dict(status="FAILED" if reason else "OK", digest=req["digest"], receipt=result)
        if reason:
            response["reason"] = reason
        record(journal, name, {**response, "operation": OPERATION, "module": req["module"],
                               "run": req["run"], "commit": req["commit"], "review": review})
        return response
