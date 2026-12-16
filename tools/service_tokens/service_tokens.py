"""CSV v2 service tokens. Standalone Python 3.11+, Linux at runtime."""

import argparse
import base64
import contextlib
import errno
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import signal
import socket
import ssl
import stat
import sys
import time
from urllib.parse import quote_plus, urlencode, urlsplit


LIMIT = 65536
ROOT_UID = 0
TEMP = re.compile(r"\.ouf-csv-[0-9a-f]{32}\.tmp")


class Failure(Exception):
    """Only fixed diagnostic codes may be printed."""


def require(condition, code="configurazione_non_valida"):
    if not condition:
        raise Failure(code)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "chiave_duplicata")
    return obj


def document(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(value, dict), "json_non_valido")
    return value


def absolute(name):
    path = PurePosixPath(name)
    require(path.root == "/" and path.name and ".." not in path.parts
            and str(path) == name and not re.search(r"[\x00-\x1f]", name))
    return path


def validate(config):
    fields = {"tokenEndpoint", "issuer", "audience", "intervalSeconds", "roles"}
    require(set(config) - {"caFile"} == fields)
    for key in ("issuer", "audience", "tokenEndpoint"):
        require(isinstance(config[key], str) and re.fullmatch(r"\S+", config[key]))
    url = urlsplit(config["tokenEndpoint"])
    require(url.scheme == "https" and url.hostname and url.username is None
            and url.port != 0 and not url.query and not url.fragment)
    require(type(config["intervalSeconds"]) is int and config["intervalSeconds"] > 0)
    inputs = [absolute(config["caFile"])] if "caFile" in config else []
    directories = []
    require(isinstance(config["roles"], dict) and config["roles"])
    for role, item in config["roles"].items():
        require(re.fullmatch(r"[a-z][a-z0-9_-]*", role))
        require(set(item) == {"directory", "client", "gid", "secretFile", "scopes"})
        require(type(item["gid"]) is int and 0 <= item["gid"] < 2**32 - 1)
        require(isinstance(item["client"], str) and re.fullmatch(r"\S+", item["client"]))
        scopes = item["scopes"]
        require(isinstance(scopes, list) and scopes and len(scopes) == len(set(scopes)))
        require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,254}", s) for s in scopes))
        inputs.append(absolute(item["secretFile"]))
        directories.append(absolute(item["directory"]))
    require(len(set(directories)) == len(directories))
    for path in inputs + directories:
        require(not set(directories).intersection(path.parents))
    require(set(directories).isdisjoint(inputs))
    return config


def configure(export, site):
    require(set(site["roles"]) == set(export["credentials"]))
    identities = [export["identities"][role] for role in site["roles"]]
    for key in ("issuer", "audience"):
        require(key not in site and len({i[key] for i in identities}) == 1)
    result = dict(site, roles={}, issuer=identities[0]["issuer"], audience=identities[0]["audience"])
    for role, account in export["credentials"].items():
        params = site["roles"][role]
        require(set(params) == {"secretFile", "gid"})
        module = "onboarding" if role == "authorization" else role
        target = absolute(account["csvDirectory"])
        mount, = [m for m in export["directories"][module] if m["target"] == str(target)]
        require(mount["mode"] == "dirRo" and mount["uid"] == 0
                and mount["permissions"] == "0750" and mount["gid"] == params["gid"])
        scopes = []
        for token in account["tokens"]:
            require(token == {"file": str(target / token["scope"]), "scope": token["scope"]})
            scopes.append(token["scope"])
        result["roles"][role] = dict(params, client=account["client"],
                                     directory=mount["source"], scopes=scopes)
    return validate(result)


def decode_part(part):
    return document(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def claims(token):
    require(isinstance(token, str) and re.fullmatch(
        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token), "jwt_non_valido")
    header, payload, _ = token.split(".")
    alg = decode_part(header).get("alg")
    require(isinstance(alg, str) and alg and alg.lower() != "none", "jwt_non_valido")
    return decode_part(payload)


def check_token(data, config, client, scope, remaining, fresh):
    require(data.get("iss") == config["issuer"], "issuer_errato")
    aud = data.get("aud")
    require(aud == config["audience"] or isinstance(aud, list)
            and all(isinstance(a, str) for a in aud) and config["audience"] in aud,
            "audience_errata")
    clients = [data[k] for k in ("azp", "client_id") if k in data]
    require(clients and all(c == client for c in clients), "client_errato")
    require("source_id" not in data, "source_id_presente")
    require(data.get("scope") == scope, "scope_errato")
    require(remaining is not None and remaining > 0, "scadenza_non_valida")
    minimum = 2 * config["intervalSeconds"]
    if fresh:
        require(remaining >= minimum, "durata_breve")
    if "iat" in data:
        require(type(data["iat"]) is int and data["exp"] - data["iat"] >= minimum, "durata_breve")


class Transient(Exception):
    pass


@contextlib.contextmanager
def deadline(seconds=10):
    """Bound the whole request. A socket timeout restarts at every received byte."""
    if not hasattr(signal, "setitimer"):  # Offline tests on Windows only. runtime() requires Linux.
        yield
        return

    def expired(*_):
        raise Transient  # Not an OSError: the socket library must not absorb it.

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def request(endpoint, context, client, secret, scope):
    url = urlsplit(endpoint)
    auth = quote_plus(client) + ":" + quote_plus(secret)
    headers = {"Authorization": "Basic " + base64.b64encode(auth.encode()).decode(),
               "Content-Type": "application/x-www-form-urlencoded"}
    body = urlencode({"grant_type": "client_credentials", "scope": scope})
    # No redirect handler, environment proxy or automatic second destination.
    with contextlib.closing(http.client.HTTPSConnection(
            url.hostname, url.port, timeout=5, context=context)) as conn:
        conn.request("POST", url.path or "/", body, headers)
        with conn.getresponse() as response:
            status = response.status
            if status in (429, 500, 502, 503, 504):
                raise Transient
            require(status == 200, "http_" + str(status))
            raw = response.read(LIMIT + 1)
            require(len(raw) <= LIMIT, "risposta_eccessiva")
            return document(raw)["access_token"]


def obtain(endpoint, context, client, secret, scope):
    for delay in (1, 2, None):
        try:
            with deadline():
                return request(endpoint, context, client, secret, scope)
        except ssl.SSLError:
            raise Failure("errore_tls") from None
        except (Transient, ConnectionError, TimeoutError, http.client.IncompleteRead):
            pass
        except socket.gaierror as exc:
            if exc.errno != socket.EAI_AGAIN:
                raise
        except OSError as exc:
            if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
                raise
        require(delay is not None, "tentativi_esauriti")
        time.sleep(delay)


@contextlib.contextmanager
def directory(path, gid=None):
    """Walk from / by descriptor. Never resolve a symlink, even in a parent."""
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    with contextlib.ExitStack() as stack:
        fd = None
        for part in path.parts:
            fd = os.open(part, flags, dir_fd=fd)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            require(info.st_uid == ROOT_UID and not info.st_mode & 0o022, "directory_non_sicura")
        if gid is not None:
            require(info.st_gid == gid and stat.S_IMODE(info.st_mode) == 0o750,
                    "permessi_directory")
            require(not {"system.posix_acl_access", "system.posix_acl_default"}.intersection(
                os.listxattr(fd)), "acl_directory")
        yield fd


def regular(info):
    require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and info.st_nlink == 1,
            "file_non_sicuro")


@contextlib.contextmanager
def reader(fd, name, *, secret=False, gid=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        regular(info)
        mode = stat.S_IMODE(info.st_mode)
        if gid is not None:
            require(info.st_gid == gid and mode == 0o440, "permessi_token")
        else:
            require(mode in ((0o400, 0o600) if secret else (0o400, 0o600, 0o440, 0o640, 0o644)),
                    "permessi_input")
        yield stream


def bounded(stream, limit):
    raw = stream.read(limit + 1)
    require(len(raw) <= limit, "file_eccessivo")
    return raw


def read_input(name, *, secret=False):
    path = absolute(name)
    with directory(path.parent) as fd, reader(fd, path.name, secret=secret) as stream:
        return bounded(stream, 4097 if secret else 1024 * 1024)


def cleanup(fd):
    for name in os.listdir(fd):
        if TEMP.fullmatch(name):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not (stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and info.st_nlink == 1):
                continue
            os.unlink(name, dir_fd=fd)


def publish(fd, scope, gid, token):
    name = ".ouf-csv-" + secrets.token_hex(16) + ".tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    tmp = os.open(name, flags, 0o600, dir_fd=fd)
    try:
        with os.fdopen(tmp, "wb") as stream:
            stream.write(token.encode("ascii"))
            stream.flush()
            os.fchown(tmp, ROOT_UID, gid)
            os.fchmod(tmp, 0o440)
            os.fsync(tmp)
        os.replace(name, scope, src_dir_fd=fd, dst_dir_fd=fd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name, dir_fd=fd)
        raise
    try:
        os.fsync(fd)
    except OSError:
        raise Failure("pubblicato_durabilita_incerta") from None


def process(fd, config, item, scope, context, secret, report):
    gid = item["gid"]
    fresh = context is not None
    if fresh:
        try:
            regular(os.stat(scope, dir_fd=fd, follow_symlinks=False))
        except FileNotFoundError:
            pass
        token = obtain(config["tokenEndpoint"], context, item["client"], secret, scope)
    else:
        try:
            report["presente"] = stat.S_ISREG(
                os.stat(scope, dir_fd=fd, follow_symlinks=False).st_mode)
            with reader(fd, scope, gid=gid) as stream:
                token = bounded(stream, LIMIT).decode("ascii")
        except FileNotFoundError:
            report["presente"] = False
            raise Failure("assente") from None
    data = claims(token)
    remaining = data["exp"] - int(time.time()) if type(data.get("exp")) is int else None
    report.update(secondiResidui=remaining, scopeCorretto=data.get("scope") == scope)
    check_token(data, config, item["client"], scope, remaining, fresh)
    if fresh:
        publish(fd, scope, gid, token)


def diagnostic(exc):
    return str(exc) if isinstance(exc, Failure) else "errore_file_o_risposta"


def run(config, context=None):
    failed = False
    for role, item in config["roles"].items():
        with contextlib.ExitStack() as stack:
            secret = None
            error = None
            try:
                fd = stack.enter_context(directory(absolute(item["directory"]), item["gid"]))
                if context is not None:
                    lock(fd)  # Protect temporary files even across different config inodes.
                    cleanup(fd)
                    secret = read_input(item["secretFile"], secret=True).removesuffix(b"\n")
                    require(re.fullmatch(rb"[!-~]{1,4096}", secret), "formato_segreto")
            except Exception as exc:
                error = diagnostic(exc)
            for scope in item["scopes"]:
                report = dict(ruolo=role, scope=scope, esito=error or "ok")
                if context is None:
                    report.update(presente=None, secondiResidui=None, scopeCorretto=None)
                if not error:
                    try:
                        process(fd, config, item, scope, context, secret, report)
                    except Exception as exc:
                        report["esito"] = diagnostic(exc)
                failed |= report["esito"] != "ok"
                print(json.dumps(report))
    return int(failed)


def lock(file):
    import fcntl
    try:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Failure("lock_occupato") from None


def runtime(filename, renew):
    require(sys.platform == "linux", "richiesto_linux")
    path = absolute(filename)
    with directory(path.parent) as fd, reader(fd, path.name) as stream:
        if renew:
            lock(stream)
        config = validate(document(bounded(stream, 1024 * 1024)))
        require(all(absolute(item["directory"]) not in path.parents
                    for item in config["roles"].values()))
        if not renew:
            return run(config)
        ca = read_input(config["caFile"]).decode("ascii") if "caFile" in config else None
        return run(config, ssl.create_default_context(cadata=ca))


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("configura")
    build.add_argument("--export", type=Path, required=True)
    build.add_argument("--sito", type=Path, required=True)
    for name in ("rinnova", "verifica"):
        commands.add_parser(name).add_argument("--config", required=True)
    args = parser.parse_args()
    try:
        if args.command == "configura":
            result = configure(document(args.export.read_bytes()), document(args.sito.read_bytes()))
            print(json.dumps(result, indent=2))
            return 0
        return runtime(args.config, args.command == "rinnova")
    except Exception as exc:
        print(str(exc) if isinstance(exc, Failure) else "errore_configurazione_o_accesso",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
