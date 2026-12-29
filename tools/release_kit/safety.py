"""Inspect our files and archive members. Diagnostics never contain matched bytes."""
import gzip
import hashlib
from pathlib import PurePosixPath
import re
import shutil
import tarfile
import tempfile
import zipfile
import zlib

SENSITIVE = re.compile(
    rb"(?P<chiave>-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----\s+[A-Za-z0-9+/]{20})"
    rb"|(?P<age>AGE-SECRET-KEY-1[A-Z0-9]{32})|(?P<github>\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})"
    rb"|(?P<aws>\bAKIA[A-Z0-9]{16}\b)|(?P<url>https?://[^\s/:@]{1,128}:[^\s/@]{1,128}@)"
    rb"|(?P<ambiente_ci>(?m:(?:^[ \t]*(?:export[ \t]+)?|[\"'])(?:CI|GITHUB_[A-Z0-9_]+|RUNNER_[A-Z0-9_]+|ACTIONS_[A-Z0-9_]+)"
    rb"(?:=|[\"'][ \t]*:[ \t]*[\"'])[A-Za-z0-9_/.+:~-]+))"
    rb"|(?P<credenziale>(?im:(?:^|[\"'])\s*(?:export[ \t]+)?(?:[A-Z0-9_]*_)?(?:TOKEN|PASSWORD|SECRET|API_KEY|PRIVATE_KEY|_authToken)"
    rb"[\"']?[ \t]*[=:][ \t]*[\"']?[A-Za-z0-9+/_.~-]{6,}[ \t]*[\"']?[ \t]*(?:$|[,}]))"
    rb"|(?i:<password>\s*[^<\s][^<]*</password>|(?:_authToken|_auth|_password)\s*=\s*\S+))"
    rb"|(?P<bearer>(?i:Authorization:\s*Bearer\s+[A-Za-z0-9._~-]{20,}))"
)
DENY = {".env", ".npmrc", ".netrc", ".pypirc", "credentials", "id_rsa", "id_ed25519",
        "github_env", "docker.config.json", "settings-security.xml"}
HINTS = (b"private key", b"age-secret", b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github",
         b"akia", b"runner_", b"actions_", b"ci=", b'"ci"', b"'ci'", b"token", b"password", b"secret",
         b"api_key", b"private_key", b"authorization:", b"_auth")
ZIP = (".zip", ".whl", ".jar", ".pyz")


def rules(data):
    lower = data.lower()
    if any(h in lower for h in HINTS) or (b"://" in data and b"@" in data):
        return {match.lastgroup for match in SENSITIVE.finditer(data)}
    return set()


def label(name):
    # Paths can themselves contain a token, a URL with userinfo or a CI command.
    if rules(name.encode()) or re.search(r"[\x00-\x1f=:]|(?i:gh[pousr]_|github_pat_|AKIA[A-Z0-9]{16})", name):
        return "[percorso oscurato]"
    return name


def check_bytes(data):
    if rules(data):
        raise ValueError("Materiale riservato o ambiente CI")


def scan(stream):
    result = set()
    tail = b""
    while chunk := stream.read(1024 * 1024):
        result.update(rules(tail + chunk))
        tail = chunk[-1024:]
    return result


def public_layer(stream, layers):
    """Match the actual bytes, including older docker-save uncompressed tars."""
    raw, expanded = layers
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    stream.seek(0)
    if digest in raw or digest in expanded:
        return True
    if expanded and stream.read(2) == b"\x1f\x8b":
        stream.seek(0)
        with gzip.GzipFile(fileobj=stream, mode="rb") as data:
            digest = hashlib.file_digest(data, "sha256").hexdigest()
        stream.seek(0)
        return digest in expanded
    stream.seek(0)
    return False


def inspect(stream, name, layers=((), ()), trail=(), *, proven_members=False):
    base = PurePosixPath(name).name.lower()
    if len(trail) > 8:
        yield trail, "profondita"
        return
    if base in DENY or base.endswith((".p12", ".pfx", ".key", ".env")):
        yield trail, "nome-riservato"
    try:
        if "/npm/_cacache/content-v2/" in name:
            if stream.read(2) == b"\x1f\x8b":
                base += ".tgz"
            stream.seek(0)
        if base.endswith(ZIP):
            with zipfile.ZipFile(stream) as archive:
                # Go h1 authenticates the entry names and payloads, not ZIP comments.
                for rule in sorted(rules(archive.comment)):
                    yield trail + ("ZIP",), rule
                for info in archive.infolist():
                    for rule in sorted(rules(info.comment) | rules(info.extra)):
                        yield trail + (info.filename,), rule
                    if not proven_members and not info.is_dir():
                        with archive.open(info) as child:
                            yield from inspect(child, info.filename, layers, trail + (info.filename,))
        elif base.endswith((".tar", ".tar.gz", ".tgz")):
            with tarfile.open(fileobj=stream, mode="r|*") as archive:
                for member in archive:
                    if not member.isfile():
                        continue
                    sub = trail + (member.name,)
                    blob = member.name.startswith("blobs/sha256/")
                    layer = blob or member.name.endswith("/layer.tar") or member.name == "layer.tar"
                    with archive.extractfile(member) as child:
                        if layer or member.name.lower().endswith(ZIP):
                            with tempfile.SpooledTemporaryFile(max_size=4 << 20) as tmp:
                                shutil.copyfileobj(child, tmp)
                                tmp.seek(0)
                                if layer and public_layer(tmp, layers):
                                    continue
                                nested = "layer.tar" if blob and tarfile.is_tarfile(tmp) else member.name
                                tmp.seek(0)
                                yield from inspect(tmp, nested, layers, sub)
                        else:
                            yield from inspect(child, member.name, layers, sub)
        else:
            for rule in sorted(scan(stream)):
                yield trail, rule
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error, RuntimeError):
        yield trail, "archivio-illeggibile"


def findings(path, name, layers=((), ()), *, proven_members=False):
    with path.open("rb") as stream:
        yield from inspect(stream, name, layers, proven_members=proven_members)


def check_file(path, name):
    if next(findings(path, name), None):
        raise ValueError("Contenuto non distribuibile")
