"""Inspect our files and archive members. Diagnostics never contain matched bytes."""
import gzip
import hashlib
import io
from pathlib import PurePosixPath
import re
import shutil
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib

from .gitproof import blob_id

SENSITIVE = re.compile(
    rb"(?P<chiave>-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----\s+[A-Za-z0-9+/]{20})"
    rb"|(?P<age>AGE-SECRET-KEY-1[A-Z0-9]{32})|(?P<github>\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})"
    rb"|(?P<aws>\bAKIA[A-Z0-9]{16}\b)|(?P<url>https?://[^\s/:@]{1,128}:[^\s/@]{1,128}@)"
    rb"|(?P<ambiente_ci>(?m:(?:^[ \t]*(?:export[ \t]+)?|[\"'])(?:CI|GITHUB_[A-Z0-9_]+|RUNNER_[A-Z0-9_]+|ACTIONS_[A-Z0-9_]+)"
    rb"(?:=|[\"'][ \t]*:[ \t]*[\"'])[A-Za-z0-9_/.+:~-]+))"
    rb"|(?P<credenziale>(?im:(?:^|[\"'])[ \t]*(?:export[ \t]+)?(?:[A-Z0-9_]*_)?(?:TOKEN|PASSWORD|SECRET|API_KEY|PRIVATE_KEY|_authToken)"
    rb"[\"']?[ \t]*[=:][ \t]*[\"']?[A-Za-z0-9+/_.~-]{6,}[ \t]*[\"']?[ \t]*(?=\r?$|[,}]))"
    rb"|(?i:<password>\s*[^<\s][^<]*</password>|(?:_authToken|_auth|_password)[ \t]*=[ \t]*\S+))"
    rb"|(?P<bearer>(?i:Authorization:\s*Bearer\s+[A-Za-z0-9._~-]{20,}))"
)
DENY = {".env", ".npmrc", ".netrc", ".pypirc", "credentials", "id_rsa", "id_ed25519",
        "github_env", "docker.config.json", "settings-security.xml"}
HINTS = (b"private key", b"age-secret", b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github",
         b"akia", b"runner_", b"actions_", b"ci=", b'"ci"', b"'ci'", b"token", b"password", b"secret",
         b"api_key", b"private_key", b"authorization:", b"_auth")
ZIP = (".zip", ".whl", ".jar", ".pyz")
ARCHIVE_ERRORS = (zipfile.BadZipFile, tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error, RuntimeError)
REFERENCE = re.compile(rb"(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_][\w.]*\}|\{\{\s*\.?[A-Za-z_][\w.]*\s*\}\})")


def reference(data, match, name):
    """Recognize syntax, never a list of example passwords or trusted paths."""
    value = match[0].strip()
    if match.lastgroup == "credenziale":
        if value.lower().startswith(b"<password>"):
            return REFERENCE.fullmatch(value[10:-11].strip())
        if b"=" in value:
            rhs = value.partition(b"=")[2].strip()
            if len(rhs) >= 2 and rhs[:1] in (b'"', b"'") and rhs[:1] == rhs[-1:]:
                return REFERENCE.fullmatch(rhs[1:-1])
            if REFERENCE.fullmatch(rhs):
                return True
            # A bare Go identifier assigned from an earlier local declaration.
            if name.endswith(".go") and re.fullmatch(rb"[A-Za-z_]\w*", rhs):
                before = data[:match.start()]
                return (before.count(b"`") % 2 == 0 and
                        re.search(rb"\b" + re.escape(rhs) + rb"\s*(?:,\s*\w+\s*)*:=|\bvar\s+" +
                                  re.escape(rhs) + rb"\b", before))
        if re.fullmatch(rb"""["']\w+:["']\+\w+""", value):
            return True
        if re.fullmatch(rb"""["']secret://[\w.-]+["']""", value):
            return True
    return False


def rules(data, name=""):
    lower = data.lower()
    if any(h in lower for h in HINTS) or (b"://" in data and b"@" in data):
        return {match.lastgroup for match in SENSITIVE.finditer(data) if not reference(data, match, name)}
    return set()


def label(name):
    # Paths can themselves contain a token, a URL with userinfo or a CI command.
    if rules(name.encode()) or re.search(r"[\x00-\x1f=:]|(?i:gh[pousr]_|github_pat_|AKIA[A-Z0-9]{16})", name):
        return "[percorso oscurato]"
    return name


def check_bytes(data):
    if rules(data):
        raise ValueError("Materiale riservato o ambiente CI")


def scan(stream, name=""):
    result = set()
    tail = b""
    while chunk := stream.read(1024 * 1024):
        result.update(rules(tail + chunk, name))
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


def local_extra(stream, info):
    # ZipInfo.extra is from the central directory. The local header can differ.
    stream.seek(info.header_offset)
    header = stream.read(30)
    if len(header) != 30 or header[:4] != b"PK\x03\x04":
        raise zipfile.BadZipFile()
    name_size, extra_size = struct.unpack_from("<HH", header, 26)
    stream.seek(name_size, 1)
    data = stream.read(extra_size)
    if len(data) != extra_size:
        raise zipfile.BadZipFile()
    return data


def extra_rules(data):
    # Each ZIP extra field has a binary id and length before its payload.
    # Also inspect the raw bytes, including any malformed tail.
    result = rules(data)
    offset = 0
    while offset + 4 <= len(data):
        size = struct.unpack_from("<H", data, offset + 2)[0]
        offset += 4
        result.update(rules(data[offset:offset+size]))
        offset += size
    return result


def inspect_member(child, name, size, layers, trail, members, git_blobs=None, *, layer=False, blob=False):
    # The length only avoids unnecessary copies. A name, CRC or advertised
    # digest never proves a payload. Buffer one member, spilling to disk.
    candidates = members.get(size) if members else None
    git_candidates = git_blobs.get(size) if git_blobs else None
    with io.BufferedReader(child) as reader:
        zipped = reader.peek(4)[:4] in (b"PK\x03\x04", b"PK\x05\x06")
        if not (candidates or git_candidates or layer or zipped or name.lower().endswith(ZIP)):
            yield from inspect(reader, name, layers, trail, members=members, git_blobs=git_blobs)
            return
        with tempfile.SpooledTemporaryFile(max_size=4 << 20) as tmp:
            shutil.copyfileobj(reader, tmp)
            actual = tmp.tell()
            tmp.seek(0)
            if git_candidates and actual == size:
                if blob_id(tmp, actual) in git_candidates:
                    return
                tmp.seek(0)
            if candidates:
                if hashlib.file_digest(tmp, "sha256").hexdigest() in candidates:
                    return
                tmp.seek(0)
            if layer and public_layer(tmp, layers):
                return
            nested = "layer.tar" if blob and tarfile.is_tarfile(tmp) else name
            tmp.seek(0)
            yield from inspect(tmp, nested, layers, trail, members=members, zipped=zipped, git_blobs=git_blobs)


def inspect(stream, name, layers=((), ()), trail=(), *, proven_members=False, members=None, zipped=False,
            git_blobs=None):
    base = PurePosixPath(name).name.lower()
    if base in DENY or base.endswith((".p12", ".pfx", ".key", ".env")):
        yield trail, "nome-riservato"
    try:
        if "/npm/_cacache/content-v2/" in name:
            if stream.read(2) == b"\x1f\x8b":
                base += ".tgz"
            stream.seek(0)
        if zipped or base.endswith(ZIP):
            with zipfile.ZipFile(stream) as archive:
                # Go h1 authenticates the entry names and payloads, not ZIP comments.
                for rule in sorted(rules(archive.comment)):
                    yield trail + ("ZIP",), rule
                for info in archive.infolist():
                    sub = trail + (info.filename,)
                    metadata = rules(info.comment) | extra_rules(info.extra)
                    try:
                        metadata.update(extra_rules(local_extra(stream, info)))
                        for rule in sorted(metadata):
                            yield sub, rule
                        if stat.S_ISLNK(info.external_attr >> 16):
                            yield sub, "link"
                        elif not proven_members and (not info.is_dir() or info.file_size):
                            with archive.open(info) as child:
                                yield from inspect_member(child, info.filename, info.file_size,
                                                          layers, sub, members, git_blobs)
                    except ARCHIVE_ERRORS:
                        # The next ZIP member is independently addressable.
                        yield sub, "archivio-illeggibile"
        elif base.endswith((".tar", ".tar.gz", ".tgz")):
            with tarfile.open(fileobj=stream, mode="r|*") as archive:
                for member in archive:
                    if not member.isfile():
                        continue
                    sub = trail + (member.name,)
                    blob = member.name.startswith("blobs/sha256/")
                    layer = blob or member.name.endswith("/layer.tar") or member.name == "layer.tar"
                    with archive.extractfile(member) as child:
                        yield from inspect_member(child, member.name, member.size, layers, sub,
                                                  members, git_blobs, layer=layer, blob=blob)
        else:
            for rule in sorted(scan(stream, name)):
                yield trail, rule
    except ARCHIVE_ERRORS:
        yield trail, "archivio-illeggibile"


def findings(path, name, layers=((), ()), *, proven_members=False, members=None, git_blobs=None):
    with path.open("rb") as stream:
        yield from inspect(stream, name, layers, proven_members=proven_members, members=members, git_blobs=git_blobs)


def check_file(path, name):
    if next(findings(path, name), None):
        raise ValueError("Contenuto non distribuibile")
