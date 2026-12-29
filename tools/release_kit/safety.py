"""Reject credentials and CI dumps, including compressed release payloads."""
from pathlib import PurePosixPath
import re
import tarfile
import tempfile
import zipfile
import shutil

SENSITIVE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----\s+[A-Za-z0-9+/]{20}"
    rb"|AGE-SECRET-KEY-1[A-Z0-9]{32}|\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,}"
    rb"|\bAKIA[A-Z0-9]{16}\b|https?://[^\s/:@]{1,128}:[^\s/@]{1,128}@"
    rb"|(?m:(?:^[ \t]*(?:export[ \t]+)?|[\"'])(?:CI|GITHUB_[A-Z0-9_]+|RUNNER_[A-Z0-9_]+|ACTIONS_[A-Z0-9_]+)"
    rb"(?:=|[\"'][ \t]*:[ \t]*[\"'])[A-Za-z0-9_/.+:~-]+)"
    rb"|(?im:(?:^|[\"'])\s*(?:export[ \t]+)?(?:[A-Z0-9_]*_)?(?:TOKEN|PASSWORD|SECRET|API_KEY|PRIVATE_KEY|_authToken)"
    rb"[\"']?[ \t]*[=:][ \t]*[\"']?[A-Za-z0-9+/_.~-]{6,}[ \t]*[\"']?[ \t]*(?:$|[,}]))"
    rb"|(?i:Authorization:\s*Bearer\s+[A-Za-z0-9._~-]{20,})"
)
DENY = {".env", ".npmrc", ".netrc", ".pypirc", "credentials", "id_rsa", "id_ed25519",
        "github_env", "docker.config.json", "settings-security.xml"}


HINTS = (b"private key", b"age-secret", b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github",
         b"akia", b"runner_", b"actions_", b"ci=", b'"ci"', b"'ci'", b"token", b"password", b"secret",
         b"api_key", b"private_key", b"authorization:")


def check_bytes(data):
    lower = data.lower()
    if (any(h in lower for h in HINTS) or (b"://" in data and b"@" in data)) and SENSITIVE.search(data):
        raise ValueError("Materiale riservato o ambiente CI")


def scan(stream):
    tail = b""
    while chunk := stream.read(1024 * 1024):
        check_bytes(tail + chunk)
        tail = chunk[-1024:]


def inspect(stream, name, depth=0):
    base = PurePosixPath(name).name.lower()
    if depth > 8 or base in DENY or base.endswith((".p12", ".pfx", ".key", ".env")):
        raise ValueError("Contenuto non distribuibile")
    if "/npm/_cacache/content-v2/" in name:
        # npm addresses its compressed packages by hash, without a .tgz suffix.
        if stream.read(2) == b"\x1f\x8b":
            base += ".tgz"
        stream.seek(0)
    if base.endswith((".zip", ".whl", ".jar", ".pyz")):
        with zipfile.ZipFile(stream) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    with archive.open(info) as child:
                        inspect(child, info.filename, depth + 1)
    elif base.endswith((".tar", ".tar.gz", ".tgz")):
        with tarfile.open(fileobj=stream, mode="r|*") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                with archive.extractfile(member) as child:
                    # Docker save may store gzipped layers under content hashes.
                    if member.name.startswith("blobs/sha256/"):
                        with tempfile.SpooledTemporaryFile(max_size=4 << 20) as tmp:
                            shutil.copyfileobj(child, tmp)
                            tmp.seek(0)
                            if tarfile.is_tarfile(tmp):
                                tmp.seek(0)
                                inspect(tmp, "layer.tar", depth + 1)
                            else:
                                tmp.seek(0)
                                scan(tmp)
                    elif member.name.endswith((".jar", ".zip", ".whl", ".pyz")):
                        with tempfile.SpooledTemporaryFile(max_size=4 << 20) as tmp:
                            shutil.copyfileobj(child, tmp)
                            tmp.seek(0)
                            inspect(tmp, member.name, depth + 1)
                    else:
                        inspect(child, member.name, depth + 1)
    else:
        scan(stream)


def check_file(path, name):
    with path.open("rb") as stream:
        inspect(stream, name)
