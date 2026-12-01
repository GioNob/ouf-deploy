"""Read the synthetic profile and the independently pinned Gateway ZIP."""

from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import sys
from zipfile import ZipFile

from tools.semantic_provider_routes.quota_migration import READER_MEMBER


PROFILE_PATH = Path(__file__).with_name("fixtures") / "d107-ci-profile.json"
PROFILE = json.loads(PROFILE_PATH.read_bytes())
QUOTA = {
    name: PROFILE["gateway"]["values"]["gateway.rateLimits.semanticProvider." + name]
    for name in ("count", "timeWindowSeconds")
}


def reader_from_zip(raw):
    with ZipFile(BytesIO(raw)) as archive:
        members = [member for member in archive.infolist() if member.filename == READER_MEMBER]
        if len(members) != 1 or not 0 < members[0].file_size <= 32768:
            raise RuntimeError("D-107 Gateway archive must contain exactly one quota reader")
        return archive.read(members[0])


def gateway_reader():
    path = os.environ.get("OUF_D107_GATEWAY_ARTIFACT")
    expected = os.environ.get("OUF_D107_GATEWAY_ARTIFACT_SHA256", "")
    if not path or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise RuntimeError("D-107 requires an explicit Gateway archive and SHA-256")
    raw = Path(path).read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise RuntimeError("D-107 Gateway archive SHA-256 mismatch")
    return reader_from_zip(raw)


def select_archive(download, expected):
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise RuntimeError("D-107 requires an explicit archive SHA-256")
    if sha256(download).hexdigest() == expected:
        reader_from_zip(download)
        return download
    # Actions may wrap the owner's ZIP in a second archive. Keep its bytes.
    with ZipFile(BytesIO(download)) as envelope:
        matches = []
        for member in envelope.infolist():
            if member.filename.endswith(".zip") and member.file_size <= 16 * 1024 * 1024:
                raw = envelope.read(member)
                if sha256(raw).hexdigest() == expected:
                    matches.append(raw)
        if len(matches) != 1:
            raise RuntimeError("D-107 did not find a unique ZIP with the approved SHA-256")
    reader_from_zip(matches[0])
    return matches[0]


if __name__ == "__main__":
    source, destination, expected = sys.argv[1:]
    Path(destination).write_bytes(select_archive(Path(source).read_bytes(), expected))
