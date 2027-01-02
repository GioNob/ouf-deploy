"""Build the single offline D-228 archive from the checkout and the local R3 pin."""
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def delivery():
    runbook = (ROOT / "ops/vps/r3-operate.sh").read_text(encoding="utf-8")
    pins = dict(re.findall(r"^(C|P|DOCKER_SHA|NFT_SHA)=([a-f0-9]+)$", runbook, re.M))
    files = pins["files"] = dict(re.findall(r"^  fetch (\S+) ([a-f0-9]{64})$", runbook, re.M))
    if not files or not re.fullmatch("[a-f0-9]{40}", pins["C"]):
        raise ValueError("Manifest R3 mancante")
    archive = subprocess.check_output(["git", "--no-lazy-fetch", "--no-replace-objects", "archive",
                                       pins["C"], "--", *files], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(archive)) as source:
        for path, digest in files.items():
            raw = source.extractfile(path).read()
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("Pin R3 diverso per " + path)
            yield path, raw
    yield "r3-pins.json", json.dumps(pins, sort_keys=True).encode()
    for path in ["scripts/ouf-rilasci", "scripts/ouf-spegni", "scripts/ouf-accendi", "scripts/ouf-r3-metti-al-sicuro",
                 "ops/vps/ouf-power.json", "ops/vps/ouf-power.example.json",
                 "ops/vps/systemd/ouf-accendi.service", "docs/OUF_ACCENDI_SPEGNI.md",
                 *("tools/platform_restart/" + m + ".py" for m in
                   ("__init__", "controller", "profile", "docker", "identity", "power", "power_engine",
                    "power_units", "power_r3", "power_boot", "register")),
                 *("tools/module_release/" + m + ".py" for m in
                   ("__init__", "frame", "contract", "public_output", "fingerprints", "history", "messages", "supervised_gate"))]:
        yield path, (ROOT / path).read_bytes().replace(b"\r\n", b"\n")


def build(dest):
    package = io.BytesIO()
    with tarfile.open(fileobj=package, mode="w") as archive:
        for path, raw in delivery():
            member = tarfile.TarInfo("ouf-power/" + path)
            member.size = len(raw)
            member.mode = 0o755 if path.startswith("scripts/ouf-") else 0o600
            archive.addfile(member, io.BytesIO(raw))
    import gzip
    result = gzip.compress(package.getvalue(), mtime=0)
    dest.write_bytes(result)
    print(hashlib.sha256(result).hexdigest(), dest)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
