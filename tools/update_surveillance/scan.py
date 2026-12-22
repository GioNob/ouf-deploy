"""Private, read-only inputs from the installation and its retained packages."""
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import time

from .core import digest, instant, require


def inventory(component, clock):
    release = component["release"]
    old, live = release["predecessor"], component["observed"]
    require(old["status"] == live["status"] == "READY" and release["oldImage"] == live["imageId"]
            and all(old[k] == live[k] for k in ("cid", "imageId", "frameSha256"))
            and timedelta() <= clock - instant(live["observedAt"]) <= timedelta(hours=1),
            "INVENTORY_DRIFT")
    # Docker save archive. Hash the config bytes, never equate a manifest digest with an image ID.
    with tarfile.open(component["archive"]) as archive:
        names = [entry.name for entry in archive]
        require(len(names) == len(set(names)), "DUPLICATE_ARCHIVE_ENTRY")
        manifest, = json.load(archive.extractfile("manifest.json"))
        raw = archive.extractfile(manifest["Config"]).read()
        require("sha256:" + hashlib.sha256(raw).hexdigest() == live["imageId"], "IMAGE_DRIFT")
        layers = json.loads(raw)["rootfs"]["diff_ids"]
        require(len(layers) == len(manifest["Layers"]), "LAYER_DRIFT")
        for path, expected in zip(manifest["Layers"], layers):
            with archive.extractfile(path) as layer:
                require("sha256:" + hashlib.file_digest(layer, "sha256").hexdigest() == expected, "LAYER_DRIFT")
    result = dict(currentImageId=live["imageId"], baselineFingerprint=live["frameSha256"],
                  observedAt=live["observedAt"], currentVersion=component["version"])
    if "manifest" in component:
        raw = Path(component["manifest"]).read_bytes()
        stamp = "sha256:" + hashlib.sha256(raw).hexdigest()
        require(stamp == live["manifestDigest"] and json.loads(raw)["config"]["digest"] == live["imageId"],
                "OCI_DRIFT")
        result["currentManifestDigest"] = stamp
    return result


def execute(command, cwd=None, exits=(0,)):
    # No Actions credentials in scanner processes or Go subcommands.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "GOPATH",
                                      "GOCACHE", "GOMODCACHE", "TRIVY_CACHE_DIR") if k in os.environ}
    env.update(GOTOOLCHAIN="local", GOFLAGS="-mod=readonly", GIT_TERMINAL_PROMPT="0")
    for attempt in range(3):
        try:
            proc = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                                  timeout=180, check=False, env=env)
            if proc.returncode in exits:
                return proc.stdout.decode()
        except (OSError, subprocess.TimeoutExpired):
            pass
        if attempt != 2:
            time.sleep(2)
    raise ValueError("SCAN_UNAVAILABLE")


def trivy(mode, path, clock):
    require(path, "SCAN_TARGET_REQUIRED")
    args = ["trivy", mode, "--format", "json", "--scanners", "vuln"]
    report = json.loads(execute(args + (["--input"] if mode == "image" else []) + [path]))
    meta = json.loads(execute(["trivy", "version", "--format", "json"]))["VulnerabilityDB"]
    require(timedelta() <= clock - instant(meta["UpdatedAt"]) <= timedelta(days=2)
            and report["Results"], "SCAN_COVERAGE")
    for item in report["Results"]:
        for v in item.get("Vulnerabilities") or ():
            yield v["VulnerabilityID"], v["PkgName"], v["Severity"], v.get("FixedVersion", ""), meta["UpdatedAt"]


def go_findings(directory):
    raw = execute(["govulncheck", "-json", "./..."], directory)
    decoder = json.JSONDecoder()
    raw = raw.strip()
    complete = False
    while raw:
        event, end = decoder.raw_decode(raw)
        raw = raw[end:].strip()
        complete |= "config" in event
        if "finding" in event:
            v = event["finding"]
            yield v["osv"], v["trace"][0]["module"], "UNKNOWN", v.get("fixed_version", ""), ""
    require(complete, "GO_COVERAGE")


def osv(directory):
    data = json.loads(execute(["osv-scanner", "scan", "source", "--format", "json", "-r", directory],
                              exits=(0, 1)))
    for row in data["results"]:
        for package in row["packages"]:
            for v in package.get("vulnerabilities", []):
                yield v["id"], package["package"]["name"], "UNKNOWN", "", ""


def sources(c, clock):
    yield "archive", trivy("image", c["archive"], clock)
    yield "dependencies", trivy("fs", c["source"], clock)
    if (Path(c["source"]) / "go.mod").is_file():
        yield "go", go_findings(c["source"])
    if (Path(c["source"]) / "pom.xml").is_file():
        yield "java", trivy("fs", c.get("javaArtifacts", ""), clock)
    if c.get("osv"):
        yield "osv", osv(c["source"])


def finding(c, result):
    advisory, package, severity, fixed, database = result
    key = advisory + ":" + package
    assessment = c["assessment"].get(key, {})
    grade = assessment.get("severity", severity)
    if grade not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        grade = "MEDIUM"
    return dict(problem=key, type="SECURITY_PATCH", severity=grade, title="Aggiornamento di sicurezza",
                reason=assessment.get("reason", "Verificare applicabilita e impatto sul componente."),
                severityReason=assessment.get("severityReason", "Classificazione preliminare dello scanner"),
                advisoryRefs=[advisory], affectedDependencies=[package],
                evidenceRefs=["scanner:" + digest([advisory, package, severity, fixed])],
                observation={"scannerSeverity": severity, "fixedVersion": fixed, "database": database})


def calendar(c, clock):
    require(c["support"]["revision"] and c["support"]["entries"], "CALENDAR_REQUIRED")
    for row in c["support"]["entries"]:
        require(row["evidenceRefs"] and row["type"] in ("PLATFORM_EOL", "DEPRECATION", "ABANDONMENT",
                "NEW_LIBRARY", "LIBRARY_UPDATE", "PLATFORM_UPDATE"), "SUPPORT_EVIDENCE_REQUIRED")
        if row["type"] == "PLATFORM_EOL":
            instant(row["supportEndsAt"])
        if instant(row["notifyAt"]) <= clock:
            yield {k: v for k, v in row.items() if k != "notifyAt"}
