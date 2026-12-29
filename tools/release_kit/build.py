"""The same recipes run twice. Only acquisition may resolve an image or export caches."""
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import zipfile

from .store import encode, files, require, sha

MAVEN = "maven:3.9.11-eclipse-temurin-21"
SDK = "(cd vendor/authorization-sdk && sha256sum -c SOURCE_SHA256SUMS && mvn -B -ntp clean install)"
MVN = "mvn -B -ntp -DskipTests package"
GO = """go mod download
CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /build/ouf-mcp ./cmd/ouf-mcp"""
WHEELS = """req=deploy/authority/requirements-authority.txt
if [ "$offline" = no ]; then
  python -m pip download --only-binary=:all: --require-hashes -r "$req" -d /cache/wheels
fi
python -m pip install --no-index --find-links=/cache/wheels --only-binary=:all: --require-hashes -r "$req"
python -m pip check"""
NPM = "cd tooling && npm ci --no-fund --no-audit --logs-max=0 --cache=/cache/npm"
# Each step specifies image, captured directory and command. @ paths resolve FROM in the recorded source.
RECIPES = {
    "gateway": [(MAVEN, "maven", SDK + "\ncd operational-owner && " + MVN),
                ("@deploy/authority/Dockerfile", "wheels", WHEELS)],
    "ingestion": [("@Dockerfile", "maven", SDK + "\n" + MVN)],
    "udp": [("@Dockerfile", "maven", SDK + "\nmvn -B -ntp -Dtest=UdpIamSecurityConfigurationTest test\n" + MVN)],
    "onboarding": [("@Dockerfile", "maven", SDK.replace("vendor/", "") + "\nbash scripts/ci/package-container.sh")],
    "semantic": [("@Dockerfile", "maven", SDK + "\nmvn -B -ntp -DskipTests dependency:go-offline\n" + MVN),
                 ("node:22-bookworm-slim", "npm", NPM)],
    "mcp": [("@Dockerfile", "go", GO)],
}
EXPORTS = {"semantic": "scripts/ci-docker-maven.sh", "onboarding": "scripts/ci/docker-build-with-maven-cache.sh"}
PRODUCTS = {name: ("ouf-mcp" if name == "mcp" else
                   ("operational-owner/" if name == "gateway" else "") + "target/*.jar")
            for name in RECIPES}
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8"}


def run(*args, env=None, **options):
    return subprocess.run(args, env=ENV | (env or {}), check=True, stderr=options.pop("stderr", subprocess.DEVNULL),
                          stdout=options.pop("stdout", subprocess.PIPE), **options)


def docker(*args, **opts):
    return run("docker", *args, **opts).stdout.decode().strip()


def bases(path):
    refs = re.findall(r"^FROM\s+([^\s]+)", path.read_text(), re.M | re.I)
    require(refs and all("$" not in ref for ref in refs), "FROM non risolvibile")
    return [ref for ref in refs if ref != "scratch" and ref != "build"]


def steps(module, src):
    return [(bases(src / image[1:])[0] if image.startswith("@") else image, cache, command)
            for image, cache, command in RECIPES[module]]


def export(module, src, tmp, pinned):
    if module not in EXPORTS:
        return
    original = src / "Dockerfile"
    raw = original.read_text()
    ref = bases(original)[0]
    require(ref.startswith("maven:"), "Export Maven incompatibile")
    # Keep the tag for the Onboarding script's stage matcher. Pin the actual input by digest.
    original.write_text(raw.replace("FROM " + ref + " ", "FROM " + pinned + " "))
    home = tmp / "home"
    (home / ".m2").mkdir(parents=True)
    (home / ".m2/repository").symlink_to(tmp / "cache/maven", target_is_directory=True)
    args = [original, src] if module == "semantic" else [src]
    try:
        run("bash", src / EXPORTS[module], *args, "--target", "build", "--no-cache",
            "--pull=false", "--tag", "ouf-kit-" + module + ":build", cwd=src,
            env={"HOME": str(home), "CI_MAVEN_REPOSITORY": str(tmp / "cache/maven")},
            stdout=subprocess.DEVNULL)
    finally:
        original.write_text(raw)


def compile_module(module, tmp, images, offline):
    src, cache = tmp / "src", tmp / "cache"
    for ref, kind, cmd in steps(module, src):
        path = cache / kind
        if not offline:
            path.mkdir(parents=True)
            if kind == "maven":
                export(module, src, tmp, images[ref]["pinned"])
        require(path.is_dir() and (not offline or any(path.iterdir())), "Cache mancante " + kind)
        flags = {"offline": "yes" if offline else "no", "GOTOOLCHAIN": "local", "GOMODCACHE": "/cache/go",
                 "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_CACHE_DIR": "1",
                 "MAVEN_ARGS": ("--offline " if offline else "") +
                               "-Dmaven.repo.local=/cache/maven -Dproject.build.outputTimestamp=2000-01-01T00:00:00Z"}
        if offline:
            flags.update(GOPROXY="off", npm_config_offline="true", PIP_NO_INDEX="1")
        print("Ricostruzione" if offline else "Costruzione", module, kind, flush=True)
        run("docker", "run", "--rm", "--pull=never", "--network", "none" if offline else "bridge",
            "--platform", "linux/amd64", "-v", str(src) + ":/build", "-v", str(cache) + ":/cache",
            "-w", "/build", *(arg for k, v in flags.items() for arg in ("-e", k + "=" + v)),
            "--entrypoint", "/bin/sh", images[ref]["imageId"], "-ec", cmd, stdout=subprocess.DEVNULL)
        require(any(files(path)), "Cache vuota " + kind)
    product, = src.glob(PRODUCTS[module])
    require(product.is_file() and not product.is_symlink() and product.stat().st_size, "Prodotto assente")
    return product


def jar_digest(stream):
    """Compare every entry including nested JARs, independent of order, compression and ZIP clocks."""
    entries = {}
    with zipfile.ZipFile(stream) as jar:
        for info in jar.infolist():
            name = info.filename
            require(name not in entries, "Voce JAR duplicata")
            with jar.open(info) as member:
                entries[name] = (jar_digest(io.BytesIO(member.read())) if name.endswith(".jar")
                                 else hashlib.file_digest(member, "sha256").hexdigest())
    require(entries, "JAR vuoto")
    return hashlib.sha256(encode(entries)).hexdigest()


def compare(expected, actual):
    if actual.suffix == ".jar":
        require(jar_digest(expected) == jar_digest(actual), "Contenuto JAR diverso")
    else:
        require(sha(expected) == sha(actual), "Binario diverso")
