"""One offline owner at a time. Never runs as part of integrated."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile
from urllib.parse import urlsplit

from . import H, fields, load, require
from .vectors import DIRECTORY, verify
from .profile import packaged

REVISIONS = {
    "mcp": "24a2839258aafd54c128dbe9d4057e9c6d102b2f",
    "mock": "5158e85b0a8ed541d7c5c043df9f9bb73e999c0c",
    "gateway": "a28aa4c3099b4046d4d31593ff298d2b9c898aa0",
    "ingestion": "8f3eb22569960533de571feaeca205e6eb6e8a6b",
    "udp": "27c6606769ac862267821c7f7e806ddce033bd3a",
}


REVISIONS["apisix"] = REVISIONS["gateway"]
REVISIONS["iam"] = REVISIONS["gateway"]


def image_id(ref, env):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}", ref), "IMAGE_DIGEST")
    return subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", ref],
                                   env=env, text=True, stderr=subprocess.DEVNULL).strip()


def native(args, root, env):
    """The owner scripts run only in a dedicated Linux fixture without an uplink."""
    require(args.profile and args.profile_hash, "OWNER_PROFILE_REQUIRED")
    cfg = load(args.profile)
    require(H(cfg) == args.profile_hash and cfg["isolatedSynthetic"] is True, "OWNER_PROFILE_PIN")
    require(sys.platform == "linux", "OFFLINE_LINUX_REQUIRED")
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    ipv6 = Path("/proc/net/ipv6_route")
    require(not any(line.split()[1] == "00000000" for line in routes)
            and not (ipv6.exists() and any(line.split()[1] == "00" and line.split()[-1] != "lo"
                     for line in ipv6.read_text().splitlines())), "OFFLINE_LINUX_REQUIRED")
    env.update(DOCKER_HOST="unix:///var/run/docker.sock", DOCKER_CONFIG=str(root / "empty-docker-config"))
    folder = args.profile.resolve().parent
    images = cfg["images"]
    roles = {"udp": "postgres predecessor candidate driver", "ingestion": "postgres predecessor candidate",
             "apisix": "apisix iam", "iam": "apisix iam driver"}
    fields(images, roles[args.owner])
    ids = {k: image_id(v, env) for k, v in images.items()}
    require(all(ids.values()) and len(set(ids.values())) == len(ids), "IMAGE_COLLISION")

    def local(value):
        file = (folder / value).resolve(strict=True)
        require(file.is_relative_to(folder) and file.is_file(), "FIXTURE_PATH")
        return str(file)

    def inspect(container, role):
        require(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", container), "FIXTURE_NAME")
        fmt = '{{.Image}} {{index .Config.Labels "ouf.synthetic"}}'
        found = subprocess.check_output(["docker", "container", "inspect", "--format", fmt, container],
                                        env=env, text=True, stderr=subprocess.DEVNULL)
        require(found.strip() == ids[role] + " true", "FIXTURE_CONTAINER")

    for role in ("postgres", "apisix", "iam"):
        if role in images:
            inspect(cfg[role], role)
    if args.owner == "ingestion":
        values = cfg["parameters"]
        fields(values, "PGHOST PGPORT PGUSER PGDATABASE LOT_TEST_PORT LOT_TEST_NAME")
        require(values["PGHOST"] == "127.0.0.1" and all(type(v) is str for v in values.values()), "LOOPBACK")
        env.update(values, LOT_PREDECESSOR_IMAGE=images["predecessor"], LOT_CANDIDATE_IMAGE=images["candidate"],
                   OUF_LOT_RETURN_FIXTURE="synthetic", PGPASSWORD="synthetic")
        cmd = ["node", "scripts/test-lot-return.mjs"]
    elif args.owner == "udp":
        params = cfg["parameters"]
        fields(params, "network app role database previousSchema predecessorProfile candidateProfile driverProfile")
        doc = dict(params, synthetic=True, postgres=cfg["postgres"],
                   **{k: images[k] for k in ("predecessor", "candidate", "driver")})
        for name in ("predecessorProfile", "candidateProfile", "driverProfile"):
            doc[name] = local(doc[name])
        locations = [line for line in Path(doc["candidateProfile"]).read_text().splitlines()
                     if line.strip().startswith("SPRING_FLYWAY_LOCATIONS")]
        require(locations == ["SPRING_FLYWAY_LOCATIONS=classpath:db/migration,classpath:db/lot"], "FLYWAY")
        path = root / "synthetic.json"
        path.write_text(json.dumps(doc))
        cmd = [sys.executable, "-B", "scripts/test-lot-return.py", str(path)]
    elif args.owner == "apisix":
        path = local(cfg["fixture"])
        fixture = load(path)
        phase = cfg["phase"]
        require(phase in ("before", "after") and fixture["isolatedSynthetic"] is True, "PHASE")
        for case, item in fixture["phases"][phase].items():
            for leg in (item.values() if case in ("below", "exact", "above") else [item]):
                require(urlsplit(leg["url"]).hostname in ("127.0.0.1", "::1"), "LOOPBACK")
        cmd = [sys.executable, "-B", "tests/row_model_native.py", "--isolated-profile", path, "--phase", phase]
    else:
        network = cfg["network"]
        require(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", network) and subprocess.check_output(
            ["docker", "network", "inspect", "--format", "{{.Internal}}", network],
            env=env, text=True).strip() == "true", "INTERNAL_NETWORK")
        cmd = ["docker", "run", "--pull=never", "--rm", "--network", network,
               "--env-file", local(cfg["driverProfile"]), images["driver"], "iam"]
    result = subprocess.run(cmd, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=1200, check=True)
    if args.owner == "udp":
        query = ["docker", "exec", "-e", "PGOPTIONS=-c default_transaction_read_only=on", cfg["postgres"],
                 "psql", "-XAt", "-U", params["role"], "-d", params["database"], "-c",
                 "select to_regclass('ouf_udp.lot_control_ready') is not null"]
        require(subprocess.check_output(query, env=env, text=True).strip() == "t", "LOT_CONTROL_READY")
    if args.owner == "iam":
        checks = json.loads(result.stdout)
        require(all(checks[k] is True for k in ("issuer", "audience", "certificateClient", "trustedSession",
                                                "csrf", "revokedInFlight", "deniedAfterRestart")), "IAM_PROBE")


def snapshot(repo, revision, root):
    require(re.fullmatch("[0-9a-f]{40}", revision), "REVISION")
    path = repo.resolve().as_posix()
    archive = root / "sources.zip"
    subprocess.run(["git", "-c", "safe.directory=" + path, "-C", path, "archive",
                    "--format=zip", "--output=" + str(archive), revision], check=True)
    with zipfile.ZipFile(archive) as z:
        require(z.comment.decode() == revision, "ARCHIVE_REVISION")
        z.extractall(root)


def mock_projection(root, schema, output):
    """Match 39's native HTTP bodies and Go-expanded projections to decision 40."""
    types = {"date": "DATE", "datetime": "DATETIME", "string": "STRING", "integer": "LONG"}
    for example in schema["examples"]:
        body = load(root / example["file"])
        require(H(body) == example["bodyHash"] and body["fieldsSha256"] == example["fieldsSha256"], "MOCK_BODY")
        columns = [dict(ordinal=i, name=f["name"], nativeType=f["type"], dataType=types[f["type"]],
                        nullable=f["nullable"], role="ATTRIBUTE") for i, f in enumerate(body["fields"])]
        api = {k: body[k] for k in ("collection", "schemaVersion", "fieldsSha256")}
        api.update(deltaMode=schema["mode"], pageSize=schema["pageSize"])
        native = dict(unitKind="COLLECTION", recordModel="ONE_ITEM_ONE_SOURCE_OBJECT", columns=columns,
                      keysDeclared=[body["key"]], geometry=body["geometry"], readParameters=dict(api=api))
        name = Path(example["file"]).stem.removeprefix("schema-")
        expected = "VECTOR " + " ".join((name, example["projectionHash"], example["fieldsSha256"]))
        require(H(native) == example["nativeHash"] and expected in output, "MOCK_PROJECTION")


def bench(args):
    units = verify(args.vectors)
    owner = args.owner
    revision = args.revision or REVISIONS[owner]
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "TEMP", "TMP", "HOME", "USERPROFILE",
                                     "LOCALAPPDATA", "GOMODCACHE", "GOCACHE") if k in os.environ}
    env.update(GOWORK="off", GOENV="off", GOPROXY="off", GOTOOLCHAIN="local",
               GOTELEMETRY="off", PYTHONDONTWRITEBYTECODE="1")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        snapshot(args.repo, revision, root)
        if owner in ("mcp", "mock"):
            if owner == "mcp":
                env.update(units, MCP_TEST_ROW_EXCHANGE="1")
                package, test = "./internal/analysis", "TestRowProfileExchange"
            else:
                package, test = ".", "TestSchemaV5Pair"
            pattern = test if owner == "mcp" else "(TestSchemaV5Pair|TestSchemaProjection)"
            result = subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-v",
                                     "-run", "^" + pattern + "$", package], cwd=root,
                                    env=env, text=True, stdout=subprocess.PIPE, check=True)
            require("--- PASS: " + test + " " in result.stdout, "OWNER_TEST_SKIPPED")
            if owner == "mock":
                mock_projection(root, load(args.vectors / "row-model-exchange.json")["mockSchema"], result.stdout)
        elif owner == "gateway":
            if args.dependencies:
                env["PYTHONPATH"] = str(args.dependencies.resolve(strict=True))
            cli = subprocess.check_output([sys.executable, "-B", "-m", "tools.gateway_release_bundle",
                                           "--help"], cwd=root, env=env, text=True)
            require("--include-row-model-exchange" in cli, "MISSING_OPTION")
            # git archive has no HEAD. Pass the exact archive commit to the public generator.
            program = ("from tools.gateway_release_bundle import generate; from pathlib import Path; "
                       "generate(Path('stage'), '" + revision + "', '.github/workflows/synthetic.yml', '1', "
                       "include_row_model_v2=True, include_row_model_exchange=True)")
            subprocess.run([sys.executable, "-B", "-c", program], cwd=root, env=env, check=True)
            bundle = load(root / "stage/bundle.json")
            require(bundle["sourceCommit"] == revision, "PACKAGE_REVISION")
            channels = load(args.vectors / "row-model-exchange.json")["channels"]
            paths = {r["body"].get("uri") for r in bundle["resources"] if r["kind"] == "routes"}
            print("Control paths", sum(c["uri"] in paths for c in channels[:16]), "/ 16")
            packaged(bundle, channels)
        else:
            native(args, root, env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("owner", choices=list(REVISIONS))
    parser.add_argument("repo", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--vectors", type=Path, default=DIRECTORY)
    parser.add_argument("--dependencies", type=Path)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--profile-hash")
    args = parser.parse_args()
    try:
        bench(args)
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as err:
        reason = str(err) if type(err) is ValueError and re.fullmatch("[A-Z_]+", str(err)) else type(err).__name__
        raise SystemExit("HELD " + args.owner + " " + reason) from None
    print(args.owner, args.revision or REVISIONS[args.owner], "SYNTHETIC ONLY")


if __name__ == "__main__":
    main()
