"""Run the shipped C CLI with the VM cohort and synthetic application endpoints."""
import base64
from contextlib import nullcontext
from functools import partial
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scenario import ROOT, api, boot_id, cohort, head, load_context, operation_observation, put
from tools.semantic_provider_c import probe as C

SOURCE = ROOT / "source"
ASSETS = ROOT / "c-probe"
INSTALL = ASSETS / "installed"
ENTRYPOINT = SOURCE / "scripts/probe-semantic-provider-c.py"
ENV = {"GATEWAY_BASE_URL": "https://south.test", "SEARCH_PATH": "/search", "FETCH_PATH": "/fetch",
       "TOKEN_ENDPOINT": "https://token.test/token", "CLIENT_ID": "vm", "WORKLOAD_SCOPE": "search fetch",
       "CLIENT_SECRET_FILE": "/run/vm-secret"}
PROFILE = {"schema": "ouf.semantic-provider-installation.v1", "ports": {"adapter": 9443, "southbound": 443},
           "providerNamespaces": [{"namespacePrefixes": ["https://example.test/"]}],
           "networks": {"backend": {"bridge": "vm", "subnets": ["10.64.0.0/24"]}},
           "roles": {"semantic": {"networks": {"backend": {"ipv4": "10.64.0.9"}}},
                     "southbound": {"networks": {"backend": {"ipv4": "10.64.0.10", "aliases": ["south.test"],
                                                            "dnsNames": ["south.test"]}}},
                     "adapter": {"containerName": "adapter.test", "networks": {
                         "relay": {"ipv4": "10.64.1.10", "dnsNames": ["adapter.test"]}}}}}
SEMANTIC_PROFILE = {"fixture": "vm"}
TRANSPORT = {"tableName": "vm-southbound", "transport": [
    {"source": "10.64.0.9", "destination": "10.64.0.10", "port": 443,
     "peerIngress": {"kind": "SEMANTIC_PROFILE", "declaration": SEMANTIC_PROFILE}},
    {"source": "10.64.0.10", "destination": "10.64.1.10", "port": 9443,
     "peerIngress": {"kind": "BRIDGE_PORT", "ifindex": 2}}]}


def binding(path):
    return {"path": str(path), "sha256": api.sha(api.private(path))}


def stage_assets():
    sys.path.insert(0, str(SOURCE / "tests"))
    from test_semantic_b1_acceptance import fixture

    (INSTALL / "source" / Path(C.I.C.RUNTIME).parent).mkdir(parents=True, mode=0o700)
    api.write_once(INSTALL / "wrapper", C.I.wrapper_bytes(sys.executable, INSTALL))
    api.write_once(INSTALL / "source" / C.I.C.RUNTIME, b"VM runtime adapter\n")
    put(INSTALL / "runtime-configuration.json", {"fixture": "g3-c-probe"})
    put(ASSETS / "driver.json", {"profile": {"expectedFootprint": "vm"}})
    api.write_once(ASSETS / "ca.pem", Path("/etc/ssl/certs/ca-certificates.crt").read_bytes())
    put(ASSETS / "profile.json", PROFILE)
    put(ASSETS / "transport.json", TRANSPORT)
    api.write_once(ASSETS / "acceptance.json", C.I.C.ACCEPT.build_acceptance(**fixture()))
    return {k: binding(ASSETS / f"{k}.json") for k in ("acceptance", "transport")}


def fixture_entrypoint():
    """Adapt the surrounding R3/HTTP services, retaining C's plan, apply and child."""
    coordinator, _ = load_context()
    current = head()
    rows = cohort()
    south = rows["southbound"]["id"]
    pid = rows["adapter"]["pid"]
    ns = os.stat(f"/proc/{pid}/ns/net")
    host_ns = os.stat("/proc/self/ns/net").st_ino
    ticks = int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
    peer = {"containerId": rows["adapter"]["id"], "bootId": boot_id(),
            "generation": {"pid": pid, "startTicks": ticks, "namespaceDevice": ns.st_dev,
                           "namespaceInode": ns.st_ino},
            "binding": {"ipv4": "10.64.0.9", "bridge": "vm", "hostIfindex": 1}}
    container = {"Config": {"Env": [f"OUF_SCHEMA_GOV_{k}={v}" for k, v in ENV.items()]}}
    config_path = INSTALL / "runtime-configuration.json"
    config = api.private(config_path)
    spec = {"profile": SEMANTIC_PROFILE, "containerId": south, "table": TRANSPORT["tableName"]}
    cfg = {"candidates": {row["id"]: role for role, row in rows.items()}, "registryRoot": str(INSTALL / "registry"),
           "admissionConfigurations": {south: {"preparerTemplate": {"commands": {"ip": "/usr/bin/ip"},
                                                                   "commandHashes": {"ip": "a" * 64}},
                                               "transportBinding": TRANSPORT}},
           "leaseQuiesce": {"configuration": {"coordinator": {**coordinator, "nftBinding": {}},
                                               "semanticIngress": spec}}}
    driver = INSTALL / "registry" / south / "epochs/1/driver.json"
    epoch = {"authorizationSha256": current["sha256"], "state": "STARTED", "epoch": 1, "bootId": boot_id(),
             "driverHash": binding(driver)["sha256"]}
    runtime = SimpleNamespace(load_configuration=lambda path: (cfg, api.private(path)), verify_files=lambda _: None,
                              operation_modules=lambda _: (None, SimpleNamespace(current=lambda *_: epoch)),
                              authorization_head=lambda *_: current, bound_bytes=api.canonical)

    def observe(args, *, output_exists, **_):
        C.I.output_directory(args.output_directory, INSTALL, custody, absent=not output_exists)
        state = operation_observation()
        state["authorization"]["sequence"] = state["supervisor"]["authorizationSequence"] = current["sequence"]
        state["supervisor"].update(epochs={r: 1 for r in state["candidates"]}, semanticEpoch="a" * 64)
        for candidate in state["candidates"].values():
            candidate["epoch"]["epoch"] = 1
        state["configurationSha256"] = api.sha(config)
        state["tables"] = {role: {"inet": True, "bridge": True} for role in state["candidates"]}
        return state

    def directory(path):
        api.ancestors(Path(path) / "leaf")

    custody = SimpleNamespace(directory=directory, custody=lambda path, _: (api.private(path), None), sync=api.sync)

    class Transport:
        south_context = token_context = None

        def __init__(self, nameserver, ca, budget):
            self.budget = budget
            payload = base64.urlsafe_b64encode(api.canonical({"exp": int(time.time()) + 900})).decode().rstrip("=")
            self.token = f"e30.{payload}.c2ln"

        def addresses(self, host):
            api.need(os.stat("/proc/self/ns/net").st_ino == ns.st_ino != host_ns, "VM_C_PROBE_NETNS")
            return [{"south.test": "10.64.0.10", "token.test": "10.64.0.11"}[host]]

        def tls(self, target):
            return C.metadata(outcome="TLS_VERIFIED")

        def request(self, address, port, host, method, path, body=b"", token=None, *, southbound=False, sni, **_):
            self.budget.begin(southbound)
            self.budget.check_send(time.monotonic() + self.budget.remaining())
            api.need(os.stat("/proc/self/ns/net").st_ino == ns.st_ino, "VM_C_PROBE_NETNS")
            if host == "token.test":
                raw = api.canonical({"access_token": self.token, "token_type": "Bearer", "expires_in": 900,
                                     "scope": ENV["WORKLOAD_SCOPE"]})
                return C.metadata(200, body=raw), raw
            if host == "adapter.test" or sni != host:
                return C.metadata(403), b""
            if token != self.token:
                return C.metadata(401), b""
            if method == "GET":
                return C.metadata(200 if path.startswith("/fetch?") else 404), b""
            raw = b'{"results":{"bindings":[{"resource":{"type":"uri","value":"https://example.test/item"}}]}}'
            return C.metadata(200, body=raw), raw

    with (patch.object(C.R, "observe", observe), patch.object(C.I, "native_switch", return_value=custody),
          patch.object(C.I, "installed_runtime_hashes", return_value={api.sha(b"VM runtime adapter\n")}),
          patch.object(C.I, "compiled", return_value=runtime),
          patch.object(C, "current_semantic", return_value=(peer, container)),
          patch.object(C, "proc_read", return_value=b"nameserver 127.0.0.11\n"),
          patch.object(C, "suite", partial(C.suite, transport_factory=Transport, secret_reader=lambda *_: b"vm-fixture"))):
        runpy.run_path(str(ENTRYPOINT), run_name="__main__")


def cli(source, output, *mode):
    argv = [sys.executable, "-I", "-B", __file__, *mode, "--install-root", str(INSTALL),
            "--output-directory", str(output), "--docker-socket", "unix:///var/run/docker.sock"]
    for name, path in {"inputs": source, "wrapper": INSTALL / "wrapper", "installation-profile": ASSETS / "profile.json",
                       "southbound-ca": ASSETS / "ca.pem"}.items():
        argv.extend([f"--{name}", str(path), f"--{name}-sha256", binding(path)["sha256"]])
    for name in ("docker", "systemctl", "nft"):
        path = Path(shutil.which(name)).resolve(strict=True)
        argv.extend([f"--{name}", str(path), f"--{name}-sha256", api.sha(path.read_bytes())])
    run = subprocess.run(argv, capture_output=True, timeout=40)
    return {"exitCode": run.returncode, "report": api.document(run.stdout)}


def run_phase(coordinator, phase, previous=None):
    if previous is None:
        south = cohort()["southbound"]["id"]
        driver = INSTALL / "registry" / south / "epochs/1/driver.json"
        driver.parent.mkdir(parents=True)
        api.write_once(driver, api.private(ASSETS / "driver.json"))
    index = ASSETS / f"{phase}-inputs.json"
    files = dict.fromkeys(C.I.C.DATA_INPUTS)
    files.update(coordinator=coordinator["ownerConfiguration"], coordinationJournal=binding(coordinator["journalPath"]),
                 acceptance=binding(ASSETS / "acceptance.json"), installationProfile=binding(ASSETS / "profile.json"))
    put(index, {"schema": "ouf.semantic-provider-r3-inputs.v1", "files": files})
    snapshots = Path("/etc/ouf/deploy-snapshots")
    snapshots.mkdir(mode=0o700, parents=True, exist_ok=True)
    output = snapshots / ("semantic-provider-c-probe-20000101T00000" + ("1Z" if previous else "0Z"))
    evidence = {}
    if previous:
        evidence["staleInputs"] = cli(ASSETS / "pre-inputs.json", output, "--plan")
        evidence["stalePlan"] = cli(index, output, "--apply", "--plan-sha256", previous["plan"]["report"]["planSha256"])

    def held(key, reason):
        run = evidence[key]
        report = run["report"]
        return (run["exitCode"] == 1 and report.get("status") == "HELD" and report.get("reason") == reason
                and report["secretsRead"] == report["southboundHttpRequests"] == 0)

    # A probe must be able to inspect a stable journal while another owner holds the lock.
    with (nullcontext() if previous else api.lock(coordinator["commonLockPath"])):
        plan = evidence["plan"] = cli(index, output, "--plan")
    report = plan["report"]
    evidence["kernel"] = report.get("observation", {}).get("leaseKernel", {})
    evidence["passed"] = False
    if (plan["exitCode"] != 0 or report["status"] != "PLAN_READY" or output.exists()
            or report["secretsRead"] != 0 or report["southboundHttpRequests"] != 0):
        return evidence
    applied = evidence["apply"] = cli(index, output, "--apply", "--plan-sha256", report["planSha256"])
    result = applied["report"]
    evidence["passed"] = (applied["exitCode"] == 0 and result["status"] == "C_PROBE_PASSED"
                          and result["r3Unchanged"] and result["secretsRead"] == 1
                          and result["southboundHttpRequests"] == 7 and set(result["cases"]) == set(C.CASES)
                          and api.document(api.private(output / "result.json")) == result
                          and api.document(api.private(output / "probe-claim.json"))["planSha256"] == report["planSha256"]
                          and (previous is None or (held("staleInputs", "C_R3_JOURNAL_HASH_DRIFT")
                                                    and held("stalePlan", "C_PLAN_DIGEST_CHANGED"))))
    return evidence


if __name__ == "__main__":
    fixture_entrypoint()
