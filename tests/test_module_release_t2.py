"""T2 examples through offline install, bundle, release and return fixtures."""
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
from http.server import BaseHTTPRequestHandler
from io import StringIO
import json
import os
from pathlib import Path
import re
import shutil
from socketserver import TCPServer
import ssl
import subprocess
import sys
import tempfile
from textwrap import dedent
from threading import Thread
import unittest
from unittest.mock import patch
import zipfile

import test_module_release as fixture
import test_gateway_release as gateway
from test_mcp_image_swap import bundle as mcp_artifact
from test_module_install import Engine as InstallEngine, setup_profile
from test_module_release_readiness_tls import make_certificates
from test_module_release_ready_return import DeltaEngine
from tools.module_release import dossier, frame, frame_spec, install_operation, operation, return_operation, transport
from tools.module_release.contract import package


MODULES = ("gateway-iam-adapter", "gateway-authority")
HOST = "services.bindings.ouf-gateway-analysis-mandates"
PORT = "services.ports.ouf-gateway-analysis-mandates"
EXAMPLES = fixture.ROOT / "config/module-release"
RUN_LIMITS = "OUF_ANALYSIS_RUN_LIMITS"
RUN_ENABLED = "OUF_ANALYSIS_RUN_ENABLED"


def example(name):
    return json.loads((EXAMPLES / (name + ".example.json")).read_bytes())


def fixture_path(path):
    label = re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-")
    return "/t2-fixture/" + label


class GatewayEngine(InstallEngine):
    def api(self, method, endpoint, **kwargs):
        result = super().api(method, endpoint, **kwargs)
        if endpoint == "/networks/example-net":
            result["IPAM"]["Config"] = [{"Subnet": "127.0.0.0/24", "Gateway": "127.0.0.1"}]
        return result


class GatewayReadiness(BaseHTTPRequestHandler):
    def do_GET(self):
        cert = self.connection.getpeercert()
        names = [value for rdn in cert["subject"] for key, value in rdn if key == "commonName"]
        if self.path != "/health/ready":
            self.send_response(404)
        elif names != [self.server.probe_principal]:
            self.send_response(403)
        else:
            self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


class McpEngine(DeltaEngine):
    def start(self, cid):
        super().start(cid)
        self.docs[cid]["State"]["StartedAt"] = str(len(self.events))


class T2Release(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inbox = self.directory("inbox")
        self.key = self.root / "fingerprint"
        self.key.touch(mode=0o600)
        self.key.write_bytes(os.urandom(32))
        self.files = {}
        self.enterContext(patch.object(frame_spec, "bind_facts", side_effect=self.bind_facts))
        self.enterContext(patch.object(dossier, "mounted", side_effect=lambda bind: self.files[bind["source"]]))

    def directory(self, name):
        path = self.root / name
        path.mkdir()
        return path

    def bind_facts(self, entry, roots, *, profile, **ownership):
        mount = frame_spec.bind_shape(entry, roots, profile)
        facts = {"ino": 42}
        if "sha256" in entry:
            actual = fixture.sha(self.files[entry["source"]])
            self.assertEqual(actual, entry["sha256"])
            facts["sha256"] = actual
        return mount, facts

    def materialize_binds(self, binds):
        for row in binds:
            row.update(source=fixture_path(row["source"]), target=fixture_path(row["target"]))
            if "sha256" in row:
                self.files[row["source"]] = row["source"].encode()
                row["sha256"] = fixture.sha(self.files[row["source"]])

    def local_paths(self, module):
        return dict(inbox=str(self.inbox), journal=str(self.directory(module)),
                    dockerSocket=str(self.root / "docker.sock"), nsenter=str(self.root / "nsenter"),
                    fingerprintKeyFile=str(self.key))

    def gateway_profile(self, module, address, port, pem):
        p = example(module)
        shared = json.loads((fixture.ROOT / "docs/privileged-executor.example.json").read_bytes())
        # The committed transport profile pins the reviewed CI ZIP; the policy example keeps placeholders.
        template = shared["modules"][module]
        self.assertEqual({k: v for k, v in template.items() if k != "ci"}, {k: v for k, v in p.items() if k != "ci"})
        self.assertEqual(template["ci"].keys(), p["ci"].keys())
        self.assertEqual({k: template["ci"][k] for k in ("workflow", "artifactPrefix")},
                         {k: p["ci"][k] for k in ("workflow", "artifactPrefix")})
        host = module + ".fixture.invalid"
        ready = p["readiness"]
        values = {ready["tls"]["address"]: address, ready["port"]: str(port)}
        p.update(self.local_paths(module), container=module, retainedName=module + "-retained",
                 failedName=module + "-returned", networks={"example-net": {"ipv4": address, "aliases": [host]}})
        ready.update(port=port, attempts=2)
        ready["tls"].update(address=address, serverName=host, caFile=str(pem / "ca.pem"),
                            clientCertFile=str(pem / "client.pem"), clientKeyFile=str(pem / "client.key"))
        section = p["install"]
        section.update(groupAdd=["1201"], failedName=module + "-isolated", bindRoots=["/t2-fixture"])
        certificates = {fixture_path("<file host " + label + ">"): pem / file for label, file in (
            ("certificato server listener", "server.pem"), ("chiave server listener", "server.key"),
            ("CA client listener", "ca.pem"))}
        self.materialize_binds(section["binds"])
        for row in section["binds"]:
            if row["source"] in certificates:
                self.files[row["source"]] = certificates[row["source"]].read_bytes()
                row["sha256"] = fixture.sha(self.files[row["source"]])
        section["tmpfs"][0]["options"] = section["tmpfs"][0]["options"].replace("<dimensione tmpfs>", "8m")
        settings = dict(OUF_HOST_PROCESSES="1", OUF_HOST_THREADS="8", OUF_HOST_CONNECTIONS="8",
                        OUF_HOST_IDENTITY_FIELD="subject-cn", OUF_HOST_PROBE_PRINCIPAL="client")
        for row in section["env"]:
            value = row["value"]
            if value.startswith("<file container "):
                row["value"] = fixture_path(value)
            elif value in values:
                row["value"] = values[value]
            else:
                row["value"] = settings[row["name"]]
        p["ci"].update(repository="fixture/ouf-api-gateway", pullRequest=2, sourceCommit="b" * 40, sourceTree="c" * 40,
                       imageName="fixture-gateway", manifestSchema="ouf.fixture-tested-image.v1",
                       runId=15, runAttempt=1, artifactId=17)
        return p, certificates

    def gateway_probe(self, profile, doc, server, certificates):
        # Start the fixture listener from the installed frame, including its RO file references.
        env = dict(entry.split("=", 1) for entry in doc["Config"]["Env"])
        self.assertEqual((env["OUF_HOST_ADDRESS"], int(env["OUF_HOST_PORT"])), server.server_address)
        self.assertEqual([int(env["OUF_HOST_" + name]) for name in ("PROCESSES", "THREADS", "CONNECTIONS")], [1, 8, 8])
        self.assertEqual(env["OUF_HOST_IDENTITY_FIELD"], "subject-cn")
        server.probe_principal = env["OUF_HOST_PROBE_PRINCIPAL"]
        mounts = {m["Destination"]: certificates[m["Source"]] for m in doc["Mounts"]
                  if not m["RW"] and m["Source"] in certificates}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(mounts[env["OUF_HOST_CERT_FILE"]], mounts[env["OUF_HOST_KEY_FILE"]])
        context.load_verify_locations(cafile=mounts[env["OUF_HOST_CLIENT_CA_FILE"]])
        context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        run = subprocess.run

        def on_loopback(args, **kwargs):
            self.assertEqual(args[:4], [profile["nsenter"], "--target", str(doc["State"]["Pid"]), "--net"])
            return run(args[4:], **kwargs)

        try:
            with patch.object(subprocess, "run", side_effect=on_loopback):
                status, body = operation.Docker(profile).probe(doc)
            self.assertEqual((status, body), (204, b""))
            return status, body
        finally:
            server.shutdown()
            thread.join()

    def deliver_gateway(self, profile, raw):
        ci = profile["ci"]
        prefix = "repos/" + ci["repository"]
        repo = {"full_name": ci["repository"]}
        head = ci["sourceCommit"]
        run = dict(id=15, status="completed", conclusion="success", event="pull_request",
                   path=".github/workflows/ci.yml", run_attempt=1, repository=repo, head_repository=repo,
                   head_sha=head, pull_requests=[{"number": ci["pullRequest"], "head": {"sha": head}}])
        item = dict(id=17, expired=False, workflow_run={"id": 15, "head_sha": head},
                    name="gateway-authority-image-15", digest="sha256:" + ci["zipSha256"])
        commits = {head: dict(sha=head, tree={"sha": ci["sourceTree"]}),
                   fixture.TESTED: dict(sha=fixture.TESTED, tree={"sha": ci["sourceTree"]}, parents=[{"sha": head}])}

        def github(path, output=None):
            if output is not None:
                self.assertEqual(path, prefix + "/actions/artifacts/17/zip")
                output.write(raw)
                return None
            documents = {prefix + "/actions/runs/15": run, prefix + "/actions/artifacts/17": item}
            documents.update({prefix + "/git/commits/" + sha: commit for sha, commit in commits.items()})
            return documents[path]

        module = profile["module"]
        path = self.root / (module + "-transport.json")
        path.write_text(json.dumps(profile), encoding="utf-8")
        with patch.object(transport, "github", side_effect=github), redirect_stdout(StringIO()) as output:
            transport.main(["--module", module, str(path), "15", "17", str(self.inbox)])
        receipt = json.loads(output.getvalue())
        self.assertEqual(receipt["zipSha256"], ci["zipSha256"])
        self.assertIn(ci["imageId"], receipt["verifiedImageIds"])

    def install_gateways(self):
        publisher = self.directory("publisher")
        engines = []
        inventory = {}
        for i, module in enumerate(MODULES, start=3):
            pem = self.directory(module + "-pem")
            make_certificates(pem, module + ".fixture.invalid")
            with TCPServer((f"127.0.0.{i}", 0), GatewayReadiness) as server:
                profile, certificates = self.gateway_profile(module, *server.server_address, pem)
                if engines:
                    profile["ci"].update(ci)
                else:
                    image = fixture.artifact(profile, publisher)
                    ci = profile["ci"]
                    raw = (publisher / (ci["zipSha256"] + ".zip")).read_bytes()
                self.deliver_gateway(profile, raw)
                with patch.object(fixture, "OLD", str(i) * 64):
                    rt = GatewayEngine(profile, image)
                    rt.docs = inventory
                    plan = install_operation.plan(profile, rt)
                    self.assertEqual(plan["status"], "PLANNED", plan)
                    with patch.object(rt, "probe", side_effect=lambda doc: self.gateway_probe(profile, doc, server, certificates)) as probe:
                        receipt = install_operation.apply(profile, plan["planSha256"], rt)
                    probe.assert_called_once()
            self.assertEqual(receipt["status"], "READY", receipt)
            self.assertEqual(receipt["readyHttp"], 204)
            doc = rt.inspect(receipt["cid"])
            self.assertEqual(doc["Config"]["User"], "65532:65532")
            self.assertTrue(doc["HostConfig"]["ReadonlyRootfs"])
            self.assertEqual(doc["HostConfig"]["GroupAdd"], ["1201"])
            self.assertIn("/tmp", doc["HostConfig"]["Tmpfs"])
            self.assertEqual([mount["Destination"] for mount in doc["Mounts"] if mount["RW"]],
                             [profile["install"]["binds"][0]["target"]])
            engines.append((profile, rt, receipt))
        self.assertEqual(len(inventory), 2)
        return engines

    def publish_bundle(self, installed):
        authority, engine, receipt = installed[-1]
        # The receipt carries the digest of the reviewed network/port rather than duplicating the binding.
        install_plan = operation.read(Path(authority["journal"]) / receipt["planSha256"], "plan.json")
        self.assertEqual(operation.digest(install_plan), receipt["planSha256"])
        review = install_plan["review"]
        binding = review["networks"]["example-net"]
        host, = binding["aliases"]
        live = engine.inspect(receipt["cid"])["NetworkSettings"]["Networks"]["example-net"]
        self.assertIn(host, live["Aliases"])
        self.assertEqual(live["IPAddress"], binding["ipv4"])
        values = {HOST: host, PORT: review["readiness"]["port"]}
        node = {"host": {"$installation": HOST}, "port": {"$installation": PORT}, "weight": 1}
        upstream = {"type": "roundrobin", "scheme": "https", "nodes": [node]}
        rows = [gateway.row("routes", "t2", {"uri": "/t2", "upstream": upstream})]
        ci, raw = gateway.artifact(rows, declarations=[{"name": HOST, "type": "string"},
                                                       {"name": PORT, "type": "integer"}])
        admin = gateway.MemoryAdmin()
        predecessor = deepcopy(admin.data)
        cfg = {"gateway": {"values": values}, "commit": gateway.REQ["commit"]}
        journal = self.directory("gateway")
        self.enterContext(patch.object(gateway.operation, "package",
                                     side_effect=lambda profile, *_: (ci, gateway.bundle.verify(raw, ci, profile["values"]))))
        self.enterContext(patch.object(gateway.operation, "connect",
                                     side_effect=lambda _: nullcontext((admin, dict(cid="fixture-generation", pid=1)))))
        self.enterContext(patch.object(gateway.store, "trusted", side_effect=lambda path, **_: path))
        self.enterContext(patch.object(gateway.store, "sync_dir"))

        def phase(req):
            gateway.mandate.validate(req, cfg)
            return gateway.operation.GatewayRelease(cfg, journal, req).execute("fixture-review", "fixture-token")

        plan = phase(gateway.REQ)
        receipt = phase(dict(gateway.REQ, phase="apply", digest=plan["digest"]))
        self.assertEqual(receipt["status"], "APPLIED")
        self.assertEqual(admin.data["routes", "t2"]["upstream"]["nodes"],
                         [{"host": values[HOST], "port": values[PORT], "weight": 1}])

        def revert():
            req = dict(operation="gateway-release", phase="return", commit=cfg["commit"], run="71",
                       attempt="1", releaseRun=gateway.REQ["run"], digest=receipt["digest"])
            self.assertEqual(phase(req)["status"], "RETURNED")
            self.assertEqual(admin.data, predecessor)

        return revert

    def mcp_setup(self):
        p = json.loads((fixture.ROOT / "tests/fixtures/module-release/mcp.example.json").read_bytes())
        p.update(self.local_paths("mcp"), oldImage="sha256:" + "a" * 64)
        next(iter(p["networks"].values()))["ipv4"] = "192.0.2.2"
        p["readiness"]["attempts"] = 2
        p["migration"]["rollbackCompatible"] = True
        p["migration"]["database"].update(postgresCid="3" * 64, socket="/run/postgresql")
        artifact_path = self.inbox / "mcp.zip"
        pins = mcp_artifact(artifact_path)
        p["ci"].update(pins, runAttempt=1)
        archive = artifact_path.replace(self.inbox / (pins["zipSha256"] + ".zip"))
        p["ci"]["transportSha256"] = package(p, transport=True)["transportSha256"]
        with zipfile.ZipFile(archive) as zip_file:
            rt = McpEngine(p, zip_file.read("image.tar.gz"))
        rt.database = lambda _: {"databaseOid": "42", "tables": True, "schema": ["relation"],
                                 "history": [[v, "1" * 64, "UTC"] for v in range(1, 15)]}

        settings = example("mcp.t2")
        p.update(settings, bindRoots=["/t2-fixture"])
        delta = p["configDelta"]
        self.materialize_binds(delta["binds"])
        fixture_values = {
            "STATUS_SECONDS": "30", "RESERVATION_DAYS": "30", "ATTEMPT_DAYS": "90", "SNAPSHOT_DAYS": "30",
            "READ_DAYS": "90", "RETENTION_BATCH": "256", "RESERVATION_LISTEN": "192.0.2.2:8444",
            "GATEWAY_CLIENT_URI": "spiffe://fixture.invalid/gateway", "RENEWAL_ISSUER": "https://fixture.invalid",
            "RENEWAL_THS_CLIENT": "fixture-ths", "RENEWAL_BODY_BYTES": "131072", "RENEWAL_PROPOSAL_SECONDS": "3600",
        }
        for change in delta["env"]:
            name, after = change["name"], change["after"]
            if name.endswith("_FILE"):
                change["after"] = fixture_path(after)
            elif name == RUN_LIMITS:
                change["after"] = self.limits(after)
            else:
                change["after"] = fixture_values.get(name.removeprefix("OUF_ANALYSIS_"),
                                                     re.sub(r"<[^>]+>", "fixture.invalid", after))
        self.assertEqual(p["envAllowlist"], [row["name"] for row in delta["env"]])
        rt.mounted = {(fixture.NEW, row["target"]): self.files[row["source"]] for row in delta["binds"]}
        return p, rt

    @staticmethod
    def limits(value):
        return re.sub(r'"<[^>]+>"', lambda match: '"fixture-mcp"' if "identita" in match[0] else "1", value)

    def release_mcp(self, profile, engine):
        plan = operation.plan(profile, engine)
        self.assertEqual(plan["status"], "PLANNED", plan)
        receipt = operation.apply(profile, plan["planSha256"], engine)
        self.assertEqual(receipt["status"], "READY", receipt)
        self.assertEqual(receipt["configDeltaSha256"], plan["plan"]["configDeltaSha256"])
        candidate = engine.inspect(receipt["successorCid"])
        actual = dict(entry.split("=", 1) for entry in candidate["Config"]["Env"])
        for row in profile["configDelta"]["env"]:
            self.assertEqual(actual[row["name"]], row["after"])
        for row in profile["configDelta"].get("binds", []):
            mount = next(item for item in candidate["Mounts"] if item["Destination"] == row["target"])
            self.assertEqual((mount["Source"], mount["RW"]), (row["source"], False))
        return receipt, candidate

    def restore_mcp(self, profile, engine, receipt, before):
        returned = return_operation.run(profile, receipt["planSha256"], engine)
        self.assertEqual(returned["status"], "ROLLED_BACK", returned)
        restored = engine.inspect(profile["container"])
        for field in ("Id", "Image", "Config", "HostConfig", "Mounts"):
            self.assertEqual(restored[field], before[field])
        self.assertTrue(restored["State"]["Running"])
        frame.check_live_networks(before, restored)
        parked = engine.inspect(receipt["successorCid"])
        self.assertFalse(parked["State"]["Running"])
        self.assertEqual(parked["NetworkSettings"]["Networks"], {})

    def test_first_install_review_hides_networks_in_summary_and_notice(self):
        from module_operation import ModuleInstall
        from module_release import frame_spec as installed_spec, install_operation as installed_install
        import store

        profile = setup_profile(str(self.root))
        binding = profile["networks"]["example-net"]
        binding["aliases"] = ["private-listener.fixture.invalid"]
        runtime = InstallEngine(profile, fixture.artifact(profile, self.root))
        journal = self.directory("executor")
        path = journal / "1"
        path.mkdir()
        module = profile["module"]
        executor = ModuleInstall({"modules": {module: profile}}, journal,
                                 {"run": "1", "phase": "plan", "module": module})
        with patch.object(installed_install, "engine", return_value=runtime), \
                patch.object(installed_spec, "bind_facts", return_value=({}, {"ino": 42})), patch.object(store, "sync_dir"):
            public = executor.execute("fixture-review")
        plan = operation.read(path, "plan")["plan"]
        self.assertEqual(plan["review"]["networks"], profile["networks"])
        self.assertEqual(operation.digest(plan), public["digest"])
        self.assertNotIn("networks", public["installReview"])

        workflow = (fixture.ROOT / ".github/workflows/module-install.yml").read_text(encoding="utf-8")
        invoke = workflow.split("- &invoke", 1)[1].split("<<'PY'\n", 1)[1].split("\n          PY", 1)[0]
        # Exercise the workflow with both the current response and an older executor's full review.
        legacy = {**public, "installReview": plan["review"]}
        for result in (public, legacy):
            with self.subTest(legacy=result is legacy):
                summary, notice = self.root / "summary", StringIO()
                summary.write_text("", encoding="utf-8")
                env = dict(GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="a" * 40,
                           MODULE=profile["module"], PHASE="plan", DIGEST="b" * 64, RESUME_PLAN="",
                           REVIEW_TOKEN="fixture", GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(self.root / "output"))
                response = subprocess.CompletedProcess([], 0, json.dumps(result).encode())
                scripts = str(fixture.ROOT / ".github/scripts")
                with patch.dict(os.environ, env), patch.object(sys, "path", [scripts, *sys.path]), \
                        patch.object(subprocess, "run", return_value=response), redirect_stdout(notice):
                    exec(dedent(invoke), {})
                self.assertTrue(notice.getvalue().startswith("::notice "))
                for rendered in (summary.read_text(encoding="utf-8"), notice.getvalue()):
                    self.assertIn(public["digest"], rendered)
                    self.assertIn("DATA_DIR", rendered)
                    for private in ("networks", "example-net", binding["ipv4"], *binding["aliases"]):
                        self.assertNotIn(private, rendered)

    @unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "requires openssl CLI and Python TLS 1.3")
    def test_install_bundle_release_and_return(self):
        installed = self.install_gateways()
        return_bundle = self.publish_bundle(installed)
        profile, engine = self.mcp_setup()
        before = engine.inspect(fixture.OLD)
        receipt, candidate = self.release_mcp(profile, engine)
        self.assertIn(RUN_ENABLED + "=false", candidate["Config"]["Env"])
        self.assertEqual(receipt["readyHttp"], 204)
        self.restore_mcp(profile, engine, receipt, before)
        return_bundle()
        for profile, engine, receipt in reversed(installed):
            result = install_operation.rollback(profile, receipt["planSha256"], engine)
            self.assertEqual(result["status"], "ROLLED_BACK", result)
            parked = engine.inspect(receipt["cid"])
            self.assertFalse(parked["State"]["Running"])
            self.assertEqual(parked["NetworkSettings"]["Networks"], {})
            self.assertTrue(any(mount["RW"] for mount in parked["Mounts"]))

    def test_activation_same_image_and_return_to_disabled_config(self):
        profile, engine = self.mcp_setup()
        receipt, off = self.release_mcp(profile, engine)
        activation = example("mcp.t2-activation")
        self.assertEqual(activation["oldImage"], activation["ci"]["imageId"])
        self.assertEqual(off["Id"], receipt["successorCid"])
        self.assertEqual(off["Image"], profile["ci"]["imageId"])
        profile.update(oldImage=off["Image"], configDelta=activation["configDelta"],
                       retainedName="mcp-t2-off", failedName="mcp-t2-activation-returned")
        for row in profile["configDelta"]["env"]:
            if row["name"] == RUN_LIMITS:
                row.update(before=self.limits(row["before"]), after=self.limits(row["after"]))
                before, after = json.loads(row["before"]), json.loads(row["after"])
                self.assertFalse(before.pop("OwnerDedupQualified"))
                self.assertTrue(after.pop("OwnerDedupQualified"))
                self.assertEqual(before, after)
        # No new mounts in this delta. The base Engine carries the existing mounts
        # forward, and fresh fixture CIDs keep the first release's records intact.
        with patch.multiple(fixture, OLD=off["Id"], NEW="5" * 64), \
                patch.object(DeltaEngine, "create", fixture.Engine.create):
            activation_receipt, active = self.release_mcp(profile, engine)
            self.assertEqual(active["Image"], off["Image"])
            self.assertEqual(active["Mounts"], off["Mounts"])
            self.restore_mcp(profile, engine, activation_receipt, off)


if __name__ == "__main__":
    unittest.main()
