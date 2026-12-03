"""Offline transport and D-080 first-install rehearsal for the D-104 listener."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_analysis_mandate_deploy import fixture
from test_module_install import Engine
from test_module_release import ROOT, TESTED, artifact
from tools.analysis_mandate_deploy import profile
from tools.module_release import frame_spec, install_operation, transport


MODULE = "gateway-analysis-batch"
PROFILE_ENV = "OUF_ANALYSIS_BATCH_PROFILE"


class AnalysisBatchInstall(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        p = json.loads((ROOT / f"config/module-release/{MODULE}.example.json").read_bytes())
        self.assertEqual(p["module"], MODULE)
        self.assertNotIn("oldImage", p)
        self.assertEqual(p["migration"], {"mode": "none", "rollbackCompatible": False})
        self.assertIs(p["readyReturn"], True)
        self.assertEqual(p["ci"]["artifactPrefix"], "gateway-authority-image")
        self.assertEqual(p["gate"]["command"], ["python", "/app/entrypoint.py", "analysis-batch"])
        self.assertEqual(p["readiness"]["path"], "/health/ready")
        self.assertEqual(p["readiness"]["acceptStatus"], [204])
        net, = p["networks"].values()
        tls = p["readiness"]["tls"]
        self.assertEqual((tls["address"], [tls["serverName"]]), (net["ipv4"], net["aliases"]))
        section = p["install"]
        self.assertEqual(section["env"], [{"name": PROFILE_ENV, "value": section["binds"][0]["target"]}])

        config, env = fixture()
        address, server, port = "192.0.2.2", "batch.example.invalid", 8443
        env[config["references"]["gatewayBindIp"]] = address
        env[config["references"]["gatewayUrl"]] = f"https://{server}:{port}"
        values, links = profile.resolve(config, env)
        gateway = profile.gateway(values, links["gateway"])
        self.assertNotIn("store", gateway)
        paths = [
            "/test-mount/profile.json",
            *(gateway[key + "File"] for key in profile.SIGNING_KEYS),
            *(gateway["listen"][field] for field in ("certFile", "keyFile", "caFile")),
            *(gateway[peer][field] for peer in profile.CHANNELS for field in ("certFile", "keyFile", "caFile")),
        ]
        self.assertEqual(len(section["binds"]), len(paths))
        self.assertEqual(len(paths), len(set(paths)))
        for i, (bind, target) in enumerate(zip(section["binds"], paths)):
            self.assertEqual(set(bind), {"source", "target", "mode", "sha256"})
            self.assertEqual(bind["mode"], "ro")
            self.assertTrue(bind["sha256"].startswith("<SHA-256 "))
            bind.update(source=f"/srv/fixture/item-{i}", target=target, sha256="a" * 64)
        section["env"][0]["value"] = paths[0]
        section.update(user="1101:1101", failedName="batch-isolated", bindRoots=["/srv/fixture"])
        section["tmpfs"][0]["options"] = section["tmpfs"][0]["options"].replace("<dimensione tmpfs>", "8m")

        self.root, self.inbox = root, root / "inbox"
        self.inbox.mkdir()
        (root / "journal").mkdir()
        p.update(container=MODULE, retainedName="batch-retained", failedName="batch-retired",
                 inbox=str(self.inbox), journal=str(root / "journal"),
                 dockerSocket=str(root / "socket"), nsenter=str(root / "nsenter"),
                 networks={"example-net": {"ipv4": gateway["listen"]["host"], "aliases": [server]}})
        p["readiness"].update(port=gateway["listen"]["port"], attempts=2, tls={
            "address": gateway["listen"]["host"], "serverName": server,
            "caFile": str(root / "ca"), "clientCertFile": str(root / "probe-crt"), "clientKeyFile": str(root / "probe-key"),
        })
        key = root / "fingerprint-key"
        key.write_bytes(b"f" * 32)
        key.chmod(0o600)
        p["fingerprintKeyFile"] = str(key)
        self.p = p
        self.ci = p["ci"]
        self.ci.update(repository="fixture/gateway", pullRequest=2, sourceCommit="b" * 40, sourceTree="c" * 40,
                       manifestSchema="ouf.gateway-tested-image.v1", imageName="gateway", runId=15, runAttempt=1,
                       artifactId=17)
        self.blob = artifact(p, root)
        self.filename = self.ci["zipSha256"] + ".zip"
        self.original = (root / self.filename).read_bytes()
        self.enterContext(patch.object(frame_spec, "bind_facts", return_value=({}, {"ino": 42})))

    def deliver(self, module):
        repo = {"full_name": self.ci["repository"]}
        head = {"sha": self.ci["sourceCommit"], "ref": "batch-listener", "repo": repo}
        pr = dict(number=2, head=head, base={"repo": repo})
        run = dict(id=15, status="completed", conclusion="success", event="pull_request",
                   path=".github/workflows/ci.yml", run_attempt=1, repository=repo, head_repository=repo,
                   head_sha=TESTED, head_branch=head["ref"], pull_requests=[pr])
        item = dict(id=17, expired=False, workflow_run={"id": 15, "head_sha": TESTED},
                    name="gateway-authority-image-15", digest="sha256:" + self.ci["zipSha256"])
        tree = {"sha": self.ci["sourceTree"]}
        replies = {
            "/actions/runs/15": run, "/actions/artifacts/17": item, "/pulls/2": pr,
            "/git/commits/" + TESTED: dict(sha=TESTED, tree=tree, parents=[{"sha": head["sha"]}]),
            "/git/commits/" + head["sha"]: dict(sha=head["sha"], tree=tree),
        }

        def github(path, output=None):
            prefix = "repos/" + self.ci["repository"]
            self.assertTrue(path.startswith(prefix))
            suffix = path.removeprefix(prefix)
            if output is not None:
                self.assertEqual(suffix, "/actions/artifacts/17/zip")
                output.write(self.original)
                return
            return replies[suffix]

        transport_profile = self.root / "transport-profile.json"
        transport_profile.write_text(json.dumps({**self.p, "module": module}), encoding="utf-8")
        with patch.object(transport, "github", side_effect=github), redirect_stdout(StringIO()) as output:
            transport.main(["--module", module, str(transport_profile), "15", "17", str(self.inbox)])
        return json.loads(output.getvalue())

    def test_transport_to_ready_and_return_without_predecessor(self):
        receipt = self.deliver(MODULE)
        self.assertEqual(self.deliver("gateway-source-api"), receipt)
        self.assertEqual(list(self.inbox.iterdir()), [self.inbox / self.filename])
        self.assertEqual((self.inbox / self.filename).read_bytes(), self.original)

        rt = Engine(self.p, self.blob)
        plan = install_operation.plan(self.p, rt)
        self.assertEqual(plan["status"], "PLANNED", plan)
        self.assertEqual(rt.events, [])
        stamp = plan["planSha256"]
        result = install_operation.apply(self.p, stamp, rt)
        self.assertEqual(result["status"], "READY", result)
        cid = result["cid"]
        self.assertEqual(rt.events, ["load", "create", f"gate:{cid[0]}", f"signal:{cid[0]}", f"probe:{cid[0]}"])
        doc = rt.inspect(cid)
        self.assertEqual(doc["Config"]["Cmd"], self.p["gate"]["command"])
        self.assertEqual(doc["Config"]["Env"], [PROFILE_ENV + "=/test-mount/profile.json"])
        self.assertEqual(doc["Config"]["User"], "1101:1101")
        self.assertTrue(doc["HostConfig"]["ReadonlyRootfs"])
        self.assertEqual(doc["HostConfig"]["Tmpfs"], {"/tmp": "nosuid,nodev,noexec,size=8m"})
        self.assertEqual(doc["HostConfig"].get("PortBindings", {}), {})
        self.assertEqual(doc["NetworkSettings"]["Ports"], {})
        self.assertEqual(set(doc["NetworkSettings"]["Networks"]), {"example-net"})
        binds = self.p["install"]["binds"]
        self.assertEqual(doc["HostConfig"]["Mounts"], [
            {"Type": "bind", "Source": bind["source"], "Target": bind["target"], "ReadOnly": True}
            for bind in binds
        ])
        review = plan["plan"]["review"]
        self.assertEqual(len(review["binds"]), len(binds))
        self.assertTrue(all("hmacSha256" in row and "sha256" not in row for row in review["binds"]))
        self.assertTrue(review["tls"])
        self.assertEqual(review["readiness"]["acceptStatus"], [204])

        returned = install_operation.rollback(self.p, stamp, rt)
        self.assertEqual(returned, {"status": "ROLLED_BACK", "cid": cid, "planSha256": stamp})
        doc = rt.inspect(self.p["install"]["failedName"])
        self.assertEqual(doc["Id"], cid)
        self.assertFalse(doc["State"]["Running"])
        self.assertEqual(doc["NetworkSettings"]["Networks"], {})
        self.assertIsNone(rt.inspect(self.p["container"], missing=True))

    def test_first_install_rejects_inline_signing_key_before_engine_mutation(self):
        self.deliver(MODULE)
        self.p["install"]["env"].append({"name": "OUF_D104_START_KEY", "value": "fixture-inline"})
        rt = Engine(self.p, self.blob)
        self.assertEqual(install_operation.plan(self.p, rt), {"status": "HELD", "reason": "SECRET_ENV_DENIED"})
        self.assertEqual(rt.events, [])
