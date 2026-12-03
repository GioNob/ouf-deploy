"""Offline delivery, first install and shared-directory custody for the southbound adapter."""

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_module_install import Engine
from test_module_release import ROOT, TESTED, artifact
from tools.module_release import config_delta, frame_spec, install_operation, transport
from tools.module_release.contract import Held


MODULE = "gateway-source-api"


class SourceApiInstall(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inbox = self.root / "inbox"
        self.inbox.mkdir()
        (self.root / "journal").mkdir()

        example = ROOT / f"config/module-release/{MODULE}.example.json"
        raw = example.read_text(encoding="utf-8")
        profile = json.loads(raw)
        self.assertEqual(profile.pop("admission")["workloads"], {
            "INGESTION": "<client workload Ingestion>", "ONBOARDING": "<client workload Onboarding>",
        })
        self.assertNotIn("oldImage", profile)
        self.assertEqual(profile["module"], MODULE)
        self.assertEqual(profile["migration"], {"mode": "none", "rollbackCompatible": False})
        self.assertEqual(profile["gate"]["command"][-1], "source-api-adapter")
        self.assertEqual(profile["readiness"]["acceptStatus"], [204])
        self.assertNotIn("jsonStatus", profile["readiness"])
        self.assertEqual(profile["install"]["env"], [
            {"name": "OUF_SOURCE_API_CONFIGURATION", "value": profile["install"]["binds"][0]["target"]},
        ])

        # Resolve all example coordinates to offline fixtures, preserving its frame.
        profile.update(container=MODULE, retainedName="source-api-retained", failedName="source-api-retired",
                       inbox=str(self.inbox), journal=str(self.root / "journal"),
                       dockerSocket=str(self.root / "socket"), nsenter=str(self.root / "nsenter"),
                       networks={"example-net": {"ipv4": "192.0.2.2", "aliases": ["example-service"]}})
        profile["readiness"].update(port=8443, attempts=2, tls={
            "address": "192.0.2.2", "serverName": "example-service", "caFile": str(self.root / "ca"),
        })
        section = profile["install"]
        section.update(user="1101:1101", failedName="source-api-isolated", bindRoots=["/srv/fixture"])
        section["tmpfs"][0]["options"] = section["tmpfs"][0]["options"].replace("<dimensione tmpfs>", "8m")
        for i, bind in enumerate(section["binds"]):
            bind.update(source=f"/srv/fixture/item-{i}", target=f"/fixture/item-{i}")
            if "sha256" in bind:
                bind["sha256"] = "a" * 64
        section["env"][0]["value"] = section["binds"][0]["target"]
        key = self.root / "fingerprint-key"
        key.write_bytes(b"f" * 32)
        key.chmod(0o600)
        profile["fingerprintKeyFile"] = str(key)

        self.p = profile
        self.ci = profile["ci"]
        self.ci.update(repository="fixture/gateway", pullRequest=2, sourceCommit="b" * 40, sourceTree="c" * 40,
                       manifestSchema="ouf.gateway-tested-image.v1", imageName="gateway", runId=15, runAttempt=1,
                       artifactId=17)
        self.blob = artifact(profile, self.root)
        self.filename = self.ci["zipSha256"] + ".zip"
        self.original = (self.root / self.filename).read_bytes()

        repo = {"full_name": self.ci["repository"]}
        head = {"sha": self.ci["sourceCommit"], "ref": "source-api", "repo": repo}
        pr = dict(number=2, head=head, base={"repo": repo})
        self.run = dict(id=15, status="completed", conclusion="success", event="pull_request",
                        path=".github/workflows/ci.yml", run_attempt=1, repository=repo, head_repository=repo,
                        head_sha=TESTED, head_branch=head["ref"], pull_requests=[pr])
        self.item = dict(id=17, expired=False, workflow_run={"id": 15, "head_sha": TESTED},
                         name="gateway-authority-image-15", digest="sha256:" + self.ci["zipSha256"])
        self.api_rows = {
            "/actions/runs/15": self.run,
            "/actions/artifacts/17": self.item,
            "/pulls/2": pr,
            "/git/commits/" + TESTED: dict(sha=TESTED, tree={"sha": self.ci["sourceTree"]},
                                         parents=[{"sha": self.ci["sourceCommit"]}]),
            "/git/commits/" + self.ci["sourceCommit"]: dict(sha=self.ci["sourceCommit"],
                                                           tree={"sha": self.ci["sourceTree"]}),
        }

    def github(self, path, output=None):
        prefix = "repos/" + self.ci["repository"]
        self.assertTrue(path.startswith(prefix))
        suffix = path.removeprefix(prefix)
        if output is not None:
            self.assertEqual(suffix, "/actions/artifacts/17/zip")
            output.write(self.original)
        else:
            return self.api_rows[suffix]

    def deliver(self, module):
        profile = self.root / "transport-profile.json"
        profile.write_text(json.dumps({**self.p, "module": module}), encoding="utf-8")
        with patch.object(transport, "github", side_effect=self.github), redirect_stdout(io.StringIO()) as output:
            transport.main(["--module", module, str(profile), "15", "17", str(self.inbox)])
        return json.loads(output.getvalue())

    def test_transport_to_ready_with_shared_gateway_zip(self):
        receipt = self.deliver(MODULE)
        self.assertEqual(self.deliver("gateway-authority"), receipt)
        self.assertEqual(receipt["pullRequest"], 2)
        self.assertEqual(receipt["workflow"], "ci.yml")
        self.assertEqual(list(self.inbox.iterdir()), [self.inbox / self.filename])
        self.assertEqual((self.inbox / self.filename).read_bytes(), self.original)

        rt = Engine(self.p, self.blob)
        # Native bind custody is exercised separately. Keep the example's CREATE shape.
        with patch.object(frame_spec, "bind_facts", return_value=({}, {"ino": 42})):
            plan = install_operation.plan(self.p, rt)
            self.assertEqual(plan["status"], "PLANNED", plan)
            self.assertEqual(rt.events, [])
            row = install_operation.apply(self.p, plan["planSha256"], rt)
        self.assertEqual(row["status"], "READY", row)
        cid_prefix = row["cid"][0]
        self.assertEqual(rt.events, ["load", "create", f"gate:{cid_prefix}", f"signal:{cid_prefix}", f"probe:{cid_prefix}"])
        doc = rt.inspect(row["cid"])
        self.assertEqual(doc["Config"]["Cmd"], self.p["gate"]["command"])
        self.assertEqual(doc["Config"]["User"], "1101:1101")
        self.assertTrue(doc["HostConfig"]["ReadonlyRootfs"])
        self.assertEqual(doc["HostConfig"]["Tmpfs"], {"/tmp": "nosuid,nodev,noexec,size=8m"})
        self.assertEqual([m["RW"] for m in doc["Mounts"]], [False] * 9 + [True])
        mounts = {m["Target"]: m for m in doc["HostConfig"]["Mounts"]}
        for bind in self.p["install"]["binds"]:
            with self.subTest(target=bind["target"], mode=bind["mode"]):
                expected = {"Type": "bind", "Source": bind["source"], "Target": bind["target"],
                            "ReadOnly": bind["mode"] != "rw"}
                if bind["mode"] == "dirRo":
                    expected["BindOptions"] = {"NonRecursive": True}
                self.assertEqual(mounts[bind["target"]], expected)
        self.assertEqual(sum("sha256" in m for m in self.p["install"]["binds"]), 6)
        reviewed_binds = plan["plan"]["review"]["binds"]
        self.assertEqual(sum("hmacSha256" in m for m in reviewed_binds), 6)
        self.assertFalse(any("sha256" in m for m in reviewed_binds))
        self.assertTrue(plan["plan"]["review"]["tls"])
        self.assertEqual(plan["plan"]["review"]["readiness"]["acceptStatus"], [204])

    def test_create_without_dir_ro_option_is_held_before_start(self):
        self.deliver(MODULE)
        rt = Engine(self.p, self.blob)
        create = rt.create
        target = next(b["target"] for b in self.p["install"]["binds"] if b["mode"] == "dirRo")

        def create_without_non_recursive(name, request):
            cid = create(name, request)
            observed = next(m for m in rt.docs[cid]["HostConfig"]["Mounts"] if m["Target"] == target)
            self.assertEqual(observed.pop("BindOptions"), {"NonRecursive": True})
            return cid

        with patch.object(frame_spec, "bind_facts", return_value=({}, {"ino": 42})), \
                patch.object(rt, "create", side_effect=create_without_non_recursive):
            plan = install_operation.plan(self.p, rt)
            self.assertEqual(plan["status"], "PLANNED", plan)
            row = install_operation.apply(self.p, plan["planSha256"], rt)
        self.assertEqual(row, {"status": "HELD", "reason": "INSTALL_HOST_MOUNTS_CHANGED"})
        self.assertEqual(rt.events, ["load", "create"])
        self.assertFalse((Path(self.p["journal"]) / plan["planSha256"] / "receipt.json").exists())

    def test_transport_rejects_non_gateway_artifact_and_unpinned_zip(self):
        for change, code in (
                ({"name": "gateway-source-api-image-15"}, "CI_ARTIFACT_CHANGED"),
                ({"digest": "sha256:" + "0" * 64}, "TRANSPORT_PIN_CHANGED")):
            with self.subTest(change=change), patch.dict(self.item, change):
                with self.assertRaisesRegex(SystemExit, code):
                    self.deliver(MODULE)
                self.assertEqual(list(self.inbox.iterdir()), [])


class SharedDirectoryCustody(unittest.TestCase):
    def setUp(self):
        self.bind = {"source": "/srv/fixture/shared", "target": "/shared", "mode": "dirRo"}
        self.roots = ["/srv/fixture"]
        self.policy = {"inbox": "/srv/inbox", "journal": "/srv/journal", "dockerSocket": "/run/docker.sock"}

    def custody(self, *, uid=1101, mode=stat.S_IFDIR | 0o700, parent_uid=0, writer_uid=1101, bind=None):
        leaf = SimpleNamespace(st_uid=uid, st_gid=1101, st_mode=mode, st_dev=11, st_ino=12)
        parent = SimpleNamespace(st_uid=parent_uid, st_mode=stat.S_IFDIR | 0o755)
        with patch.object(frame_spec.os, "O_NOFOLLOW", 0x20000, create=True), \
                patch.object(frame_spec.os, "O_DIRECTORY", 0x10000, create=True), \
                patch.object(frame_spec.os, "O_NONBLOCK", 0x800, create=True), \
                patch.object(frame_spec.os, "open", side_effect=[10, 11, 12, 13]) as opened, \
                patch.object(frame_spec.os, "fstat", side_effect=[parent, parent, leaf]), \
                patch.object(frame_spec.os, "close"):
            outcome = frame_spec.bind_facts(bind or self.bind, self.roots, profile=self.policy,
                                            writable_uid=writer_uid, writable_groups={1101})
            self.assertTrue(all(call.args[1] & frame_spec.os.O_NOFOLLOW for call in opened.call_args_list))
            return outcome

    def test_same_uid_directory_is_bound_read_only_and_pinned_by_identity(self):
        mount, facts = self.custody()
        self.assertEqual(mount, {"Type": "bind", "Source": self.bind["source"], "Target": "/shared", "ReadOnly": True,
                                 "BindOptions": {"NonRecursive": True}})
        self.assertEqual(facts, {"dev": 11, "ino": 12, "uid": 1101, "gid": 1101, "mode": stat.S_IFDIR | 0o700})

    def test_shared_directory_requires_custody_and_directory_type(self):
        for override, code in (
                ({"uid": 1102}, "BIND_SOURCE_CUSTODY"),
                ({"parent_uid": 1101}, "BIND_PARENT_CUSTODY"),
                ({"mode": stat.S_IFDIR | 0o770}, "BIND_SOURCE_CUSTODY"),
                ({"mode": stat.S_IFDIR | 0o702}, "BIND_SOURCE_CUSTODY"),
                ({"mode": stat.S_IFREG | 0o600}, "BIND_SHARED_RO_DIRECTORY_REQUIRED"),
                ({"writer_uid": None}, "BIND_SHARED_RO_DIRECTORY_REQUIRED"),
                ({"bind": {**self.bind, "mode": "ro"}}, "BIND_SOURCE_CUSTODY")):
            with self.subTest(override=override), self.assertRaisesRegex(Held, code):
                self.custody(**override)

    def test_shared_directory_cannot_bypass_path_hash_or_delta_policy(self):
        for source in ("/srv/elsewhere/shared", "/srv/journal/shared", "/etc/shared"):
            with self.subTest(source=source), self.assertRaisesRegex(Held, "BIND_SOURCE_DENIED"):
                frame_spec.bind_shape({**self.bind, "source": source}, ["/srv/fixture", "/srv/journal", "/etc"], self.policy)
        with self.assertRaisesRegex(Held, "INVALID_BIND_MODE"):
            frame_spec.bind_shape({**self.bind, "sha256": "a" * 64}, self.roots, self.policy)
        with self.assertRaisesRegex(Held, "DELTA_RO_BIND_REQUIRED"):
            config_delta.validate_delta({"binds": [self.bind]}, {**self.policy, "module": "onboarding"}, "onboarding")
