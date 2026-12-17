"""Portable CI ZIP + Engine/HTTP doubles for the governed module release."""
import copy
import hashlib
import io
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
from unittest.mock import Mock, patch
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), *(str(ROOT / "tools" / folder) for folder in
                ("privileged_executor", "semantic_provider_r3", "semantic_application_cutover"))]

from tools.module_release.contract import ENTRY, Held
from tools.module_release import docker
from tools.module_release.frame import merge_image
from tools.module_release.operation import apply, migrate, plan
from tools.module_release.transport import select


PROFILE = Path(__file__).resolve().parents[1] / "tests/fixtures/module-release/onboarding.example.json"
OLD, NEW = "1" * 64, "2" * 64
TESTED = "d" * 40


def sha(data):
    return hashlib.sha256(data).hexdigest()


class GateProcessTest(unittest.TestCase):
    def test_ingestion_gate_and_java_match_only_the_command_of_their_image(self):
        proc = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = json.loads(PROFILE.with_name("ingestion.example.json").read_bytes())
        profile["gate"]["executable"] = "/opt/java/bin/java"
        old = profile["gate"]["command"]
        new = old[:3]
        doc = {"State": {"Pid": 42, "Running": True}}
        (proc / "status").write_text("SigCgt:\t00000200\n")
        self.enterContext(patch.object(docker, "Path", return_value=proc))
        self.enterContext(patch.object(docker.signal, "SIGUSR1", 10, create=True))
        self.enterContext(patch.object(docker, "gate_shell_matches", return_value=True))
        self.enterContext(patch.object(docker.os, "readlink", return_value="/opt/java/bin/java"))
        rt = docker.Docker(profile)
        for image, expected in ((profile["oldImage"], old), (profile["ci"]["imageId"], new)):
            doc["Image"] = image
            for gated in (True, False):
                for actual in (new, old):
                    argv = ENTRY + actual if gated else actual
                    (proc / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in argv) + b"\0")
                    self.assertEqual(rt.process(doc, gated), actual == expected)

    def test_shell_links_argv_and_signal_mask(self):
        proc = Path(self.enterContext(tempfile.TemporaryDirectory()))
        command = ["/usr/local/bin/ouf-mcp", "server"]
        rt = docker.Docker({"gate": {"command": command}})
        doc = {"State": {"Pid": 42, "Running": True}}
        (proc / "exe").touch()
        (proc / "other").touch()
        (proc / "status").write_text("SigCgt:\t00000200\n")
        cmdline = b"\0".join(arg.encode() for arg in ENTRY + command) + b"\0"
        (proc / "cmdline").write_bytes(cmdline)

        # Simulated directory descriptors allow POSIX links even on Windows.
        root, bin_dir, shell, applet = range(4)
        files = {(None, proc / "root"): root, (root, "bin"): bin_dir,
                 (bin_dir, "sh"): shell, (bin_dir, "busybox"): applet}
        metadata = {bin_dir: Mock(st_mode=stat.S_IFDIR), shell: Mock(st_mode=stat.S_IFLNK),
                    applet: (proc / "exe").stat()}
        kernel = Mock(wraps=os, O_PATH=1, O_DIRECTORY=2, O_NOFOLLOW=4, path=os.path)
        kernel.open.side_effect = lambda path, flags, dir_fd=None: files[dir_fd, path]
        kernel.fstat.side_effect = metadata.__getitem__
        kernel.close = Mock()
        self.enterContext(patch.object(docker, "os", kernel))
        self.enterContext(patch.object(docker, "Path", return_value=proc))
        self.enterContext(patch.object(docker.signal, "SIGUSR1", 10, create=True))
        for link in ("/bin/busybox", "busybox", "../../bin/busybox"):
            with self.subTest(link=link):
                kernel.readlink.return_value = link
                self.assertTrue(rt.process(doc, gated=True))
                kernel.readlink.assert_called_with("", dir_fd=shell)
        kernel.readlink.return_value = "/bin/sh"
        self.assertFalse(rt.process(doc, gated=True))
        kernel.readlink.return_value = "/bin/busybox"
        metadata[applet] = (proc / "other").stat()
        self.assertFalse(rt.process(doc, gated=True))
        metadata[applet] = (proc / "exe").stat()
        (proc / "cmdline").write_bytes(cmdline + b"\0")
        self.assertFalse(rt.process(doc, gated=True))
        (proc / "cmdline").write_bytes(cmdline)
        (proc / "status").write_text("SigCgt:\t00000000\n")
        self.assertFalse(rt.process(doc, gated=True))


def artifact(p, root, *, image_env=None, revision_label=TESTED, **manifest_changes):
    ci = p["ci"]
    tag = ci["imageName"] + ":" + TESTED
    defaults = {"Labels": {"org.opencontainers.image.revision": revision_label,
                           "org.opencontainers.image.source": "https://github.com/" + ci["repository"]}}
    if image_env is not None:
        defaults["Env"] = image_env
    raw = json.dumps({"config": defaults}).encode()
    config = sha(raw)
    publisher = json.dumps({"config": {"digest": "sha256:" + config}}).encode()
    manifest_id = "sha256:" + sha(publisher)
    members = {"blobs/sha256/" + config: raw, "blobs/sha256/" + sha(publisher): publisher,
               "index.json": json.dumps({"manifests": [{"digest": manifest_id, "size": len(publisher)}]}).encode(),
               "manifest.json": json.dumps([{"Config": "blobs/sha256/" + config, "RepoTags": [tag]}]).encode()}
    image = io.BytesIO()
    with tarfile.open(fileobj=image, mode="w:gz") as tar:
        for name, data in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    blob = image.getvalue()
    manifest = dict(schema=ci["manifestSchema"], repository=ci["repository"], reviewedSourceCommit=ci["sourceCommit"],
                    testedCommit=TESTED, testedTree=ci["sourceTree"], workflowRunId=str(ci["runId"]),
                    workflowRunAttempt=str(ci["runAttempt"]), imageTag=tag, imageRevisionLabel=TESTED,
                    archiveName="image.tar.gz", archiveSha256=sha(blob), archiveBytes=len(blob), imageId=manifest_id)
    manifest.update(manifest_changes)
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("manifest.json", json.dumps(manifest))
        z.writestr("image.tar.gz", blob)
        z.writestr("SHA256SUMS", sha(blob) + "  image.tar.gz\n")
    ci.update(zipSha256=sha(packed.getvalue()), imageId="sha256:" + config)
    (root / (ci["zipSha256"] + ".zip")).write_bytes(packed.getvalue())
    return blob


class Engine:
    def __init__(self, p, blob, client=docker.Docker):
        self.client = client
        self.p = p
        self.blob = blob
        self.events = []
        self.fault = None
        self.gates = set()
        self.nets = {}
        for i, (net, binding) in enumerate(p["networks"].items(), start=1):
            self.nets[net] = {"NetworkID": str(i) * 64, "IPAMConfig": None, "IPAddress": binding["ipv4"],
                              "Aliases": binding["aliases"] + [OLD[:12]], "MacAddress": "allocated-at-first-start"}
        self.docs = {OLD: {"Id": OLD, "Image": p["oldImage"], "Name": "/" + p["container"],
                           "Config": {"Image": "previous:ci", "Entrypoint": ENTRY, "Cmd": p["gate"]["command"],
                                      "MacAddress": "legacy", "Env": ["KEEP=fixture"], "Labels": {"retain": "value"}},
                           "Path": ENTRY[0], "Args": ENTRY[1:] + p["gate"]["command"],
                           "HostConfig": {"AutoRemove": False, "RestartPolicy": {"Name": "no"}, "OomKillDisable": None},
                           "Mounts": [{"Type": "bind", "Destination": "/fixture"}],
                           "NetworkSettings": {"Networks": copy.deepcopy(self.nets), "Ports": {}},
                           "State": {"Running": True, "Status": "running", "Pid": 12, "StartedAt": "first"},
                           "RestartCount": 0}}

    def owned_containers(self, label, value):
        return {cid for cid, doc in self.docs.items() if (doc.get("Config", {}).get("Labels") or {}).get(label) == value}

    def inspect(self, ident, missing=False):
        return self.client.inspect(self, ident, missing=missing)

    def api(self, method, path, *, missing=False):
        from urllib.parse import unquote
        assert method == "GET" and path.startswith("/containers/") and path.endswith("/json")
        ident = unquote(path[len("/containers/"):-len("/json")])
        for cid, doc in self.docs.items():
            if ident in (cid, doc["Name"][1:]):
                return copy.deepcopy(doc)
        if not missing:
            raise Held("MISSING")

    def load(self, archive, package):
        assert archive.read() == self.blob
        self.events.append("load")

    def image_defaults(self, image_id):
        return {}

    def stop(self, cid):
        self.events.append("stop:" + cid[0])
        self.docs[cid]["State"].update(Running=False, Status="exited", Pid=0, FinishedAt=str(len(self.events)))

    def start(self, cid):
        self.events.append("gate:" + cid[0])
        self.docs[cid]["HostConfig"]["OomKillDisable"] = None
        self.docs[cid]["State"].update(Running=True, Status="running", Pid=55, StartedAt="next")
        self.gates.add(cid)

    def rename(self, cid, name):
        self.docs[cid]["Name"] = "/" + name

    def disconnect(self, cid, network):
        nets = self.docs[cid]["NetworkSettings"]["Networks"]
        net = next(n for n, e in self.nets.items() if e["NetworkID"] == network)
        del nets[net]
        if self.fault == "lost_disconnect":
            self.fault = None
            raise OSError()

    def connect(self, cid, network, settings):
        net = next(n for n, e in self.nets.items() if e["NetworkID"] == network)
        ep = copy.deepcopy(self.nets[net])
        ep.update(settings)
        ep["Aliases"] = settings["Aliases"] + [cid[:12]]
        ep["MacAddress"] = "allocated-on-attach"
        self.docs[cid]["NetworkSettings"]["Networks"][net] = ep

    def create(self, name, request):
        self.events.append("create")
        doc = copy.deepcopy(self.docs[OLD])
        self.docs[NEW] = doc
        cfg = copy.deepcopy(request)
        nets = cfg.pop("NetworkingConfig")["EndpointsConfig"]
        doc["HostConfig"] = cfg.pop("HostConfig")
        merge_image(cfg, self.image_defaults(cfg["Image"]))
        doc.update(Id=NEW, Name="/" + name, Image=cfg["Image"], Config=cfg)
        doc["Path"], *doc["Args"] = cfg["Entrypoint"] + cfg["Cmd"]
        doc["State"].update(Status="created", StartedAt="0001-01-01T00:00:00Z", FinishedAt="0001-01-01T00:00:00Z")
        for net, settings in nets.items():
            assert "MacAddress" not in settings
            self.connect(NEW, self.nets[net]["NetworkID"], settings)
        if self.fault == "config":
            cfg["Env"] = ["CHANGED=fixture"]
        if self.fault == "network":
            doc["NetworkSettings"]["Networks"][next(iter(nets))]["Aliases"].append("unexpected")
        if self.fault == "lost_create":
            raise OSError()
        return NEW

    def process(self, doc, gated):
        if self.fault == "handler" and doc["Id"] == NEW:
            return False
        return (doc["Id"] in self.gates) == gated

    def signal(self, cid):
        assert cid in self.gates
        self.gates.remove(cid)
        self.events.append("signal:" + cid[0])
        if cid == NEW and self.p["migration"]["mode"] == "spring-flyway":
            self.events.append("spring-flyway")
        if cid == NEW and self.fault == "lost_signal":
            raise OSError()

    def probe(self, doc):
        self.events.append("probe:" + doc["Id"][0])
        if self.fault == "readiness" and doc["Id"] == NEW:
            return 200, b'{"nested":{"status":"UP"},"status":"DOWN"}'
        if "jsonStatus" not in self.p["readiness"]:
            return 204, b""
        return 200, b'{"status":"UP"}'

    def migrate(self, cid, command):
        assert cid in self.gates
        self.events.append("migrate")

    def pause(self):
        pass


def dedicated_profile(profile):
    profile["module"] = "mcp"
    profile["migration"].update(mode="dedicated", command=["/usr/local/bin/ouf-mcp", "migrate"])


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        key = Path(self.enterContext(tempfile.TemporaryDirectory())) / ".release-hmac.key"
        key.touch(mode=0o600)
        key.write_bytes(os.urandom(32))
        p = self.p = json.loads(PROFILE.read_text(encoding="utf-8"))
        p.update(fingerprintKeyFile=str(key), inbox=tmp.name, journal=tmp.name, dockerSocket=str(self.root / "sock"),
                 nsenter=str(self.root / "nsenter"), oldImage="sha256:" + "a" * 64)
        for i, net in enumerate(p["networks"].values(), start=1):
            net["ipv4"] = "192.0.2." + str(i)
        p["migration"]["rollbackCompatible"] = True
        p["readiness"]["attempts"] = 2
        p["ci"].update(runId=15, runAttempt=1, artifactId=17)
        self.rt = Engine(p, artifact(p, self.root))

    def planned(self):
        report = plan(self.p, self.rt)
        self.assertEqual(report["status"], "PLANNED", report)
        return report["planSha256"]

    def execute(self):
        approved = self.planned()
        result = apply(self.p, approved, self.rt)
        saved = json.loads((self.root / approved / "receipt.json").read_text())
        self.assertEqual(result, saved)
        return result

    def governed_dispatch(self, **others):
        import mandate
        import module_operation
        import store
        dispatch = runpy.run_path(str(ROOT / "scripts/ouf-a2-executor"))["dispatch"]
        cfg = dict(repositoryId=10, environmentId=20, branch="protected", environment="test",
                   reviewerIds=[30], commit="a"*40, runner="fixture", runnerName="fixture-host",
                   fingerprintKeyFile=self.p.get("fingerprintKeyFile"), modules={self.p["module"]: self.p, **others})
        req = dict(run="1", attempt="1", commit=cfg["commit"], operation="module-release",
                   module=self.p["module"], phase="plan")
        req["digest"] = mandate.intent(req)
        def call(approval_count, workflow=mandate.module_workflow(self.p["module"])):
            from module_release.docker import Docker as InstalledDocker
            run = dict(id=int(req["run"]), run_attempt=1, event="workflow_dispatch", status="in_progress",
                       path=workflow, head_branch="protected", head_sha=cfg["commit"],
                       repository={"id":10}, head_repository={"id":10})
            user = {"type":"User", "id":30}
            env = dict(id=20, name="test", protection_rules=[dict(type="required_reviewers",
                       reviewers=[{"type":"User", "reviewer":user}])])
            approval = dict(state="approved", comment="",
                            user=user, environments=[env])
            job = dict(status="in_progress", runner_name=cfg["runnerName"], name=f"{req['phase']} {req['digest']}")
            if req["operation"] == "module-install":
                identity = sha(cfg["runnerName"].encode())
                binding = mandate.digest([identity, req["run"], req["attempt"], req["commit"], req["module"]])
                job["name"] += " " + binding
                job["id"] = int(req["run"]) * 10 + ("plan", "apply", "rollback").index(req["phase"])
            jobs = {"jobs": [job]}
            with patch.object(self.rt, "client", InstalledDocker):
                return dispatch(req, cfg, self.root, Mock(side_effect=[run, jobs, dict(protected=True,
                                commit={"sha":cfg["commit"]}), env, [approval] * approval_count]))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(module_operation.operation, "Docker", return_value=self.rt))
        return call, req

    def test_public_image_ids_follow_release_and_recovery_plans(self):
        import mandate
        import store
        from module_release import recovery

        baseline = plan(self.p, self.rt)
        body = baseline["plan"]
        images = {"candidateImageId": body["ci"]["imageId"], "predecessorImageId": body["oldImage"]}
        for image in images.values():
            self.assertRegex(image, r"\Asha256:[0-9a-f]{64}\Z")
        call, req = self.governed_dispatch()
        planned = call(0)
        self.assertEqual(planned, {"status": "PLANNED", "digest": baseline["planSha256"], **images})
        self.assertEqual(store.read(self.root / "1" / "plan"), baseline)
        req.update(phase="apply", digest=planned["digest"])
        gated = call(1)
        stage = store.read(self.root / planned["digest"] / "migration-plan.json")
        self.assertEqual(gated, {"status": "GATED", "digest": mandate.digest(stage), **images})

        # An interrupted dispatch approves a new proposal bound to the original release.
        expected = recovery.proposal(self.p, self.rt)
        req.update(run="2", phase="plan")
        req["digest"] = mandate.intent(req)
        resumed = call(0)
        self.assertEqual(resumed, {"status": "PLANNED", "digest": mandate.digest(expected),
                                   "sourcePlan": planned["digest"], **images})
        self.assertEqual(store.read(self.root / "2" / "plan")["plan"], expected)
        req.update(phase="apply", digest=resumed["digest"])
        self.assertEqual(call(1), gated)
        req.update(phase="migrate", digest=gated["digest"])
        self.assertEqual(call(2), {"status": "READY", "digest": planned["digest"]})

    def prerequisite(self, module="udp"):
        image = "sha256:" + "7"*64
        self.rt.docs["7"*64] = dict(Id="7"*64, Image=image, Name="/" + module + "-fixture",
                                    State=dict(Running=True, Status="running"))
        return self.rt.docs["7"*64], dict(module=module, container=module + "-fixture", imageId=image)

    def udp_policy(self):
        return dict(journal=self.enterContext(tempfile.TemporaryDirectory()))

    def test_release_order_holds_before_any_effect(self):
        import mandate
        doc, row = self.prerequisite()
        self.p["releaseAfter"] = [row]
        call, req = self.governed_dispatch(udp=self.udp_policy())

        def restart(run):
            req["run"] = run
            req["digest"] = mandate.intent(req)

        for changed in (dict(Image="sha256:" + "8"*64), dict(State=dict(Running=False, Status="exited"))):
            with self.subTest(changed=changed), patch.dict(doc, changed), \
                    self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
                call(0)
            restart(str(int(req["run"]) + 1))
        with patch.dict(row, container="absent"), self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
            call(0)
        self.assertEqual(self.rt.events, [])
        restart("9")
        planned = call(0)
        # The prerequisite can return to its predecessor between the two approvals.
        req.update(phase="apply", digest=planned["digest"])
        with patch.dict(doc, Image="sha256:" + "8"*64), self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
            call(1)
        self.assertEqual({event.partition(":")[0] for event in self.rt.events}, {"probe"})  # Read-only.

    def test_release_order_holds_the_migration(self):
        import mandate
        doc, row = self.prerequisite()
        self.p["releaseAfter"] = [row]
        udp = self.udp_policy()
        lock = Path(udp["journal"]) / "udp.lock"
        call, req = self.governed_dispatch(udp=udp)
        planned = call(0)
        req.update(phase="apply", digest=planned["digest"])
        gated = call(1)
        self.assertEqual(gated["status"], "GATED")
        # The host lock serializes phases, not the interval: the prerequisite can
        # return, or reopen a release, while this module waits at its gate.
        req.update(phase="migrate", digest=gated["digest"])
        events = list(self.rt.events)
        with patch.dict(doc, Image="sha256:" + "8"*64), self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
            call(2)
        self.assertEqual(self.rt.events, events)
        self.assertFalse((self.root / req["run"] / "migrate.review").exists())
        # The approval is consumed: a recovery run resumes the gate and checks again
        # before the release signal.
        req.update(run="2", phase="plan")
        req["digest"] = mandate.intent(req)
        resumed = call(0)
        self.assertEqual(resumed["sourcePlan"], planned["digest"])
        req.update(phase="apply", digest=resumed["digest"])
        self.assertEqual(call(1), gated)
        req.update(phase="migrate", digest=gated["digest"])
        lock.mkdir()
        with self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
            call(2)
        lock.rmdir()
        self.assertFalse((self.root / planned["digest"] / "release-signal.json").exists())
        req.update(run="3", phase="plan")
        req["digest"] = mandate.intent(req)
        req.update(phase="apply", digest=call(0)["digest"])
        self.assertEqual(call(1), gated)
        req.update(phase="migrate", digest=gated["digest"])
        self.assertEqual(call(2), {"status": "READY", "digest": planned["digest"]})

    def test_release_order_never_blocks_the_return(self):
        import mandate
        doc, row = self.prerequisite()
        self.p["releaseAfter"] = [row]
        self.p["migration"]["rollbackCompatible"] = True
        call, req = self.governed_dispatch(udp=self.udp_policy())
        planned = call(0)
        req.update(phase="apply", digest=planned["digest"])
        gated = call(1)
        self.assertEqual(gated["status"], "GATED")
        doc["Image"] = "sha256:" + "8"*64
        # The predecessor is already stopped: a resumed release must be able to finish.
        req.update(run="2", phase="plan")
        req["digest"] = mandate.intent(req)
        self.assertEqual(call(0)["sourcePlan"], planned["digest"])

    def test_release_order_refuses_an_open_prerequisite_release(self):
        import mandate
        doc, row = self.prerequisite()
        semantic = dict(row, module="semantic", container="semantic-fixture")
        self.rt.docs["6"*64] = dict(doc, Id="6"*64, Name="/semantic-fixture")
        self.p["releaseAfter"] = [row, semantic]
        udp = self.udp_policy()
        lock = Path(udp["journal"]) / "udp.lock"
        call, req = self.governed_dispatch(udp=udp)

        def restart(run):
            req["run"] = run
            req["digest"] = mandate.intent(req)

        # GATED: new name and image, running, but the release is still open.
        lock.mkdir()
        with self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
            call(0)
        lock.rmdir()
        # A Semantic forward stopped at its gate, or a return in progress.
        for pointer in ("forward", "forward-stage", "return", "return-stage"):
            restart(str(int(req["run"]) + 1))
            (self.root / pointer).write_text("{}")
            with self.subTest(pointer=pointer), self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/semantic"):
                call(0)
            (self.root / pointer).unlink()
        # Returned to the predecessor: the release is closed, the image is the old one.
        restart(str(int(req["run"]) + 1))
        (self.root / "last-closed").write_text("{}")
        with patch.dict(self.rt.docs["6"*64], Image="sha256:" + "8"*64), \
                self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/semantic"):
            call(0)
        self.assertEqual(self.rt.events, [])
        # The UDP release is not observable without its policy: hold.
        call, req = self.governed_dispatch()
        restart("20")
        with self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
            call(0)
        call, req = self.governed_dispatch(udp=udp)
        restart("21")
        planned = call(0)
        self.assertEqual(planned["status"], "PLANNED")
        # Between the two approvals the prerequisite reopens a release.
        req.update(phase="apply", digest=planned["digest"])
        lock.mkdir()
        with self.assertRaisesRegex(mandate.Held, "RELEASE_ORDER/udp"):
            call(1)

    def test_csv_release_declares_its_order(self):
        import module_operation
        opened = lambda module: False
        for module, required in (("onboarding", "udp"), ("ingestion", "udp"), ("mcp", "semantic")):
            self.rt.docs.pop("7"*64, None)
            _, row = self.prerequisite(required)
            for phase in ("install", "activate", "direct"):
                for mode in ("apply", "retain"):
                    entry = dict(module=module, csvV2=dict(phase=phase, mode=mode))
                    with self.subTest(module=module, phase=phase, mode=mode):
                        for wrong in ({}, dict(releaseAfter=None), dict(releaseAfter=[dict(row, module="gateway")]),
                                      dict(releaseAfter=[row, row]), dict(releaseAfter=[dict(row, extra=1)]),
                                      dict(releaseAfter=[dict(row, imageId="latest")])):
                            with self.assertRaisesRegex(module_operation.Held, "RELEASE_ORDER_REQUIRED"):
                                module_operation.check_release_order(dict(entry, **wrong), self.rt, opened)
                        module_operation.check_release_order(dict(entry, releaseAfter=[row]), self.rt, opened)
                        with self.assertRaisesRegex(module_operation.Held, "RELEASE_ORDER/" + required):
                            module_operation.check_release_order(dict(entry, releaseAfter=[row]), self.rt,
                                                                 lambda name: name == required)
                        # Declared on purpose: the prerequisite runs on another Docker host.
                        module_operation.check_release_order(dict(entry, releaseAfter=[]), self.rt, opened)
            for phase in ("rollback", "restore"):
                module_operation.check_release_order(dict(module=module, csvV2=dict(phase=phase)), self.rt, opened)
            module_operation.check_release_order(dict(module=module), self.rt, opened)
        module_operation.check_release_order(dict(module="udp", csvV2=dict(phase="direct")), self.rt, opened)

    def test_executor_enforces_each_review_through_onboarding_readiness(self):
        import mandate
        command = self.p["gate"]["command"] + ["--fixture.password=private-marker"]
        self.p["gate"]["command"] = command
        self.p["candidate"] = {"removeArgs": command[-1:]}
        self.rt.docs[OLD]["Config"]["Cmd"] = command
        self.rt.docs[OLD]["Args"] = ENTRY[1:] + command
        call, req = self.governed_dispatch()
        with self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
            call(0, workflow=mandate.WORKFLOW)
        plan_result = call(0)
        self.assertEqual(plan_result["candidateReview"]["removedArgs"], ["--fixture.password=<redacted>"])
        self.assertNotIn("private-marker", json.dumps(plan_result))
        self.assertNotEqual(plan_result["candidateReview"]["predecessorCmdSha256"], mandate.digest(command))
        with patch.object(sys, "path", list(sys.path)), patch("sys.stdout", new_callable=io.StringIO) as notice:
            render = runpy.run_path(str(ROOT / ".github/scripts/module-release.py"))["module_review"]
            summary = io.StringIO()
            render(summary, self.p["module"], "plan", plan_result, "apply", None)
            for output in (summary.getvalue(), notice.getvalue()):
                self.assertIn("HMAC-SHA-256 comando predecessore", output)
                self.assertNotIn("private-marker", output)
        req.update(phase="apply", digest=plan_result["digest"])
        with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            call(0)
        self.assertNotIn("load", self.rt.events)
        stage = call(1)
        self.assertEqual(stage["status"], "GATED")
        self.assertNotIn("signal:2", self.rt.events)
        req.update(phase="migrate", digest=stage["digest"])
        with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            call(1)
        self.assertNotIn("signal:2", self.rt.events)
        self.assertEqual(call(2)["status"], "READY")
        with self.assertRaisesRegex(mandate.Held, "PHASE_ALREADY_AUTHORIZED"):
            call(2)
        self.assertEqual(self.rt.events.count("signal:2"), 1)

    def test_governed_onboarding_return_after_ready_preserves_flyway(self):
        import mandate
        from module_release import flyway

        rt = self.rt
        executor = json.loads((ROOT / "docs/privileged-executor.example.json").read_bytes())
        standalone = json.loads((ROOT / "config/module-release/onboarding.example.json").read_bytes())
        migration = executor["modules"]["onboarding"]["migration"]
        self.assertEqual(migration, standalone["migration"])
        migration["rollbackCompatible"] = True
        self.assertIn("flyway", migration)
        binding = migration["flyway"]
        installation = dict(postgresCid="3" * 64, socket="/tmp", database="onboarding")
        self.assertLessEqual(installation.keys(), binding.keys())
        binding.update(installation)
        self.p["migration"] = migration
        rt.docs[OLD]["Config"]["Env"] += [
            "OUF_ONB_DB_URL=jdbc:postgresql://pg:5432/onboarding?currentSchema=ouf_onboarding",
            "OUF_ONB_DB_USER=fixture",
            "SPRING_CONFIG_ADDITIONAL_LOCATION=file:/fixture/onboarding.yml",
            'SPRING_APPLICATION_JSON={"ouf":{"onboarding":{"storage":"fixture"}}}',
        ]
        old = rt.inspect(OLD)
        pg = binding["postgresCid"]
        network = next(iter(rt.nets.values()))
        rt.docs[pg] = dict(Id=pg, Name="/pg", State={"Running": True}, NetworkSettings={
            "Networks": {"fixture": {"NetworkID": network["NetworkID"], "IPAddress": "192.0.2.30"}},
        })
        rows = [dict(version=str(n), script=f"V{n}__fixture.sql", type="SQL", checksum=n, success=True)
                for n in (48, 49)]
        history = rows[:1]

        def read_history(cmd, *, input, **kwargs):
            self.assertEqual(cmd[-10:], ["-h", "/tmp", "-p", "5432", "-v", "schema=ouf_onboarding",
                                         "-U", "fixture", "-d", "onboarding"])
            self.assertIn(b"READ ONLY", input)
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"databaseOid": "42", "history": history}).encode())

        self.enterContext(patch.object(flyway, "inventory", return_value=rows))
        self.enterContext(patch.object(flyway.subprocess, "run", side_effect=read_history))
        call, req = self.governed_dispatch()
        stamp = call(0)["digest"]
        req.update(phase="apply", digest=stamp)
        stage = call(1)
        self.assertEqual(stage["status"], "GATED")
        journal = self.root / stamp
        req.update(run="2", phase="rollback", digest=stamp)
        with self.assertRaisesRegex(mandate.Held, "RETURN_READY_REQUIRED"):
            call(1)
        self.assertFalse((journal / "return-intent.json").exists())
        self.assertTrue(rt.inspect(NEW)["State"]["Running"])

        signal = rt.signal

        def migrate_candidate(cid):
            self.assertEqual(cid, NEW)
            signal(cid)
            history.append(rows[1])

        req.update(run="1", phase="migrate", digest=stage["digest"])
        with patch.object(rt, "signal", side_effect=migrate_candidate):
            self.assertEqual(call(2), {"status": "READY", "digest": stamp})

        req.update(run="3", phase="rollback", digest=stamp)
        with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            call(0)
        with patch.dict(rt.docs[OLD], Image="sha256:" + "f" * 64):
            with self.assertRaisesRegex(mandate.Held, "RETURN_BASELINE_CHANGED"):
                call(1)
        self.assertTrue(rt.inspect(NEW)["State"]["Running"])
        self.assertFalse((journal / "return-intent.json").exists())

        req.update(run="4")
        self.assertEqual(call(1), {"status": "ROLLED_BACK", "digest": stamp})
        receipt = json.loads((journal / "return-receipt.json").read_bytes())
        self.assertEqual(receipt, dict(status="ROLLED_BACK", planSha256=stamp, restoredCid=OLD,
                                       predecessorReadiness="UP", predecessorReadyHttp=200))
        restored = rt.inspect(self.p["container"])
        self.assertEqual((restored["Id"], restored["Image"], restored["Config"]), (OLD, old["Image"], old["Config"]))
        self.assertFalse(rt.inspect(NEW)["State"]["Running"])
        self.assertEqual(rt.events.count("create"), 1)
        self.assertEqual(history, rows)

    def test_successive_releases_require_last_signed_completed_candidate(self):
        import mandate
        import module_receipt
        import store
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl)
        private, public = self.root / "fixture-key", self.root / "fixture-public.der"
        subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", str(private)], check=True)
        subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-outform", "DER", "-out", str(public)],
                       check=True)
        self.p["receiptSigning"] = {"privateKey": str(private),
                                    "publicKey": {"path": str(public), "sha256": sha(public.read_bytes())}}
        self.enterContext(patch.object(module_receipt, "OPENSSL", openssl))
        self.enterContext(patch.object(module_receipt, "trusted", side_effect=lambda path, **_: Path(path)))
        call, req = self.governed_dispatch()
        plan_result = call(0)
        req.update(phase="apply", digest=plan_result["digest"])
        stage = call(1)
        req.update(phase="migrate", digest=stage["digest"])
        self.assertEqual(call(2)["status"], "READY")

        # The next candidate has fresh CI pins and free custody names. The
        # installed predecessor image pin still identifies the first baseline.
        pinned = self.p["oldImage"]
        self.p["retainedName"] += "-next"
        self.p["migration"]["mode"] = "none"
        self.rt.blob = artifact(self.p, self.root, image_env=["VERSION=next"])
        next_run = 1

        def next_plan():
            nonlocal next_run
            next_run += 1
            req.update(run=str(next_run), phase="plan")
            req["digest"] = mandate.intent(req)
            return call(0)

        receipt = self.root / plan_result["digest"] / "receipt.json"
        saved = receipt.read_bytes()
        sigfile = receipt.with_name("receipt.ed25519")
        signature = sigfile.read_bytes()
        sigfile.unlink()
        with self.assertRaisesRegex(mandate.Held, "MODULE_RECEIPT_SIGNATURE_REQUIRED"):
            next_plan()
        sigfile.write_bytes(bytes(64))
        with self.assertRaisesRegex(mandate.Held, "MODULE_RECEIPT_SIGNATURE_INVALID"):
            next_plan()
        sigfile.write_bytes(signature)
        receipt.unlink()
        with self.assertRaises(mandate.Held):
            next_plan()
        receipt.write_bytes(saved)
        for key, value in (("successorCid", OLD), ("successorFrameSha256", "0" * 64), ("status", "GATED")):
            with self.subTest(key=key):
                receipt.write_text(json.dumps({**json.loads(saved), key: value}))
                with self.assertRaisesRegex(mandate.Held, "MODULE_RECEIPT_SIGNATURE_INVALID"):
                    next_plan()
        receipt.write_bytes(saved)
        review_file = self.root / "1" / "apply.review"
        review_bytes = review_file.read_bytes()
        altered = json.loads(review_bytes)
        altered["request"]["digest"] = "0" * 64
        review_file.write_text(json.dumps(altered))
        with self.assertRaisesRegex(mandate.Held, "MODULE_APPROVAL_DRIFT"):
            next_plan()
        review_file.write_bytes(review_bytes)
        second = next_plan()
        self.assertEqual(self.p["oldImage"], pinned)
        planned_run = req["run"]
        approved = store.read(self.root / planned_run / "plan")["plan"]
        self.assertEqual(approved["oldImage"], self.rt.docs[NEW]["Image"])
        self.assertNotEqual(approved["oldImage"], pinned)
        self.assertEqual(second["predecessorImageId"], plan_result["candidateImageId"])
        self.assertEqual(second["predecessorImageId"], approved["oldImage"])
        self.assertEqual(second["candidateImageId"], approved["ci"]["imageId"])
        self.assertEqual(approved["predecessorPlanSha256"], plan_result["digest"])
        first_live = copy.deepcopy(self.rt.docs[NEW])
        for fields in ({"Id": "4" * 64}, {"Image": "sha256:" + "5" * 64}, {"RestartCount": 1}):
            with self.subTest(drift=tuple(fields)), patch.dict(self.rt.docs[NEW], fields):
                with self.assertRaisesRegex(mandate.Held, "PREDECESSOR_CHANGED"):
                    next_plan()
        # Replanning under the module lock checks the evidence again.
        req.update(run=planned_run, phase="apply", digest=second["digest"])
        receipt.unlink()
        with self.assertRaises(mandate.Held):
            call(1)
        self.assertEqual(self.rt.events.count("load"), 1)
        receipt.write_bytes(saved)
        second = next_plan()
        req.update(phase="apply", digest=second["digest"])
        with patch.multiple(sys.modules[__name__], OLD=NEW, NEW="3" * 64):
            self.assertEqual(call(1), {"status": "READY", "digest": second["digest"],
                                       "candidateImageId": approved["ci"]["imageId"],
                                       "predecessorImageId": approved["oldImage"]})
        # Even a byte-for-byte match for the earlier signed release is stale.
        self.assertEqual(store.read(self.root / "module-onboarding.ready")["planSha256"], second["digest"])
        with patch.dict(self.rt.docs, {NEW: first_live}):
            with self.assertRaisesRegex(mandate.Held, "PREDECESSOR_CHANGED"):
                next_plan()

    def test_archive_tampered(self):
        next(self.root.glob("*.zip")).write_bytes(b"different")
        self.assertEqual(plan(self.p, self.rt)["reason"], "ARTIFACT_DIGEST_CHANGED")
        self.assertEqual(self.rt.events, [])

    def test_inner_digest(self):
        artifact(self.p, self.root, archiveSha256="f" * 64)
        self.assertEqual(plan(self.p, self.rt)["reason"], "IMAGE_ARCHIVE_DIGEST_CHANGED")

    def test_oci_image_id(self):
        self.p["ci"]["imageId"] = "sha256:" + "f" * 64
        self.assertEqual(plan(self.p, self.rt)["reason"], "IMAGE_ID_CHANGED")

    def test_wrong_tested_tree(self):
        artifact(self.p, self.root, testedTree="c" * 40)
        self.assertEqual(plan(self.p, self.rt)["reason"], "CI_PROVENANCE_CHANGED")

    def test_plan_read_only_and_drift(self):
        before = list(self.root.iterdir())
        approved = self.planned()
        self.assertEqual(list(self.root.iterdir()), before)
        self.rt.docs[OLD]["Config"]["Env"].append("DRIFT=1")
        self.assertEqual(apply(self.p, approved, self.rt)["reason"], "PLAN_CHANGED")
        self.assertNotIn("load", self.rt.events)

    def test_success_flyway_and_retention(self):
        self.assertEqual(self.execute()["status"], "READY")
        self.assertEqual([e for e in self.rt.events if e != "probe:1"],
                         ["load", "stop:1", "create", "gate:2", "signal:2", "spring-flyway", "probe:2"])
        self.assertEqual(self.rt.inspect(self.p["retainedName"])["Id"], OLD)
        self.assertFalse(self.rt.docs[OLD]["State"]["Running"])

    def test_no_migration_finishes_in_approved_apply(self):
        self.p["migration"]["mode"] = "none"
        result = apply(self.p, self.planned(), self.rt, defer_migration=True)
        self.assertEqual(result["status"], "READY")
        self.assertNotIn("migrationSha256", result)

    def test_reviewed_migration_rejects_new_gate_generation(self):
        approved = self.planned()
        staged = apply(self.p, approved, self.rt, defer_migration=True)
        self.rt.docs[NEW]["State"]["StartedAt"] = "unexpected-generation"
        with self.assertRaisesRegex(Held, "MIGRATION_GENERATION_CHANGED"):
            migrate(self.p, approved, staged["migrationSha256"], self.rt)
        self.assertNotIn("signal:2", self.rt.events)
        self.assertFalse((self.root / approved / "migration-review-consumed.json").exists())

    def test_dedicated_migration_before_signal(self):
        dedicated_profile(self.p)
        self.assertEqual(self.execute()["readiness"], "UP")
        self.assertLess(self.rt.events.index("migrate"), self.rt.events.index("signal:2"))

    def test_DEP_58QI_03_exec_inherits_candidate_environment(self):
        dedicated_profile(self.p)
        adapter = docker.Docker(self.p)
        responses = [{"Id": "exec-id"}, None, {"ContainerID": NEW, "Running": False, "ExitCode": 0}]
        with patch.object(adapter, "api", side_effect=responses) as api:
            adapter.migrate(NEW, self.p["migration"]["command"])
        self.assertEqual([call.args for call in api.call_args_list], [
            ("POST", "/containers/" + NEW + "/exec", {"Cmd": ["/usr/local/bin/ouf-mcp", "migrate"],
                                                      "AttachStdout": False, "AttachStderr": False, "Tty": False}),
            ("POST", "/exec/exec-id/start", {"Detach": True, "Tty": False}),
            ("GET", "/exec/exec-id/json"),
        ])

    def test_original_onboarding_profile_still_requires_http_200_with_up(self):
        with patch.object(self.rt, "probe", return_value=(204, b"")):
            self.assertEqual(plan(self.p, self.rt)["reason"], "PREDECESSOR_NOT_READY")
        with patch.object(self.rt, "probe", return_value=(200, b'{"status":"DOWN"}')):
            self.assertEqual(plan(self.p, self.rt)["reason"], "PREDECESSOR_NOT_READY")
        self.assertEqual(self.execute()["status"], "READY")
        self.assertEqual(self.rt.docs[NEW]["Config"]["Cmd"], ["java", "-jar", "/app/application.jar"])

    def test_non_json_readiness(self):
        self.p["readiness"].pop("jsonStatus")
        self.p["readiness"]["acceptStatus"] = [204]
        self.assertEqual(self.execute()["status"], "READY")

    def test_extra_env_held(self):
        self.rt.fault = "config"
        r = self.execute()
        self.assertEqual((r["status"], r["reason"], r["rollback"]), ("HELD", "CONFIGURATION_DELTA", "ROLLED_BACK"))
        self.assertNotIn("signal:2", self.rt.events)

    def test_extra_alias_held(self):
        self.rt.fault = "network"
        self.assertEqual(self.execute()["reason"], "ENDPOINT_DELTA")
        self.assertNotIn("gate:2", self.rt.events)
        self.assertNotIn("signal:2", self.rt.events)

    def test_missing_handler_held(self):
        self.rt.fault = "handler"
        self.assertEqual(self.execute()["reason"], "GATE_NOT_PROVEN")
        self.assertNotIn("signal:2", self.rt.events)

    def test_readiness_rolls_back(self):
        self.rt.fault = "readiness"
        result = self.execute()
        self.assertEqual((result["reason"], result["rollback"], result["restoredCid"], result["predecessorReadiness"]),
                         ("READINESS_NOT_UP", "ROLLED_BACK", OLD, "UP"))
        self.assertEqual(self.rt.events.count("signal:2"), 1)
        self.assertEqual(self.rt.events.count("signal:1"), 1)
        self.assertEqual(self.rt.inspect(self.p["container"])["Id"], OLD)
        self.assertFalse(self.rt.docs[NEW]["State"]["Running"])
        self.assertFalse(self.rt.docs[NEW]["NetworkSettings"]["Networks"])

    def test_uncertain_signal_never_replayed(self):
        self.p["migration"]["mode"] = "none"
        self.rt.fault = "lost_signal"
        self.assertEqual(self.execute()["status"], "READY")
        self.assertEqual(self.rt.events.count("signal:2"), 1)

    def test_missing_flyway_receipt_requires_reviewed_checksums_and_same_generation(self):
        from tools.module_release import flyway, recovery
        rt = self.rt
        rt.flyway_peer = {"postgresCid": "3"*64}
        expected = [dict(version=str(n), script=f"V{n}__fixture.sql", type="SQL", checksum=n, success=True)
                    for n in (1, 2)]
        history = {"peer": "3"*64, "db": "42", "history": expected[:1]}
        with patch.object(flyway, "inventory", return_value=expected), patch.object(flyway, "observe", return_value=history):
            stamp = self.planned()
            stage = apply(self.p, stamp, rt, defer_migration=True)
            signal = rt.signal
            def interrupted(cid):
                signal(cid)
                history["history"].append(dict(expected[1], checksum=-1))
                raise KeyboardInterrupt
            with patch.object(rt, "signal", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
                migrate(self.p, stamp, stage["migrationSha256"], rt)
            with self.assertRaisesRegex(Held, "FLYWAY_OUTCOME_UNCONFIRMED"):
                recovery.resume(self.p, rt, recovery.proposal(self.p, rt))
            self.assertEqual(rt.events.count("signal:2"), 1)
            self.assertNotIn("signal:1", rt.events)
            history["history"][-1] = expected[1]
            final = recovery.resume(self.p, rt, recovery.proposal(self.p, rt))
            self.assertEqual((final["status"], final["readyHttp"]), ("READY", 200))
            self.assertEqual(rt.events.count("signal:2"), 1)

    def test_lost_create_response_preserves_both_containers_and_exclusion(self):
        self.rt.fault = "lost_create"
        result = self.execute()
        self.assertEqual((result["rollback"], result["rollbackReason"]), ("HELD", "UNKNOWN_SERVICE_OWNER"))
        self.assertTrue((self.root / (self.p["module"] + ".lock")).is_dir())
        self.assertFalse(any(doc["State"]["Running"] for doc in self.rt.docs.values()))
        self.assertEqual(self.rt.events.count("create"), 1)

    def test_http_up_from_a_different_generation_is_rejected(self):
        probe = self.rt.probe
        def changed(doc):
            if doc["Id"] == NEW:
                self.rt.docs[NEW]["State"]["StartedAt"] = "unexpected-restart"
            return probe(doc)
        self.rt.probe = changed
        result = self.execute()
        self.assertEqual((result["reason"], result["rollback"]), ("GENERATION_CHANGED", "ROLLED_BACK"))

    def test_partial_detach(self):
        self.rt.fault = "lost_disconnect"
        self.assertEqual(self.execute()["rollback"], "ROLLED_BACK")
        self.assertNotIn("create", self.rt.events)

    def test_irreversible_migration_blocks_before_apply(self):
        approved = self.planned()
        self.p["migration"]["rollbackCompatible"] = False
        self.assertEqual(plan(self.p, self.rt)["rollback"], "BLOCKED")
        self.assertEqual(apply(self.p, approved, self.rt)["rollback"], "BLOCKED")
        self.assertEqual(self.rt.events, ["probe:1"])

    def test_interrupted_or_consumed_attempt_held(self):
        approved = self.planned()
        lock = self.root / (self.p["module"] + ".lock")
        lock.mkdir()
        self.assertEqual(apply(self.p, approved, self.rt)["reason"], "OPERATION_IN_PROGRESS_OR_INTERRUPTED")
        lock.rmdir()
        (self.root / approved).mkdir()
        self.assertEqual(apply(self.p, approved, self.rt)["reason"], "PLAN_ALREADY_CONSUMED")
        self.assertNotIn("load", self.rt.events)

    def test_transport_binds_successful_run_artifact_and_head(self):
        ci = self.p["ci"]
        repo = {"full_name": ci["repository"]}
        run = dict(id=15, event="pull_request", status="completed", conclusion="success", run_attempt=1,
                   repository=repo, head_repository=repo, head_sha=ci["sourceCommit"], path=".github/workflows/module-ci.yml",
                   pull_requests=[{"number": ci["pullRequest"], "head": {"sha": ci["sourceCommit"]}}])
        obj = dict(id=17, expired=False, workflow_run={"id": 15, "head_sha": ci["sourceCommit"]},
                   name="source-onboarding-governed-image-15", digest="sha256:" + ci["zipSha256"])
        api = lambda path: run if path.endswith("/runs/15") else obj
        self.assertEqual(select(ci, 15, 17, api)["zipSha256"], ci["zipSha256"])
        obj["workflow_run"]["id"] = 14
        with self.assertRaisesRegex(Held, "CI_ARTIFACT_CHANGED"):
            select(ci, 15, 17, api)


class TransportProvenanceTest(unittest.TestCase):
    def setUp(self):
        repository = "owner/module"
        repo = {"full_name": repository}
        sha = "a" * 40
        self.ci = dict(repository=repository, pullRequest=42, sourceCommit=sha,
                       sourceBranch="release/reviewed", workflow="module-ci.yml")
        self.pr = dict(number=42, merged=True, head=dict(sha=sha, ref="release/reviewed", repo=repo),
                       base=dict(repo=repo), merged_at="2026-12-02T10:00:00Z")
        self.run = dict(id=15, event="pull_request", status="completed", conclusion="success", run_attempt=1,
                        repository=repo, head_repository=repo, head_sha=sha, path=".github/workflows/module-ci.yml",
                        head_branch=self.ci["sourceBranch"], created_at="2026-12-02T09:30:00Z", pull_requests=[])
        self.run_path = f"repos/{repository}/actions/runs/15"
        self.pr_path = f"repos/{repository}/pulls/42"
        self.branch_pulls_path = f"repos/{repository}/pulls?state=all&head=owner:release%2Freviewed&per_page=100"
        self.branch_pulls = [self.pr]
        self.artifact_path = f"repos/{repository}/actions/artifacts/17"
        artifact = dict(id=17, expired=False, workflow_run=dict(id=15, head_sha=sha),
                        name="source-onboarding-governed-image-15", digest="sha256:" + "b" * 64)
        self.api = Mock(side_effect={self.run_path: self.run, self.pr_path: self.pr,
                                    self.branch_pulls_path: self.branch_pulls,
                                    self.artifact_path: artifact}.__getitem__)

    def read_paths(self):
        return [call.args[0] for call in self.api.call_args_list]

    def test_listed_pr_needs_no_lookup_and_keeps_head_binding(self):
        listed = {"number": 42, "head": {"sha": self.ci["sourceCommit"], "ref": self.ci["sourceBranch"]}}
        self.run["pull_requests"] = [listed]
        self.assertEqual(select(self.ci, 15, 17, self.api)["zipSha256"], "b" * 64)
        self.assertEqual(self.read_paths(), [self.run_path, self.artifact_path])

        self.api.reset_mock()
        listed["head"]["ref"] = "other-branch"
        with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
            select(self.ci, 15, 17, self.api)
        self.assertEqual(self.read_paths(), [self.run_path])

    def test_empty_list_accepts_unique_merged_pr_with_reviewed_head(self):
        self.run["created_at"] = "2026-12-02T11:00:00+01:00"
        self.assertEqual(select(self.ci, 15, 17, self.api)["zipSha256"], "b" * 64)
        self.assertEqual(self.read_paths(), [self.run_path, self.pr_path, self.branch_pulls_path, self.artifact_path])

    def test_listed_other_pr_disallows_fallback(self):
        self.run["pull_requests"] = [dict(self.pr, number=43)]
        with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
            select(self.ci, 15, 17, self.api)
        self.assertEqual(self.read_paths(), [self.run_path])

    def test_missing_pr_list_disallows_fallback(self):
        del self.run["pull_requests"]
        with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
            select(self.ci, 15, 17, self.api)
        self.assertEqual(self.read_paths(), [self.run_path])

    def test_run_branch_must_match_pr_even_without_pinned_branch(self):
        del self.ci["sourceBranch"]
        self.run["head_branch"] = "other-branch"
        with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
            select(self.ci, 15, 17, self.api)
        self.assertEqual(self.read_paths(), [self.run_path, self.pr_path])

    def test_run_must_be_created_by_merge_time(self):
        for created in ("2026-12-02T10:00:01Z", "2026-12-02T09:30:00", None):
            self.api.reset_mock()
            with self.subTest(created=created), patch.dict(self.run, created_at=created):
                with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
                    select(self.ci, 15, 17, self.api)
                self.assertEqual(self.read_paths(), [self.run_path, self.pr_path])

    def test_branch_must_have_exactly_the_expected_pr_and_head(self):
        head = self.pr["head"]
        for candidates in ([], [dict(self.pr, number=43)],
                           [dict(self.pr, head=dict(head, sha="c" * 40))],
                           [dict(self.pr, head=dict(head, repo={"full_name": "fork/module"}))]):
            self.branch_pulls[:] = candidates
            self.api.reset_mock()
            with self.subTest(candidates=candidates):
                with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
                    select(self.ci, 15, 17, self.api)
                self.assertEqual(self.read_paths(), [self.run_path, self.pr_path, self.branch_pulls_path])

    def test_previous_pr_closed_without_merge_on_same_branch_and_sha_is_rejected(self):
        self.branch_pulls.append(dict(self.pr, number=41, state="closed", merged=False, merged_at=None))
        commit_pulls_path = f"repos/{self.ci['repository']}/commits/{self.ci['sourceCommit']}/pulls"
        read = self.api.side_effect
        self.api.side_effect = lambda path: [self.pr] if path == commit_pulls_path else read(path)
        with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
            select(self.ci, 15, 17, self.api)
        self.assertEqual(self.read_paths(), [self.run_path, self.pr_path, self.branch_pulls_path])

    def test_second_pr_on_same_branch_is_rejected_even_with_different_sha(self):
        head = dict(self.pr["head"], sha="c" * 40)
        for state, merged in (("open", False), ("closed", False), ("closed", True)):
            self.branch_pulls[:] = [self.pr, dict(self.pr, number=43, state=state, merged=merged, head=head)]
            self.api.reset_mock()
            with self.subTest(state=state, merged=merged):
                with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
                    select(self.ci, 15, 17, self.api)
                self.assertEqual(self.read_paths(), [self.run_path, self.pr_path, self.branch_pulls_path])

    def test_unproven_pr_is_rejected_before_artifact_read(self):
        for obj, change in (
                (self.pr, {"state": "closed", "merged": False}),
                (self.pr, {"merged": 1}),
                (self.pr, {"number": 43}),
                (self.pr["head"], {"sha": "c" * 40}),
                (self.pr["head"], {"ref": "other-branch"}),
                (self.pr["head"], {"repo": {"full_name": "fork/module"}}),
                (self.pr["head"], {"repo": None}),
                (self.pr["base"], {"repo": {"full_name": "other/module"}})):
            self.api.reset_mock()
            with self.subTest(change=change), patch.dict(obj, change):
                with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
                    select(self.ci, 15, 17, self.api)
                self.assertEqual(self.read_paths(), [self.run_path, self.pr_path])

    def test_unrelated_run_head_is_rejected_before_pr_lookup(self):
        self.run["head_sha"] = "c" * 40
        with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
            select(self.ci, 15, 17, self.api)
        self.assertEqual(self.read_paths(), [self.run_path])

    def test_mcp_publisher_commit_does_not_replace_pr_head_in_fallback(self):
        self.ci.update(publisherFormat="acquisition-mcp", publisherCommit="c" * 40)
        self.run["head_sha"] = self.ci["publisherCommit"]
        with self.assertRaisesRegex(Held, "^SUCCESSFUL_APPROVED_PR_RUN_REQUIRED$"):
            select(self.ci, 15, 17, self.api, artifact_prefix="unused")
        self.assertEqual(self.read_paths(), [self.run_path, self.pr_path])
