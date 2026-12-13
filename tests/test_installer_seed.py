"""C7 offline. Synthetic input only, guest effects replaced before invocation."""
import base64
from contextlib import contextmanager, nullcontext
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from site_profile_fixture import approved, c4_bytes, facts_by_host, sha, v1, v2, v3


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts/a5"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


with patch.object(sys, "path", sys.path.copy()):
    seed = load("installer-seed")
    guest = load("installer-seed.guest")
    from tools.site_profile.projections import normalize


def key(byte):
    public = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + byte * 32
    return "ssh-ed25519 " + base64.b64encode(public).decode()


def fixture(root, host="core", profile=None):
    profile = profile or v2()
    if "edge" in profile["hosts"]:
        profile["hosts"]["edge"]["capacity"] = dict(cpuMillis=6000, memoryBytes=12 << 30,
                                                     diskBytes=80 << 30)
    profile["release"]["versions"].update(
        {**dict.fromkeys(guest.PACKAGES, "1.2.3"), "python": "3.13.1",
         "docker": "1.2.3", "containerd": "4.5.6"})
    manifest = approved(profile)
    facts = []
    for name, value in facts_by_host(profile).items():
        (root / name).with_suffix(".facts").write_bytes(c4_bytes(value))
        facts.append({"path": name + ".facts", "sha256": sha(value)})
    (root / "site").write_bytes(c4_bytes(profile))
    (root / "manifest").write_bytes(c4_bytes(manifest))
    image = root / "synthetic image"
    image.write_bytes(b"synthetic qcow")
    net = ipaddress.IPv4Network((int.from_bytes(bytes([192, 0, 2, 0]), "big"), 24))
    now = int(time.time())
    binding = dict(hostId=host, seedRef=profile["hosts"][host]["seedRef"], switchName="fixture",
                   runRoot=str(root), imagePath=str(image),
                   imageSha512=hashlib.sha512(image.read_bytes()).hexdigest(),
                   custodian="operator", custodianKey=key(b"a"), reviewKey=key(b"b"),
                   seedRoot="/opt/fixture-seed", sshPort=2222, cidr=str(net),
                   address=str(net[1 + sorted(profile["hosts"]).index(host)]),
                   networkAuthorized=True, protected=True, environment="fixture",
                   environmentId=12, reviewerId=13, validFrom=now-60, validUntil=now+3600,
                   cloneUrl="https://git.invalid/fixture/deploy.git",
                   dockerUrl="https://archive.invalid/docker", dockerSha256="a"*64,
                   containerdUrl="https://archive.invalid/runtime", containerdSha256="b"*64)
    return dict(contract="ouf.a5-seed.v1", profile="site", profileSha256=sha(normalize(profile)),
                manifest="manifest", facts=facts, binding=binding)


def compile_one(root, ctx, host=None):
    path = root / "context"
    path.write_bytes(c4_bytes(ctx))
    return seed.compile_host(path, sha(ctx), host or ctx["binding"]["hostId"])


def contents(vm):
    data = base64.b64decode(vm["userData"])
    assert hashlib.sha256(data).hexdigest() == vm["userDataSha256"]
    cloud = json.loads(data.removeprefix(b"#cloud-config\n"))
    files = {Path(f["path"]).name: base64.b64decode(f["content"]) for f in cloud["write_files"]}
    return cloud, json.loads(files["seed.json"])


class Projection(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_v2_v5_one_host_at_a_time_reproducible_without_credentials(self):
        result = []
        for host, other in (("core", "edge"), ("edge", "core")):
            ctx = fixture(self.root, host)
            vm = compile_one(self.root, ctx)
            result.append(vm)
            path = self.root / "site"
            path.write_text(json.dumps(dict(reversed(json.loads(path.read_bytes()).items()))),
                            encoding="utf-8")
            ctx["facts"].reverse()
            self.assertEqual(compile_one(self.root, ctx), vm)
            cloud, config = contents(vm)
            self.assertEqual(config["initial"]["hostId"], host)
            self.assertEqual(cloud["fqdn"], config["initial"]["dnsName"])
            self.assertEqual(cloud["runcmd"][0][-1], "boot")
            self.assertEqual(cloud["users"][0]["name"], ctx["binding"]["custodian"])
            self.assertNotIn("ssh_keys", cloud)
            for value in (other, "iam", "token", "password", "private_key", "registration"):
                self.assertNotIn(value, json.dumps(config).lower())
            with self.assertRaises(ValueError):
                compile_one(self.root, ctx, other)
        self.assertEqual([(v["cpuCount"], v["memoryGiB"], v["diskGiB"]) for v in result],
                         [(8, 8, 64), (6, 12, 80)])
        self.assertNotEqual(result[0]["userDataSha256"], result[1]["userDataSha256"])

    def test_v1_v3_all_topologies_and_iam_kinds(self):
        for profile in v3():
            for host in profile["hosts"]:
                vm = compile_one(self.root, fixture(self.root, host, profile))
                cfg = contents(vm)[1]["initial"]
                self.assertEqual(cfg["predecessor"], "ABSENT")
                self.assertEqual(cfg["paths"]["runner"], profile["hosts"][host]["paths"]["runner"])
                self.assertNotIn("modules", cfg)

    def test_v4_binding_and_pin_denials(self):
        ctx = fixture(self.root)
        for update in ({"protected": False}, {"networkAuthorized": 1}, {"validUntil": 1},
                       {"reviewKey": key(b"a")}, {"dockerSha256": ""}, {"custodian": "fixture"},
                       {"seedRoot": "/opt/../etc"}, {"sshPort": True}, {"address": "bad"},
                       {"cloneUrl": "https://synthetic@fixture.invalid/fixture/deploy"},
                       {"dockerUrl": "https://fixture.invalid/a?value=sentinel"},
                       {"registration": "sentinel"}):
            with self.subTest(field=next(iter(update))), self.assertRaises(ValueError):
                compile_one(self.root, {**ctx, "binding": {**ctx["binding"], **update}})
        with self.assertRaises(ValueError):
            seed.compile_host(self.root / "context", "a"*64, "core")
        for pin in (*guest.PACKAGES, "python", "containerd", "docker"):
            p = json.loads((self.root / "site").read_bytes())
            del p["release"]["versions"][pin]
            ctx["profileSha256"] = sha(normalize(p))
            (self.root / "site").write_bytes(c4_bytes(p))
            with self.assertRaises(KeyError):
                compile_one(self.root, ctx)
            ctx = fixture(self.root)

    def test_duplicate_and_sentinel_redacted_by_cli(self):
        ctx = fixture(self.root)
        raw = b'{"binding":"SYNTHETIC_PRIVATE_INPUT",' + c4_bytes(ctx)[1:]
        path = self.root / "context"
        path.write_bytes(raw)
        run = subprocess.run([sys.executable, "-I", "-B", seed.__file__, str(path),
                              hashlib.sha256(raw).hexdigest(), "core"], capture_output=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(run.stdout)
        self.assertEqual(json.loads(run.stderr)["code"], "SEED_INPUT")
        self.assertNotIn(b"SYNTHETIC", run.stderr)


class Observations(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(guest, "ROOT", root))
        self.cfg = contents(compile_one(root, fixture(root, profile=v1())))[1]

    def test_clock_pidfd_network_and_dns(self):
        cfg = self.cfg
        os_stub = SimpleNamespace(pidfd_open=lambda pid: 7, getpid=lambda: 1,
                                  close=lambda fd: self.assertEqual(fd, 7),
                                  uname=lambda: SimpleNamespace(nodename=cfg["initial"]["dnsName"]))
        self.enterContext(patch.object(guest, "os", os_stub))
        self.enterContext(patch.object(guest, "sys", SimpleNamespace(platform="linux", version_info=(3, 13, 1))))
        dns = self.enterContext(patch.object(guest.socket, "getaddrinfo",
                                    return_value=[(0, 0, 0, 0, (cfg["address"], 0))]))
        addr = c4_bytes([{"addr_info": [{"local": cfg["address"], "prefixlen": 24}]}])
        cmd = self.enterContext(patch.object(guest, "run", side_effect=[b"yes", addr]))
        guest.preflight(cfg)
        for responses, code in (([b"no"], "TIME"), ([b"yes", b"[]"], "NETWORK"),
                                ([b"yes", addr], "DNS")):
            cmd.side_effect = responses
            dns.return_value = []
            with self.assertRaisesRegex(guest.Held, "SEED_" + code):
                guest.preflight(cfg)
        os_stub.pidfd_open = lambda pid: self.fail("unsupported Python accepted")
        guest.sys.version_info = (3, 12, 1)
        with self.assertRaisesRegex(guest.Held, "SEED_PYTHON"):
            guest.preflight(cfg)

    def test_pinned_packages_runtime_and_cloud_failure(self):
        pins = self.cfg["pins"]
        missing = None
        component = {"Name": "containerd", "Version": "v" + pins["containerd"]}

        def observe(binary, *args):
            if binary == "dpkg-query":
                return pins[args[-1]].encode()
            if binary == missing:
                raise FileNotFoundError
            if binary == "docker":
                return c4_bytes({"Client": {"Version": pins["docker"]},
                                 "Server": {"Version": pins["docker"], "Components": [component]}})
        with patch.object(guest, "run", side_effect=observe):
            guest.tools(self.cfg)
            for missing in ("git", "gh", "openssl", "sudo", "visudo", "nsenter", "docker"):
                with self.assertRaises(FileNotFoundError):
                    guest.tools(self.cfg)
            missing = None
            component["Version"] = "other"
            with self.assertRaisesRegex(guest.Held, "SEED_RUNTIME"):
                guest.tools(self.cfg)
        with patch.object(Path, "is_file", return_value=True), \
                patch.object(guest, "run", side_effect=subprocess.CalledProcessError(2, "cloud-init")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                guest.cloud_ready()
            self.assertEqual(run.call_args.args[:2], ("cloud-init", "status"))
        with patch.object(Path, "is_file", return_value=True), patch.object(guest, "run") as run:
            run.return_value = c4_bytes(dict(status="done", errors=["synthetic"]))
            with self.assertRaisesRegex(guest.Held, "SEED_CLOUD"):
                guest.cloud_ready()
            run.return_value = c4_bytes(dict(status="done", errors=[]))
            guest.cloud_ready()

    def test_clone_head_and_blob_checked_before_execution(self):
        clone = self.root / "clone"
        (clone / ".git").mkdir(parents=True)
        (clone / "scripts").mkdir()
        (clone / "scripts/install-ouf-a2.py").write_bytes(b"synthetic")
        cfg = self.cfg["initial"]
        cfg["paths"]["rootClone"] = str(clone)
        replies = [cfg["deployCommit"].encode(), self.cfg["cloneUrl"].encode(), b"synthetic", b""]
        with patch.object(guest, "trusted"), patch.object(guest, "read", return_value=cfg), \
                patch.object(guest, "run") as git:
            git.side_effect = replies
            guest.verify_clone(self.cfg)
            for index in range(len(replies)):
                altered = replies.copy()
                altered[index] = b"other"
                git.side_effect = altered
                with self.assertRaisesRegex(guest.Held, "SEED_CLONE"):
                    guest.verify_clone(self.cfg)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "local OpenSSH required")
    def test_public_synthetic_signature_and_tampered_message(self):
        # Public vector only. No signing material or GitHub call in the test.
        self.cfg["reviewKey"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINrDHryhWdKD+DQf2Q1/oc2Vv17Mq2V/eVJmLmflavvj"
        sig = b"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg2sMevKFZ0oP4NB/ZDX+hzZW/XsyrZX95
UmYuZ+Vq++MAAAAOb3VmLWEyLWluaXRpYWwAAAAAAAAABnNoYTUxMgAAAFMAAAALc3NoLWVkMjU1
MTkAAABAofkokizXYowB30JP/qSHV4v4B5GycFbes50D6e9Oz6F/SSqWikwCDpYRjTQEBjO0k/CE
eP2Bfw1MClTtQKuYDA==
-----END SSH SIGNATURE-----
"""
        planned = dict(plannedAt=1, phase="plan", planSha256="a"*64, hostId="core")
        proof = dict(planned, phase="apply", decision="approved", runAttempt=1, repository="fixture/deploy",
                     protected=True, environmentId=12, environment="fixture", reviewerId=13, runId=14,
                     jobId=15, approvedAt=2, expiresAt=4)
        envelope = dict(review=proof, signature=base64.b64encode(sig).decode())
        keygen = shutil.which("ssh-keygen")

        def verify(command, *args, data):
            self.assertEqual(command, "ssh-keygen")
            return subprocess.run([keygen, *args], input=data, capture_output=True, check=True)
        with patch.object(guest.time, "time", return_value=3), patch.object(guest, "run", verify):
            self.assertEqual(guest.review(self.cfg, planned, c4_bytes(envelope)), envelope)
            proof["jobId"] += 1
            with self.assertRaises(subprocess.CalledProcessError):
                guest.review(self.cfg, planned, c4_bytes(envelope))


class Guest(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.cfg = contents(compile_one(root, fixture(root, profile=v1())))[1]
        self.cfg["seedRoot"] = str(root)
        self.journal = root / "journal"
        self.journal.mkdir()
        self.cfg["initial"]["paths"]["journal"] = str(self.journal)
        (root / "seed.json").write_bytes(c4_bytes(self.cfg))
        self.initial = self.cfg["initial"]
        details = {k: self.initial[k] for k in ("installationId", "revision", "hostId", "a2Ref",
                   "seedRef", "profileSha256", "manifestSha256", "factsSha256", "deployCommit", "runnerName")}
        details.update(step="06", operation="a2-initial", phase="plan", status="PLANNED",
                       operations=["bootstrap-check"], configSha256=sha(self.initial),
                       preconditionsSha256="a"*64, files={"entry": {"action": "create"}})
        self.plan = {**details, "planSha256": sha(details)}
        self.enterContext(patch.object(guest, "ROOT", root))
        self.enterContext(patch.object(guest, "locked", return_value=nullcontext()))
        self.enterContext(patch.object(guest, "generation", return_value="a"*32))
        self.enterContext(patch.object(guest, "trusted"))
        self.enterContext(patch.object(guest, "sync_directory"))
        self.enterContext(patch.object(guest, "private_journal"))
        self.enterContext(patch.object(guest, "private_record", side_effect=lambda p: guest.decode(p.read_bytes())))
        for name in ("preflight", "prepare", "tools", "verify_clone", "cloud_ready", "run"):
            setattr(self, name, self.enterContext(patch.object(guest, name)))
        self.native = self.enterContext(patch.object(guest, "native", side_effect=self.invoke))

    def invoke(self, seed, mode, digest=None):
        if mode == "plan":
            return self.plan
        self.assertTrue((self.root / "intent.json").exists())
        self.assertEqual(digest, self.plan["planSha256"])
        receipt = guest.private_record(self.journal / f"a2-review-{digest}.json")
        self.assertEqual(receipt["contract"], "ouf.a2-initial-review.v1")
        self.assertEqual(receipt["planSha256"], digest)
        result = {k: v for k, v in self.plan.items() if k not in ("files", "root", "phase", "status")}
        if "attempt" in self.plan:
            stamp = "2000-01-01T00:00:00+00:00"
            intent = dict(plan=self.plan, review=receipt, startedAt=stamp)
            result.update(status="VERIFIED", phase="apply", readback="VERIFIED", startedAt=stamp,
                          finishedAt=stamp, durationMs=0, intentSha256=sha(intent),
                          runId=14, runAttempt=1, jobId=15, reviewRef=receipt["reviewRef"])
            (self.journal / "a2-initial-00000001.intent.json").write_bytes(c4_bytes(intent))
            (self.journal / "a2-initial-00000001.result.json").write_bytes(c4_bytes(result))
        return dict(result, phase="apply", readback="VERIFIED")

    def proof(self, **changes):
        review = dict(guest.read("planned.json"), phase="apply", decision="approved", runAttempt=1,
                      repository=self.initial["runnerRepository"], protected=True, environment="fixture",
                      environmentId=12, reviewerId=13, runId=14, jobId=15, approvedAt=int(time.time()),
                      expiresAt=self.cfg["validUntil"])
        return c4_bytes(dict(review={**review, **changes}, signature="YWJj"))

    def test_v6_reboot_before_review_and_after_verified(self):
        self.assertEqual(guest.execute("boot"), {"status": "AWAITING_REVIEW"})
        first = guest.execute("status")
        guest.execute("boot")
        self.assertEqual(first, guest.execute("status"))
        self.prepare.assert_called_once()
        self.native.assert_called_once()
        self.assertEqual(guest.execute("apply", self.proof()), {"readback": "VERIFIED"})
        self.assertEqual(self.run.call_args.args[:3], ("ssh-keygen", "-Y", "verify"))
        intent = guest.read("intent.json")
        self.assertEqual(intent["previousReceiptSha256"], sha(first))
        self.assertEqual(guest.read("verified.json")["previousReceiptSha256"], sha(intent))
        for mode in ("boot", "apply"):
            with self.assertRaisesRegex(guest.Held, "SEED_CONSUMED"):
                guest.execute(mode, self.proof())
        self.assertEqual(self.native.call_count, 2)

    def test_v6_interrupted_plan_or_boot_never_reprepared(self):
        self.native.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            guest.execute("boot")
        with self.assertRaises(FileNotFoundError):
            guest.execute("boot")
        self.prepare.assert_called_once()
        self.native.assert_called_once()

    def test_journal_review_and_readback_for_attempt_bound_a2(self):
        self.plan.pop("planSha256")
        self.plan.update(attempt=1, root={"action": "create"})
        self.plan["planSha256"] = sha(self.plan)
        guest.execute("boot")
        self.assertEqual(list(self.journal.iterdir()), [])
        raw = self.proof()
        guest.execute("apply", raw)
        result = guest.read("verified.json")["native"]
        receipt = guest.private_record(self.journal / f"a2-review-{self.plan['planSha256']}.json")
        self.assertEqual(receipt, dict(contract="ouf.a2-initial-review.v1", decision="APPROVED",
                         reviewRef="ref:review/" + hashlib.sha256(raw).hexdigest(),
                         hostId="core", deployCommit=self.plan["deployCommit"],
                         planSha256=self.plan["planSha256"], runId=14, runAttempt=1, jobId=15))
        with self.assertRaises(FileExistsError):
            guest.publish_review(self.initial, self.plan, json.loads(raw))
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.verify_result(self.initial, self.plan, receipt, dict(result, jobId=16))

    def test_v6_uncertain_apply_retains_intent(self):
        guest.execute("boot")
        self.native.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            guest.execute("apply", self.proof())
        for mode in ("boot", "apply"):
            with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                guest.execute(mode, self.proof())
        self.assertEqual(self.native.call_count, 2)
        self.assertFalse((self.root / "verified.json").exists())

    def test_review_required_bound_to_instance_host_plan_and_job(self):
        guest.execute("boot")
        for update in ({"hostId": "edge"}, {"instanceId": "b"*32}, {"planSha256": "c"*64},
                       {"deployCommit": "d"*40}, {"environmentId": 1}, {"protected": False},
                       {"reviewerId": 1}, {"decision": "comment"}, {"runAttempt": 2},
                       {"jobId": True}, {"expiresAt": 1}, {"extra": 1}):
            with self.subTest(field=next(iter(update))), self.assertRaises(guest.Held):
                guest.execute("apply", self.proof(**update))
        with self.assertRaises(guest.Held):
            guest.execute("apply")
        self.run.side_effect = subprocess.CalledProcessError(1, "ssh-keygen")
        with self.assertRaises(subprocess.CalledProcessError):
            guest.execute("apply", self.proof())
        self.assertFalse((self.root / "intent.json").exists())
        self.assertEqual(list(self.journal.iterdir()), [])
        self.native.assert_called_once()

    def test_cloud_failure_and_clone_drift_under_lock(self):
        guest.execute("boot")
        self.cloud_ready.side_effect = subprocess.CalledProcessError(2, "cloud-init")
        with self.assertRaises(subprocess.CalledProcessError):
            guest.execute("apply", self.proof())
        self.cloud_ready.side_effect = None

        @contextmanager
        def lock():
            self.verify_clone.side_effect = guest.Held("SEED_CLONE")
            yield
        with patch.object(guest, "locked", lock), self.assertRaisesRegex(guest.Held, "SEED_CLONE"):
            guest.execute("apply", self.proof())
        self.assertFalse((self.root / "intent.json").exists())
        self.native.assert_called_once()

    def test_tool_missing_and_plan_tampering(self):
        guest.execute("boot")
        self.tools.side_effect = FileNotFoundError
        with self.assertRaises(FileNotFoundError):
            guest.execute("apply", self.proof())
        self.tools.side_effect = None
        (self.root / "plan.json").write_bytes(c4_bytes(dict(self.plan, hostId="edge")))
        with self.assertRaisesRegex(guest.Held, "SEED_PLAN"):
            guest.execute("apply", self.proof())
        self.native.assert_called_once()
