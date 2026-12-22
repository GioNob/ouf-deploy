"""Check the bootstrap manifest and import both owners from its installed layout."""
from contextlib import ExitStack, nullcontext, redirect_stdout
import hashlib
import importlib.util
import io
import itertools
import json
import re
import runpy
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


DRAIN = dict(maxSeconds=17, harnessSha256="7"*64, sourceMaterialsSha256="4"*64,
             targetMaterialsSha256="5"*64, sourceDigest="a"*64, targetDigest="a"*64,
             v33Sha256="3"*64, v33Checksum=33)
DRAIN_B = dict(DRAIN, sourceMaterialsSha256=DRAIN["targetMaterialsSha256"],
               targetMaterialsSha256="6"*64, targetDigest="b"*64)
V33_PIN = dict(name="V33__discovery_frame.sql", sha256=DRAIN["v33Sha256"])


STEP_A = {"forward": "forward-A", "return": "return-A-to-85"}
STEP_B = {"forward": "forward-B", "return": "return-B-to-A"}


def load_tests(loader, tests, _pattern):
    # The existing executor CI discovers test_privileged_executor*.py.
    tests.addTests(loader.discover(str(ROOT / "tests"), pattern="test_source_api_quota.py"))
    tests.addTests(loader.discover(str(ROOT / "tests"), pattern="test_a2_bootstrap.py"))
    tests.addTests(loader.discover(str(ROOT / "tests"), pattern="test_a2_promotion.py"))
    return tests


class Bootstrap(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        spec = importlib.util.spec_from_file_location("install_a2", ROOT / "scripts/install-ouf-a2.py")
        inst = self.inst = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inst)
        inst.ROOT, inst.ENTRY, inst.RULE, inst.REPO = (tmp / name for name in ("install", "entry", "rule", "clone"))
        (inst.REPO / ".git").mkdir(parents=True)
        key = tmp / ".release-hmac.key"
        key.touch(mode=0o600)
        key.write_bytes(os.urandom(32))
        self.path = tmp / "private.json"
        self.private_paths = {self.path}
        cfg = json.loads((ROOT / "docs/privileged-executor.example.json").read_bytes())
        # The T2 release fixture materializes these optional installation profiles.
        for name in ("gateway-authority", "gateway-iam-adapter"):
            del cfg["modules"][name]
        cfg.update(fingerprintKeyFile=str(key), repository="fixture/repo", repositoryId=1, environmentId=2, reviewerIds=[3], commit="a"*40,
                   runner="runner", readinessPort=8080, installRoot=str(tmp), leaseJournal=str(tmp/"lease"),
                   socket=str(tmp/"docker.sock"))
        c = cfg["queue"]
        cfg["successorImage"].update(inbox=str(tmp/"semantic-inbox"), migrationsField="migrations",
                                     predecessorMigrations=["V12__baseline.sql"])
        cfg["successorImage"]["ci"].update(repository="fixture/ouf-semantic-registry", imageName="registry",
            sourceCommit="a"*40, sourceTree="b"*40, workflow="module-ci.yml", manifestSchema="fixture.v1",
            runId=3, runAttempt=1, artifactId=4, pullRequest=2, zipSha256="a"*64, imageId="sha256:"+"b"*64)
        c.update(container="pg", role="reader", database="semantic", socket="/run/postgresql")
        cfg["semanticDatabase"].update(postgresCid="d"*64, socket=c["socket"])
        cfg["sourceApiQuota"].update(postgresCid="d"*64, socket=c["socket"], database="test_database",
                                     adminUser="test_admin", ownerRole="test_owner", adapterRole="test_adapter")
        module = cfg["modules"]["onboarding"]
        cfg["gateway"].update(host="127.0.0.1", port=9180, adminPath="/apisix/admin", keyFile=str(tmp/"key"),
                              dockerSocket=cfg["socket"], container="fixture")
        cfg["gateway"]["source"]["workflow"] = "ci.yml"
        module.update(inbox=str(tmp/"inbox"), journal=str(tmp/"journal"), dockerSocket=cfg["socket"],
                      nsenter=str(tmp/"nsenter"), oldImage="sha256:"+"a"*64)
        for i, net in enumerate(module["networks"].values()):
            net["ipv4"] = f"192.0.2.{i+1}"
        module["ci"].update(runId=1, runAttempt=1, artifactId=1, imageId="sha256:"+"b"*64, zipSha256="c"*64)
        module["migration"]["flyway"].update(postgresCid="d" * 64, socket="/run/postgresql", database="onboarding")
        mcp = cfg["modules"]["mcp"]
        for key in ("inbox", "journal", "dockerSocket", "nsenter", "oldImage", "networks"):
            mcp[key] = module[key]
        for key in ("runId", "runAttempt", "artifactId", "imageId", "zipSha256", "sourceCommit", "sourceTree"):
            mcp["ci"][key] = module["ci"][key]
        mcp["ci"]["publisherCommit"] = mcp["ci"]["sourceCommit"]
        mcp["ci"]["transportSha256"] = "e"*64
        mcp["migration"]["database"].update(postgresCid="d"*64, socket="/run/postgresql")
        for name in ("udp", "ingestion"):
            java = cfg["modules"][name]
            for key in ("inbox", "journal", "dockerSocket", "nsenter", "oldImage", "networks", "readiness"):
                java[key] = module[key]
            if name == "udp":
                java["gate"] = module["gate"]
            java["ci"] = dict(module["ci"], artifactPrefix="fixture-" + name)
            java["migration"]["flyway"].update(postgresCid="d"*64, socket="/tmp", urlEnv="APP_URL",
                                               userEnv="APP_USER", database="fixture", schema=name)
        mock = cfg["modules"]["vertical-mock"]
        section = json.dumps(mock["install"])
        for placeholder, value in {
            "<host data root>": "/fixture/data", "<host configuration root>": "/fixture/config",
            "<container data directory>": "/mock/data", "<container domain file>": "/mock/domain",
            "<container read token file>": "/mock/read", "<container admin token file>": "/mock/admin",
            "<approved domain SHA-256>": "c"*64,
        }.items():
            section = section.replace(placeholder, value)
        mock["install"] = json.loads(section)
        for key in ("inbox", "journal", "dockerSocket", "nsenter", "oldImage", "networks"):
            mock[key] = module[key]
        mock["ci"] = dict(module["ci"], repository="fixture/ouf-vertical-mock", workflow="module-ci.yml",
                          pullRequest=1, artifactPrefix="vertical-mock-governed-image",
                          manifestSchema="ouf.vertical-mock-tested-image.v1", imageName="ouf-vertical-mock",
                          sourceCommit="f"*40, sourceTree="e"*40)
        book = ("C="+"f"*40+"\n").encode()
        self.probe_class = bytes.fromhex("cafebabe00000034") + b"fixture\x00\xff"
        self.artifacts = {cfg["commit"] + ":tools/cert_autorenew/TlsProbe.class": self.probe_class}
        for binding in cfg["runbooks"].values():
            binding.update(artifactCommit="a"*40, sourceCommit="f"*40, sha256=hashlib.sha256(book).hexdigest())
        self.path.write_text(json.dumps(cfg))
        self.path.chmod(0o600)
        def git(argv, **kwargs):
            if argv[-2:] == ["rev-parse", "HEAD"]:
                return cfg["commit"].encode()
            name = argv[-1].split(":", 1)[1]
            if argv[-1] in self.artifacts:
                return self.artifacts[argv[-1]]
            return book if name.startswith("ops/vps/") else (ROOT / name).read_bytes()
        self.native_check_output = subprocess.check_output
        stack.enter_context(patch.object(inst.subprocess, "check_output", side_effect=git))
        stack.enter_context(patch.dict(sys.modules, pwd=types.SimpleNamespace(
            getpwnam=lambda name: types.SimpleNamespace(pw_uid=1001))))
        stack.enter_context(patch.object(inst, "safe"))  # temporary directory, no system paths
        if os.name == "nt":
            native_stat = Path.stat
            def stat(path, *args, **kw):
                result = native_stat(path, *args, **kw)
                if path in self.private_paths:
                    return os.stat_result([0o100600, *list(result)[1:]])
                return result
            stack.enter_context(patch.object(Path, "stat", stat))

    def test_complete_duplicate_profile_key_precedes_invalid_delta(self):
        self.path.write_bytes(b'{"modules":{"mcp":{"configDelta":{},"configDelta":null}}}')
        with self.assertRaisesRegex(ValueError, "^DUPLICATE_PROFILE_KEY$"):
            self.inst.inspect(self.path)

    def test_complete_invalid_delta_without_duplicate(self):
        self.path.write_bytes(b'{"modules":{"mcp":{"configDelta":null}}}')
        with self.assertRaisesRegex(ValueError, "^INVALID_DELTA$"):
            self.inst.inspect(self.path)

    def test_missing_full_requirements_never_select_initial(self):
        complete = json.loads(self.path.read_bytes())
        for field in ("queue", "probe", "runbooks", "roleCids", "modules"):
            with self.subTest(field=field):
                self.path.write_text(json.dumps({k: v for k, v in complete.items() if k != field}))
                with self.assertRaisesRegex(ValueError, "INSTALL_PROFILE_FIELDS"):
                    self.inst.inspect(self.path)
        self.assertFalse(self.inst.RULE.exists())

    def test_complete_plan_uses_native_pins_but_cannot_replace_seed(self):
        inst = self.inst
        self.native = False
        self.prepare_installer_cli()
        self.addCleanup(os.umask, os.umask(0o077))
        inst.ROOT.mkdir(mode=0o700)
        profile = inst.ROOT / "profile.json"
        profile.write_bytes(b'{"contract":"ouf.a2-initial.v1"}')
        (inst.ROOT / "a2-initial-00000001.closed.json").write_bytes(b"{}")
        # Only the OS lock is simulated. Inspect and manifest must still
        # qualify books, modules and the HMAC of the existing private file.
        with patch.object(inst, "installation_lock", nullcontext), patch.object(inst, "install") as install:
            with redirect_stdout(io.StringIO()) as out:
                inst.main(["plan", str(self.path)])
            plan = json.loads(out.getvalue())
            self.assertIn("hmacSha256", plan["files"][str(profile)]["before"])
            self.assertIn(str(inst.ROOT / "books/start-27"), plan["files"])
            for mode in ("apply", "bootstrap"):
                with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "PROMOTION_REQUIRED"):
                    inst.main([mode, str(self.path), "--plan-sha256", plan["planSha256"]])
            install.assert_not_called()
        cfg = json.loads(self.path.read_bytes())
        cfg["runbooks"]["start-27"]["sha256"] = "0" * 64
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "RUNBOOK_PIN_DRIFT"):
            inst.main(["plan", str(self.path)])

    def test_one_manifest_supplies_both_owners(self):
        inst = self.inst
        files = inst.inspect(self.path)
        self.assertEqual(files[inst.ENTRY][0], (ROOT / "scripts/ouf-a2-executor").read_bytes())
        self.assertNotIn(inst.ROOT / "lib/bootstrap.py", files)
        self.assertEqual(files[inst.RULE], ((f'runner ALL=(root) NOPASSWD: NOSETENV: {inst.ENTRY} ""\n').encode(), 0o440))
        cfg = json.loads(files[inst.ROOT / "profile.json"][0])
        self.assertNotIn("proof", cfg["queue"])
        self.assertEqual(len(cfg["runbooks"]), 13)
        self.assertEqual(set(cfg["modules"]), {"onboarding", "mcp", "udp", "ingestion", "vertical-mock"})
        install = cfg["modules"]["vertical-mock"]["install"]
        self.assertEqual(install["user"], "10008:10008")
        env = {e["name"]: e["value"] for e in install["env"]}
        self.assertEqual({b["target"]: b["mode"] for b in install["binds"]},
                         {env["OUF_MOCK_DATA_DIR"]: "rw", env["OUF_MOCK_DOMAIN_FILE"]: "ro",
                          env["OUF_MOCK_READ_TOKEN_FILE"]: "ro", env["OUF_MOCK_ADMIN_TOKEN_FILE"]: "ro"})
        lib = inst.ROOT / "lib"
        script = "source-api-rate-quota.sql"
        self.assertEqual(files[lib / script], ((ROOT / "tools/privileged_executor" / script).read_bytes(), 0o600))
        for file, (data, _) in files.items():
            if file.is_relative_to(lib):
                file.parent.mkdir(exist_ok=True, parents=True)
                file.write_bytes(data)
        probe = ("import sys;sys.path.insert(0,sys.argv[1]);"
                 "from successor_image import admit;from module_release.mcp_artifact import verify;"
                 "from pipeline import Cutover, complete_policy;from module_operation import ModuleRelease;"
                 "from module_release.operation import migrate;from gateway_operation import GatewayRelease;"
                 "from vertical_mock_admin import VerticalMockAdmin;from source_api_quota import execute")
        subprocess.run([sys.executable, "-I", "-B", "-c", probe, str(lib)], check=True)

    def test_renewal_book_delivers_class_bytes_from_the_reviewed_commit(self):
        files = self.inst.inspect(self.path)
        commit = json.loads(self.path.read_bytes())["commit"]
        book = self.inst.ROOT / "books" / "seaweedfs-cert-renewal" / commit
        self.assertEqual(files[book / "TlsProbe.class"], (self.probe_class, 0o600))
        self.assertNotIn(book / "TlsProbe.java", files)

    def test_quota_profile_is_optional_and_closed(self):
        cfg = json.loads(self.path.read_bytes())
        valid = cfg.pop("sourceApiQuota")
        self.path.write_text(json.dumps(cfg))
        self.assertNotIn("sourceApiQuota", json.loads(self.inst.inspect(self.path)[self.inst.ROOT / "profile.json"][0]))
        cfg["sourceApiQuota"] = {**valid, "sql": "unexpected"}
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SOURCE_API_QUOTA_PROFILE_REQUIRED"):
            self.inst.inspect(self.path)

    def test_optional_sections_are_independent(self):
        original = self.path.read_bytes()
        for successor, gateway, mcp in itertools.product((False, True), repeat=3):
            with self.subTest(successor=successor, gateway=gateway, mcp=mcp):
                cfg = json.loads(original)
                del cfg["semanticDatabase"]
                if not successor:
                    del cfg["successorImage"]
                if not gateway:
                    del cfg["gateway"]
                    del cfg["semanticBackendAliases"]
                if not mcp:
                    del cfg["modules"]["mcp"]
                    del cfg["modules"]["udp"]
                    del cfg["modules"]["ingestion"]
                    del cfg["modules"]["vertical-mock"]
                self.path.write_text(json.dumps(cfg))
                self.assertIn(self.inst.ENTRY, self.inst.inspect(self.path))

    def test_semantic_dns_profile_requires_label_and_shared_engine(self):
        cfg = json.loads(self.path.read_bytes())
        cfg["gateway"]["dockerSocket"] += "-other"
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_DNS_ENGINE_DRIFT"):
            self.inst.inspect(self.path)
        cfg["gateway"]["dockerSocket"] = cfg["socket"]
        cfg["gateway"]["values"]["services.bindings.ouf-semantic-registry"] = "invalid.example"
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_DNS_LABEL_REQUIRED"):
            self.inst.inspect(self.path)

    def test_installs_only_bounded_integer_r3_observation_seconds(self):
        cfg = json.loads(self.path.read_bytes())
        for value in (30, 600, 29, 601, True, 30.0, "30", None):
            with self.subTest(value=value):
                cfg["r3ObservationSeconds"] = value
                self.path.write_text(json.dumps(cfg))
                if type(value) is int and value in (30, 600):
                    installed = json.loads(self.inst.inspect(self.path)[self.inst.ROOT / "profile.json"][0])
                    self.assertEqual(installed["r3ObservationSeconds"], value)
                else:
                    with self.assertRaisesRegex(ValueError, "^R3_OBSERVATION_PROFILE$"):
                        self.inst.inspect(self.path)

    def test_next_image_uses_the_same_ci_contract(self):
        cfg = json.loads(self.path.read_bytes())
        cfg["nextSuccessorImage"] = json.loads(json.dumps(cfg["successorImage"]))
        cfg["nextSuccessorImage"]["ci"]["pullRequest"] += 1
        self.path.write_text(json.dumps(cfg))
        installed = json.loads(self.inst.inspect(self.path)[self.inst.ROOT / "profile.json"][0])
        self.assertEqual(installed["nextSuccessorImage"], cfg["nextSuccessorImage"])
        del cfg["nextSuccessorImage"]["ci"]["sourceTree"]
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SUCCESSOR_IMAGE_PROFILE"):
            self.inst.inspect(self.path)

    def test_rejects_selected_pair_image_drift_with_later_generic_pins(self):
        cfg = json.loads(self.path.read_bytes())
        root = self.path.parent

        def bind(name, value):
            path = root / name
            data = json.dumps(value).encode()
            path.write_bytes(data)
            return {"path": str(path), "sha256": self.inst.sha(data)}

        manifest = b"fixture manifest\n"
        (root / "SHA256SUMS").write_bytes(manifest)
        stamp = self.inst.sha(manifest)
        proof = bind("evidence.json", {})
        installed_image = cfg["successorImage"]["ci"]["imageId"]
        site = bind("site.json", {"schema": "ouf.semantic-provider-r3-t2-book-site.v2",
                                  "baseAuthorization": bind("44.json", {"sequence": 44}),
                                  "image": installed_image})
        books = {"site": site, "python": proof, "delivery": str(root)}
        custody = dict.fromkeys(("wrapper", "upgradeReceipt", "startReceipt", "d042"), proof)
        release = {**books, "d042": proof, "volatileSource": str(root)}
        cfg["semanticT2Base"] = {**custody, "authoritySha256": stamp, "returnArchiveSha256": stamp,
                                 "volatileSource": str(root), "books": books,
                                 "releases": {"44": release}}
        cfg["r3QuotaBooks"] = {"python": proof, "delivery": str(root)}
        cfg["nextSuccessorImage"] = json.loads(json.dumps(cfg["successorImage"]))
        generic = cfg["runbooks"]["start-29"]
        cfg["runbooks"].update({f"{op}-{n}": dict(generic) for n in range(30, 48)
                                for op in ("start", "stop", "probe")})
        source = generic["sourceCommit"]
        template = (ROOT / "ops/vps/r3-semantic-t2.sh.in").read_text(encoding="ascii")
        for n in (*range(30, 42), 43, 44, 45, 46):
            for op in ("issue", "upgrade"):
                pin = dict(generic)
                if n in (41, 45, 46):
                    raw = (template.replace("@SOURCE_COMMIT@", source)
                           .replace("@MANIFEST_SHA256@", stamp)
                           .replace("@OPERATION@", op).replace("@SEQUENCE@", str(n))).encode()
                elif n in (43, 44):
                    raw = (f"C={source}\nOUF_R3_QUOTA_MANIFEST_SHA256={stamp}\n"
                           "# D-107 entry for the v40 wrappers and the sealed quota books.\n"
                           f'set -- {op} {n} "$@"\n'
                           'exec "$python" -I -B scripts/semantic-provider-quota-r3-book.py "$@"\n'
                           ).encode()
                else:
                    raw = None
                if raw is not None:
                    pin["sha256"] = self.inst.sha(raw)
                    self.artifacts[f"{pin['artifactCommit']}:ops/vps/r3-{op}-v{n}.sh"] = raw
                cfg["runbooks"][f"{op}-{n}"] = pin

        cfg["nextSuccessorImage"]["ci"]["imageId"] = "sha256:" + "a" * 64
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_T2_RELEASE_SITE_DRIFT"):
            self.inst.inspect(self.path)
        cfg["nextSuccessorImage"]["ci"]["imageId"] = installed_image
        self.path.write_text(json.dumps(cfg))
        self.assertIn(self.inst.ROOT / "books" / "upgrade-46", self.inst.inspect(self.path))

    def retirement_profile(self, origin=43):
        cfg = json.loads(self.path.read_bytes())
        root = self.path.parent
        state = self.inst.ROOT / "state"
        chain = root / "authorization"
        custody = root / "old-custody"
        for directory in (state, root / "versions", chain):
            directory.mkdir(parents=True)

        def bind(path, value):
            raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            path.touch(mode=0o600)
            path.write_bytes(raw)
            self.private_paths.add(path)
            return {"path": str(path), "sha256": self.inst.sha(raw)}

        for number in range(1, 43):
            bind(chain / f"{number}.json", {"sequence": number})
            bind(chain / f"{number}.signature.json", {"fixture": number})
        proof = bind(root / "proof.json", {})
        (root / "SHA256SUMS").write_bytes(b"fixture manifest\n")
        delivery = self.inst.sha((root / "SHA256SUMS").read_bytes())
        cfg["nextSuccessorImage"] = json.loads(json.dumps(cfg["successorImage"]))
        image = cfg["nextSuccessorImage"]["ci"]["imageId"]
        site = {"schema": "ouf.semantic-provider-r3-t2-book-site.v2", "image": image}
        old_site = bind(root / "old-site.json", {**site, "custody": str(custody),
                                                "baseAuthorization": bind(chain / "42.json", {"sequence": 42})})
        old = {"site": old_site, "python": proof, "delivery": str(root), "d042": proof,
               "volatileSource": str(root)}
        base = {**dict.fromkeys(("wrapper", "upgradeReceipt", "startReceipt", "d042"), proof),
                "authoritySha256": delivery, "returnArchiveSha256": delivery, "volatileSource": str(root),
                "books": {key: old[key] for key in ("site", "python", "delivery")}, "releases": {"42": old}}
        cfg["semanticT2Base"] = base
        generic = cfg["runbooks"]["start-29"]
        template = (ROOT / "ops/vps/r3-semantic-t2.sh.in").read_text(encoding="ascii")
        for n in range(30, origin + 3):
            for op in ("start", "stop", "probe"):
                cfg["runbooks"][f"{op}-{n}"] = dict(generic)
            if n == 42:
                continue
            for op in ("issue", "upgrade"):
                role = dict(generic)
                if n >= 41:
                    raw = (template.replace("@SOURCE_COMMIT@", role["sourceCommit"])
                           .replace("@MANIFEST_SHA256@", delivery)
                           .replace("@OPERATION@", op).replace("@SEQUENCE@", str(n))).encode()
                    self.artifacts[f"{role['artifactCommit']}:ops/vps/r3-{op}-v{n}.sh"] = raw
                    role["sha256"] = self.inst.sha(raw)
                cfg["runbooks"][f"{op}-{n}"] = role
        for n in range(43, origin + 1):
            if n == 45:
                cfg["nextSuccessorImage"]["ci"].update(pullRequest=85, repository="GioNob/ouf-semantic-registry",
                    imageName="ouf-semantic-registry", manifestSchema="ouf.semantic-tested-image.v1")
                cfg["nextSuccessorImage"]["migrationsField"] = "flywayMigrations"
            # Snapshot the previous installation, including all earlier retirements.
            previous = json.loads(json.dumps(cfg))
            previous["runbooks"] = {role: value for role, value in previous["runbooks"].items()
                                    if int(role.split("-")[1]) <= n + 1}
            bind(self.inst.ROOT / "profile.json", previous)
            head = bind(chain / f"{n}.json", {"sequence": n, "decision": "OPERATE", "issuedAt": n})
            signature = bind(chain / f"{n}.signature.json", {"fixture": n})
            work = custody / f"semantic-t2-{n}"
            work.mkdir(parents=True)
            inputs = bind(work / "inputs.json", {"schema": "ouf.semantic-provider-r3-inputs.v1", "head": n})
            metadata = bind(work / "metadata.json", {"issuedAt": n, "siteSha256": old_site["sha256"],
                                                       "inputsSha256": inputs["sha256"]})
            custody = root / f"custody-{n}"
            image = "sha256:" + self.inst.sha(str(n).encode())
            cfg["nextSuccessorImage"]["ci"]["imageId"] = image
            old_site = bind(root / f"site-{n}.json", {**site, "image": image, "custody": str(custody),
                                                        "baseInputs": inputs, "baseAuthorization": head})
            run, stage_run = str(101 + 2 * (n - 43)), str(102 + 2 * (n - 43))
            (state / run).mkdir()
            stage_dir = state / stage_run
            stage_dir.mkdir()
            plan = {"head": n - 1, "sequence": n}
            peer = {}
            if n == 45:
                ci = previous["nextSuccessorImage"]["ci"]
                plan["successorImage"] = dict(ci=ci, archiveSha256="3"*64, migrations=[getattr(self, "row_sql", "V32__fixture.sql")])
                peer = dict(cid="e"*64, profile=dict(image=ci["imageId"], configurationSha256="1"*64))
            forward = bind(state / run / "plan", plan)
            bind(stage_dir / "plan", plan)
            result = bind(stage_dir / "result", {"probe": "C_PROBE_PASSED"})
            archive = bind(stage_dir / "closed-forward", {"head": n, "result": result["sha256"], "pointers": {
                "forward": {"run": run, "plan": forward["sha256"]}, "forward-stage": {"run": stage_run},
            }})
            bind(state / "completed-forward", {"run": stage_run, "archive": archive["sha256"]})
            stamp = "a" * 64
            stage = bind(stage_dir / "stage", {**peer, "issue": {"payload": {"sequence": n},
                                                          "payloadSha256": head["sha256"], "planSha256": stamp}})
            bind(stage_dir / "sign.review", {"request": {"digest": stamp}})
            bind(stage_dir / "issue.claim", {"parent": stage["sha256"], "plan": stamp})
            base["releases"][str(n)] = {**old, "site": old_site}
            base[f"retiredReturn{n + 1}"] = {"completedForwardSha256": archive["sha256"],
                                            "authorizationSha256": head["sha256"],
                                            "signatureSha256": signature["sha256"],
                                            "inputs": inputs, "metadata": metadata}
            cfg["probe"].update(C_R3_INPUTS=inputs["path"], C_R3_INPUTS_SHA256=inputs["sha256"])
        return cfg, state

    def test_row_model_retirement_rejects_direct_v2_install(self):
        cfg, _ = self.retirement_profile(45)
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_ROW_MODEL_DRIFT"):
            self.inst.inspect(self.path)

    def test_row_model_retirement_and_reinstall(self):
        self.row_install(False)

    def test_image_change_retirement_and_reinstall(self):
        self.row_install(True)

    def test_quota_start_retirement_and_reinstall(self):
        self.quota_start = True
        self.row_install(True)

    def row_install(self, change):
        self.row_sql = dict(name="V32__fixture.sql", sha256="2"*64) if change else "V32__fixture.sql"
        cfg, state = self.retirement_profile(45)
        pin = runpy.run_path(str(ROOT / "scripts/pin-semantic-t2-a2.py"))
        profile = self.inst.ROOT / "profile.json"
        previous = json.loads(profile.read_bytes())
        base = cfg["semanticT2Base"]
        books = base["releases"]["45"]
        books["rowRoles"] = STEP_A
        ci = previous["nextSuccessorImage"]["ci"]
        candidate = dict(ci, pullRequest=123, imageId=cfg["nextSuccessorImage"]["ci"]["imageId"],
                         runId=7, artifactId=9, zipSha256="b"*64, sourceCommit="c"*40, sourceTree="d"*40)
        previous["nextSuccessorImage"].update(ci=candidate, predecessorMigrations=[self.row_sql, V33_PIN])
        previous["probe"] = cfg["probe"]
        site = Path(books["site"]["path"])
        on = dict(enabled=True, remoteEnabled=True, v2Enabled=True)
        model = dict(operation="rowModel", roles=STEP_A, discoveryDrain=DRAIN, origin=45, forward=46, **{"return": 47},
                     before=dict.fromkeys(on, False), after=dict.fromkeys(on, False), present=dict.fromkeys(on, False),
                     sourceSha256="1"*64, targetSha256="2"*64, sourceImage=ci["imageId"],
                     targetImage=candidate["imageId"], archiveSha256="4"*64, sourceArchiveSha256="3"*64,
                     sourceCiSha256=self.inst.sha(json.dumps(ci, sort_keys=True, separators=(",", ":")).encode()),
                     ciSha256=self.inst.sha(json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode()),
                     qualificationSha256="5"*64)
        data = dict(json.loads(site.read_bytes()), authorityProfile={}, docker={}, wrapper="fixture", systemctl={},
                    schema="ouf.semantic-provider-r3-t2-book-site.v5",
                    image=candidate["imageId"], originalCid="e"*64, rowModel=model)
        custody = Path(data["custody"])
        custody.mkdir()
        qualification = custody / "qualification.json"
        qualification.touch(mode=0o600)
        qualification.write_text(json.dumps({**{k: model[k] for k in (
            "sourceSha256", "targetSha256", "sourceImage", "targetImage", "sourceCiSha256", "sourceArchiveSha256",
            "ciSha256", "archiveSha256", "discoveryDrain")},
            **dict.fromkeys(("defaultsSha256", "startupSha256", "returnV33Sha256", "prerequisitesSha256",
                             "idempotencySha256", "drainSha256", "urgentReturnSha256", "batchOnRetriesSha256"), "6"*64)}))
        self.private_paths.add(qualification)
        model["qualificationSha256"] = self.inst.sha(qualification.read_bytes())
        site.write_text(json.dumps(data))
        books["site"]["sha256"] = self.inst.sha(site.read_bytes())
        delivery = site.parent / "new-delivery"
        delivery.mkdir()
        books["delivery"] = str(delivery)
        raw = b"new manifest"
        (delivery / "SHA256SUMS").write_bytes(raw)
        template = (ROOT / "ops/vps/r3-semantic-t2.sh.in").read_text(encoding="ascii")
        wrappers = {}
        roles = {}
        artifact = "d"*40
        for n in (46, 47):
            for op in ("issue", "upgrade"):
                name = f"r3-{op}-v{n}.sh"
                wrapper = pin["release_wrapper"](template, "c"*40, self.inst.sha(raw), op, n)
                wrappers[name] = self.artifacts[f"{artifact}:ops/vps/{name}"] = wrapper
                roles[f"{op}-{n}"] = artifact
        for op in ("start", "stop", "probe"):
            roles[op + "-47"] = artifact

        def git(repo, action, flag, value):
            return b"commit" if flag == "-t" else self.artifacts.get(value, ("C=" + "f"*40 + "\n").encode())

        def render(*args):
            if "e"*40 in args:
                return second_wrappers, second_delivery
            return wrappers, {"SHA256SUMS": raw}

        second_wrappers = {}
        second_delivery = {"SHA256SUMS": b"second manifest"}
        if getattr(self, "quota_start", False):
            for name in ("tools/semantic_provider_r3/operate.py", "tools/semantic_provider_routes/quota_migration.py"):
                second_delivery[name] = (ROOT / name).read_bytes()

        pins = pin["pins"]
        with patch.dict(pins.__globals__, git=git, reviewed_delivery=render):
            def select():
                return pins(ROOT, previous, roles, cfg["commit"], origin=45, release_books=books,
                            retire_return=base["retiredReturn46"])
            for patch_ci in (dict(pullRequest=85), dict(repository="fixture/ouf-semantic-registry"),
                             dict(imageId=ci["imageId"]), dict(imageId="fixture:latest"), dict(zipSha256="f"*64)):
                with patch.dict(candidate, patch_ci), self.assertRaises(pin["Held"]):
                    select()
            occupied = Path(cfg["installRoot"]) / "authorization/46.signature.json"
            occupied.touch()
            with self.assertRaisesRegex(pin["Held"], "OCCUPIED"):
                select()
            occupied.unlink()
            desired = select()
            def repeat(retirement):
                return pins(ROOT, desired, roles, cfg["commit"], origin=45, release_books=books,
                            retire_return=retirement)
            self.assertEqual(repeat(base["retiredReturn46"]), desired)
            with self.assertRaises(pin["Held"]):
                repeat(dict(base["retiredReturn46"], signatureSha256="0"*64))
            with patch.dict(roles, {"issue-46": "f"*40}), self.assertRaises(pin["Held"]):
                repeat(base["retiredReturn46"])
            key = artifact + ":ops/vps/r3-issue-v46.sh"
            with patch.dict(self.artifacts, {key: self.artifacts[key] + b"\n"}), self.assertRaises(pin["Held"]):
                select()
        self.assertEqual(desired["semantic"]["rowModel"], model["after"])
        with patch.object(self.inst, "reviewed_delivery", side_effect=render):
            db = desired["semanticDatabase"]
            with self.subTest(queue_role="shared"), patch.dict(desired["queue"], role=db["user"]):
                self.path.write_text(json.dumps(desired))
                planned = json.loads(self.inst.inspect(self.path)[profile][0])
                self.assertEqual(planned["queue"]["role"], db["user"])

            missing = desired.copy()
            del missing["semanticDatabase"]
            for case, invalid in (
                ("missing", missing),
                ("not a dict", dict(desired, semanticDatabase=[])),
                ("wrong schema", dict(desired, semanticDatabase=dict(db, schema="public"))),
            ):
                with self.subTest(semanticDatabase=case):
                    self.path.write_text(json.dumps(invalid))
                    with self.assertRaisesRegex(ValueError, "^SEMANTIC_DATABASE_PROFILE_REQUIRED$"):
                        self.inst.inspect(self.path)

            self.path.write_text(json.dumps(desired))
            files = self.inst.inspect(self.path)
            delta = self.inst.manifest(files)[str(profile)]["semanticT2Retirement"]
            self.assertEqual(delta["vacant"], [46, 47])
            self.assertEqual(delta["rowRoles"], STEP_A)
            proof = delta["rowModelReplacement"]
            self.assertEqual(set(proof["before"]), {"issue-46", "upgrade-46"})
            release = desired["semanticT2Base"]["releases"]["45"]
            for replacement in (None, {}, dict(proof, after={})):
                with patch.dict(release, rowModelReplacement=replacement), self.assertRaises(ValueError):
                    self.path.write_text(json.dumps(desired))
                    self.inst.inspect(self.path)
            with patch.dict(desired, semantic={}), self.assertRaisesRegex(ValueError, "ROW_MODEL"):
                self.path.write_text(json.dumps(desired))
                self.inst.inspect(self.path)
            for role in proof["before"]:
                self.assertEqual(proof["before"][role], previous["runbooks"][role])
                self.assertEqual(proof["after"][role], desired["runbooks"][role])
            for role in ("issue-46", "upgrade-46"):
                with patch.dict(desired["runbooks"], {role: proof["before"][role]}), self.assertRaises(ValueError):
                    self.path.write_text(json.dumps(desired))
                    self.inst.inspect(self.path)
            self.path.write_text(json.dumps(desired))
            for n in (46, 47):
                occupied = Path(cfg["installRoot"]) / "versions" / str(n)
                occupied.mkdir()
                with self.assertRaisesRegex(ValueError, "OCCUPIED"):
                    self.inst.inspect(self.path)
                occupied.rmdir()
            with patch.object(self.inst, "installation_lock", return_value=nullcontext()), self.assertRaisesRegex(
                    ValueError, "INSTALL_PLAN_DRIFT"):
                self.inst.manifest(files, qualify=lambda: {})
            (state / "forward").touch()
            with self.assertRaisesRegex(ValueError, "RUN_ACTIVE"):
                self.inst.inspect(self.path)
            (state / "forward").unlink()
            (delivery / "SHA256SUMS").write_bytes(b"drift")
            with self.assertRaises(ValueError):
                self.inst.inspect(self.path)
            (delivery / "SHA256SUMS").write_bytes(raw)
            profile.write_bytes(files[profile][0])
            self.assertNotIn("semanticT2Retirement", self.inst.manifest(self.inst.inspect(self.path))[str(profile)])
            with patch.dict(desired["nextSuccessorImage"]["ci"], pullRequest=85), self.assertRaises(ValueError):
                self.path.write_text(json.dumps(desired))
                self.inst.inspect(self.path)

            with patch.dict(pins.__globals__, git=git, reviewed_delivery=render):
                self.activation_after_46(pin, desired, data, state, second_wrappers, "9"*40, template, b"second manifest", change)

    def activation_after_46(self, pin, installed, first, state, wrappers, artifact, template, manifest, change):
        root = self.path.parent
        profile = self.inst.ROOT / "profile.json"
        def bind(path, value):
            raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            path.touch(mode=0o600)
            path.write_bytes(raw)
            self.private_paths.add(path)
            return {"path": str(path), "sha256": self.inst.sha(raw)}
        roles = {}
        for n in (47, 48):
            for op in pin["OPS"]:
                if n == 47 and op not in ("issue", "upgrade"):
                    continue
                roles[f"{op}-{n}"] = artifact
                if op in ("issue", "upgrade"):
                    name = f"r3-{op}-v{n}.sh"
                    wrapper = pin["release_wrapper"](template, "e"*40, self.inst.sha(manifest), op, n)
                    wrappers[name] = self.artifacts[f"{artifact}:ops/vps/{name}"] = wrapper
        books = installed["semanticT2Base"]["releases"]["45"]
        prior = first["rowModel"]
        spec = installed["nextSuccessorImage"]
        work = Path(first["custody"]) / "semantic-t2-46"
        work.mkdir()
        chain = root / "authorization"
        head = bind(chain / "46.json", dict(sequence=46, decision="OPERATE", issuedAt=46,
                                            supersedes=first["baseAuthorization"]["sha256"]))
        sign = bind(chain / "46.signature.json", {"fixture": 46})
        inputs = bind(work / "inputs.json", {"head": 46})
        metadata = bind(work / "metadata.json", dict(issuedAt=46, siteSha256=books["site"]["sha256"],
                                                     inputsSha256=inputs["sha256"]))
        stage = state / "201"
        stage.mkdir()
        target = dict(image=first["image"], configurationSha256=prior["targetSha256"])
        intent = dict(run=stage.name, direction="forward", attempt="1", release="next", queue="empty", commit="a"*40)
        plan = dict(head=45, sequence=46, old=first["originalCid"], target=target, rowModel=prior,
                    intent=self.inst.sha(json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()),
                    successorImage=dict(ci=spec["ci"], archiveSha256=prior["archiveSha256"],
                                        migrations=spec["predecessorMigrations"]))
        if change:
            rules = runpy.run_path(str(ROOT / "tools/privileged_executor/semantic_t2_install_books.py"))
            prefix = [dict(item, checksum=n) for n, item in zip((32, 33), spec["predecessorMigrations"])]
            source = dict(ci=spec["ci"], archiveSha256=prior["archiveSha256"], harnessSha256=DRAIN["harnessSha256"],
                          sourceBranch="previous", testedCommit="e"*40, migrations=prefix)
            plan.update(rowDatabase=dict(rows=rules["sql_rows"](source)))
            plan["successorImage"]["testedCommit"] = source["testedCommit"]
        forward = bind(stage / "plan", plan)
        result = dict(worker="on", readiness="UP", ingress="VERIFIED", probe="C_PROBE_PASSED")
        tip = state / "202"
        tip.mkdir()
        receipt = bind(tip / "result", result)
        closure = bind(tip / "closed-forward", dict(head=46, result=receipt["sha256"], pointers={
            "forward": dict(run="201", plan=forward["sha256"]), "forward-stage": dict(run="201")}))
        stamp = "7"*64
        cid = "b"*64
        issue = dict(payload=json.loads((chain / "46.json").read_bytes()), payloadSha256=head["sha256"], planSha256=stamp)
        issued = bind(stage / "stage", dict(parent=forward["sha256"], cid=cid, profile=target, issue=issue))
        bind(stage / "apply.review", dict(request=dict(intent, phase="apply", digest=forward["sha256"]), review="a"*64))
        bind(stage / "sign.review", dict(request=dict(intent, phase="sign", digest=stamp), review="b"*64))
        bind(stage / "issue.claim", dict(parent=issued["sha256"], plan=stamp))
        retire = dict(completedForwardSha256=closure["sha256"], authorizationSha256=head["sha256"],
                      signatureSha256=sign["sha256"], inputs=inputs, metadata=metadata)
        second = root / "custody-b"
        second.mkdir()
        manifest_path = second / "ontopia-manifest.json"
        pin_hash = bind(manifest_path, {"fixture": "snapshot"})["sha256"]
        mirror = dict(enabled=True, snapshotDirectory="/fixture/snapshot", manifestSha256=pin_hash)
        programs = dict(sourceCommit="e"*40, manifestSha256=self.inst.sha(manifest), binding="SITE_RELEASE_SHA256")
        additions = dict(env={"OUF_SEM_ROW_MODEL_TENANT": "test"}, mounts=[
            dict(source="/host/data", target="/fixture", readOnly=True, sha256="a"*64)])
        model = dict(prior, roles=STEP_B, discoveryDrain=dict(DRAIN_B), origin=46, forward=47, after=dict.fromkeys(prior["after"], True),
                     sourceImage=first["image"], sourceSha256=prior["targetSha256"], targetSha256="8"*64,
                     sourceArchiveSha256=prior["archiveSha256"], sourceCiSha256=prior["ciSha256"],
                     ontopia=mirror, programs=programs, additions=additions, **{"return": 48})
        stamp_fn = runpy.run_path(str(ROOT / "tools/privileged_executor/semantic_t2_install_books.py"))["program_stamp"]
        if change:
            for suffix in ("ONBOARDING_CLIENT", "RELEASE_FILE", "CATALOG_FILE", "ATTEST_URI",
                           "INVALIDATE_URI", "TOKEN_ENDPOINT", "CLIENT_ID", "CLIENT_SECRET_FILE", "CSV_KEY_FILE"):
                additions["env"]["OUF_SEM_ROW_MODEL_" + suffix] = "/fixture/" + suffix
                callback = "https://example.test/api/internal/v2/onboarding/row-model/"
                additions["env"].update(OUF_SEM_ROW_MODEL_ATTEST_URI=callback+"attest",
                                        OUF_SEM_ROW_MODEL_INVALIDATE_URI=callback+"catalog-changed",
                                        OUF_SEM_ROW_MODEL_TOKEN_ENDPOINT="https://issuer.test/token")
            candidate = dict(spec["ci"], pullRequest=132, imageId="sha256:" + "f"*64,
                             runId=25, artifactId=26, zipSha256="4"*64, sourceCommit="a"*40, sourceTree="b"*40)
            target_side = dict(source, ci=candidate, archiveSha256="5"*64, harnessSha256="8"*64,
                               testedCommit="6"*40, sourceBranch="next",
                               migrations=prefix + [dict(name="V34__fixture.sql", checksum=34, sha256="6"*64)])
            model.update(imageChange=dict(source=source, target=target_side), ciSha256=rules["digest"](candidate),
                         archiveSha256=target_side["archiveSha256"], targetImage=candidate["imageId"])
        additions["env"][programs["binding"]] = stamp_fn(model, cid)
        evidence = json.loads((Path(first["custody"]) / "qualification.json").read_bytes())
        evidence.update({k: model[k] for k in evidence if k in model})
        evidence.update(ontopia=mirror, programs=programs, additions=additions, mirrorMaterialsSha256="4"*64)
        if change:
            evidence.pop("returnV33Sha256")
            evidence.update(imageChange=model["imageChange"], returnAdvancedSha256="1"*64, d080Sha256="2"*64,
                            missingMaterialsSha256="3"*64, corruptMaterialsSha256="4"*64)
        model["qualificationSha256"] = bind(second / "qualification.json", evidence)["sha256"]
        new = dict(first, image=model["targetImage"], custody=str(second), rowModel=model, originalCid=cid, closedA=closure,
                   baseAuthorization=head, baseInputs=inputs)
        bindings = {k: v for k, v in books.items() if k != "rowModelReplacement"}
        bindings["rowRoles"] = STEP_B
        delivery = root / "second-delivery"
        delivery.mkdir()
        (delivery / "SHA256SUMS").write_bytes(manifest)
        bindings["delivery"] = str(delivery)
        bindings["site"] = bind(root / "site-b.json", new)
        if getattr(self, "quota_start", False):
            bindings["quotaPair"] = dict(origin=46, headSha256=head["sha256"],
                source=dict(count=1, timeWindowSeconds=10), target=dict(count=2, timeWindowSeconds=10),
                window=bind(second / "window", {}))
            roles["start-47"] = artifact
            raw = b"C=" + programs["sourceCommit"].encode() + b"\n"
            for name in ("tools/semantic_provider_r3/operate.py", "tools/semantic_provider_routes/quota_migration.py"):
                path = delivery / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / name).read_bytes())
                raw += f"  fetch {name} {self.inst.sha(path.read_bytes())}\n".encode()
            self.artifacts[artifact + ":ops/vps/r3-operate.sh"] = raw
        def select(cfg=installed):
            return pin["pins"](ROOT, cfg, roles, cfg["commit"], origin=46, release_books=bindings,
                               retire_return=retire, state=state)
        with self.assertRaises(pin["Held"]):
            select()  # still on 45
        bind(state / "completed-forward", dict(run="202", archive=closure["sha256"]))
        receipt = bind(stage / "start.reconciliation", dict(run="301", status="RECONCILED",
                       scope=dict(run="201", head=46, claimSha256="5"*64, zeroEffects={}),
                       planSha256="4"*64, authority="6"*64, cleanup={}, review="7"*64))
        checkpoint = {"start.reconciliation": receipt["sha256"], "startRecoveryRun": "201",
                      "startReconciliationRun": "201"}
        retry_intent = dict(intent, run="202")
        retry = bind(tip / "plan", dict(plan, committedFrom="201", checkpoint=checkpoint,
                     intent=self.inst.sha(json.dumps(retry_intent, sort_keys=True, separators=(",", ":")).encode())))
        bind(stage / "start-retry.claim", dict(run="202", planSha256=retry["sha256"], reconciliation=receipt["sha256"]))
        resumed = dict(parent=retry["sha256"], issue=None, profile=target, cid=cid)
        bind(tip / "apply.review", dict(request=dict(retry_intent, phase="apply", digest=retry["sha256"]), review="a"*64))
        signed = self.inst.sha(json.dumps(resumed, sort_keys=True, separators=(",", ":")).encode())
        bind(tip / "sign.review", dict(request=dict(retry_intent, phase="sign", digest=signed), review="b"*64))
        bind(tip / "stage", dict(resumed, cid=first["originalCid"]))
        with self.assertRaises(pin["Held"]):
            select()
        bind(tip / "stage", resumed)
        for name, bad in (("readiness", "DOWN"), ("worker", "off"), ("ingress", "HELD"), ("probe", "HELD")):
            # Keep every digest consistent so the outcome itself must be checked.
            changed = bind(tip / "result", dict(result, **{name: bad}))
            original_archive = json.loads((tip / "closed-forward").read_bytes())
            altered = bind(tip / "closed-forward", dict(original_archive, result=changed["sha256"]))
            bind(state / "completed-forward", dict(run="202", archive=altered["sha256"]))
            binding = bind(root / "site-b.json", dict(new, closedA=altered))
            with (patch.dict(retire, completedForwardSha256=altered["sha256"]),
                  patch.dict(bindings, site=binding), self.assertRaises(pin["Held"])):
                select()
            bind(root / "site-b.json", new)
            bind(tip / "closed-forward", original_archive)
        bind(tip / "result", result)
        bind(state / "completed-forward", dict(run="202", archive=closure["sha256"]))
        for file in ("sign.review", "apply.review", "issue.claim"):
            path = stage / file
            saved = path.read_bytes()
            bind(path, {"request": {"digest": "9"*64}})
            with self.assertRaises(pin["Held"]):
                select()
            path.write_bytes(saved)
        with patch.dict(bindings, rowRoles=STEP_A), self.assertRaises(pin["Held"]):
            select()
        bind(manifest_path, {"fixture": "altered"})
        with self.assertRaises(pin["Held"]):
            select()
        bind(manifest_path, {"fixture": "snapshot"})
        desired = select()
        self.assertEqual(select(desired), desired)
        self.assertEqual(desired["semantic"]["ontopia"], mirror)
        self.assertEqual(desired["semantic"]["additions"], additions)
        self.assertEqual(desired["runbooks"]["issue-46"], installed["runbooks"]["issue-46"])
        self.assertEqual(desired["runbooks"]["issue-47"]["sourceCommit"], programs["sourceCommit"])
        with patch.dict(roles, {"issue-47": "d"*40}), self.assertRaises(pin["Held"]):
            select()
        self.path.write_text(json.dumps(desired))
        files = self.inst.inspect(self.path)
        delta = self.inst.manifest(files)[str(profile)]["semanticT2Retirement"]
        for path in (chain / "47.json", chain / "47.signature.json", chain / "48.json", root / "versions/47"):
            path.touch()
            with self.assertRaisesRegex(pin["Held"], "OCCUPIED"):
                select()
            with self.assertRaisesRegex(ValueError, "OCCUPIED"):
                self.inst.inspect(self.path)
            path.unlink()
        self.assertEqual(delta["vacant"], [47, 48])
        self.assertEqual(delta["rowRoles"], STEP_B)
        if change:
            self.assertEqual(delta["imageChangeSha256"], rules["digest"](model["imageChange"]))
            self.assertEqual(desired["nextSuccessorImage"]["ci"], candidate)
            self.assertEqual(desired["nextSuccessorImage"]["predecessorMigrations"], spec["predecessorMigrations"])
        self.assertEqual(delta["retainedIssuance"], 46)
        self.assertEqual(delta["retired"], {"origin": 45, "return": 47})
        if "quotaPair" in bindings:
            self.assertEqual(delta["retiredPins"]["start-47"], installed["runbooks"]["start-47"])
            self.assertEqual(desired["runbooks"]["start-47"], desired["runbooks"]["start-48"])
            pending = state / "301"
            pending.mkdir()
            def denied():
                with self.assertRaisesRegex(pin["Held"], "OCCUPIED"):
                    select()
                with self.assertRaisesRegex(ValueError, "OCCUPIED"):
                    self.inst.inspect(self.path)
            with self.subTest(orphan="empty run"):
                denied()
            bind(pending / "gateway.plan.review", dict(request=dict(operation="gateway-release")))
            bind(pending / "gateway.apply.0.receipt", {})
            self.assertEqual(select(), desired)
            bind(pending / "discovery-begin.claim", {})
            denied()
            for path in pending.iterdir():
                path.unlink()
            bind(pending / "plan.review", dict(request=dict(direction="compensate")))
            bind(pending / "plan", dict(scope=dict(head=46)))
            self.assertEqual(select(), desired)
            bind(pending / "plan", dict(scope=dict(head=47)))
            denied()
            (pending / "plan.review").unlink()
            # Interrupted return, before any active pointer is published.
            for name, body in (("plan", dict(direction="return", head=46, sequence=47)),
                               ("apply.review", dict(request=dict(direction="return", phase="apply"))),
                               ("discovery-begin.claim", {}), ("discovery-begin.receipt", {})):
                bind(pending / name, body)
                with self.subTest(prefix=name):
                    denied()
            for path in pending.iterdir():
                path.unlink()
            for name in ("apply.review", "discovery-begin.claim", "future.claim", "future.receipt",
                         "future.failure", "quota-47-QUIESCED"):
                with self.subTest(orphan=name):
                    bind(pending / name, {})
                    denied()
                    (pending / name).unlink()
            for name in ("issue.claim", "upgrade.receipt", "start.claim", "start.receipt"):
                bind(pending / "plan", {"sequence": 47})
                path = pending / name
                bind(path, {})
                with self.assertRaisesRegex(pin["Held"], "OCCUPIED"):
                    select()
                with self.assertRaisesRegex(ValueError, "OCCUPIED"):
                    self.inst.inspect(self.path)
                path.unlink()
            # A prior plan cannot conceal evidence of a different head.
            bind(pending / "plan", {"sequence": 46})
            for name, body in (
                ("book-" + "0"*32, {"operation": "start", "version": 47}),
                ("start.claim", {"plan": {"observation": {"authorization": {"sequence": 47}}}}),
                ("start.receipt", {"result": {"lastObservation": {"authorization": {"sequence": 47}}}}),
                ("issue.receipt", {"result": {"sequence": 47}}),
                ("upgrade.claim", {"plan": {"versionAfter": 47}}),
                ("upgrade.receipt", {"result": {"versionAfter": 47}}),
                ("reconcile-upgrade.claim", {"versionAfter": 47}),
                ("reconcile-upgrade.receipt", {"result": {"versionAfter": 47}}),
                ("stage", {"issue": {"payload": {"sequence": 47}}}),
            ):
                with self.subTest(evidence=name):
                    bind(pending / name, body)
                    with self.assertRaisesRegex(pin["Held"], "OCCUPIED"):
                        select()
                    (pending / name).unlink()
            occupied = Path(first["custody"]) / "semantic-t2-47"
            occupied.mkdir()
            with self.assertRaisesRegex(ValueError, "OCCUPIED"):
                self.inst.inspect(self.path)
            occupied.rmdir()
            retired = desired["semanticT2Base"]["releases"]["46"]["retiredPins"]
            for pins, role in ((retired, "start-47"), (desired["runbooks"], "start-48"),
                               (desired["runbooks"], "stop-47")):
                with patch.dict(pins[role], sha256="0"*64), self.assertRaises(ValueError):
                    self.path.write_text(json.dumps(desired))
                    self.inst.inspect(self.path)
            self.path.write_text(json.dumps(desired))
        bind(tip / "result", dict(result, probe="HELD"))
        with self.assertRaises(ValueError):
            self.inst.inspect(self.path)
        bind(tip / "result", result)
        profile.write_bytes(files[profile][0])
        self.assertNotIn("semanticT2Retirement", self.inst.manifest(self.inst.inspect(self.path))[str(profile)])
        with patch.dict(mirror, manifestSha256="1"*64), self.assertRaises(ValueError):
            self.path.write_text(json.dumps({**desired, "semantic": {**desired["semantic"], "ontopia": mirror}}))
            self.inst.inspect(self.path)

    def test_retirement_45_binds_only_the_new_transition_and_can_be_reinstalled(self):
        cfg, _ = self.retirement_profile(44)
        base = cfg["semanticT2Base"]
        profile = self.inst.ROOT / "profile.json"
        self.path.write_text(json.dumps(cfg))
        files = self.inst.inspect(self.path)
        with patch.object(self.inst, "installation_lock", return_value=nullcontext()) as lock:
            manifest = self.inst.manifest(files, qualify=lambda: self.inst.manifest(self.inst.inspect(self.path)))
            lock.assert_called_once_with(nonblocking=True)
        delta = manifest[str(profile)]["semanticT2Retirement"]
        self.assertEqual(delta["retired"], {"origin": 43, "return": 45})
        self.assertEqual(delta["retainedIssuance"], 44)
        self.assertEqual(delta["admitted"], {"origin": 44, "forward": 45, "return": 46})
        self.assertEqual(delta["vacant"], [45, 46])
        for key in ("completedForwardSha256", "authorizationSha256", "signatureSha256"):
            self.assertEqual(delta[key], base["retiredReturn45"][key])
        self.assertEqual(json.loads(files[profile][0])["semanticT2Base"], base)
        profile.write_bytes(files[profile][0])
        (Path(cfg["installRoot"]) / "authorization/45.json").touch()
        self.assertNotIn("semanticT2Retirement", self.inst.manifest(self.inst.inspect(self.path))[str(profile)])

    def test_retirement_45_rejects_wrong_proofs_and_occupied_positions(self):
        cfg, state = self.retirement_profile(44)
        base = cfg["semanticT2Base"]
        root = Path(cfg["installRoot"])

        def reject(reason):
            self.path.write_text(json.dumps(cfg))
            with self.assertRaisesRegex(ValueError, "SEMANTIC_T2_" + reason):
                self.inst.inspect(self.path)

        evidence = base.pop("retiredReturn45")
        reject("RELEASE_BOOK_OCCUPIED")
        base["retiredReturn45"] = evidence
        for key in evidence:
            with self.subTest(key=key), patch.dict(evidence, {key: base["retiredReturn44"][key]}):
                reject("RETIREMENT_HISTORY_DRIFT")
        with patch.dict(base["retiredReturn44"], signatureSha256="0" * 64):
            reject("RETIREMENT_HISTORY_DRIFT")
        with patch.dict(cfg["nextSuccessorImage"]["ci"], imageId="sha256:" + "a" * 64):
            reject("RELEASE_SITE_DRIFT")
        for n in (45, 46):
            for path in (root / f"authorization/{n}.json", root / f"authorization/{n}.signature.json",
                         root / f"versions/{n}"):
                with self.subTest(path=path):
                    path.touch()
                    reject("RELEASE_BOOK_OCCUPIED")
                    path.unlink()
        (state / "forward").touch()
        reject("RETIREMENT_RUN_ACTIVE")
        (state / "forward").unlink()
        for name in ("sign.review", "issue.claim", "result"):
            path = state / "104" / name
            raw = path.read_bytes()
            path.write_bytes(raw.replace(b"aaaa", b"bbbb").replace(b"C_PROBE_PASSED", b"HELD"))
            reject("RETIREMENT_HISTORY_DRIFT")
            path.write_bytes(raw)

    def test_admits_44_45_only_with_retirement_in_same_install_plan(self):
        cfg, _ = self.retirement_profile()
        base = cfg["semanticT2Base"]
        evidence = base.pop("retiredReturn44")
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"):
            self.inst.inspect(self.path)
        old = base["releases"].pop("42")
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"):
            self.inst.inspect(self.path)
        base["releases"]["42"] = old
        base["retiredReturn44"] = evidence
        self.path.write_text(json.dumps(cfg))
        files = self.inst.inspect(self.path)
        profile = self.inst.ROOT / "profile.json"
        delta = self.inst.manifest(files)[str(profile)]["semanticT2Retirement"]
        self.assertEqual(delta, {"retired": {"origin": 42, "return": 44},
                                 "retainedIssuance": 43, "admitted": {"origin": 43, "forward": 44, "return": 45},
                                 "completedForwardSha256": evidence["completedForwardSha256"],
                                 "authorizationSha256": evidence["authorizationSha256"],
                                 "signatureSha256": evidence["signatureSha256"],
                                 "inputsSha256": evidence["inputs"]["sha256"],
                                 "metadataSha256": evidence["metadata"]["sha256"],
                                 "vacant": [44, 45], "activeRun": False})
        self.assertEqual(files[self.inst.ROOT / "books" / "issue-45"][1], 0o600)
        self.assertEqual(json.loads(files[profile][0])["semanticT2Base"]["releases"]["42"], old)
        with patch.object(self.inst, "installation_lock", return_value=nullcontext()) as lock:
            self.inst.manifest(files, qualify=lambda: self.inst.manifest(files))
            lock.assert_called_once_with(nonblocking=True)
            with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
                self.inst.manifest(files, qualify=lambda: {})
        with patch.object(self.inst, "installation_lock", side_effect=BlockingIOError):
            with self.assertRaisesRegex(ValueError, "SEMANTIC_T2_RETIREMENT_RUN_ACTIVE"):
                self.inst.manifest(files, qualify=lambda: self.fail("read without the lock"))
        # A later installation can retain the historical proof after the new release starts.
        profile.write_bytes(files[profile][0])
        (Path(cfg["installRoot"]) / "authorization/44.json").touch()
        self.assertNotIn("semanticT2Retirement", self.inst.manifest(self.inst.inspect(self.path))[str(profile)])

    def test_retirement_rejects_partials_active_runs_and_changed_history(self):
        cfg, state = self.retirement_profile()
        self.path.write_text(json.dumps(cfg))
        root = Path(cfg["installRoot"])
        for path, code in (
            (root / "authorization/44.json", "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"),
            (root / "authorization/44.signature.json", "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"),
            (root / "versions/44", "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"),
            (state / "return-stage", "SEMANTIC_T2_RETIREMENT_RUN_ACTIVE"),
        ):
            with self.subTest(path=path.name):
                path.touch()
                with self.assertRaisesRegex(ValueError, code):
                    self.inst.inspect(self.path)
                path.unlink()
        retired = cfg["semanticT2Base"]["retiredReturn44"]
        original = dict(retired["inputs"])
        retired["inputs"]["sha256"] = "0" * 64
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_T2_RETIREMENT_HISTORY_DRIFT"):
            self.inst.inspect(self.path)
        retired["inputs"] = original
        history = cfg["semanticT2Base"]["releases"]["42"]
        history["d042"] = original
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "SEMANTIC_T2_RETIREMENT_HISTORY_DRIFT"):
            self.inst.inspect(self.path)

    def test_retirement_pin_reassigns_only_the_identical_wrappers_44(self):
        self.check_retirement_pin(43)

    def test_retirement_pin_reassigns_only_the_identical_wrappers_45(self):
        self.check_retirement_pin(44)

    def check_retirement_pin(self, origin):
        desired, _ = self.retirement_profile(origin)
        pin = runpy.run_path(str(ROOT / "scripts/pin-semantic-t2-a2.py"))
        base = desired["semanticT2Base"]
        installed = json.loads((self.inst.ROOT / "profile.json").read_bytes())
        artifact = "d" * 40
        roles = {role: artifact for role in desired["runbooks"]
                 if role.endswith(f"-{origin + 2}") or role in (f"issue-{origin + 1}", f"upgrade-{origin + 1}")}
        old = installed["runbooks"][f"issue-{origin + 1}"]

        def git(repo, action, flag, value):
            if flag == "-t":
                return b"commit\n"
            path = value.split(":", 1)[1]
            return self.artifacts.get(old["artifactCommit"] + ":" + path,
                                      f"C={old['sourceCommit']}\n".encode())

        pins = pin["pins"]
        with patch.dict(pins.__globals__, git=git):
            with self.assertRaisesRegex(pin["Held"], "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"):
                pins(ROOT, installed, roles, artifact, origin=origin, release_books=base["releases"][str(origin)])
            args = {"origin": origin, "release_books": base["releases"][str(origin)],
                    "retire_return": base[f"retiredReturn{origin + 1}"]}
            with self.assertRaisesRegex(pin["Held"], "SEMANTIC_T2_RETIREMENT_PROFILE"):
                pins(ROOT, installed, roles, artifact, **{**args, "origin": origin + 1})
            selected = pins(ROOT, installed, roles, artifact, **args)
            self.assertEqual(selected["semanticT2Base"], base)
            self.assertEqual(selected["runbooks"][f"issue-{origin + 1}"], {**old, "artifactCommit": artifact})
            self.assertEqual(selected["runbooks"][f"issue-{origin}"], installed["runbooks"][f"issue-{origin}"])
            self.artifacts[old["artifactCommit"] + f":ops/vps/r3-issue-v{origin + 1}.sh"] += b"\n"
            with self.assertRaisesRegex(pin["Held"], "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"):
                pins(ROOT, installed, roles, artifact, **args)

    def test_complete_extensions_use_reviewed_blobs(self):
        cfg = json.loads(self.path.read_bytes())
        filenames = {"start": "r3-operate", "stop": "r3-operate", "probe": "c-probe"}
        artifact = "d" * 40
        pins = json.loads((ROOT / "ops/vps/r3-runbook-pins-v37-v38.json").read_bytes())
        for version in range(30, 41):
            for op in ("start", "stop", "issue", "upgrade", "probe"):
                role = f"{op}-{version}"
                name = filenames.get(op, f"r3-{op}-v{version}")
                path = f"ops/vps/{name}.sh"
                if 37 <= version <= 38:
                    pin = pins.pop(role)
                    # These roles install the reviewed artifact, even after the shared runbook advances.
                    raw = subprocess.run(
                        ["git", "-C", str(ROOT), "show", f"{pin['artifactCommit']}:{path}"],
                        check=True, capture_output=True,
                    ).stdout
                else:
                    raw = (ROOT / path).read_text(encoding="utf8").encode()
                if version >= 39 and op in ("issue", "upgrade"):
                    self.assertIn(f"STATE=$HOME/.ouf-r3-v{version}-state\n".encode(), raw)
                    output = "issuance" if op == "issue" else "upgrade"
                    self.assertIn(f'--output-directory "$S/semantic-provider-r3-{output}-v{version}"'.encode(), raw)
                    if op == "issue":
                        self.assertIn(f'"$INSTALL/authorization/{version}.json"'.encode(), raw)
                source, = re.findall(r"^C=([0-9a-f]{40})$", raw.decode(), re.M)
                sha256 = hashlib.sha256(raw).hexdigest()
                if 37 <= version <= 38:
                    self.assertEqual((pin["sourceCommit"], pin["sha256"]), (source, sha256))
                else:
                    pin = dict(artifactCommit=artifact, sourceCommit=source, sha256=sha256)
                self.artifacts[f"{pin['artifactCommit']}:{path}"] = raw
                cfg["runbooks"][role] = pin
            self.path.write_text(json.dumps(cfg))
            if version == 30:
                self.install_fixture()
            else:
                files = self.inst.inspect(self.path)
                self.inst.install(files, self.inst.manifest(files))
            installed = json.loads((self.inst.ROOT / "profile.json").read_bytes())["runbooks"]
            self.assertEqual(installed.keys(), cfg["runbooks"].keys())
            for role, binding in cfg["runbooks"].items():
                path = self.inst.ROOT / "books" / role
                self.assertEqual(Path(installed[role]["path"]), path)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), binding["sha256"])
        self.assertEqual(pins, {})
        cfg["runbooks"]["probe-31"]["sha256"] = "0" * 64
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "RUNBOOK_PIN_DRIFT"):
            self.inst.inspect(self.path)
        cfg["runbooks"]["probe-31"]["sha256"] = installed["probe-31"]["sha256"]
        for missing in ("probe-31", "issue-30", "issue-38", "probe-38", "upgrade-39", "issue-40"):
            books = {role: pin for role, pin in cfg["runbooks"].items() if role != missing}
            self.path.write_text(json.dumps(dict(cfg, runbooks=books)))
            with self.assertRaisesRegex(ValueError, "RUNBOOK_SET_REQUIRED"):
                self.inst.inspect(self.path)

    def test_gateway_rejects_legacy_source_token_file(self):
        cfg = json.loads(self.path.read_bytes())
        cfg["gateway"]["source"]["tokenFile"] = str(self.path.parent / "token")
        self.path.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(ValueError, "GATEWAY_INSTALL_PROFILE"):
            self.inst.inspect(self.path)

    def test_t2_profile_through_43_reserves_private_adapter_books(self):
        cfg = json.loads(self.path.read_bytes())
        cfg["nextSuccessorImage"] = cfg["successorImage"]
        private = self.path.parent / "binding"
        private.write_bytes(b"fixture")
        observed = {"path": str(private), "sha256": hashlib.sha256(b"fixture").hexdigest()}
        cfg["semanticT2Base"] = {name: observed for name in ("wrapper", "upgradeReceipt", "startReceipt", "d042")}
        cfg["semanticT2Base"].update(authoritySha256="a" * 64, returnArchiveSha256="b" * 64,
                                     volatileSource=str(self.path.parent))
        pin = next(iter(cfg["runbooks"].values()))
        cfg["runbooks"] = {f"{op}-{head}": pin for op in ("start", "stop", "probe", "issue", "upgrade")
                           for head in range(28 if op in ("issue", "upgrade") else 27, 43)}
        self.path.write_text(json.dumps(cfg))
        self.install_fixture()
        historical = self.inst.ROOT / "books" / "issue-42"
        self.assertEqual(hashlib.sha256(historical.read_bytes()).hexdigest(), pin["sha256"])

        for op in ("start", "stop", "probe"):
            cfg["runbooks"][f"{op}-43"] = pin
        old_roles = {role: cfg["runbooks"].pop(role) for role in ("issue-42", "upgrade-42")}
        self.path.write_text(json.dumps(cfg))
        files = self.inst.inspect(self.path)
        self.inst.install(files, self.inst.manifest(files))
        installed = json.loads((self.inst.ROOT / "profile.json").read_bytes())["runbooks"]
        self.assertEqual(installed.keys(), cfg["runbooks"].keys())
        self.assertFalse(historical.exists())
        for role in (*old_roles, "issue-43", "upgrade-43", "probe-43"):
            with self.subTest(role=role):
                books = dict(cfg["runbooks"])
                if role == "probe-43":
                    del books[role]
                else:
                    books[role] = pin
                self.path.write_text(json.dumps(dict(cfg, runbooks=books)))
                with self.assertRaisesRegex(ValueError, "RUNBOOK_SET_REQUIRED"):
                    self.inst.inspect(self.path)

    def install_fixture(self):
        inst = self.inst
        self.files = inst.inspect(self.path)
        self.native = sys.platform == "linux" and os.getenv("OUF_A2_NATIVE") == "1"
        if not self.native:
            self.enterContext(patch.object(inst, "visudo"))
        if os.name == "nt":
            # NTFS has rename and hard links, but no POSIX permissions or directory fsync.
            modes = {}
            self.enterContext(patch.object(inst, "sync_dir"))
            def chmod(fd, mode):
                modes[os.fstat(fd).st_ino] = mode
            self.enterContext(patch.object(os, "fchmod", chmod, create=True))
            path_stat, fd_stat = Path.stat, os.fstat
            def posix_mode(result):
                mode = 0o700 if stat.S_ISDIR(result.st_mode) else modes.get(result.st_ino)
                if mode is not None:
                    values = {name: getattr(result, name) for name in dir(result) if name.startswith("st_")}
                    return os.stat_result([stat.S_IFMT(result.st_mode) | mode, *list(result)[1:]], values)
                return result
            self.enterContext(patch.object(Path, "stat",
                                           lambda path, *args, **kwargs: posix_mode(path_stat(path, *args, **kwargs))))
            self.enterContext(patch.object(os, "fstat", lambda fd: posix_mode(fd_stat(fd))))
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        spec = inst.manifest(self.files)
        self.assertTrue(all(row["before"] is None and row["action"] == "create" for row in spec.values()))
        inst.install(self.files, spec)

    def snapshot(self):
        return {p: (p.read_bytes(), p.stat().st_mode, p.stat().st_ino)
                for p in self.path.parent.rglob("*") if p.is_file()}

    def prepare_update(self):
        self.install_fixture()
        inst = self.inst
        state = inst.ROOT / "state"
        (state / "123").mkdir()
        for name in ("123/approvals", "gateway-head"):
            (state / name).write_bytes(b"retained")
        (self.path.parent / "journal" / "receipt").write_bytes(b"retained")
        (inst.ROOT / "lib/operator-file").write_bytes(b"unmanaged")
        old = inst.ROOT / "lib/obsolete.py"
        old.write_bytes(b"old module")
        inventory = inst.ROOT / "managed-files.json"
        inventory.write_text(json.dumps(json.loads(inventory.read_bytes()) + ["lib/obsolete.py"]))
        self.files[inst.ENTRY] = (b"new executable", 0o755)
        self.files[inst.RULE] = (b"# updated rule\n" + self.files[inst.RULE][0], 0o440)
        self.spec = inst.manifest(self.files)
        self.assertEqual(self.spec[str(old)]["action"], "delete")
        self.assertIsNone(self.spec[str(old)]["after"])
        return old

    def test_update_replaces_rule_last_and_preserves_state(self):
        obsolete = self.prepare_update()
        inst = self.inst
        before = self.snapshot()
        with patch.object(os, "replace", wraps=os.replace) as replace:
            inst.install(self.files, self.spec)
        self.assertEqual(replace.call_args.args[1], inst.RULE)
        after = self.snapshot()
        self.assertNotIn(obsolete, after)
        for p in before.keys() - {obsolete, inst.ENTRY, inst.RULE, inst.ROOT / "managed-files.json"}:
            self.assertEqual(after[p], before[p], p)
        self.assertEqual(after[inst.ENTRY][0], b"new executable")
        self.assertTrue(all(row["action"] == "unchanged" for row in inst.manifest(self.files).values()))
        self.assertEqual(set(after), set(before) - {obsolete})

    def test_adopt_existing_installation_without_inventory(self):
        self.install_fixture()
        inst = self.inst
        inventory = inst.ROOT / "managed-files.json"
        inventory.unlink()
        profile = inst.ROOT / "profile.json"
        legacy = json.loads(profile.read_bytes())
        del legacy["modules"]
        profile.write_text(json.dumps(legacy))
        entry = inst.ROOT / "lib/mandate.py"
        entry.write_bytes(b"previous revision")
        extra = inst.ROOT / "books/local-copy"
        extra.write_bytes(b"owner file")
        spec = inst.manifest(self.files)
        self.assertEqual(spec[str(inventory)]["action"], "create")
        self.assertEqual(spec[str(entry)], dict(action="replace", before=inst.fingerprint(b"previous revision", 0o600),
                                                after=inst.fingerprint(*self.files[entry])))
        self.assertNotIn(str(extra), spec)
        inst.install(self.files, spec)
        self.assertEqual(entry.read_bytes(), self.files[entry][0])
        self.assertEqual(extra.read_bytes(), b"owner file")
        self.assertNotIn("books/local-copy", json.loads(inventory.read_bytes()))

    def test_failed_last_rename_rolls_back_all_creates_replacements_and_deletions(self):
        self.prepare_update()
        inst = self.inst
        (inst.ROOT / "lib/mandate.py").unlink()
        before = self.snapshot()
        spec = inst.manifest(self.files)
        rename = os.replace
        def fail_rule(src, dst):
            if dst == inst.RULE:
                raise OSError("rename failed")
            rename(src, dst)
        with patch.object(os, "replace", side_effect=fail_rule), self.assertRaisesRegex(OSError, "rename failed"):
            inst.install(self.files, spec)
        self.assertEqual(self.snapshot(), before)

    def test_invalid_sudoers_replaces_nothing(self):
        self.prepare_update()
        inst = self.inst
        self.files[inst.RULE] = (b"this is not a valid sudoers rule\n", 0o440)
        if not self.native:
            def validate(*args):
                if args:
                    self.assertEqual(args[0], "-f")
                    self.assertEqual(Path(args[1]).read_bytes(), self.files[inst.RULE][0])
                    raise subprocess.CalledProcessError(1, "visudo")
            inst.visudo.side_effect = validate
        before = self.snapshot()
        with patch.object(os, "replace") as rename, self.assertRaises(subprocess.CalledProcessError):
            inst.install(self.files, inst.manifest(self.files))
        rename.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_inventory_rejects_traversal_and_protects_retired_journal(self):
        self.install_fixture()
        inst = self.inst
        inventory = inst.ROOT / "managed-files.json"
        for name in ("state/gateway-head", "lib/../state/gateway-head", str(inst.ENTRY)):
            inventory.write_text(json.dumps([name]))
            with self.assertRaisesRegex(ValueError, "INVALID_INSTALL_INVENTORY"):
                inst.manifest(self.files)
        retired = inst.ROOT / "lib/retired-journal"
        profile = inst.ROOT / "profile.json"
        cfg = json.loads(profile.read_bytes())
        cfg["modules"]["mcp"]["journal"] = str(retired)
        profile.write_text(json.dumps(cfg))
        inventory.write_text(json.dumps(["lib/retired-journal/receipt"]))
        with self.assertRaisesRegex(ValueError, "PROTECTED_INSTALL_STATE"):
            inst.manifest(self.files)

    def prepare_installer_cli(self):
        inst = self.inst
        if not self.native:
            class InstallerOS:
                # Only the installer requires simulated root. The key belongs to the real test user.
                @staticmethod
                def geteuid():
                    return 0

                def __getattr__(self, name):
                    return getattr(os, name)

            self.enterContext(patch.object(inst, "os", InstallerOS()))
            self.enterContext(patch.object(inst, "sys", types.SimpleNamespace(
                flags=types.SimpleNamespace(isolated=True), path=sys.path, modules=sys.modules)))
        if os.name == "nt":
            self.enterContext(patch.object(inst, "installation_lock", nullcontext))

    def test_apply_rechecks_digest_under_lock(self):
        inst = self.inst
        self.install_fixture()
        self.prepare_installer_cli()
        def cli(mode, *args):
            output = io.StringIO()
            with patch.object(sys, "argv", ["install", mode, str(self.path), *args]), redirect_stdout(output):
                inst.main()
            return output.getvalue()
        inst.ENTRY.write_bytes(b"previous version")
        digest = json.loads(cli("plan"))["planSha256"]
        inspect = inst.inspect
        calls = 0
        def drift(path):
            nonlocal calls
            calls += 1
            if calls == 2:
                inst.ENTRY.write_bytes(b"concurrent update")
            return inspect(path)
        with patch.object(inst, "inspect", side_effect=drift), self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
            cli("apply", "--plan-sha256", digest)
        self.assertEqual(inst.ENTRY.read_bytes(), b"concurrent update")
        digest = json.loads(cli("plan"))["planSha256"]
        raw_receipt = cli("apply", "--plan-sha256", digest).encode()
        manifest, status = raw_receipt.rstrip().rsplit(b"\n", 1)
        self.assertEqual(status, b"OUF_A2_INSTALLED")
        self.assertEqual(json.loads(manifest)["planSha256"], digest)
        receipt = self.path.with_name("installation-receipt.json")
        receipt.write_bytes(raw_receipt)
        read_installed = self.pin_tool()["installed_profile"]
        receipt_sha = hashlib.sha256(raw_receipt).hexdigest()
        profile_path = inst.ROOT / "profile.json"
        profile_bytes = profile_path.read_bytes()
        self.assertEqual(read_installed(receipt, receipt_sha, profile_path), json.loads(profile_bytes))
        with self.assertRaisesRegex(ValueError, "^A2_INSTALLATION_RECEIPT_DRIFT$"):
            read_installed(receipt, "0" * 64, profile_path)
        profile_path.write_bytes(profile_bytes + b"\n")
        with self.assertRaisesRegex(ValueError, "^A2_INSTALLATION_RECEIPT_DRIFT$"):
            read_installed(receipt, receipt_sha, profile_path)
        profile_path.write_bytes(profile_bytes)
        current = json.loads(cli("plan"))["planSha256"]
        self.assertNotEqual(current, digest)
        with patch.object(os, "replace") as rename:
            self.assertIn("OUF_A2_INSTALLED", cli("bootstrap", "--plan-sha256", current))
            rename.assert_not_called()

    def pin_tool(self):
        if os.name == "nt":
            # The deployed reader uses Linux O_NOFOLLOW. Tests on Windows
            # emulate that flag for regular-file receipt and descriptor checks.
            self.enterContext(patch.object(os, "O_NOFOLLOW", 0, create=True))
        return runpy.run_path(str(ROOT / "scripts/pin-semantic-t2-a2.py"))

    def profile_receipt(self, profile_path, binding):
        receipt = profile_path.parent / "installation-receipt.json"
        files = {str(profile_path): {"after": binding}}
        plan = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        raw = json.dumps({"files": files, "planSha256": plan}).encode() + b"\nOUF_A2_INSTALLED\n"
        receipt.write_bytes(raw)
        return receipt, hashlib.sha256(raw).hexdigest()

    def test_installed_profile_rejects_another_inode_with_identical_contents(self):
        pin = self.pin_tool()
        path = self.path.with_name("profile.json")
        raw = b'{"commit":"fixture"}'
        path.write_bytes(raw)
        path.chmod(0o600)
        binding = pin["public_fingerprint"](raw, stat.S_IMODE(path.stat().st_mode))
        receipt, receipt_sha = self.profile_receipt(path, binding)
        alternate = path.with_name("alternate.json")
        alternate.write_bytes(raw)
        alternate.chmod(0o600)
        native_open = os.open

        def redirected(selected, flags):
            self.assertEqual(selected, path)
            self.assertEqual(flags & os.O_NOFOLLOW, os.O_NOFOLLOW)
            return native_open(alternate, flags)

        with patch.object(os, "open", side_effect=redirected) as descriptor:
            with self.assertRaisesRegex(ValueError, "^A2_INSTALLATION_RECEIPT_DRIFT$"):
                pin["installed_profile"](receipt, receipt_sha, path)
            descriptor.assert_called_once()

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "native O_NOFOLLOW")
    def test_installed_profile_rejects_symlink_substituted_at_open(self):
        pin = self.pin_tool()
        path = self.path.with_name("profile.json")
        raw = b'{"commit":"fixture"}'
        path.write_bytes(raw)
        path.chmod(0o600)
        binding = pin["public_fingerprint"](raw, stat.S_IMODE(path.stat().st_mode))
        receipt, receipt_sha = self.profile_receipt(path, binding)
        alternate = path.with_name("alternate.json")
        native_open = os.open

        def substituted(selected, flags):
            path.rename(alternate)
            path.symlink_to(alternate)
            return native_open(selected, flags)

        with patch.object(os, "open", side_effect=substituted):
            with self.assertRaisesRegex(ValueError, "^A2_INSTALLATION_RECEIPT_DRIFT$"):
                pin["installed_profile"](receipt, receipt_sha, path)

    def test_pin_from_hmac_receipt_reports_status_without_plain_profile_hash(self):
        pin = self.pin_tool()
        path = self.path.with_name("profile.json")
        key = json.loads(self.path.read_bytes())["fingerprintKeyFile"]
        policy = {"commit": "a"*40, "modules": {}, "fingerprintKeyFile": key, "password": "fixture-password"}
        raw = json.dumps(policy).encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        mode = stat.S_IMODE(path.stat().st_mode)
        tools = ROOT / "tools/module_release"
        fingerprints = runpy.run_path(str(tools / "fingerprints.py"))
        files = {path: (raw, mode), path.parent / "lib/module_release/contract.py":
                 ((tools / "contract.py").read_bytes(), 0o600)}
        binding = fingerprints["manifest_binding"](path.parent, files, pin["public_fingerprint"], set(), None)
        private_binding = binding(path, raw, mode)
        self.assertIn("hmacSha256", private_binding)
        receipt, receipt_sha = self.profile_receipt(path, private_binding)
        output = path.with_name("next-profile.json")
        artifact = path.with_name("artifacts.json")
        artifact.write_bytes(b"{}")
        args = ["pin", "--repo", str(ROOT), "--artifacts", str(artifact), "--output", str(output),
                "--deploy-commit", "a"*40, "--installed-profile", str(path),
                "--installed-receipt", str(receipt), "--installed-receipt-sha256", receipt_sha]
        stdout = io.StringIO()
        with patch.object(sys, "argv", args), redirect_stdout(stdout), \
                patch.dict(pin["main"].__globals__, git=lambda *args: os.fsencode(ROOT), pins=lambda *a, **k: a[1]):
            self.assertEqual(pin["main"](), 0)
        self.assertEqual(json.loads(output.read_bytes()), policy)
        self.assertEqual(json.loads(stdout.getvalue()), {"status": "PROFILE_PREPARED"})

    def r3_profile(self):
        cfg = json.loads(self.path.read_bytes())
        cfg["nextSuccessorImage"] = cfg["successorImage"]
        tmp = self.path.parent

        def bind(name):
            path = tmp / name
            path.write_bytes(b"fixture")
            return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

        from test_semantic_provider_quota_d107 import render_quota_candidate

        generator = runpy.run_path(str(ROOT / "scripts/gen_r3_runbook_delivery.py"))
        pins = json.loads((ROOT / "ops/vps/r3-runbook-pins-v41-v42.json").read_bytes())
        artifact = "3ebfbf25ad6aa4a659d1a6a6882dbfb9a13fcd64"
        with patch.object(subprocess, "check_output", self.native_check_output):
            with generator["git_sources"](pins["issue-41"]["sourceCommit"]) as sources:
                _, t2_delivery = generator["semantic_t2_books"](sources)
            for role, pin in pins.items():
                op, version = role.split("-")
                name = f"ops/vps/r3-{op}-v{version}.sh"
                raw = subprocess.check_output(["git", "cat-file", "blob", f"{artifact}:{name}"], cwd=ROOT)
                self.artifacts[f"{artifact}:{name}"] = raw
                cfg["runbooks"][role] = dict(pin, artifactCommit=artifact)

        with patch.object(subprocess, "check_output", self.native_check_output):
            quota_books, quota_delivery = render_quota_candidate()
        t2_dir, quota_dir = tmp / "t2-delivery", tmp / "quota-delivery"
        generator["write_delivery"](t2_dir, t2_delivery)
        generator["write_delivery"](quota_dir, quota_delivery)
        cfg["semanticT2Base"] = {name: bind(name) for name in ("wrapper", "upgradeReceipt", "startReceipt", "d042")}
        cfg["semanticT2Base"].update(
            authoritySha256="a"*64, returnArchiveSha256="b"*64, volatileSource=str(tmp),
            books={"site": bind("site"), "python": bind("python"), "delivery": str(t2_dir)})
        first = cfg["runbooks"]
        for version in range(30, 43):
            for op in ("start", "stop", "probe", "issue", "upgrade"):
                first.setdefault(f"{op}-{version}", dict(first[f"{op}-29"]))

        return cfg, quota_books, {"delivery": str(quota_dir), "python": cfg["semanticT2Base"]["books"]["python"]}

    def adapter_profile(self, cfg):
        draft = {**cfg, "runbooks": {role: {k: v for k, v in pin.items() if k != "path"}
                                     for role, pin in cfg["runbooks"].items()
                                     if role not in ("issue-42", "upgrade-42")}}
        for op in ("start", "stop", "probe"):
            draft["runbooks"][f"{op}-43"] = draft["runbooks"][f"{op}-42"]
        return draft

    def quota_profile(self, cfg, books, binding):
        draft = {**cfg, "r3QuotaBooks": binding}
        pin_tool = runpy.run_path(str(ROOT / "scripts/pin-semantic-t2-a2.py"))
        artifacts = {}
        for role, (op, version) in pin_tool["QUOTA_ROLES"].items():
            if op in ("issue", "upgrade"):
                name = f"r3-{op}-v{version}.sh"
                self.artifacts[f"{'e'*40}:ops/vps/{name}"] = books[name]
                artifacts[role] = "e"*40
            else:
                artifacts[role] = cfg["runbooks"][f"{op}-29"]["artifactCommit"]

        def git(repo, action, flag, value):
            return b"commit\n" if flag == "-t" else self.inst.subprocess.check_output([action, flag, value])

        with patch.dict(pin_tool["pins"].__globals__, git=git):
            return pin_tool["pins"](ROOT, draft, artifacts, cfg["commit"], quota=True)

    def test_reinstall_from_t2_and_adapter_to_quota_window(self):
        t2, quota_books, binding = self.r3_profile()
        self.path.write_text(json.dumps(t2))
        self.install_fixture()
        root = self.inst.ROOT
        installed_t2 = json.loads((root / "profile.json").read_bytes())
        self.assertIn(b'42 issue "$@"', (root / "books/issue-42").read_bytes())

        adapter = self.adapter_profile(installed_t2)
        self.path.write_text(json.dumps(adapter))
        files = self.inst.inspect(self.path)
        self.inst.install(files, self.inst.manifest(files))
        installed_adapter = json.loads((root / "profile.json").read_bytes())
        quota = self.quota_profile(installed_adapter, quota_books, binding)
        self.path.write_text(json.dumps(quota))
        files = self.inst.inspect(self.path)
        self.inst.install(files, self.inst.manifest(files))
        installed = json.loads((root / "profile.json").read_bytes())
        self.assertEqual(installed["runbooks"]["issue-41"], installed_t2["runbooks"]["issue-41"])
        self.assertEqual(installed["runbooks"].keys(), quota["runbooks"].keys())
        for op in ("start", "stop", "probe"):
            for version in (42, 43):
                role = f"{op}-{version}"
                self.assertEqual(installed["runbooks"][role], installed_adapter["runbooks"][role])
        for version in (43, 44):
            for op in ("issue", "upgrade"):
                self.assertEqual((root / f"books/{op}-{version}").read_bytes(), quota_books[f"r3-{op}-v{version}.sh"])

    def test_quota_profile_rejects_mixed_incomplete_or_unbound_books(self):
        t2, quota_books, binding = self.r3_profile()
        quota = self.quota_profile(self.adapter_profile(t2), quota_books, binding)

        def reject(profile, reason):
            self.path.write_text(json.dumps(profile))
            with self.assertRaisesRegex(ValueError, reason):
                self.inst.inspect(self.path)

        reject({k: v for k, v in quota.items() if k != "r3QuotaBooks"}, "SEMANTIC_T2_PROFILE")
        reject({k: v for k, v in quota.items() if k != "semanticT2Base"}, "R3_QUOTA_BASE_REQUIRED")
        reject({**quota, "runbooks": {**quota["runbooks"], "start-45": quota["runbooks"]["start-44"]}},
               "SEMANTIC_T2_PROFILE")
        reject({**quota, "runbooks": {k: v for k, v in quota["runbooks"].items() if k != "probe-44"}},
               "RUNBOOK_SET_REQUIRED")
        reject({**quota, "runbooks": {**quota["runbooks"], "issue-42": t2["runbooks"]["issue-42"]}},
               "RUNBOOK_SET_REQUIRED")
        self.artifacts[f"{'e'*40}:ops/vps/r3-issue-v43.sh"] = b'#!/bin/bash\nC=' + quota["runbooks"]["issue-43"]["sourceCommit"].encode() + b'\n'
        plain = self.artifacts[f"{'e'*40}:ops/vps/r3-issue-v43.sh"]
        mixed = {**quota["runbooks"]["issue-43"], "sha256": hashlib.sha256(plain).hexdigest()}
        reject({**quota, "runbooks": {**quota["runbooks"], "issue-43": mixed}}, "RUNBOOK_FAMILY_DRIFT")
        self.artifacts[f"{'e'*40}:ops/vps/r3-issue-v43.sh"] = quota_books["r3-issue-v43.sh"]
        reject({**quota, "r3QuotaBooks": {**binding, "delivery": t2["semanticT2Base"]["books"]["delivery"]}},
               "R3_QUOTA_BOOK_DELIVERY_DRIFT")
        wrong = quota_books["r3-issue-v44.sh"]
        self.artifacts[f"{'e'*40}:ops/vps/r3-issue-v43.sh"] = wrong
        quota["runbooks"]["issue-43"]["sha256"] = hashlib.sha256(wrong).hexdigest()
        reject(quota, "RUNBOOK_SEQUENCE_DRIFT")
