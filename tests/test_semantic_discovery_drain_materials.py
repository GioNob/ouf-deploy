"""D-144 material pins across rotation, calculation and the incoming gate."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools" / subdir) for subdir in
                ("privileged_executor", "semantic_application_cutover", "")]
import semantic_discovery_drain as drain


def replace(path, data):
    new = path.with_name("replacement")
    new.write_bytes(data)
    new.replace(path)


class DiscoveryMaterials(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.host = root / "host"
        self.live = root / "proc" / "37" / "root"
        self.token = self.host / "one" / "leaf"
        self.tree = self.host / "two" / "nested" / "binding"
        self.args = self.host / "three"
        self.trust = self.host / "four" / "anchor"
        for path, data in ((self.token, b"old"), (self.tree, b"setting"),
                           (self.args, b'-Djavax.net.ssl.trustStore="/four/anchor"'),
                           (self.trust, b"trust")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        shutil.copytree(self.host, self.live)
        self.mounts = [dict(Source=str(p), Destination="/" + p.name, Type="bind", RW=False)
                       for p in sorted(self.host.iterdir())]
        self.image = "sha256:" + "1"*64
        self.pin = sha256(b"harness").hexdigest()
        self.config = dict(Image=self.image, WorkingDir="/work", User="20:30",
                           Entrypoint=drain.ENTRY, Cmd=["java", "-jar", "/work/example.jar"],
                           Env=["SPRING_CONFIG_IMPORT=configtree:/two/", "JDK_JAVA_OPTIONS=@/three",
                                "EXAMPLE_TOKEN_FILE=/one/leaf"])
        self.doc = dict(Id="cid", Config=self.config, Image=self.image, Mounts=self.mounts, State=dict(Pid=37))
        self.before = self.materials(root=self.live)
        self.plan = dict(rowModel=dict(targetImage=self.image, discoveryDrain=dict(
            targetMaterialsSha256=self.before, harnessSha256=self.pin)),
            discoveryCalculations=dict(target=dict(materialsSha256=self.before)))
        self.enterContext(patch.object(drain, "Path", side_effect=lambda p: root / "proc" if p == "/proc" else Path(p)))

    def materials(self, **kw):
        return drain.materials(self.config, self.mounts, self.image, self.pin, **kw)

    def verify(self, pid=None):
        drain.verify_materials(self.plan, "target", self.doc, "cid", pid=pid)

    def test_rotation_does_not_read_opaque_bytes_or_invalidate_plan(self):
        original_open = os.open

        def guarded(path, *args, **kw):
            self.assertNotEqual(Path(path).name, self.token.name)
            return original_open(path, *args, **kw)

        with patch.object(os, "open", guarded):
            replace(self.token, b"renewed with a different length")
            self.assertEqual(self.materials(), self.before)
            self.verify(37)  # process still sees the previous bytes
            replace(self.live / "one/leaf", b"third")
            self.verify(37)
            self.config["Env"].pop()
            self.config.update(Entrypoint=self.config["Cmd"], Cmd=[])
            unreferenced = self.materials()
            replace(self.token, b"fourth")
            self.assertEqual(self.materials(), unreferenced)

    def test_material_rename_blocks_on_host_and_stale_bind(self):
        for path, change in ((self.tree, b"other"), (self.args, b"-Dother=value"), (self.trust, b"new")):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                replace(path, change)
                self.assertNotEqual(self.materials(), self.before)
                with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                    self.verify()
                replace(path, original)
                live = self.live / path.relative_to(self.host)
                replace(live, change)
                with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                    self.verify(37)
                replace(live, original)

    def test_rename_between_stats_ignores_inode_and_parent_timestamps_only_for_credentials(self):
        lstat = Path.lstat
        for path, data in ((self.token, b"renewed"), (self.trust, b"other")):
            swapped = False

            def rotating_stat(current):
                nonlocal swapped
                before = lstat(current)
                if current == path and not swapped:
                    swapped = True
                    replace(current, data)
                return before

            with self.subTest(path=path.name), patch.object(Path, "lstat", rotating_stat):
                if path == self.token:
                    self.assertEqual(self.materials(), self.before)
                else:
                    with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                        self.materials()
                self.assertTrue(swapped)

    def test_structure_and_stable_metadata_remain_bound(self):
        original = Path.lstat
        for field in ("st_mode", "st_uid", "st_gid"):
            def changed(path):
                info = original(path)
                if path != self.token:
                    return info
                return SimpleNamespace(**{key: getattr(info, key) ^ int(field == key)
                                          for key in ("st_mode", "st_uid", "st_gid")})

            with self.subTest(field=field), patch.object(Path, "lstat", changed):
                self.assertNotEqual(self.materials(), self.before)
                with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                    self.verify(37)
        self.token.rename(self.token.with_name("other"))
        self.assertNotEqual(self.materials(), self.before)
        with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
            self.verify(37)

    def test_configuration_wins_and_unknown_inputs_keep_bytes(self):
        def assert_bound():
            before = self.materials()
            replace(self.token, self.token.read_bytes() + b"x")
            self.assertNotEqual(self.materials(), before)

        for extra in ("JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/one/leaf",
                      "EXAMPLE_DIRECTORY=/one", "SPRING_CONFIG_LOCATION=file:/one/leaf",
                      "JAVA_TOOL_OPTIONS=-Dother=${EXAMPLE_TOKEN_FILE}", "JAVA_TOOL_OPTIONS=-unknown"):
            with self.subTest(extra=extra), patch.dict(self.config, Env=[*self.config["Env"], extra]):
                assert_bound()
        with patch.dict(self.config, Entrypoint=["java", "-Dexample=/one/leaf", "-jar", "/work/example.jar"], Cmd=[]):
            assert_bound()
        with patch.dict(self.config, Entrypoint=["wrapper"]):
            assert_bound()
        with patch.dict(self.config, WorkingDir="/one"):
            assert_bound()
        self.tree.write_bytes(b"file:/one/leaf")
        assert_bound()
        self.tree.write_bytes(b"setting")
        self.args.write_bytes(b'-Dexample="/one/"leaf')
        assert_bound()

    def test_mixed_directory_and_ambiguous_leaf(self):
        self.args.write_bytes(b"-Djavax.net.ssl.trustStore=/one/anchor")
        trust = self.token.with_name("anchor")
        trust.write_bytes(b"first")
        other = self.token.with_name("unknown")
        other.write_bytes(b"unclassified")
        before = self.materials()
        replace(self.token, b"rotated")
        self.assertEqual(self.materials(), before)
        for path in (trust, other):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                replace(path, b"changed")
                self.assertNotEqual(self.materials(), before)
                replace(path, original)

    def test_nested_configtree_decides_before_sibling_credential(self):
        self.config["Env"][0] = "SPRING_CONFIG_IMPORT=configtree:/two/nested/"
        self.config["Env"][-1] = "EXAMPLE_TOKEN_FILE=/two/aaa"
        sibling = self.tree.parent.parent / "aaa"
        sibling.write_bytes(b"old")
        before = self.materials()
        replace(sibling, b"rotated")
        self.assertEqual(self.materials(), before)
        replace(self.tree, b"/two/aaa")
        before = self.materials()
        replace(sibling, b"changed")
        self.assertNotEqual(self.materials(), before)

    def test_argfile_replaced_between_decode_and_hash_is_denied(self):
        inspect = drain.check_java_keys

        def swap(*args, **kw):
            inspect(*args, **kw)
            replace(self.args, b"-Djavax.net.ssl.trustStore=/one/leaf")

        with patch.object(drain, "check_java_keys", swap), self.assertRaisesRegex(drain.Held, drain.MATERIALS):
            self.materials()

    def test_rotation_during_reviewed_calculations_and_prior_policy_rejection(self):
        source = dict(self.config, Image="sha256:" + "2"*64)
        prior = drain.materials(source, self.mounts, source["Image"], self.pin)
        ci = dict(imageId=self.image, pullRequest=88, sourceCommit="2f3c3a8187feb2ef8684a9899316082d991caef0")
        self.plan.update(template=dict(self.doc, Config=source), request=self.config, successorImage=dict(ci=ci))
        model = self.plan["rowModel"]
        model.update(origin=45, roles=drain.STEP_A, sourceImage=source["Image"])
        model["discoveryDrain"].update(sourceMaterialsSha256=prior, sourceDigest="a"*64, targetDigest="a"*64)
        cfg = dict(socket="fixture", semanticT2Base=dict(releases={"45": dict(site=dict(path="site"))}))

        def rotate(*args, **kwargs):
            replace(self.token, self.token.read_bytes() + b"x")
            return "a"*64

        with patch.object(drain, "row_bytes", return_value=b"harness"), patch.object(drain, "calculate", rotate):
            self.plan["discoveryCalculations"] = drain.reviewed_calculations(cfg, self.plan)
        self.verify(37)
        with patch.object(drain, "INPUT_POLICY", "ouf.discovery.placeholders.v3"):
            with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                self.verify(37)
