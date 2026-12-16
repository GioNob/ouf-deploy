"""D-144 material pins across rotation, calculation and the incoming gate."""
from contextlib import nullcontext
from hashlib import sha256
import os
from pathlib import Path
import shutil
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools" / subdir) for subdir in
                ("privileged_executor", "semantic_application_cutover", "")] + [str(ROOT)]
import semantic_discovery_drain as drain

with patch.dict(sys.modules, {"fcntl": SimpleNamespace()} if os.name == "nt" else {}):
    from tools.semantic_policy_token_owner import producer


def replace(path, data):
    new = path.with_name("replacement")
    new.write_bytes(data)
    new.replace(path)


def publish(path, guard):
    """Run the owner's publish including creation, writes and real os.replace.

    Adapt only the protected Linux directory descriptor and ownership to
    an unprivileged temporary directory (including Windows).
    """
    directory = path.parent
    binding = producer.Binding("https://example.invalid/grant", "sample", "read",
                               str(directory), path.name, 42)
    api = Mock(wraps=os)
    api.O_WRONLY, api.O_CREAT, api.O_EXCL = os.O_WRONLY, os.O_CREAT, os.O_EXCL
    api.O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

    def create(name, flags, mode, **kw):
        fd = os.open(directory / name, flags, mode)
        if os.name == "nt":
            # Windows denies rename while the writer holds this descriptor.
            def rename(a, b, **kw):
                os.close(fd)
                api.close = Mock()
                os.replace(directory / a, directory / b)
                api.fstat.side_effect = lambda _: owned(path.stat())
            api.replace.side_effect = rename
        return fd

    api.open.side_effect = create
    api.replace.side_effect = lambda a, b, **kw: os.replace(directory / a, directory / b)
    api.unlink.side_effect = lambda name, **kw: os.unlink(directory / name)
    api.fchown = Mock()
    mode = stat.S_IMODE(path.stat().st_mode)
    api.fchmod = lambda fd, _: os.fchmod(fd, mode) if os.name != "nt" else None
    api.fsync.side_effect = lambda fd: None if fd == directory else os.fsync(fd)

    def owned(info):
        return SimpleNamespace(**{key: getattr(info, key) for key in
                               ("st_dev", "st_ino", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")},
                               st_mode=0o100440, st_uid=0, st_gid=42)

    api.stat.side_effect = lambda name, **kw: owned(os.stat(directory / name))
    api.fstat.side_effect = lambda fd: directory.stat() if fd == directory else owned(os.fstat(fd))
    with patch.object(producer, "protected_directory", return_value=nullcontext(directory)), \
            patch.object(producer, "os", api):
        producer.AtomicTokenFile(binding).publish("synthetic", guard)
    api.replace.assert_called_once()


class DiscoveryMaterials(unittest.TestCase):
    def setUp(self):
        self.elapsed = 0
        self.enterContext(patch.object(drain.time, "monotonic", lambda: self.elapsed))
        self.enterContext(patch.object(drain.time, "sleep", self.advance))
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

    def advance(self, seconds):
        self.elapsed += seconds

    def materials(self, **kw):
        return drain.materials(self.config, self.mounts, self.image, self.pin, **kw)

    def verify(self, pid=None, *, deadline=None):
        drain.verify_materials(self.plan, "target", self.doc, "cid", pid=pid, deadline=deadline)

    def test_java_security_nonliteral_urls_keep_all_bytes(self):
        for locator in ("file:/one/leaf#v1", "FiLe:///one/leaf#v1", "file:/image/store#",
                        "file:/image/store?version=1", "file://localhost/image/store",
                        "file:/one/%6ceaf", "file:/image/%73tore", "file:////image/store", "file:relative",
                        "jar:file:/one/leaf!/settings", "URL:file:/one/leaf", "=file:/one/leaf",
                        "relative"):
            option = "-Djava.security.properties=" + locator
            with self.subTest(locator=locator), patch.dict(self.config, Cmd=["java", option, *self.config["Cmd"][1:]]):
                before = self.materials()
                replace(self.token, self.token.read_bytes() + b"x")
                self.assertNotEqual(self.materials(), before)

    def test_java_security_fragment_in_quoted_argfile_blocks_old_gate_pin(self):
        for path in (self.args, self.live / "three"):
            path.write_bytes(b'-Djava.security.properties="file:/one/leaf#v1"')
        before = self.materials(root=self.live)
        for path in (self.token, self.live / "one/leaf"):
            replace(path, b"changed")
        with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
            self.materials(root=self.live, expected=before, deadline=self.elapsed + .100)

    def test_kernel_and_ambiguous_locators_keep_trust_bytes(self):
        for alias in ("/proc/self/root/one/leaf", "/dev/fd/7", "/sys/example",
                      "file:///proc/self/root/one/leaf", "relative/link", "link",
                      "/image/../one/leaf", "/image/./link", "/image//link", "//image/link",
                      "/image/${DYNAMIC}", "/image/*", "file:/one/leaf", "file:///one/leaf"):
            with self.subTest(alias=alias):
                self.args.write_text("-Djavax.net.ssl.trustStore=" + alias)
                before = self.materials()
                replace(self.token, self.token.read_bytes() + b"x")
                self.assertNotEqual(before, self.materials())

    def test_kernel_alias_blocks_stale_process_view(self):
        for base in (self.host, self.live):
            (base / "three").write_bytes(b"-Djavax.net.ssl.trustStore=/proc/self/root/one/leaf")
        pin = self.materials(root=self.live)
        replace(self.token, b"changed")
        with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
            self.materials(root=self.live, expected=pin)

    def test_image_paths_and_remote_urls_do_not_bind_unrelated_mounts(self):
        for value in ("/image/link", "/work/link", "file:///image/store",
                      "https://example.invalid/one/leaf?path=value",
                      "jdbc:postgresql://example.invalid:5432/one/leaf"):
            with self.subTest(value=value):
                self.args.write_text("-Djavax.net.ssl.trustStore=" + value)
                before = self.materials()
                replace(self.token, self.token.read_bytes() + b"x")
                self.assertEqual(before, self.materials())

    def test_remote_url_parameters_can_name_a_local_material(self):
        url = "jdbc:postgresql://db.invalid:5432/sample?sslmode=verify-full"
        cases = ((url, False), (url + "&user=sample#part", False),
                 (url + "&sslrootcert=/one/leaf", True), (url + "&sslrootcert=%2Fone%2Fleaf", True),
                 ("jdbc:other://db.invalid/sample;trust=/one/leaf", True),
                 ("https://example.invalid/a#/one/leaf", True),
                 ("https://example.invalid/a?path=/one/leaf", True),
                 (url + "&sslrootcert=/proc/self/root/one/leaf", True),
                 (url + "&other=https://example.invalid/b?store=/one/leaf", True))
        for value, bound in cases:
            with self.subTest(value=value), patch.dict(self.config, Env=[*self.config["Env"], "DB_URL=" + value]):
                before = self.materials()
                replace(self.token, self.token.read_bytes() + b"x")
                (self.assertNotEqual if bound else self.assertEqual)(before, self.materials())

    def test_search_path_ancestor_binds_only_its_mounts(self):
        mount = next(m for m in self.mounts if m["Destination"] == "/one")
        mount["Destination"] = "/lib/shared/one"
        self.config["Env"][-1] = "EXAMPLE_TOKEN_FILE=/lib/shared/one/leaf"
        self.config["Env"].extend(["PATH=/bin:/lib:/usr/bin", "OTHER_SECRET_FILE=/extra"])
        extra = self.host / "extra"
        extra.write_bytes(b"first")
        self.mounts.append(dict(mount, Source=str(extra), Destination="/extra"))
        before = self.materials()
        replace(extra, b"rotated")
        self.assertEqual(before, self.materials())
        replace(self.token, b"bound")
        self.assertNotEqual(before, self.materials())

    def test_ambiguous_path_list_keeps_bytes(self):
        for value in ("/bin:relative:/usr/bin", "/bin::/usr/bin", "/bin:/proc/self/root", "/bin:./local"):
            with self.subTest(value=value), patch.dict(self.config, Env=[*self.config["Env"], "PATH=" + value]):
                before = self.materials()
                replace(self.token, self.token.read_bytes() + b"x")
                self.assertNotEqual(before, self.materials())

    def test_shared_source_projects_material_use_to_every_live_bind(self):
        self.mounts.append(dict(self.mounts[0], Source=str(self.token.parent), Destination="/alias"))
        shutil.copytree(self.live / "one", self.live / "alias")
        for args in (self.args, self.live / "three"):
            args.write_bytes(b"-Djavax.net.ssl.trustStore=/alias/leaf")
        self.materials(root=self.live)
        replace(self.live / "one/leaf", b"stale")
        with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
            self.materials(root=self.live)

    def test_tree_through_two_sources_precedes_all_classification(self):
        tree = self.token.parent / "tree"
        tree.mkdir()
        (tree / "path").write_bytes(b"/one/leaf")
        for dest in ("/z", "/0"):
            with self.subTest(destination=dest):
                self.mounts.append(dict(self.mounts[0], Source=str(tree), Destination=dest))
                self.config["Env"][0] = "SPRING_CONFIG_IMPORT=configtree:" + dest + "/"
                before = self.materials()
                self.mounts.reverse()
                self.assertEqual(self.materials(), before)
                replace(self.token, self.token.read_bytes() + b"x")
                self.assertNotEqual(self.materials(), before)
            self.mounts = [m for m in self.mounts if m["Destination"] != dest]

    def test_mixed_material_changed_after_hash_never_passes_gate(self):
        for base in (self.host, self.live):
            (base / "three").write_bytes(b"-Djavax.net.ssl.trustStore=/one/anchor")
            (base / "one/anchor").write_bytes(b"first")
        pin = self.materials(root=self.live)
        self.plan["rowModel"]["discoveryDrain"]["targetMaterialsSha256"] = pin
        self.plan["discoveryCalculations"]["target"]["materialsSha256"] = pin
        original = Path.lstat
        for base in (self.host, self.live):
            for retry in (False, True):
                anchor = base / "one/anchor"
                stats = 0

                def swap(path):
                    nonlocal stats
                    if path == base / "one/leaf":
                        stats += 1
                        if retry and stats == 1:
                            raise FileNotFoundError
                        # Inventory, then validation after hashing the sibling.
                        if stats == 2 + int(retry):
                            replace(anchor, b"second")
                    return original(path)

                with self.subTest(base=base.name, retry=retry), patch.object(Path, "lstat", swap):
                    with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                        self.verify(37, deadline=self.elapsed + .100)
                    self.assertGreaterEqual(stats, 2 + int(retry))
                replace(anchor, b"first")

    def test_single_file_mount_replaced_between_read_and_validation_never_passes(self):
        read = drain.read_material
        for target in (self.args, self.live / "three"):
            original = target.read_bytes()
            swapped = False

            def swap(path, *args, **kwargs):
                nonlocal swapped
                result = read(path, *args, **kwargs)
                if path == target and not swapped:
                    replace(target, b"-Dother=changed")
                    swapped = True
                return result

            with self.subTest(target=target), patch.object(drain, "read_material", swap):
                with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                    self.verify(37, deadline=self.elapsed + .100)
                self.assertTrue(swapped)
            replace(target, original)

    def test_owner_publish_between_listing_and_lstat_on_either_view(self):
        original = Path.iterdir
        for base in (self.host, self.live):
            token = base / "one/leaf"
            snapshot = []

            def listing(path):
                if path == token.parent and not snapshot:
                    publish(token, lambda: snapshot.extend(original(path)))
                    return iter(snapshot)
                return original(path)

            with self.subTest(base=base.name), patch.object(Path, "iterdir", listing):
                self.assertEqual(self.materials(root=self.live), self.before)
                self.assertEqual(len(snapshot), 2)
                self.assertEqual(token.read_bytes(), b"synthetic")

    def test_publish_during_inventory_requires_a_fresh_scan_with_pin(self):
        original = Path.iterdir
        for base in (self.host, self.live):
            token = base / "one/leaf"
            temporary = token.with_name(".token-sample")
            temporary.write_bytes(b"renewed")
            scans = 0

            def listing(path):
                nonlocal scans
                if path == token.parent:
                    scans += 1
                    if scans == 2:
                        temporary.replace(token)
                return original(path)

            with self.subTest(base=base.name), patch.object(Path, "iterdir", listing):
                self.verify(37)
                # The rename during scan two can invalidate the directory timestamps.
                self.assertIn(scans, (2, 3))
            temporary.write_bytes(b"persistent")
            with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                self.verify(37)
            temporary.unlink()

    def test_incomplete_pass_breaks_pair_and_retries_are_bounded(self):
        for expected in (None, self.before):
            readings = [dict(value=1), FileNotFoundError(), *[dict(value=i) for i in range(1, 8)]]
            start = self.elapsed
            with self.subTest(expected=expected), \
                    patch.object(drain, "material_observation", side_effect=readings) as observe:
                with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                    self.materials(root=self.live, expected=expected)
                self.assertEqual(observe.call_count, 9)
                self.assertEqual(self.elapsed - start, 2)

    def test_initial_pair_waits_250_ms_but_a_matching_pin_returns_immediately(self):
        start = self.elapsed
        self.assertEqual(self.materials(root=self.live), self.before)
        self.assertEqual(self.elapsed - start, .25)
        for deadline in (None, self.elapsed + .010):
            with patch.object(drain.time, "sleep") as pause, \
                    patch.object(drain, "validate_view", wraps=drain.validate_view) as validate:
                self.verify(37, deadline=deadline)
                pause.assert_not_called()
                self.assertEqual(validate.call_count, 2 * len(self.mounts))

    def test_gate_shares_700_ms_with_checks_before_token_renewal(self):
        start = self.elapsed
        self.advance(.150)
        copies = [self.token, self.live / "one/leaf"]
        for token in copies:
            token.with_name("temporary").write_bytes(b"synthetic")

        def wait(seconds):
            self.assertTrue(0 < seconds <= .050)
            self.advance(seconds)
            if self.elapsed >= start + .350:
                for token in copies:
                    token.with_name("temporary").replace(token)

        with patch.object(drain.time, "sleep", wait):
            self.verify(37, deadline=start + .700)
        self.assertTrue(.350 <= self.elapsed - start <= .400)
        self.assertEqual(self.token.read_bytes(), b"synthetic")

    def test_gate_never_retries_or_accepts_a_late_result_at_deadline(self):
        observe = drain.material_observation
        for case in ("expired", "late_match", "unstable", "different"):
            deadline = self.elapsed + (0 if case == "expired" else .067)
            starts = []

            def observation(*args):
                self.assertLess(self.elapsed, deadline)
                starts.append(self.elapsed)
                if case == "late_match":
                    frame = observe(*args)
                    self.elapsed = deadline
                    return frame
                if case == "unstable":
                    raise drain.UnstableRead
                return {"changed": True}

            with self.subTest(case=case), patch.object(drain, "material_observation", observation):
                with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                    self.verify(37, deadline=deadline)
                self.assertLessEqual(self.elapsed, deadline)
                if case in ("unstable", "different"):
                    self.assertGreaterEqual(len(starts), 2)

    def test_initial_pin_ignores_temporary_published_after_200_ms(self):
        temporary = self.token.with_name(".pending")
        temporary.write_bytes(b"renewed")
        start = self.elapsed
        publication = start + .200

        def wait(seconds):
            end = self.elapsed + seconds
            if self.elapsed < publication <= end:
                self.elapsed = publication
                temporary.replace(self.token)
            self.elapsed = end

        with patch.object(drain.time, "sleep", wait):
            self.assertEqual(self.materials(), self.before)
        self.assertEqual(self.elapsed - start, .5)
        self.assertEqual(self.token.read_bytes(), b"renewed")

    def test_temporary_visible_for_two_passes_does_not_invalidate_pin(self):
        copies = [self.token, self.live / "one/leaf"]
        for token in copies:
            token.with_name("temporary").write_bytes(b"synthetic")
        pauses = 0

        def finish(_):
            nonlocal pauses
            pauses += 1
            if pauses == 2:
                for token in copies:
                    token.with_name("temporary").replace(token)

        with patch.object(drain.time, "sleep", finish):
            self.verify(37)
        self.assertEqual(pauses, 2)

    def test_recollects_tree_and_discards_pending_references_between_passes(self):
        self.tree.write_bytes(b"${absent.property}")
        calls = 0

        def between(_):
            nonlocal calls
            calls += 1
            if calls == 1:
                replace(self.tree, b"/one/leaf")

        pending = set()
        with patch.object(drain.time, "sleep", between):
            frame = drain.material_frame(self.config, self.mounts, self.image, self.pin, pending=pending)
        self.assertEqual(calls, 2)
        self.assertFalse(pending)
        self.assertEqual(drain.digest(frame), self.materials())
        replace(self.token, b"changed")
        self.assertNotEqual(drain.digest(frame), self.materials())

    def test_reviewed_gate_separate_file_mounts_preserve_token_opacity(self):
        self.args.write_bytes(b"-Djavax.net.ssl.trustStore=/run/inputs/trust.p12")
        key, left, right = (self.host / name for name in ("key", "left", "right"))
        for path in (key, left, right):
            path.write_bytes(b"fixture")
        self.mounts = [dict(Source=str(path), Destination="/run/" + dest, Type="bind", RW=False)
                       for path, dest in ((self.token.parent, "rotating"), (self.tree.parent, "settings"),
                                          (self.args, "inputs/java.args"), (self.trust, "inputs/trust.p12"),
                                          (key, "inputs/key"), (left, "secrets/left"), (right, "secrets/right"))]
        self.config.update(WorkingDir="/app", Env=[
            "PATH=/opt/jvm/bin:/usr/local/bin:/usr/bin:/bin", "JAVA_HOME=/opt/jvm",
            "BACKEND_URL=https://example.invalid/service", "DB_URL=jdbc:postgresql://db.invalid:5432/sample",
            "READY_PATH=/health/ready", "LIVE_PATH=/health/live", "ISSUER=https://issuer.invalid/realm",
            "SIGN_KEY_FILE=/run/inputs/key", "VERIFY_KEY_FILE=/run/secrets/left",
            "SAMPLE_TOKEN_FILE=/run/rotating/leaf", "CLIENT_SECRET_FILE=/run/secrets/right",
            "SPRING_CONFIG_IMPORT=configtree:/run/settings/", "JDK_JAVA_OPTIONS=@/run/inputs/java.args"])
        for option in ("@/run/inputs/java.args", "-Dexample=/run/inputs/key"):
            self.config.update(Cmd=["java", option, "-jar", "/app/application.jar"])
            with self.subTest(option=option):
                before = self.materials()
                replace(self.token, self.token.read_bytes() + b"x")
                replace(right, b"rotated" + right.read_bytes())
                self.assertEqual(self.materials(), before)
                for path in (self.args, self.tree, self.trust, key, left):
                    data = path.read_bytes()
                    replace(path, data + b" ")
                    self.assertNotEqual(self.materials(), before)
                    replace(path, data)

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

    def test_b_all_argfiles_and_tree_checked_before_first_read(self):
        for path in ("/one/leaf", "/two/nested/binding"):
            env = [*self.config["Env"], "OUF_SEM_ROW_MODEL_ENABLED=true",
                   "OUF_SEM_ROW_MODEL_CSV_KEY_FILE=" + path, "JAVA_TOOL_OPTIONS=@/one/leaf"]
            for observe in (self.materials, lambda: drain.configuration_frame(self.config, self.mounts, self.image)):
                with (self.subTest(path=path, observe=observe), patch.dict(self.config, Env=env),
                      patch.object(drain, "check_java_keys") as java, patch.object(drain, "read_material") as read):
                    with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                        observe()
                    java.assert_not_called()
                    read.assert_not_called()

    def test_b_credential_on_source_bind_protected_before_source_calculation(self):
        model = self.plan["rowModel"]
        extra = dict(env={"OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE": "/three"}, mounts=[])
        model.update(origin=60, roles=drain.STEP_B, additions=extra, sourceImage=self.image)
        model["discoveryDrain"].update(sourceMaterialsSha256=self.before, sourceDigest="a"*64)
        ci = dict(imageId=self.image, pullRequest=88, sourceCommit="2f3c3a8187feb2ef8684a9899316082d991caef0")
        request = dict(self.config, HostConfig={}, Env=[*self.config["Env"], "OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE=/three"])
        self.plan.update(template=dict(self.doc, HostConfig={}), request=request, successorImage=dict(ci=ci))
        site = dict(socket="fixture", semanticT2Base=dict(releases={"60": dict(site=dict(path="site"))}))
        with (patch.object(drain, "check_java_keys") as java, patch.object(drain, "read_material") as read,
              patch.object(drain, "calculate") as calculate):
            with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                drain.reviewed_calculations(site, self.plan)
            with patch.dict(extra, env={}), patch.dict(self.config, Env=[*self.config["Env"], "SITE_SECRET_FILE=/three"]):
                with self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                    drain.verify_materials(self.plan, "source", self.doc, "cid")
            java.assert_not_called()
            read.assert_not_called()
            calculate.assert_not_called()

    def test_b_checks_distinct_mounts_and_opaque_key_before_create(self):
        key = self.host / "new"
        key.write_bytes(b"synthetic")
        mount = dict(source=str(key), target="/extra/key", readOnly=True)
        env = {"OUF_SEM_ROW_MODEL_CSV_KEY_FILE": mount["target"]}
        cfg = dict(self.config, Env=[*self.config["Env"], "OUF_SEM_ROW_MODEL_CSV_KEY_FILE=/extra/key"])
        extra = dict(env=env, mounts=[mount])
        template = dict(self.doc, HostConfig={})
        host, mounts = drain.row_mounts(template, extra, drain.need)
        read = drain.read_material
        def guarded(path, *args, **kwargs):
            self.assertNotEqual(path, key)
            return read(path, *args, **kwargs)
        self.enterContext(patch.object(drain, "read_material", guarded))
        inputs = drain.material_frame(cfg, mounts, self.image, self.pin, pending=set())
        mount["sha256"] = inputs["contents"][mount["target"]]
        model = self.plan["rowModel"]
        model.update(origin=60, roles=drain.STEP_B, additions=extra, sourceImage=self.image)
        model["discoveryDrain"].update(sourceMaterialsSha256=self.before, sourceDigest="a"*64,
            targetMaterialsSha256=drain.digest(inputs), targetDigest="b"*64)
        ci = dict(imageId=self.image, pullRequest=88, sourceCommit="2f3c3a8187feb2ef8684a9899316082d991caef0")
        self.plan.update(template=template, request=dict(cfg, HostConfig=host), successorImage=dict(ci=ci))
        site = dict(socket="fixture", semanticT2Base=dict(releases={"60": dict(site=dict(path="site"))}))
        with patch.object(drain, "row_bytes", return_value=b"harness"), patch.object(
                drain, "calculate", side_effect=["a"*64, "b"*64]) as java:
            self.plan["discoveryCalculations"] = drain.reviewed_calculations(site, self.plan)
            self.assertEqual([call.args[4] for call in java.call_args_list], [self.mounts, mounts])
        replace(key, b"rotated")
        drain.verify_target_materials(self.plan)
        for ambiguous in ("OTHER=/extra/key", "CONFIG=file:relative"):
            with patch.dict(cfg, Env=cfg["Env"] + [ambiguous]), self.assertRaises(drain.Held):
                drain.material_frame(cfg, mounts, self.image, self.pin)
        with patch.dict(mount, sha256="d"*64), self.assertRaises(drain.Held):
            drain.verify_target_materials(self.plan)
        key.unlink()
        with self.assertRaises(drain.Held):
            drain.verify_target_materials(self.plan)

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
        for policy in ("ouf.discovery.placeholders.v3", "ouf.discovery.materials.v4"):
            with patch.object(drain, "INPUT_POLICY", policy), self.assertRaisesRegex(drain.Held, drain.MATERIALS):
                self.verify(37)
