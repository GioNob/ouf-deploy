"""Profile-bound Flyway locations for Java releases."""
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_module_release import NEW, OLD, ROOT, artifact
from test_module_release_java import fixture
from tools.module_release import flyway, operation, return_operation
from tools.module_release.contract import Held, digest


PROFILE_DIR = ROOT / "profiles/row-model"
MATRIX = json.loads((PROFILE_DIR / "profile.json").read_bytes())
DELTA = json.loads((PROFILE_DIR / "udp-module-release.json").read_bytes())
LOCATIONS = MATRIX["udpCandidate"]["SPRING_FLYWAY_LOCATIONS"]


class FlywayLocations(unittest.TestCase):
    def setUp(self):
        self.binding = dict(effectiveDatasource="profile-env", urlEnv="APP_URL", userEnv="APP_USER",
                            schema="fixture", locations=LOCATIONS)
        self.config = dict(Env=["APP_URL=jdbc:postgresql://pg/fixture", "APP_USER=fixture",
                                "SPRING_FLYWAY_LOCATIONS=" + LOCATIONS],
                           Cmd=["java", "-jar", "/app/app.jar"])

    def test_java_sql_checksum(self):
        # java.util.zip.CRC32 after Flyway removes initial BOM and line endings.
        sql = b"\xef\xbb\xbfSELECT 1;\r\nSELECT 2;\n"
        self.assertEqual(flyway.flyway_checksum(sql), -1665099012)

    def test_row_model_candidate(self):
        self.assertEqual(MATRIX["bindings"]["udp"]["spring.flyway.locations"], "SPRING_FLYWAY_LOCATIONS")
        self.assertEqual(DELTA["migration"]["flyway"]["locations"], LOCATIONS)
        self.assertEqual(DELTA["configDelta"]["env"][0]["after"], LOCATIONS)
        _, user = flyway.datasource(self.binding, self.config, predecessor=False)
        self.assertEqual(user, "fixture")

    def denied(self, *, binding=None, env=None, args=(), predecessor=False):
        config = dict(Env=self.config["Env"] if env is None else env, Cmd=self.config["Cmd"] + list(args))
        with self.assertRaisesRegex(Held, "^FLYWAY_DATASOURCE_UNPROVEN$"):
            flyway.datasource(binding or self.binding, config, predecessor=predecessor)

    def test_literal_binding_and_predecessor(self):
        env = self.config["Env"]
        unbound = self.binding.copy()
        del unbound["locations"]
        self.denied(binding=unbound)
        self.denied(binding=unbound, env=env[:-1] + ["SPRING_FLYWAY_LOCATIONS="])
        self.denied(env=env[:-1])
        self.denied(env=env + env[-1:])
        self.denied(env=env + ["SPRING_FLYWAY_LOCATIONS"])
        for value in ("", LOCATIONS + " ", LOCATIONS.upper(), ",".join(reversed(LOCATIONS.split(",")))):
            for predecessor in (False, True):
                self.denied(env=env[:-1] + ["SPRING_FLYWAY_LOCATIONS=" + value], predecessor=predecessor)
        flyway.datasource(self.binding, dict(self.config, Env=env[:-1]), predecessor=True)
        flyway.datasource(self.binding, self.config, predecessor=True)

    def test_invalid_even_if_declared(self):
        for value in (None, [], "", "filesystem:/tmp", "classpath:x,file:/x", "classpath:/x",
                      "classpath:a/../b", "classpath:a//b", "classpath:a/*", "classpath:${path}",
                      "classpath:a,", "classpath:a, classpath:b", "classpath:a,classpath:a",
                      "classpath:a,classpath:a/b", "classpath:a\\b", "classpath:a%2fb"):
            with self.subTest(value=value):
                self.denied(binding=dict(self.binding, locations=value),
                            env=self.config["Env"][:-1] + ["SPRING_FLYWAY_LOCATIONS=" + str(value)])

    def test_competing_sources_including_equal_values(self):
        prop = "spring.flyway.locations=" + LOCATIONS
        for item in (prop, "SPRING_FLYWAY_LOCATIONS_0_=classpath:x", "SPRING_FLYWAY_URL=",
                     "SPRING_APPLICATION_JSON=" + json.dumps({"spring.flyway.locations": LOCATIONS}),
                     "SPRING_APPLICATION_JSON=" + json.dumps({"spring": {"flyway": {"locations": ["classpath:x"]}}}),
                     *[k + "=-D" + prop for k in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JAVA_OPTS")]):
            with self.subTest(item=item):
                self.denied(env=self.config["Env"] + [item])
        for arg in ("-D" + prop, "--" + prop, "--spring-flyway-locations=x", "-DSPRING_FLYWAY_LOCATIONS=x"):
            self.denied(args=[arg])

    def test_alias_in_image_defaults_prevents_stop(self):
        with fixture("udp") as (p, rt, _, __):
            p["migration"]["flyway"].update(DELTA["migration"]["flyway"])
            p.update(envAllowlist=DELTA["envAllowlist"], configDelta=DELTA["configDelta"])
            artifact(p, Path(p["inbox"]), image_env=["JAVA_TOOL_OPTIONS=-Dspring.flyway.locations=" + LOCATIONS])
            self.assertEqual(operation.plan(p, rt)["reason"], "FLYWAY_DATASOURCE_UNPROVEN")
            self.assertNotIn("stop:1", rt.events)

    def test_jvm_quotes_inside_property_names(self):
        for key in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JAVA_OPTS"):
            for name in ('spr"ing".flyway.locations', "spr'ing'.flyway.locations", 'SPR"ING"_FLYWAY_LOCATIONS'):
                with self.subTest(key=key, name=name):
                    self.denied(env=self.config["Env"] + [f"{key}=-Xmx128m -D{name}=classpath:db/test"])
        config = dict(self.config, Env=self.config["Env"] + ['JAVA_TOOL_OPTIONS=-Dlabel="two words"'])
        flyway.datasource(self.binding, config, predecessor=False)

    def test_jvm_option_files_in_environment(self):
        for key in ("JDK_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JAVA_OPTS"):
            for option in ("@/app/opts", '"@relative file"', '-XX:VM"Options"File=/app/options',
                           "-XX:Flags='flags file'"):
                with self.subTest(key=key, option=option):
                    self.denied(env=self.config["Env"] + [f"{key}=-Xmx128m\t{option} -ea"])

    def test_jvm_option_files_in_command(self):
        for option in ("@/app/opts", "@relative file", "-XX:VMOptionsFile=opts", "-XX:Flags=/app/flags",
                       '"@/app/opts"', "-XX:Fl'ags'=relative"):
            with self.subTest(option=option), self.assertRaisesRegex(Held, "^FLYWAY_DATASOURCE_UNPROVEN$"):
                config = dict(self.config, Cmd=["java", "-ea", option, "-jar", "/app/app.jar"])
                flyway.datasource(self.binding, config, predecessor=False)

    def test_at_sign_in_property_value_is_not_an_option_file(self):
        config = dict(Env=self.config["Env"] + ["JAVA_TOOL_OPTIONS=-Dlabel=user@example.invalid"],
                      Cmd=["java", "-Dname=@label", "-jar", "/app/app.jar"])
        flyway.datasource(self.binding, config, predecessor=False)

    def test_other_module_and_locations(self):
        with fixture("ingestion") as (p, rt, _, __):
            p["migration"]["flyway"]["locations"] = "classpath:sql/next"
            self.assertEqual(operation.plan(p, rt)["reason"], "FLYWAY_DATASOURCE_UNPROVEN")
            rt.docs[OLD]["Config"]["Env"].append("SPRING_FLYWAY_LOCATIONS=classpath:sql/next")
            self.assertEqual(operation.plan(p, rt)["status"], "PLANNED")
            self.assertNotIn("stop:1", rt.events)


def packaged(*entries, libraries=(), manifest=None):
    jar = BytesIO()
    with zipfile.ZipFile(jar, "w") as archive:
        if manifest is not None:
            archive.writestr("META-INF/MANIFEST.MF", manifest)
        for folder, version in entries:
            archive.writestr(f"BOOT-INF/classes/db/{folder}/V{version}__fixture.sql", f"SELECT {version};")
        for name, data in libraries:
            archive.writestr("BOOT-INF/lib/" + name, data)
    return jar


def library(*paths, manifest=None):
    data = BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        if manifest is not None:
            archive.writestr("META-INF/MANIFEST.MF", manifest)
        for path in paths:
            archive.writestr(path, b"")
    return data.getvalue()


def manifest(*paths):
    # Match the 68-character folding in privileged_executor_fixture.sh.
    line = "Class-Path: " + " ".join(paths)
    folded = "\r\n ".join(line[i:i+68] for i in range(0, len(line), 68))
    return ("Manifest-Version: 1.0\r\nMain-Class: FlywayFixture\r\n" + folded + "\r\n\r\n").encode()


class MigrationPlan(unittest.TestCase):
    def application(self, jar, files):
        from test_module_release_no_delta import ProcessFiles
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "descriptor").touch()
        command = ["java", "-jar", "/app/flyway.jar"]
        proc = ProcessFiles(directory, {"gate": {"command": command}})
        app = proc.root / "app"
        for name, data in {"flyway.jar": jar.getvalue(), **files}.items():
            path = app / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        read = flyway.inventory

        def inventory(doc=None, **kwargs):
            with patch.object(flyway, "os", proc):
                return read({"State": {"Pid": 1}, "Config": {"Cmd": command}}, **kwargs)

        return app, inventory

    def test_native_flyway_manifest(self):
        files = {f"lib/{name}.jar": library("org/fixture/Class.class") for name in
                 ("flyway-core", "flyway-database-postgresql", "postgresql-42.7.12")}
        main = manifest(*sorted(files))
        self.assertIn(b"\r\n ", main)
        for module, versions in (("udp", (1, 21)), ("ingestion", (1, 21)), ("semantic", (1, 21, 22))):
            entries = [("migration", v) for v in versions]
            _, read = self.application(packaged(*entries, manifest=main), files)
            scripts = {}
            rows = read(scripts=scripts)
            self.assertEqual(rows, flyway.java_migrations(packaged(*entries)))
            self.assertEqual(scripts["V21__fixture.sql"], b"SELECT 21;")
            if module != "semantic":
                with self.subTest(module=module), fixture(module) as (p, rt, _, history):
                    history[:] = rows[:1]
                    flyway.inventory.side_effect = read
                    stamp = operation.plan(p, rt)["planSha256"]
                    stage = operation.apply(p, stamp, rt)
                    self.assertEqual(stage["status"], "GATED", stage)

    def test_transitive_sibling_is_read_once_and_reviewed(self):
        jar = packaged(("migration", 47), manifest=manifest("lib/a.jar", "lib/b.jar"))
        files = {"lib/a.jar": library(manifest=manifest("sub/c.jar")),
                 "lib/b.jar": library(manifest=manifest("./sub/c.jar")),
                 "lib/sub/c.jar": packaged(("lot", 48)).getvalue()}
        _, read = self.application(jar, files)
        scripts = {}
        rows = read(scripts=scripts, locations=LOCATIONS)
        self.assertEqual([r["version"] for r in rows], ["47", "48"])
        self.assertEqual(scripts["V48__fixture.sql"], b"SELECT 48;")
        with patch.object(flyway, "inventory", side_effect=read):
            pin = dict(version="48", checksum=flyway.flyway_checksum(b"SELECT 48;"))
            binding = dict(locations=LOCATIONS, expectedTail=[pin])
            self.assertEqual(flyway.reviewed_inventory({}, binding), rows)
            pin["checksum"] += 1
            with self.assertRaisesRegex(Held, "FLYWAY_INVENTORY_CHANGED"):
                flyway.reviewed_inventory({}, binding)

    def test_unsafe_reference_denied_before_lookup(self):
        for ref in ("/app/lib/a.jar", "../a.jar", "lib/../a.jar", "lib//a.jar", r"lib\a.jar",
                    "C:/a.jar", "file:/app/a.jar", "//host/a.jar", "https://host/a.jar",
                    "%2e%2e/a.jar", "a.jar?x", "a.jar#x"):
            jar = packaged(("migration", 1), manifest=manifest(ref))
            _, read = self.application(jar, {})
            with self.subTest(ref=ref), patch.object(flyway, "open_relative") as lookup:
                with self.assertRaisesRegex(Held, "FLYWAY_INVENTORY_CHANGED"):
                    read()
                lookup.assert_not_called()

    def test_missing_corrupt_or_cyclic_reference(self):
        jar = packaged(("migration", 1), manifest=manifest("lib/a.jar"))
        for files in ({}, {"lib/a.jar": b"broken"}, {"lib/a.jar": library(manifest=manifest("./a.jar"))},
                      {"lib/a.jar": library(manifest=manifest("b.jar")),
                       "lib/b.jar": library(manifest=manifest("a.jar"))}):
            _, read = self.application(jar, files)
            with self.subTest(keys=list(files)), self.assertRaises(Held):
                read()

    @unittest.skipUnless(os.name == "posix", "requires O_NOFOLLOW")
    def test_symlink_in_directory_or_leaf_is_denied(self):
        for name in ("lib", "lib/a.jar"):
            jar = packaged(("migration", 1), manifest=manifest("lib/a.jar"))
            app, read = self.application(jar, {"lib/a.jar": library()})
            path = app / name
            target = app.parent / "outside"
            path.rename(target)
            path.symlink_to(target)
            with self.subTest(name=name), self.assertRaises(Held):
                read()

    def test_shared_limits_and_duplicate_across_referenced_archives(self):
        jar = packaged(("migration", 1), manifest=manifest("a.jar"))
        a = library("A" * 250, manifest=manifest("b.jar"))
        b = library("B" * 250)
        _, read = self.application(jar, {"a.jar": a, "b.jar": b})
        with patch.object(flyway, "MAX_JAR_BYTES", len(a) + len(b) - 1), self.assertRaisesRegex(
                Held, "FLYWAY_JAR_UNPROVEN"):
            read()
        for paths, reason in ((["db/migration/V01__duplicate.sql"], "DUPLICATE_MIGRATION_VERSION_DENIED"),
                              ([f"db/migration/V{i}__x.sql" for i in range(2, 258)],
                               "BOUNDED_PACKAGED_MIGRATIONS_REQUIRED")):
            _, read = self.application(jar, {"a.jar": library(*paths)})
            with self.assertRaisesRegex(Held, reason):
                read()

    def test_sql_byte_limit_includes_referenced_scripts_before_decompression(self):
        jar = packaged(("migration", 1), manifest=manifest("extra.jar"))
        extra = BytesIO()
        with zipfile.ZipFile(extra, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("db/migration/V2__large.sql", b" " * (8 << 20))
        _, read = self.application(jar, {"extra.jar": extra.getvalue()})
        with self.assertRaisesRegex(Held, "BOUNDED_PACKAGED_MIGRATIONS_REQUIRED"):
            read()

    def test_dependency_blocks_review_before_signal(self):
        jar = packaged(("migration", 47), ("lot", 48), ("lot", 49),
                       libraries=[("clean.jar", library("other/Class.class")),
                                  ("extra.jar", library("db/lot/V50__extra.sql"))])
        self.assert_blocked_before_signal(jar)

    def test_manifest_class_path_blocks_review_before_signal(self):
        jar = packaged(("migration", 47), ("lot", 48), ("lot", 49),
                       manifest=manifest("extra.jar"))
        _, read = self.application(jar, {"extra.jar": library("db/lot/V50__extra.sql")})
        self.assertEqual([r["version"] for r in read(locations=LOCATIONS)], ["47", "48", "49", "50"])
        self.assert_blocked_before_signal(jar, read)

    def assert_blocked_before_signal(self, jar, read=None):
        with fixture("udp") as (p, rt, _, history):
            history[:] = flyway.java_migrations(packaged(("migration", 47)))
            binding = p["migration"]["flyway"]
            binding.update(locations=LOCATIONS)
            if read is not None:
                binding["expectedTail"] = [{"version": str(v)} for v in (47, 48, 49)]
            p.update(envAllowlist=DELTA["envAllowlist"], configDelta=DELTA["configDelta"])
            flyway.inventory.side_effect = read or (lambda doc, **kw: flyway.java_migrations(jar, **kw))
            stamp = operation.plan(p, rt)["planSha256"]
            result = operation.apply(p, stamp, rt)
            self.assertEqual(result["status"], "HELD")
            self.assertEqual(result["reason"], "FLYWAY_INVENTORY_CHANGED")
            self.assertFalse((Path(p["journal"]) / stamp / "migration-plan.json").exists())
            self.assertNotIn("signal:2", rt.events)

    def test_manifest_class_path_in_dependency_including_continuations(self):
        for newline in (b"\r\n", b"\n", b"\r"):
            manifest = newline.join([b"Manifest-Version: 1.0", b"cLaSs-PaTh: ", b" extra.jar", b"", b""])
            dependency = packaged(manifest=manifest).getvalue()
            jar = packaged(("migration", 1), libraries=[("lib.jar", dependency)])
            # A library that names a version the build replaced brings no migrations.
            with self.subTest(newline=newline):
                self.assertEqual([r["version"] for r in flyway.java_migrations(jar)], ["1"])
            # The absent name does not excuse a present library that nothing names.
            jar = packaged(("migration", 1), libraries=[("lib.jar", dependency),
                           ("other.jar", library("db/migration/V2__extra.sql"))])
            with self.subTest(newline=newline), self.assertRaisesRegex(Held, "FLYWAY_INVENTORY_CHANGED"):
                flyway.java_migrations(jar)
            jar = packaged(("migration", 1), libraries=[("lib.jar", dependency),
                           ("extra.jar", library("db/migration/V2__extra.sql"))])
            self.assertEqual([r["version"] for r in flyway.java_migrations(jar)], ["1", "2"])

    def test_empty_manifest_class_path_and_unrelated_attributes(self):
        manifest = b"Manifest-Version: 1.0\r\nClass-Path:   \r\nX-Class-Path: info\r\n\r\n"
        self.assertEqual(len(flyway.java_migrations(packaged(("migration", 1), manifest=manifest))), 1)

    def test_manifest_main_section_must_fit_read_limit(self):
        main = b"Manifest-Version: 1.0\n"
        with patch.object(flyway, "MAX_MANIFEST_MAIN_BYTES", 64):
            with self.assertRaisesRegex(Held, "FLYWAY_JAR_UNPROVEN"):
                flyway.java_migrations(packaged(("migration", 1), manifest=main + b" continuation\n" * 5))
            signed = main + b"\nName: other/Class.class\nSHA-256-Digest: " + b"a" * 44 + b"\n"
            self.assertEqual(len(flyway.java_migrations(packaged(("migration", 1), manifest=signed))), 1)

    def test_dependency_location_boundaries_and_default(self):
        clean = library("db/migration/", "db/migration2/V1__other.sql", "db/other/V2__other.sql")
        jar = packaged(("migration", 1), libraries=[("clean.jar", clean)])
        self.assertEqual(len(flyway.java_migrations(jar)), 1)
        for path in ("db/migration/sub/V2__extra.sql", "db/migration/R__repeat.sql",
                     "META-INF/versions/17/db/migration/V2__extra.sql"):
            with self.subTest(path=path), self.assertRaisesRegex(Held, "FLYWAY_INVENTORY_CHANGED"):
                flyway.java_migrations(packaged(("migration", 1), libraries=[("extra.jar", library(path))]))

    def test_unreadable_dependency_cannot_prove_inventory(self):
        jar = packaged(("migration", 1), libraries=[("broken.jar", b"invalid")])
        with self.assertRaisesRegex(Held, "FLYWAY_JAR_UNPROVEN"):
            flyway.java_migrations(jar)

    def test_dependency_size_budget_is_shared(self):
        data = library("other/Class.class")
        jar = packaged(("migration", 1), libraries=[("a.jar", data), ("b.jar", data)])
        with patch.object(flyway, "MAX_JAR_BYTES", 2 * len(data) - 1), self.assertRaisesRegex(
                Held, "FLYWAY_JAR_UNPROVEN"):
            flyway.java_migrations(jar)

    def test_executable_jar_root_cannot_add_migrations(self):
        jar = packaged(("migration", 1))
        with zipfile.ZipFile(jar, "a") as archive:
            archive.writestr("db/migration/V2__extra.sql", b"")
        with self.assertRaisesRegex(Held, "FLYWAY_INVENTORY_CHANGED"):
            flyway.java_migrations(jar)

    def test_versioned_path_also_checked_as_literal_location(self):
        root = "META-INF/versions/17/sql"
        jar = BytesIO(library("BOOT-INF/classes/" + root + "/V1__base.sql"))
        with zipfile.ZipFile(jar, "a") as archive:
            archive.writestr("BOOT-INF/lib/extra.jar", library(root + "/V2__extra.sql"))
        with self.assertRaisesRegex(Held, "FLYWAY_INVENTORY_CHANGED"):
            flyway.java_migrations(jar, locations="classpath:" + root)

    def test_combined_inventory_and_review(self):
        jar = packaged(("lot", 49), ("migration", 47), ("other", 50), ("lot", 48))
        base = flyway.java_migrations(jar)
        self.assertEqual([r["version"] for r in base], ["47"])
        expected = [dict(version=str(i), script=f"V{i}__fixture.sql", type="SQL",
                         checksum=flyway.flyway_checksum(f"SELECT {i};".encode()), success=True)
                    for i in (47, 48, 49)]
        with fixture("udp") as (p, rt, _, history):
            original_env = list(rt.inspect(OLD)["Config"]["Env"])
            history[:] = base
            p["migration"]["flyway"].update(locations=LOCATIONS, expectedTail=[
                {"version": "47"}, *[dict(version=r["version"], checksum=r["checksum"]) for r in expected[1:]]])
            p.update(envAllowlist=DELTA["envAllowlist"], configDelta=DELTA["configDelta"])
            flyway.inventory.side_effect = lambda doc, **kw: flyway.java_migrations(jar, **kw)
            plan = operation.plan(p, rt)
            self.assertEqual(plan["status"], "PLANNED", plan)
            stamp = plan["planSha256"]
            stage = operation.apply(p, stamp, rt)
            self.assertEqual(stage["status"], "GATED", stage)
            proof = operation.read(Path(p["journal"]) / stamp, "migration-plan.json")["flywayReview"]
            self.assertEqual(proof["pending"], expected[1:])
            self.assertEqual(proof["after"], digest(expected))
            candidate = rt.inspect(NEW)
            with self.assertRaisesRegex(Held, "FLYWAY_HISTORY_UNPROVEN"):
                flyway.verify(rt, candidate, proof)
            history[0] = dict(expected[0], checksum=0)
            with self.assertRaisesRegex(Held, "FLYWAY_BASELINE_CHANGED"):
                flyway.checkpoint(rt, candidate)
            history[:] = expected[:1]
            signal = rt.signal

            def migrate(cid):
                signal(cid)
                history.extend(expected[1:])

            with patch.object(rt, "signal", side_effect=migrate):
                result = operation.migrate(p, stamp, stage["migrationSha256"], rt)
            self.assertEqual(result["status"], "READY", result)
            history[-1] = dict(expected[-1], checksum=0)
            with self.assertRaisesRegex(Held, "FLYWAY_HISTORY_UNPROVEN"):
                flyway.verify(rt, candidate, proof)
            history[:] = expected
            restored = return_operation.run(p, stamp, rt)
            self.assertEqual(restored["status"], "ROLLED_BACK", restored)
            self.assertEqual(rt.inspect(OLD)["Config"]["Env"], original_env)

    def test_limit_is_shared_by_all_roots(self):
        jar = packaged(*[("migration", i) for i in range(1, 257)], ("lot", 257))
        with self.assertRaisesRegex(Held, "BOUNDED_PACKAGED_MIGRATIONS_REQUIRED"):
            flyway.java_migrations(jar, locations=LOCATIONS)

    def test_missing_location_or_duplicate_across_roots(self):
        for extra in ([], [("lot", 47)], [("lot", "047")], [("lot/sub", 48)]):
            with self.subTest(extra=extra), self.assertRaises(Held):
                flyway.java_migrations(packaged(("migration", 47), *extra), locations=LOCATIONS)

    def test_reviewed_tail_rejects_partial_or_wrong_candidate(self):
        with fixture("udp") as (p, rt, rows, history):
            binding = p["migration"]["flyway"]
            binding.update(DELTA["migration"]["flyway"])
            candidate = rt.inspect(OLD)
            candidate["Config"]["Env"].append("SPRING_FLYWAY_LOCATIONS=" + LOCATIONS)
            rows[:] = [dict(rows[0], version=str(v), checksum=c) for v, c in
                       ((47, 1), (48, 188485382), (49, 989364107))]
            history[:] = rows[:1]
            self.assertEqual(flyway.checkpoint(rt, candidate)["pending"], rows[1:])
            for broken in (rows[:-1], rows[:1] + rows[2:], rows[:2] + [dict(rows[2], checksum=0)]):
                with patch.object(flyway, "inventory", return_value=broken), self.assertRaisesRegex(
                        Held, "FLYWAY_INVENTORY_CHANGED"):
                    flyway.checkpoint(rt, candidate)
