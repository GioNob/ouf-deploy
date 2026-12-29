"""Production publisher limits and synthetic CI inputs. No network or daemon."""
import base64
import copy
import hashlib
import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import test_a5_evidence as fixtures
from tools.module_release import contract, frame_spec, generation, instance, protections, reprocessing
from scripts.a5 import tls_pubblico as tls
from tools.site_profile import csv_config, csv_limits, d213, evidence, foundation, minima, recovery


class Baseline(TestCase):
    def test_engine(self):
        self.assertEqual(minima.LIMITS.keys(), protections.POLICY.keys())
        for role, (mib, _, _) in minima.LIMITS.items():
            size = mib << 20
            spec = protections.host(role, size)
            minima.compare(role, spec)
            args = protections.cli(role, size)
            self.assertEqual(protections.check_cli(role, args), size)
            with self.assertRaises(contract.Held):
                protections.check_cli(role, args+["--cap-add=SYS_ADMIN"])
            protections.verify(role, size, dict(spec, SecurityOpt=["no-new-privileges:true"]))
            for key, wrong in dict(SecurityOpt=[], CapDrop=[], CapAdd=["SYS_ADMIN"], Privileged=True,
                                   MemorySwap=-1, PidsLimit=513, LogConfig={"Type":"none"}).items():
                with self.subTest(role=role, key=key), self.assertRaises(ValueError):
                    minima.compare(role, dict(spec, **{key: wrong}))
                with self.assertRaises(contract.Held):
                    protections.verify(role, size, dict(spec, **{key: wrong}))
        with self.assertRaises(contract.Held):
            protections.host("undeclared", 1 << 30)

    def test_permit_is_opt_in(self):
        binds = []
        self.assertEqual(reprocessing.options({}, binds), {})
        self.assertEqual(binds, [])
        with self.assertRaises(contract.Held):
            reprocessing.options(dict(reprocessing={"enabled": True}), binds)
        option = dict(enabled=True, decisionRef="fixture/1", sha256=dict.fromkeys(reprocessing.FILES, "a"*64))
        env = reprocessing.options(dict(root="/srv/demo", reprocessing=option), binds)
        self.assertEqual(len(env), 4)
        self.assertEqual(len(binds), 3)
        self.assertTrue(all(b["mode"] == "ro" for b in binds))
        frame_spec.validate_env([dict(name=k, value=v) for k,v in env.items()], mcp_install=True)
        with self.assertRaises(contract.Held):
            reprocessing.check_permit(dict(install=dict(env=[], binds=binds), generation={}))

    def test_checkout_width(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            sources = dict.fromkeys(("mcp", "semantic"), folder)
            java = folder/"RowModelRemoteConfiguration.java"
            java.write_text("int maxColumns = 512;")
            go = folder/"csv_binding.go"
            for width in (512, 1024):
                go.write_text(f"const maxCSVColumns = {width}\nconst buffer = 256")
                self.assertEqual(csv_limits.compiled_columns(sources)["mcp"], go)
            for code in ("const buffer = 1024 // maxColumns = 1024", "const maxColumns = 511",
                         "const maxColumns = 1024\nif len(headers) > 512 {}"):
                go.write_text(code)
                with self.assertRaises(ValueError):
                    csv_limits.compiled_columns(sources)

    def test_permit_expires(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)/"mcp-reprocessing"
            folder.mkdir()
            pins = {}
            payload = dict(schema="ouf.mcp-semantic-reprocessing-session.v1", decisionRef="fixture/1",
                           tenantId="tenant", installationRef="lab", issuedAt=10, expiresAt=20, owner="semantic",
                           capabilityId="ouf.semantic.propose", maximumNewToolCalls=1,
                           keyProfileHash=hashlib.sha256(b"{}").hexdigest())
            envelope = dict(payload=base64.b64encode(json.dumps(payload).encode()).decode(),
                            intent=dict(role="DEPLOYMENT_INTENT"), approval=dict(role="FINAL_DEPLOYMENT_APPROVAL"))
            for k in reprocessing.FILES:
                raw = json.dumps(envelope if k == "permit" else {}).encode()
                (folder/(k+".json")).write_bytes(raw)
                pins[k] = hashlib.sha256(raw).hexdigest()
            option = dict(enabled=True, decisionRef="fixture/1", sha256=pins)
            approval = dict(installation="lab", tenant="tenant", option=option)
            binds = []
            env = reprocessing.options(dict(root=Path(work).as_posix(), reprocessing=option), binds)
            p = dict(journal=str(Path(work)/"journal"), generation=dict(reprocessing=approval),
                     install=dict(env=[dict(name=k,value=v) for k,v in env.items()], binds=binds))
            with patch.object(reprocessing.time, "time", return_value=15):
                reprocessing.check_permit(p)
                with patch.dict(approval, tenant="other"), self.assertRaises(contract.Held):
                    reprocessing.check_permit(p)
            with self.assertRaises(contract.Held):
                reprocessing.check_permit(p)

    def test_numeric_pins(self):
        for image in foundation.APISIX_IDS:
            args = foundation.apisix_mounts(Path("/lab"), image)
            self.assertEqual(args.count("--mount"), 3)
            self.assertTrue(all(arg.endswith(",readonly") for arg in args[1::2]))
        with self.assertRaises(ValueError):
            foundation.numeric_assets("sha256:"+"f"*64)
        with self.assertRaises(ValueError):
            foundation.numeric_assets(foundation.APISIX_IDS[0], "apache/apisix:next")
        with patch.dict(foundation.LUA, {next(iter(foundation.LUA)): "0"*64}), self.assertRaises(ValueError):
            foundation.numeric_assets(foundation.APISIX_IDS[0])
        self.assertNotIn("cp ", foundation.APISIX_START)
        self.assertIn("ln -sf /lab/apisix.yaml", foundation.PUBLIC_START)


class Composition(TestCase):
    setUp = fixtures.Readers.setUp
    demo = fixtures.Readers.demo

    def test_site(self):
        site, stage, _, _, _, profiles, extra = self.demo()
        spec = extra["recovery"]
        minima.inventory(spec, site=site)
        memory = recovery.limits(spec)
        self.assertEqual(sum(memory["memoryBytes"].values()) >> 20, 13696)
        self.assertEqual(memory["reserveMiB"], 2048)
        with patch.object(os, "sysconf", create=True, side_effect={"SC_PHYS_PAGES":15996*256,
                                                                  "SC_PAGE_SIZE":4096}.__getitem__):
            recovery.check_memory(memory)
            # The public ingress still fits beside everything else.
            public = copy.deepcopy(spec)
            public["services"]["caddy"] = dict(name="demo-caddy", memoryBytes=tls.MEMORY << 20)
            with self.assertRaises(ValueError):
                minima.inventory(public, site=site)
            edge = dict(site, recovery=dict(site["recovery"], caddy=tls.recovery("demo", "net")))
            minima.inventory(public, site=edge)
            with self.assertRaises(ValueError):
                minima.inventory(spec, site=edge)
            recovery.check_memory(recovery.limits(public))
        for role in profiles:
            p = profiles[role]
            p.update(module=role, generation=dict(previousWritablePaths=[]))
            if role in generation.FILE_MODULES:
                p["migration"] = dict(flyway=dict(passwordFiles=True))
        pg = dict(site["postgres"], **d213.database_roles(site))
        routes = json.loads((stage/"gateway.json").read_bytes())
        minima.applications(site, profiles, self.readers, stage, routes, pg)
        hba = instance.hba_rules(pg)
        for leaf in ("gateway.key", "gateway.pem", "ca.pem"):
            (stage/leaf).write_text("fixture")
        config, _ = foundation.apisix(site, "gateway", stage, ["gateway.test"], [], [])
        snippet = config["nginx_config"]["http_configuration_snippet"]
        for role, reader in self.readers.items():
            self.assertEqual(hba.count('"evidence_'+reader["module"]+'"'), 1)
            self.assertIn("allow "+reader["ip"]+";", snippet)
            args = reader["args"]
            self.assertEqual(args[args.index("--pids-limit")+1], "128")
        self.assertIn("deny all;", snippet)
        with patch.dict(config["nginx_config"], http_configuration_snippet="deny all;"), self.assertRaises(ValueError):
            minima.gateway_config(config, "gateway", self.readers)
        self.assertEqual(config["apisix"]["lua_module_hook"], "ouf_json_precision")
        self.assertEqual(config["nginx_config"]["http"]["client_max_body_size"], str(csv_limits.BYTES))
        with self.assertRaises((ValueError, contract.Held)):
            minima.applications(site, profiles, self.readers, stage, routes, dict(pg, evidenceRoles={}))
        for r in routes["resources"]:
            if r["id"] in csv_limits.FILE_ROUTES:
                with patch.dict(r["body"]["plugins"]["client-control"], max_body_size=1), self.assertRaises(ValueError):
                    csv_limits.gateway(routes["resources"])
        self.assertEqual(csv_config.retention(dict(rawRetentionDays=120)), 120)
        with self.assertRaises(ValueError):
            csv_config.retention(dict(rawRetentionDays=89))
        weakened = copy.deepcopy(spec)
        weakened["services"]["iam"]["memoryBytes"] = 1536 << 20
        with self.assertRaises(ValueError):
            minima.inventory(weakened, site=site)
        spec["services"]["extra"] = {}
        with self.assertRaises(ValueError):
            minima.inventory(spec, site=site)
