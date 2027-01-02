"""Solo dati sintetici. Nessun comando di sistema o materiale crittografico."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import machine as m


def example():
    cfg = m.model()
    cfg.update(generation="test-a", dnsName="host.example.test", address="192.0.2.6/24",
               domain="api.example.test", iamHost="id.example.test", iamKind="keycloak-ouf",
               previous={"absent": True}, network="test-net",
               networks={"test-net": "10.8.0.0/24", "test-b": "10.9.0.0/24"},
               paths=dict(root="/srv/test", bundle="/opt/media", runner="/home/robot",
                          custodian="/home/human"),
               runnerAccount="robot", custodian="human", python="3.13.5")
    for record in [*cfg["packages"].values(), cfg["docker"], cfg["containerd"]]:
        record.update(version="1.2.3", sha256="d"*64)
    return cfg


class Machine(unittest.TestCase):
    def test_cli_and_dpkg(self):
        import subprocess
        import sys
        import json
        self.assertEqual(json.loads(subprocess.check_output(
            [sys.executable, "-B", "-I", "-S", str(Path(m.__file__)), "modello"])), m.model())
        with patch.object(m, "run", return_value="git amd64 installed 1.2.3\ngh amd64 unpacked 2.0"):
            self.assertEqual(m.installed()["gh"], ("unpacked", "2.0"))
        with self.assertRaisesRegex(m.Stop, "git"):
            m.packages(example(), Path("missing-test-media"), {})

    def test_network_partial_restart(self):
        import json
        c = example()
        nets = {"bridge": {"IPAM": {"Config": []}}}
        calls = []
        def engine(*args):
            if args[2] == "ls":
                return "\n".join(nets)
            if args[2] == "inspect":
                return json.dumps([nets[args[3]]])
            self.assertEqual(args[2], "create")
            self.assertIn("--internal", args)
            self.assertNotIn("--mac-address", args)
            name = args[-1]
            calls.append(name)
            nets[name] = dict(Name=name, Id=str(len(calls))*64, Driver="bridge", Scope="local",
                              Containers={}, Labels={"ouf.a5":"p"}, EnableIPv6=False, Internal=True,
                              IPAM={"Config":[{"Subnet":args[-2]}]})
            if len(calls) == 1:
                raise TimeoutError
        with patch.object(m, "run", side_effect=engine):
            with self.assertRaises(TimeoutError):
                m.networks(c, "p", True, True)
            self.assertIsNone(m.networks(c, "p", True))
            live = m.networks(c, "p", True, True)
            self.assertEqual(m.networks(c, "p", True), live)
            self.assertEqual(calls, list(c["networks"]))
            nets["test-b"]["Internal"] = False
            with self.assertRaises(m.Stop):
                m.networks(c, "p", True, True)

    def test_ca_uses_manager_and_local_docker_archives(self):
        c = example()
        self.assertEqual(m.ca_days(c), m.table.authority_row("ca.pem")["days"])
        with patch.object(m.Path, "is_file", return_value=True), patch.object(m, "checked_file", return_value="d"*64):
            args = m.runtime_args(c)
            self.assertEqual(args[2], "--local")
            self.assertEqual(len(args[2:]), 7)
            self.assertFalse(any("://" in str(x) for x in args))
        with patch.object(m.Path, "is_file", return_value=True), patch.object(m, "checked_file", return_value="e"*64):
            with self.assertRaises(m.Stop):
                m.runtime_args(c)

    def test_migration_proof_starts_with_no_source(self):
        from collections import defaultdict
        import runpy
        import sys
        from unittest.mock import Mock
        folder = Path(__file__).parent/"integration"
        with patch.object(sys, "path", [str(folder), *sys.path]):
            pg = runpy.run_path(str(folder/"test_postgres_generation.py"))
        case = pg["SeparatePostgres"]()
        self.addCleanup(case.doCleanups)
        def command(*args, **kwargs):
            if args[:2] == ("network", "inspect"):
                return '[{"IPAM":{"Config":[{"Subnet":"10.2.0.0/24"}]}}]'
            if args[0] == "run":
                # The clients of the roles live until the test ends. Every other container is momentary and offline.
                if "sleep" not in args:
                    self.assertIn("--rm", args)
                    self.assertIn("--network=none", args)
                return "123"
            return "sha256:"+"a"*64
        plan = Mock(side_effect=TimeoutError)
        engine = Mock()
        engine.inspect.side_effect = lambda _: {"NetworkSettings": {"Networks": defaultdict(lambda: {"IPAddress": "10.2.0.3"})}}
        with patch.dict(case.round_trip.__globals__, docker=command, Docker=lambda _: engine), patch.object(pg["instance"], "plan", plan), \
                patch.object(pg["os"], "chown", create=True), patch.object(pg["subprocess"], "run"), patch.object(Path, "chmod"):
            with self.assertRaises(TimeoutError):
                case.round_trip({}, fresh=True)
        profile = plan.call_args.args[0]
        self.assertIsNone(profile["sourceCid"])
        self.assertEqual(profile["initialImage"], "sha256:"+"a"*64)

    def test_interrupted_debian_install_only_configures_pinned_packages(self):
        c = example()
        for state in ({"other": ("unpacked", "1.2.3")}, {"git": ("unpacked", "0")}):
            with self.assertRaises(m.Stop):
                m.pending_packages(c, state, True)
        partial = {"git": ("unpacked", "1.2.3"), "gh": ("installed", "1.2.3")}
        with self.assertRaises(m.Stop):
            m.pending_packages(c, partial, False)
        self.assertTrue(m.pending_packages(c, partial, True))
        self.assertFalse(m.pending_packages(c, {"git": ("installed", "1.2.3")}, True))
        with patch.object(m, "installed", side_effect=[partial, {}]), patch.object(m, "packages", return_value=[]), \
                patch.object(m, "run") as run:
            m.install_packages(c, Path("media"))
            run.assert_called_once_with("dpkg", "--configure", "--pending")

    def test_synthetic_delivery_contains_no_values_in_public_inputs(self):
        c = example()
        with tempfile.TemporaryDirectory() as tmp, patch.object(m.secrets, "token_bytes", return_value=b"x"*32), \
                patch.object(m.os, "chown", create=True), patch.object(Path, "chmod"):
            base = Path(tmp)
            for name in ("ca.pem", "truststore"):
                (base/name).write_bytes(b"synthetic")
            stage = base/"stage"
            stage.mkdir()
            m.build_root(c, base, stage, "plan", "net")
            public = (stage/"machine.json").read_bytes()
            self.assertNotIn((b"x"*32).hex().encode(), public)
            self.assertEqual(m.seed.decode(public)["previous"], {"absent": True})
            self.assertTrue((stage/"clients/human").is_file())
            self.assertFalse((stage/"issuer.key").exists())
            self.assertEqual((stage/"clients/identity").read_bytes(), (stage/"identity").read_bytes())
            with patch.object(m, "private_directory"), patch.object(m, "checked_file",
                    side_effect=lambda path,*a,**kw:m.seed.digest(path.read_bytes())):
                m.verify_root(c, base, stage, "plan")
                (stage/"fingerprint").write_bytes(b"short")
                with self.assertRaises(m.Stop):
                    m.verify_root(c, base, stage, "plan")

    def test_rotated_trust(self):
        from tools.cert_autorenew import authority, manager, trust
        import json
        old = b"initial"
        new = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            table = dict(inventory=dict(generation="test",root=str(root),caSha256=m.seed.digest(old)),rows={})
            tx = dict(role="ca",binding=authority.binding(table),phase=manager.DONE,result="RINNOVATO",
                      old=m.seed.digest(old),new=m.seed.digest(new))
            log = dict(caSha256=tx["new"],items=dict(ca=tx))
            (root/"tls.json").write_text(json.dumps(table))
            pins = {k:m.seed.digest(old) for k in ("ca.pem","truststore")}
            ca = root/"authority"
            ca.mkdir()
            (root/"inbox").mkdir()
            for name in pins:
                for folder in (ca,root,root/"inbox"):
                    (folder/name).write_bytes(old)
            proof = m.seed.canonical(dict(plan="plan",files=pins))
            (root/"machine.json").write_bytes(proof)
            pin = m.seed.digest((root/"tls.json").read_bytes())
            def verify():
                return m.verify_root(dict(generation="test",iamKind="keycloak-ouf"),ca,root,"plan",table_pin=pin)
            with patch.object(m, "checked_file", side_effect=lambda path,**kw:m.seed.digest(path.read_bytes())), \
                    patch.object(m,"tls_directory",return_value=root), patch.object(m,"private_directory"), \
                    patch.object(m,"material_groups",return_value={}), \
                    patch.object(trust,"store_entries",return_value={m.seed.digest(b"a")}) as entries:
                initial = verify()
                (root/"ca.pem").write_bytes(new)
                (root/"truststore").write_bytes(b"updated")
                with self.assertRaises(m.Stop):
                    verify()
                (root/"giornale.json").write_text(json.dumps(log))
                self.assertEqual(verify(),initial)
                self.assertEqual((root/"machine.json").read_bytes(),proof)
                for name in pins:
                    self.assertEqual((root/"inbox"/name).read_bytes(),old)
                    self.assertEqual((ca/name).read_bytes(),old)
                entries.return_value.add("unapproved")
                with self.assertRaises(m.Stop):
                    verify()
                entries.return_value.remove("unapproved")
                (root/"ca.pem").write_bytes(old)
                with self.assertRaises(m.Stop):
                    verify()

    def test_occupied_host_or_stopped_container_blocks(self):
        with patch.object(m.os.path, "lexists", side_effect=lambda p: str(p)=="/var/lib/docker"):
            with self.assertRaisesRegex(m.Stop, "preesistente"):
                m.runtime(example(), False)
        with patch.object(m.os.path, "lexists", return_value=True), patch.object(m, "checked_file", return_value="x"), \
                patch.object(m.seed, "tools"), patch.object(m, "run", side_effect=["active","enabled"]*2+["stopped"]):
            with self.assertRaisesRegex(m.Stop, "inattivi"):
                m.runtime(example(), True)

    def test_rehearsal_uses_same_authority_and_materials_after_resume(self):
        import runpy
        import sys
        folder = Path(__file__).parent/"integration"
        with patch.object(sys, "path", [str(folder), *sys.path]):
            lab = runpy.run_path(str(folder/"prova_generale.py"))
        def create(c, dest):
            for name in ("ca.pem", "truststore"):
                (dest/name).write_bytes(b"synthetic")
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "build_authority", side_effect=create) as ca, \
                patch.object(m, "verify_authority"), patch.object(m.seed, "sync_directory"), \
                patch.object(m.os, "fsync"), patch.object(m.os, "chown", create=True), \
                patch.object(m.os, "fchown", create=True), patch.object(m.os, "fchmod", create=True), \
                patch.object(m.secrets, "token_bytes", return_value=b"x"*32), \
                patch.dict(lab["certificates"].__globals__, run=self.fail), patch.object(Path, "chmod"):
            root = Path(tmp)/"test"
            base = root/"new"
            (base/"inbox").mkdir(parents=True)
            site = dict(root=str(base), access=dict(installationId="test", iamKind="keycloak-ouf", clients={}), files={})
            lab["certificates"](root, site, 123)
            with patch.object(m.secrets, "token_bytes", side_effect=AssertionError):
                lab["certificates"](root, site, 123)
            ca.assert_called_once()
            self.assertEqual((base/"clients/mcp").read_bytes(), (base/"mcp-client").read_bytes())
            self.assertTrue(all((base/k).is_file() for k in m.ACCESS_SECRETS))

    def test_account_recovery_and_supplementary_group_refusal(self):
        import sys
        from types import SimpleNamespace
        cfg = example()
        users, groups = {}, {}
        def lookup(rows, name):
            return rows[name]
        pwd = SimpleNamespace(getpwnam=lambda name: lookup(users, name))
        grp = SimpleNamespace(getgrnam=lambda n: lookup(groups, n),
                              getgrgid=lambda gid: next(g for g in groups.values() if g.gr_gid == gid))
        def create(*cmd):
            self.assertEqual(cmd[0], "useradd")
            name = cmd[-1]
            gid = 500 + len(users)
            groups[name] = SimpleNamespace(gr_name=name, gr_gid=gid)
            users[name] = SimpleNamespace(pw_uid=gid, pw_gid=gid, pw_dir=str(cmd[cmd.index("--home-dir")+1]),
                                          pw_shell=cmd[cmd.index("--shell")+1])
            if len(users) == 1:
                raise TimeoutError
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules, pwd=pwd, grp=grp), \
                patch.object(m.os, "getgrouplist", create=True, side_effect=lambda n,g:[g]) as membership, \
                patch.object(m, "run", side_effect=create), patch.object(m, "private_directory"), \
                patch.object(m.os, "chown", create=True), patch.object(m.seed, "sync_directory"):
            for name in ("runner", "custodian"):
                cfg["paths"][name] = str(Path(tmp)/name)
            self.assertIsNone(m.accounts(cfg, False))
            with self.assertRaises(TimeoutError):
                m.accounts(cfg, True, True)
            result = m.accounts(cfg, True, True)
            self.assertEqual(m.accounts(cfg, True), result)
            self.assertEqual(users["robot"].pw_shell, "/usr/sbin/nologin")
            membership.side_effect = lambda n,g:[g,42]
            with self.assertRaises(m.Stop):
                m.accounts(cfg, True)

    def test_host_uplink_and_real_route_overlap(self):
        cfg = example()
        uplink = dict(ifname="eth0", addr_info=[dict(local="192.0.2.6",prefixlen=24)])
        m.check_uplink(cfg, [uplink], [])
        with self.assertRaises(m.Stop):
            m.check_uplink(cfg, [], [])
        with self.assertRaises(m.Stop):
            m.check_uplink(cfg, [uplink], [{"dst":"10.8.0.0/16", "dev":"eth0"}])
        with self.assertRaises(m.Stop):
            m.validate(dict(cfg, networks={"test-net": "0.0.0.0/24"}))

    def test_closed_parameters(self):
        for kind in ("keycloak-ouf", "existing-iam"):
            m.validate(dict(example(), iamKind=kind))
        for change in (dict(iamKind="other"), dict(r3=True), dict(previous={}),
                       dict(previous={"absent": 1}), dict(custodian="robot"), dict(python="3.12.1"),
                       dict(domain="bad/name"), dict(networks={"test-net": "192.0.2.0/24"}),
                       dict(networks={"test-net": "10.0.0.0/16", "test-b": "10.0.0.0/24"}),
                       dict(paths=dict(example()["paths"], root="/srv/../etc")),
                       dict(paths=dict(example()["paths"], root="/home/robot")),
                       dict(packages={}), dict(docker=dict(version="latest", sha256="a"*64))):
            with self.subTest(change=change), self.assertRaises(m.Stop):
                m.validate(dict(example(), **change))
        with self.assertRaises(m.Stop) as err:
            m.validate({"secret": "DO_NOT_PRINT"})
        self.assertIn("iamHost", str(err.exception))
        self.assertIn("packages", str(err.exception))
        self.assertNotIn("DO_NOT_PRINT", str(err.exception))
        with self.assertRaises(m.Stop):
            m.parse('{"network":"a","network":"b"}')

    def test_offline_package_plan(self):
        cfg = example()
        self.assertTrue({"git", "gh", "python3-yaml", "python3-requests", "python3-jsonschema",
                         "postgresql-client-17", "openjdk-21-jdk-headless", "iptables", "nftables",
                         "sudo", "util-linux", "openssl"} <= cfg["packages"].keys())
        m.check_apt(cfg, "Inst git [0] (1.2.3 local [amd64])\nConf git (1.2.3 local [amd64])")
        for plan in ("Remv git", "Inst git (2.3 local)", "Inst unexpected (1.2.3 local)"):
            with self.assertRaises(m.Stop):
                m.check_apt(cfg, plan)

    def test_network_is_owned_internal_and_pinned(self):
        net = dict(Id="f"*64, Driver="bridge", Scope="local", Name="test-net", Internal=True,
                   EnableIPv6=False, Labels={"ouf.a5": "plan"}, Containers={},
                   IPAM=dict(Config=[dict(Subnet="10.8.0.0/24")]))
        def check(**update):
            return m.inspect_network(dict(net, **update), "test-net", "10.8.0.0/24", "plan")
        self.assertEqual(check(), net["Id"])
        for drift in (dict(Internal=False), dict(Labels={}), dict(Containers={"x": {}}),
                      dict(IPAM=dict(Config=[])), dict(Driver="host"), dict(EnableIPv6=True)):
            with self.assertRaises(m.Stop):
                check(**drift)

    def test_interruption_after_each_effect(self):
        cfg = example()
        for interrupted in m.STEPS:
            with self.subTest(interrupted=interrupted):
                host = Fake(interrupted)
                m.converge(cfg, host, False)
                self.assertEqual((host.state, host.effects), (None, []))
                with self.assertRaises(TimeoutError):
                    m.converge(cfg, host, True)
                with self.assertRaises(m.Stop):
                    m.converge(dict(cfg, generation="other"), host, True)
                m.converge(cfg, host, True)
                m.converge(cfg, host, True)
                self.assertEqual(host.effects, list(m.STEPS))
                host.live[interrupted] = "drift"
                with self.assertRaises(m.Stop):
                    m.converge(cfg, host, True)
                self.assertEqual(host.effects, list(m.STEPS))

    def test_late_conflict_blocks_every_effect(self):
        host = Fake()
        host.live[m.STEPS[-1]] = "foreign"
        with self.assertRaises(m.Stop):
            m.converge(example(), host, True)
        self.assertEqual((host.state, host.effects), (None, []))

    def test_material_formats_and_service_groups(self):
        from tools.site_profile.d213 import ACCESS_SECRETS, MODULES
        with patch.object(m.secrets, "token_bytes", return_value=b"x"*32):
            values = m.materials("keycloak-ouf")
            external = m.materials("existing-iam")
        self.assertNotIn("clients/master", external)
        self.assertIn("clients/master", values)
        self.assertEqual(len(values["fingerprint"][0]), 32)
        self.assertEqual(len(values["udp-private-value"][0]), 44)
        cursor, group = values["udp-recovery-cursor"]
        self.assertEqual(len(cursor), 44)
        self.assertEqual(group, MODULES["udp"][0])
        for key in ACCESS_SECRETS:
            self.assertIn(key, values)
        for alias, client, owner in (("mcp-client","mcp","mcp"), ("onboarding-private-value","ths","onboarding"),
                                     ("client-semantic","semantic","semantic")):
            self.assertEqual(values[alias], (values["clients/"+client][0], MODULES[owner][0]))
        self.assertEqual(values["clients/mcp"][1], 0)

    def test_atomic_directory_never_adopts_an_interrupted_build(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(m.seed, "sync_directory"), patch.object(m.os, "fsync"):
            dest = Path(tmp)/"new"
            def build(folder):
                (folder/"marker").write_text("ok")
                raise TimeoutError
            with self.assertRaises(TimeoutError):
                m.publish_directory(dest, build)
            self.assertFalse(dest.exists())
            m.publish_directory(dest, lambda d: (d/"marker").write_text("ready"))
            self.assertEqual((dest/"marker").read_text(), "ready")
            with self.assertRaises(m.Stop):
                m.publish_directory(dest, build)


class Fake:
    machine = "host"

    def __init__(self, fail=None):
        self.state, self.fail = None, fail
        self.effects, self.live = [], {}

    def preflight(self, state):
        pass

    def observe(self, step):
        return self.live.get(step)

    def save(self, value):
        self.state = copy.deepcopy(value)

    def execute(self, step):
        self.effects.append(step)
        self.live[step] = "done"
        if step == self.fail:
            raise TimeoutError
