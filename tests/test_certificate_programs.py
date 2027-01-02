"""Run the shipped scripts in new interpreters, on disposable OpenSSL material.
The child fixture supplies Linux paths, ownership and local A2 file access only.
No service, network or system credentials are used.
"""
import ast
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.cert_autorenew import authority, model
from tools.semantic_provider_r3 import renewable_tls

HERE = Path(authority.__file__).parent
digest = authority.digest


# Loaded only inside the child. Keep all seven __main__ blocks, trust.deploy,
# OpenSSL, the journal, triplet validation and the real file operations.
PLATFORM = r"""
import os, sys, shutil, subprocess, types
from pathlib import Path
home = Path.cwd()
here = Path(os.environ["PROGRAM"])
sys.path[:0] = [str(here), str(here.parent/"semantic_provider_r3"), str(here.parents[1])]
def guard(event, args):
    if event in ("socket.connect", "socket.bind", "socket.getaddrinfo"):
        raise AssertionError(event)
    if event == "subprocess.Popen" and not (Path(args[0]).stem == "openssl" if args[0] else args[1].lower().startswith("openssl ") or "openssl.exe" in args[1].lower()):
        raise AssertionError(event)
sys.addaudithook(guard)
original = Path.__init__ if sys.version_info >= (3,12) else Path.__new__
def local(cls, *parts, **kw):
    if parts and str(parts[0]).startswith(("/var/lib", "/etc/ouf", "/opt/ouf")):
        parts = (home / str(parts[0])[1:], *parts[1:])
    return original(cls, *parts, **kw)
if sys.version_info >= (3,12):
    Path.__init__ = local
else:
    Path.__new__ = local
import common
openssl = shutil.which("openssl")
def ssl(label, *args, data=b""):
    return subprocess.run([openssl, *args], input=data, capture_output=True, check=True)
common.ssl = ssl
common.sync_dir = common.private_dir = lambda path: None
os.geteuid = lambda: 0
os.fchmod = os.fchown = lambda *a: None
if os.name == "nt":
    os.fsync = lambda fd: None
if sys.argv[0].endswith("manager.py"):
    sys.modules["fcntl"] = types.SimpleNamespace(flock=lambda *a: None, LOCK_EX=1, LOCK_NB=2)
    original_stat = Path.stat
    def metadata(path, *args, **kw):
        info = original_stat(path, *args, **kw)
        if path == home/"var/lib/ouf-test-tls":
            return types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o40700)
        return info
    Path.stat = metadata
if sys.argv[0].endswith(("main.py", "r3.py")):
    import main, site_profile
    # Model the directory locks, root metadata and the preinstalled public profile.
    os.chdir = lambda path: None
    site_profile.secure_directory = lambda path: None
    site_profile.regular = lambda path: types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100600)
    sys.modules["fcntl"] = types.SimpleNamespace(flock=lambda *a: None, LOCK_EX=1, LOCK_NB=2, LOCK_SH=4)
    os.O_DIRECTORY = getattr(os, "O_DIRECTORY", 0x20000000)
    os.O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
    opened = os.open
    os.open = lambda path, flags, *a, **k: (opened(home/"lock", os.O_RDONLY)
        if flags & os.O_DIRECTORY else opened(path, flags, *a, **k))
    fstat = os.fstat
    def metadata(fd):
        info = fstat(fd)
        if os.path.samestat(info, (home/"lock").stat()):
            return types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o40755)
        return info
    os.fstat = metadata
    if sys.argv[0].endswith("r3.py"):
        import renewable_tls as tls
        tls.read_file = lambda path, *args: Path(path).read_bytes()
        tls.verify_leaf.__defaults__ = (openssl,)
        sys.modules["runbooks"] = types.SimpleNamespace()
        sys.modules["pipeline"] = types.SimpleNamespace(complete_policy=lambda p:dict(installRoot=str(p)),
            prepare_entry_environment=lambda: None)
"""


class Entrypoints(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.home/"sitecustomize.py").write_text(PLATFORM, "ascii")
        self.state = self.home/"var/lib/ouf-test-tls"
        self.state.mkdir(mode=0o700, parents=True)
        self.private = self.home/"sign"
        self.private.mkdir(mode=0o700)
        (self.home/"lock").touch()
        self.ca = self.private/"ca.pem"
        self.key = self.private/"issuer.key"
        config = self.home/"empty.cnf"
        config.touch()
        subprocess.run([shutil.which("openssl"), "req", "-new", "-x509", "-nodes", "-newkey",
                        "rsa:2048", "-keyout", self.key, "-out", self.ca, "-config", config,
                        "-days", "365", "-subj", "/CN=Temporary", "-addext", "basicConstraints=CA:TRUE",
                        "-addext", "subjectKeyIdentifier=hash"], check=True, capture_output=True)
        self.key.chmod(0o600)
        self.pin = digest(self.ca.read_bytes())

    def put(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(data).encode()
        path.write_bytes(raw)
        return digest(raw)

    def launch(self, name, *args, code=0, **env):
        script = HERE/(name+".py")
        cmd = [sys.executable, "-B"]
        if name == "r3":
            # R3 checks isolated mode. -I disables automatic sitecustomize loading.
            cmd += ["-I", "-c", "import sys,runpy; sys.argv.pop(0); "
                    "exec(open('sitecustomize.py').read()); runpy.run_path(sys.argv[0],run_name='__main__')"]
        proc = subprocess.run([*cmd, script, *args], cwd=self.home, input=b"", timeout=60,
                              env={**{k:os.environ[k] for k in ("PATH","SYSTEMROOT","TEMP","TMP") if k in os.environ},
                                   "PYTHONPATH":str(self.home), "PROGRAM":str(HERE), **env},
                              capture_output=True)
        self.assertEqual(proc.returncode, code, (name, proc.stderr, proc.stdout))
        self.assertNotIn(b"Error in sitecustomize", proc.stderr)
        return proc.stdout

    def issue(self, role, host, token, usage, signer=None):
        job = dict(role=role, attempt=token*64, ca=self.pin, days=90, names=[host],
                   uri="spiffe://lab/ouf/"+role, usage=usage)
        if signer:
            job.update(ca=digest(self.ca.read_bytes()), signer=digest(signer),
                       signingPem=signer.decode("ascii"))
        self.put(self.private/"job.json", job)
        self.launch("issue", role, CREDENTIALS_DIRECTORY=str(self.private), STATE_DIRECTORY=str(self.state))
        return self.state/job["attempt"]

    @unittest.skipIf(os.name == "posix" and os.geteuid() != 0, "Serve root per verificare proprietà e permessi dei file")
    def test_internal(self):
        leaf = self.issue("mcp", "mcp.example", "1", ["server", "client"])
        table = self.home/"table.json"
        inventory = dict(generation="test", root=str(self.private), stores={}, storageRoot=str(self.home),
                         caSha256=self.pin)
        row = dict(adapter="internal", names=["mcp.example"], usage=["server", "client"],
                   uri="spiffe://lab/ouf/mcp", chain=str(leaf/"ca.pem"), certificate=str(leaf/"server.pem"))
        pin = self.put(table, dict(schema="ouf.certificates.v1", inventory=inventory, rows=dict(mcp=row)))
        # Other owners are absent by design. Check the actual local observation.
        self.launch("manager", table, pin, "controlla", code=75)
        report = json.loads((self.state/"scadenze.json").read_bytes())
        self.assertIsNotNone(report["items"]["mcp"]["until"])
        self.assertEqual(report["items"]["mcp"]["phase"], "in regola")
        old = self.ca.read_bytes()
        (self.state/"previous.pem").write_bytes(old)
        job = dict(old=self.pin, days=365, attempt="b"*64)
        def custody(action):
            self.put(self.state/"custody.job", dict(job, action=action))
            self.launch("custody", self.key, self.state)
        custody("create")
        new = (self.state/"successor.pem").read_bytes()
        job["new"] = digest(new)
        custody("activate")
        custody("pause")
        custody("pause")
        dual = old.rstrip()+b"\n"+new
        self.ca.write_bytes(dual)
        udp = self.issue("udp", "udp.example", "3", ["server"], old)
        self.assertEqual((udp/"ca.pem").read_bytes(), old)
        custody("activate")
        for phase, mode, expected in ((model.TRUST, "dual", dual), (model.REMOVE, "new", new)):
            tx = dict(job, phase=phase, dual=digest(dual), services=["mcp"])
            self.put(self.state/"giornale.json", dict(items=dict(ca=tx)))
            self.put(self.state/"trust.job", dict(role="mcp", mode=mode))
            self.launch("runtime", table, pin, "trust")
            self.assertEqual((leaf/"ca.pem").read_bytes(), expected)
        custody("finish")
        custody("finish")
        self.assertEqual(list(self.private.rglob("*.key")), [self.key])

    def test_storage_and_s3(self):
        leaf = self.issue("storage", "storage.example", "2", ["server"])
        state = self.home/"var/lib/ouf-seaweedfs-cert-renewal"
        state.mkdir()
        def row(name):
            return dict(name=name, uid=1, source=str(self.state), destination=str(self.home/name),
                        image="sha256:"+"a"*64)
        client = dict(credentialFormat="split", credentialFiles=[dict(env=k, file=k) for k in ("A","B")],
                      java=str(self.home/"java"), keytool=str(self.home/"keytool"), cacerts=str(self.ca),
                      application="test", bucket="bucket", knownSha256=self.pin, keytoolSha256=self.pin,
                      cacertsSha256=self.pin, trustedEntries=1, knownKey="object")
        config = self.home/"site.json"
        self.put(config, dict(schema="ouf.seaweedfs.cert-renewal.site.v1", host="storage.example",
            port=443, region="lab", network="lab", workRoot=str(state), issuerKey=str(self.key),
            server=dict(row("storage"), tlsDir=leaf.name),
            clients={k:dict(row(k), **client, truststore=k+".p12") for k in ("udp","onboarding")}))
        self.launch("main", "--config", config)
        self.assertEqual(json.loads((state/"status.json").read_bytes())["status"], "OK")
        # No network. Exercise the S3 CLI's closed input path only.
        self.assertEqual(json.loads(self.launch("s3get"))["reason"], "S3_GET_INTERNAL")

    def test_r3(self):
        state = self.home/"var/lib/ouf-r3-cert-renewal"
        root = self.home/"opt/ouf-a2"
        root.mkdir(parents=True)
        (root/"lock").touch()
        cfg = self.home/"etc/ouf/r3-cert-renewal"
        cfg.mkdir(parents=True)
        shutil.copyfile(self.ca, cfg/"ca.crt")
        hosts = ["ouf-semantic-southbound-v2", "ouf-semantic-provider-v2"]
        for i, host in enumerate(hosts):
            key, cert = self.home/"server.key", self.home/"server.crt"
            args = [shutil.which("openssl"), "req", "-new", "-nodes", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:P-256", "-keyout", key, "-out", cert,
                    "-CA", self.ca, "-CAkey", self.key, "-days", "90", "-subj", "/CN="+host,
                    "-config", self.home/"empty.cnf", "-addext", "subjectAltName=DNS:"+host,
                    "-addext", "extendedKeyUsage=serverAuth"]
            subprocess.run(args, check=True, capture_output=True)
            if not i:
                ssl = dict(snis=[host], cert=cert.read_text(), key=key.read_text(), type="server", status=1)
                route = self.home/"routes.yaml"
                route.write_bytes(json.dumps(dict(ssls=[ssl])).encode()+b"\n#END\n")
        files = [dict(source=str(path), uid=u, gid=u, mode=384, readOnly=True, maxBytes=65536,
                      target="/run/ouf-semantic-provider/historical-apisix.yaml" if u == 636 else path.name)
                 for path,u in ((cert,10006),(key,10006),(route,636))]
        roles = {}
        for role, sources in (("adapter",files[:2]),("southbound",files[2:])):
            pin = self.put(root/"versions/1/documents"/role/"frame-policy.json", dict(sources=sources))
            roles[role] = dict(framePolicySha256=pin)
        head = self.put(root/"authorization/1.json", dict(roles=roles))
        pins = dict(ca=self.pin, routes=renewable_tls.routes(route.read_bytes())[0])
        self.put(state/"private/managed.json", dict(version=1, files=files, pins=pins, head=head))
        self.put(state/"active.json", [digest(p.read_bytes()) for p in (cert,key,route)])
        self.launch("r3")
        self.assertEqual(json.loads((state/"status.json").read_bytes())["status"], "OK")


class TlsInstallation(unittest.TestCase):
    def setUp(self):
        import prova_tls as lab
        from tools.platform_restart import identity
        self.lab = lab
        # The privileged installer suite runs under /root. Even /tmp would fail custody.
        privileged = os.name == "posix" and os.geteuid() == 0
        base = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/root" if privileged else None))).resolve()
        if not privileged:
            self.enterContext(patch.object(identity, "custody"))
        self.root = base/"ouf-a2"
        self.enterContext(patch.object(identity, "EXECUTOR", self.root))
        self.cleanup = self.enterContext(ExitStack())
        lab.reserve_executor(self.cleanup)
        self.cid = "a"*64
        self.image = "sha256:"+"b"*64
        self.app = dict(name="lab-mcp", imageId=self.image, journal=str(base/"journal"), mount="/config",
                        command=lab.command("mcp")+["8080", "8081"], readiness=dict(acceptStatus=[204]),
                        env=dict(MCP_SERVER_CA_FILE="/config/ca.pem"))
        self.inv = dict(root=str(base), socket=lab.SOCKET, network="lab", docker=dict(mcp=self.app))
        from tests.test_tls_initial import install_mcp
        self.stamp = install_mcp(self.inv, self.cid, 42)
        self.docker = self.enterContext(patch.object(lab.runtime, "docker"))
        self.docker.return_value = json.dumps([self.stamp, "", self.image]).encode()

    def installed(self, cid=None):
        return self.lab.runtime.installed(self.inv, self.app, cid or self.cid)

    def test_restart_and_authority_change_keep_installation(self):
        from tools.platform_restart import docker
        self.assertEqual(self.installed(), self.image)
        def epoch(pid):
            return json.dumps([self.cid, "/lab-mcp", "running", str(pid), pid, self.image,
                               self.lab.supervised_gate.ENTRY, self.app["command"]]).encode()
        with patch.object(docker, "pid1_state", side_effect=["application", "armed"]):
            self.docker.side_effect = [self.docker.return_value, epoch(42), b"", epoch(43), b""]
            self.lab.runtime.restart_module(self.inv, self.app, self.cid)
        self.docker.side_effect = None
        runtime = self.lab.runtime
        base = Path(self.inv["root"])
        folder = base/"mcp"
        folder.mkdir()
        table = dict(inventory=self.inv, rows=dict(mcp=dict(files=[])))
        with patch.object(runtime, "inspect", return_value=(self.cid, 43, "ip", {"/config":str(folder)})), \
                patch.object(self.lab.supervised_gate, "pid1_state", return_value="application"), \
                patch.object(runtime.ack, "epoch", return_value="observed"):
            for ca in (b"original", b"dual", b"successor"):
                self.inv["caSha256"] = self.lab.authority.digest(ca)
                for path in (base, folder):
                    (path/"ca.pem").write_bytes(ca)
                self.docker.side_effect = [self.docker.return_value, b'[null,null,43]']
                self.assertEqual(runtime.sample(table, "mcp", trust_only=True), "observed")
            self.docker.side_effect = None
            (self.root/"state/1/maintenance.proof").unlink()
            with self.assertRaises(runtime.flow.Pending):
                runtime.sample(table, "mcp", trust_only=True)

    def test_wrong_label(self):
        self.docker.return_value = json.dumps(["d"*64, "", self.image]).encode()
        with self.assertRaises(self.lab.runtime.flow.Blocked):
            self.installed()

    def test_wrong_cid(self):
        with self.assertRaises(self.lab.runtime.flow.Pending) as error:
            self.installed("c"*64)
        self.assertEqual(error.exception.args, ("mcp", "BUSY"))

    def test_wrong_image(self):
        self.docker.return_value = json.dumps([self.stamp, "", "sha256:"+"c"*64]).encode()
        with self.assertRaises(self.lab.runtime.flow.Blocked) as error:
            self.installed()
        self.assertEqual(error.exception.args, ("mcp", "RECEIPT"))

    def test_missing_receipt(self):
        (Path(self.app["journal"])/self.stamp/"receipt.json").unlink()
        with self.assertRaises(self.lab.runtime.flow.Blocked) as error:
            self.installed()
        self.assertEqual(error.exception.args, ("mcp", "RECEIPT"))

    def test_exclusive_executor_and_cleanup(self):
        with ExitStack() as other, self.assertRaisesRegex(ValueError, "A2_EXISTS"):
            self.lab.reserve_executor(other)
        self.assertEqual(self.installed(), self.image)
        self.cleanup.close()
        self.assertFalse(self.root.exists())


class References(unittest.TestCase):
    def test_local_module_exports(self):
        # Check the shipped programs without importing Linux-only workers here.
        import symtable
        trees, exports = {}, {}
        for file in HERE.glob("*.py"):
            if file.stem.startswith("test_"):
                continue
            source = file.read_text("utf8")
            tree = trees[file.stem] = ast.parse(source)
            symbols = symtable.symtable(source, str(file), "exec")
            exports[file.stem] = {s.get_name() for s in symbols.get_symbols()
                                  if s.is_assigned() or s.is_imported() or s.is_declared_global()}
            for node in ast.walk(tree):
                if isinstance(node, ast.Global):
                    exports[file.stem].update(node.names)
        for name, tree in trees.items():
            aliases = {}
            for node in ast.walk(tree):
                if not isinstance(node, (ast.Import, ast.ImportFrom)):
                    continue
                parent = getattr(node, "module", None)
                for item in node.names:
                    if parent in exports:
                        self.assertIn(item.name, exports[parent], (name, node.lineno, parent))
                    if parent in (None, "tools.cert_autorenew") and item.name in exports:
                        aliases[item.asname or item.name] = item.name
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    module = aliases.get(node.value.id)
                    if module:
                        self.assertIn(node.attr, exports[module], (name, node.lineno, module, node.attr))
