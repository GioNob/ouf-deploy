"""Prove locali della consegna. Nessun accesso a GitHub o al server."""
import contextlib
import io
import os
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.a5 import consegna as kit, diagnostics, ripresa, services


class Installazione(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=kit.REPO)))
        self.param = self.root/"parametri.json"
        self.param.write_bytes(kit.encode(kit.model()))

    def cli(self, *args, isolated=True):
        env = dict(PATH=str(self.root), PYTHONPATH=str(self.root), PYTHONUTF8="1",
                   PYTHONIOENCODING="utf-8", SYSTEMROOT=os.environ.get("SYSTEMROOT", ""))
        result = subprocess.run([sys.executable, *(["-I"] if isolated else []), "-X", "utf8", "-B",
                                 "scripts/a5/consegna.py", *args], cwd=kit.REPO,
                                env=env, capture_output=True, timeout=30)
        err = result.stderr.decode("utf8")
        self.assertEqual(result.returncode, 2, err)
        return err

    def test_github(self):
        p = kit.model()
        p["deploy"].update(repository="org/repo", reviewerIds=[22])
        self.param.write_bytes(kit.encode(p))
        # Il processo reale importa entrambi i moduli. Simuliamo solo git e gh.
        (self.root/"sitecustomize.py").write_text("""
import subprocess
def run(args, **kw):
    if args[0] == "git":
        return subprocess.CompletedProcess(args, 0, b"a"*40)
    assert args[:2] == ["gh", "api"]
    if args[-1] == "repos/org/repo":
        return subprocess.CompletedProcess(args, 0, b'{"id":1,"full_name":"org/repo","default_branch":"main"}')
    return subprocess.CompletedProcess(args, 1, b"", b"HTTP 404")
subprocess.run = run
""", encoding="utf8")
        err = self.cli("github", self.param, isolated=False)
        for part in ("A5_GITHUB", "ambiente ouf-vps-privileged assente",
                     "gh api --method PUT repos/org/repo/environments/ouf-vps-privileged",
                     "gh variable set OUF_RUNNER_LABEL -R org/repo",
                     "gh variable set OUF_INSTALL_ROUTES_SHA256 -R org/repo"):
            self.assertIn(part, err)

    def test_importa(self):
        source = self.root/"kit"
        source.mkdir()
        sums = source/kit.SUMS
        sums.write_bytes(b"")
        for pin, code, action in [("0"*64, "A5_VERSION_PIN", "confrontare"),
                                  (ripresa.digest(sums), "A5_VERSION", "ripristinare")]:
            with self.subTest(code=code):
                err = self.cli("importa", self.param, source, self.root/"dest", "--sha256", pin)
                self.assertIn(code+" ·", err)
                self.assertIn(action, err)

    def test_observer(self):
        for name in ("ouf_keycloak", "app_mcp", "evidence_udp", "postgres", "pg_monitor"):
            with self.subTest(name=name), self.assertRaisesRegex(kit.DeliveryError, "observer"):
                kit.validate(dict(kit.model(), observer=name))

    def test_controlli(self):
        host = object.__new__(services.Host)
        host.errors, host.waits = [], []
        host.state = host.plan = None
        def fail(exc):
            def check():
                raise exc
            return check
        host.check("rete", "Verificare le reti", fail(kit.Stop("riservato")))
        host.check("TLS", "Verificare i certificati", fail(ValueError("TLS_BLOCKED/riservato")))
        host.check("IAM", "Verificare la sessione", fail(ConnectionError("riservato")))
        host.preflight = lambda: host.errors + host.waits
        with self.assertRaises(kit.Stop) as caught:
            services.converge(host, False)
        msg = diagnostics.stop("servizi", caught.exception)
        for text in ("A5_CHECK", "rete", "Verificare le reti", "TLS_BLOCKED", "Verificare i certificati",
                     "A5_WAIT", "IAM", "Verificare la sessione"):
            self.assertIn(text, msg)
        self.assertNotIn("riservato", msg)
        self.assertEqual(len(host.waits), 1)

    def test_custodia(self):
        with patch.object(ripresa, "trusted", side_effect=ValueError("RESUME_CUSTODY")),                 patch.object(ripresa, "MARKER", self.param):
            with self.assertRaises(ValueError) as caught:
                ripresa.delivery_custody(self.root)
            msg = diagnostics.stop("consegna", caught.exception)
            self.assertIn("RESUME_CUSTODY", msg)
            self.assertIn("cp -R", msg)
            self.assertIn("mktemp -d", msg)

    def test_attesa_servizi(self):
        host = object.__new__(services.Host)
        host.errors, host.waits = [], []
        host.check("rete", "Verificare il collegamento",
                   Mock(side_effect=subprocess.CalledProcessError(75, "riservato")))
        host.check("IAM", "Verificare la sessione", Mock(side_effect=TimeoutError("riservato")))
        out = io.StringIO()
        with patch.object(sys, "platform", "linux"), patch.object(sys, "flags", Mock(isolated=1)), \
                patch.object(os, "geteuid", return_value=0, create=True), patch.object(os, "umask"), \
                patch.dict(sys.modules, fcntl=Mock(LOCK_EX=2, LOCK_NB=4)), \
                patch.object(os, "O_DIRECTORY", 0, create=True), patch.object(os, "O_NOFOLLOW", 0, create=True), \
                patch.object(os, "open"), patch.object(os, "close"), patch.object(services, "private"), \
                patch.object(services, "parameters", return_value=[]), patch.object(services, "Host", return_value=host), \
                contextlib.redirect_stderr(out):
            self.assertEqual(services.main(["runner", "servizi.json"]), 75)
        self.assertEqual(out.getvalue().count("A5_WAIT"), 2)
        self.assertIn("attendere", out.getvalue())
        self.assertIn("rete", out.getvalue())
        self.assertIn("IAM", out.getvalue())
        self.assertNotIn("riservato", out.getvalue())

    def test_prima_consegna(self):
        folder = self.root/"consegna"
        sums, launcher = folder/"SHA256SUMS", folder/"installa.sh"
        def entry(mode):
            return Mock(st_mode=mode, st_uid=1000, st_nlink=1)
        entries = {folder:entry(stat.S_IFDIR | 0o700), sums:entry(stat.S_IFREG | 0o664),
                   launcher:entry(stat.S_IFREG | 0o700)}
        def info(path):
            return entries.get(path, Mock(st_uid=0, st_mode=stat.S_IFDIR | 0o700))
        with patch.object(Path, "lstat", info), patch.object(os.path, "lexists", return_value=False) as exists, \
                patch.object(os, "geteuid", return_value=0, create=True), \
                patch.object(os, "O_DIRECTORY", 0, create=True), patch.object(os, "O_NONBLOCK", 0, create=True), \
                patch.object(os, "O_NOFOLLOW", 0, create=True), patch.object(os, "close"), \
                patch.object(os, "open", side_effect=lambda path, flags: path), patch.object(os, "fstat", info), \
                patch.object(os, "fchown", side_effect=lambda fd,u,g: setattr(entries[fd],"st_uid",u), create=True) as chown, \
                patch.object(os, "fchmod", side_effect=lambda fd,m: setattr(entries[fd],"st_mode",m), create=True):
            for mode, links, resume in ((stat.S_IFLNK,1,False), (stat.S_IFREG,2,False), (stat.S_IFREG,1,True)):
                entries[launcher] = entry(mode | 0o700)
                entries[launcher].st_nlink = links
                exists.return_value = resume
                with self.assertRaisesRegex(ValueError, "RESUME_CUSTODY"):
                    ripresa.delivery_custody(folder)
                chown.assert_not_called()
            exists.return_value = False
            ripresa.delivery_custody(folder)
            self.assertEqual(chown.call_count, 3)
            self.assertEqual(entries[sums].st_mode, 0o600)
            ripresa.delivery_custody(folder)
            self.assertEqual(chown.call_count, 3)

    def test_workflow(self):
        guide = (kit.REPO/"docs/INSTALLARE_OUF.md").read_text(encoding="utf8")
        self.assertIn(ripresa.CUSTODY_COPY, guide)
        for line in guide.splitlines():
            if line.startswith("gh workflow run "):
                self.assertIn(' -R "${REPO:?}"', line)
