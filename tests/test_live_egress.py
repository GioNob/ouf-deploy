"""Offline contracts. The materializer tests require task 924 on PYTHONPATH."""
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

from tools.ontopia_egress import certificates as c, fence, gateway, live, private_bridge as net
from tools.cert_autorenew import adapters, identity

EXAMPLE = Path(__file__).resolve().parents[1]/"ops/live-catalog.example.json"


class Live(unittest.TestCase):
    def setUp(self):
        self.config = live.read(EXAMPLE)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(fence, "run", side_effect=AssertionError))

    def test_absence(self):
        with patch.object(live, "ROOT", self.root/"absent"), patch.object(c, "renew") as renew:
            self.assertEqual(live.run("refresh"), {"enabled": False})
            self.assertEqual(live.run("plan", {}), {"enabled": False})
            self.assertEqual(live.run("apply", {}), {"enabled": False})
            self.assertEqual(c.rows({}, self.root), {})
            self.assertEqual(live.run("remove"), {"removed": True})
            renew.assert_not_called()

    def test_private_bridge(self):
        gw, port = net.peers(self.config)
        rules = net.rules(self.config)
        self.assertIn(f"ip saddr {gw} ip daddr {port} tcp dport 8443 ct direction original", rules)
        self.assertIn(f"ip saddr {port} ip daddr {gw} tcp sport 8443 ct direction reply ct state established", rules)
        self.assertIn(f"ip saddr {port} ct direction original ip daddr @allowed tcp dport 443", rules)
        self.assertEqual(rules.count(" accept\n"), 4)
        args = net.port_command(self.config)
        self.assertEqual(args.count("--network"), 1)
        self.assertNotIn("--publish", args)
        self.assertIn("--restart=no", args)
        self.assertEqual(gateway.binding(self.config)["liveCatalog"]["peerAddress"], port)

    def test_fresh_kernel_loads_the_bridge_filter(self):
        # No distribution loads it at boot. A refresh does, a check never does.
        with tempfile.TemporaryDirectory() as tmp:
            hook, calls = Path(tmp)/"hook", []

            def load(*args):
                calls.append(args)
                hook.write_text("1\n")

            with patch.object(net, "BRIDGE_HOOK", hook), patch.object(fence, "run", load):
                with self.assertRaisesRegex(ValueError, "bridge filtering"):
                    net.bridge_filter()
                self.assertEqual(calls, [])
                net.bridge_filter(load=True)
                net.bridge_filter(load=True)
                net.bridge_filter()
                self.assertEqual(calls, [("modprobe", "br_netfilter")])
                hook.write_text("0\n")  # An explicit choice of the site stays.
                with self.assertRaisesRegex(ValueError, "bridge filtering"):
                    net.bridge_filter(load=True)
                self.assertEqual(len(calls), 1)

    def test_interrupted_start_leaves_no_half_directory(self):
        state, quota = self.root/"state", self.root/"quota"
        with patch.object(net, "STATE", state), patch.object(net, "QUOTA", quota), \
                patch.object(live.adapters, "guard"), patch.object(live.adapters, "sync"), \
                patch.object(live.f, "require"), patch.object(os, "chown", create=True) as owner:
            owner.side_effect = [None, OSError]
            with self.assertRaises(OSError):
                live.storage(self.config)
            self.assertTrue(state.exists())
            self.assertFalse(quota.exists())
            owner.side_effect = None
            with patch.object(live.adapters, "atomic", lambda path, data, uid: path.write_bytes(data)):
                live.storage(self.config)
            self.assertEqual((quota/"window").read_bytes(), b"0 0\n")

    def test_fence_is_never_created_with_its_body(self):
        # nft 1.0.9 accepts "create table" with a body and drops the body silently.
        for text in (net.rules(self.config), net.rules(self.config, True),
                     fence.rules(self.config["fence"], {}, True)):
            create, body = text[text.index("create table"):].split("\n", 1)
            self.assertRegex(create, r'^create table inet \w+ \{ comment "[\w-]+"; \}$')
            self.assertTrue(body.startswith("table inet "+fence.TABLE+" {"))
            self.assertIn("chain outbound", body)

    def test_optional_plan(self):
        source = os.environ.get("OUF_GATEWAY_SOURCE")
        if source:
            from scripts.a5.consegna import CATALOG_SOURCES
            # Prove the subset shipped on A5, without importing from the full checkout.
            for relative in CATALOG_SOURCES:
                target = self.root/relative
                target.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(Path(source)/relative, target)
            self.enterContext(patch.object(sys, "path", [*sys.path, str(self.root)]))
        try:
            from tools import materialize_live_catalog
        except ImportError:
            if source:
                raise
            self.skipTest("Gateway bundle not on PYTHONPATH")
        with patch.object(gateway, "secret", side_effect=AssertionError):
            before = gateway.plan(self.config)
            entries = self.config["fence"]["catalogs"]
            entries.append(dict(entries[0], id="two", order=2, baseUrl="https://two.example"))
            self.config["semantic"]["two"] = self.config["semantic"]["one"]
            after = gateway.plan(self.config)
            self.assertEqual(after["sources"], {"one": "one.example", "two": "two.example"})
            self.assertEqual(before["route"], after["route"])
            self.assertNotIn("Secret", json.dumps(after))
            from tools import live_catalog as port
            from urllib.parse import urlencode
            path = self.root/"quota.sqlite"
            now = 1000
            service = port.Service(entries, path, lambda: now)
            self.assertEqual([row["id"] for row in json.loads(service.handle("GET", "/catalogs", b"").body)],
                             ["one", "two"])
            def fetch(name):
                query = urlencode(dict(uri=self.config["semantic"][name]["probe-resource"]))
                return service.handle("GET", "/catalogs/"+name+"/fetch?"+query, b"")
            accepted = port.relay.ProviderResponse(b"ok", "text/turtle", "OUTGOING_ASSERTED_SUBJECT_TRIPLES")
            with patch.object(port.relay, "send_fetch", side_effect=[
                    port.relay.ProviderHTTPError(429, "20"), accepted, accepted]) as send:
                self.assertEqual(fetch("one").status, 429)
                service = port.Service(entries, path, lambda: now)
                self.assertEqual(fetch("one").status, 429)
                self.assertEqual(fetch("two").status, 200)
                now += 20
                self.assertEqual(fetch("one").status, 200)
                self.assertEqual(send.call_count, 3)
            entries[1]["profile"] = "unknown"
            with self.assertRaises(ValueError):
                gateway.plan(self.config)

    def test_failed_renewal_closes_only_port(self):
        with patch.object(live, "ROOT", self.root), patch.object(net, "prepare"), patch.object(gateway, "render", return_value={}), \
                patch.object(net, "owned", return_value=None), \
                patch.object(net, "activate") as start, patch.object(net, "stop_port") as stop, \
                patch.object(c, "renew", side_effect=ValueError), redirect_stderr(io.StringIO()) as out:
            for _ in range(2):
                with self.assertRaises(ValueError):
                    live.ensure(self.config)
            start.assert_not_called()
            self.assertEqual(stop.call_count, 2)
            self.assertEqual(out.getvalue().count("AVVISO"), 1)

    def test_failed_update_redeploys_saved_catalogs(self):
        old = live.read(EXAMPLE)
        self.config["fence"]["catalogs"][0]["name"] = "Updated"
        path = self.root/"current"
        adapters.save(path, old)
        with patch.object(live, "CURRENT", path), patch.object(live, "PENDING", self.root/"pending"), \
                patch.object(live, "owner", return_value=old), patch.object(live, "preflight"), \
                patch.object(gateway, "render"), patch.object(live, "deploy", side_effect=[OSError, {}]) as deploy:
            with self.assertRaises(OSError):
                live.apply(self.config)
            self.assertEqual(deploy.call_args.args[0], old)
            self.assertEqual(live.read(path), old)
            self.assertFalse(live.PENDING.exists())

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_real_pairs_renew_and_recover(self):
        # Exercise the actual issuer, inventory, manager, publication and EKU.
        # Only Linux ownership, the issue process boundary and APISIX are simulated.
        self.enterContext(patch.object(sys, "path", sys.path.copy()))
        from tools.cert_autorenew import issue

        def sign(pair, job):
            issue.stage(pair.issuer, pair.issuer, job["ca"], job["attempt"], job["role"],
                        *job["names"], uri=job["uri"], days=job["days"], usage=job["usage"])

        if os.name == "nt":
            def openssl(label, *args, data=b""):
                return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True)
            self.enterContext(patch.object(issue.certs, "ssl", openssl))
            self.enterContext(patch.object(issue, "sync_dir"))
            self.enterContext(patch.object(os, "fsync"))
            run = adapters.run
            self.enterContext(patch.object(adapters, "run", lambda *cmd: run(
                *(os.devnull if arg == "/dev/null" else arg for arg in cmd))))
        self.enterContext(patch.object(c.Pair, "sign", sign))
        self.enterContext(patch.object(os, "fchown", create=True))
        self.enterContext(patch.object(adapters, "guard"))
        trust = self.root/"trust.pem"
        trust.write_bytes(b"fixture")
        self.config["gateway"]["trust"] = str(trust)
        c.initialize(self.config, self.root)
        prove = Mock()
        c.renew(self.config, self.root, prove)
        self.assertEqual(prove.call_count, 2)
        server, client = self.root/"tls/server.pem", self.root/"catalog/client.pem"
        first, second = identity.fingerprint(server), identity.fingerprint(client)
        self.assertNotEqual(c.digest(self.root/c.SERVER/"ca.pem"), c.digest(self.root/c.CLIENT/"ca.pem"))
        with self.assertRaises(subprocess.CalledProcessError):
            identity.validate(c.rows(self.config, self.root)[c.CLIENT], server)
        c.renew(self.config, self.root, prove, c.CLIENT)
        self.assertEqual(identity.fingerprint(server), first)
        self.assertNotEqual(identity.fingerprint(client), second)
        c.renew(self.config, self.root, prove, c.SERVER)
        self.assertNotEqual(identity.fingerprint(server), first)
        self.assertEqual(prove.call_count, 4)
        with patch.object(c.Pair, "sign", side_effect=OSError):
            with self.assertRaises(RuntimeError):
                c.renew(self.config, self.root, prove, c.SERVER)
        with self.assertRaises(RuntimeError):
            c.renew(self.config, self.root, prove)
        self.assertEqual(prove.call_count, 4)
        now = time.time()
        with patch.object(time, "time", return_value=now+1000):
            c.renew(self.config, self.root, prove)
        self.assertEqual(prove.call_count, 5)
        # Both enter their normal 30-day advance without a forced request.
        with patch.object(time, "time", return_value=now+61*86400):
            c.renew(self.config, self.root, prove)
        self.assertEqual(prove.call_count, 7)
        # A peer that is still starting costs seconds, not the renewal backoff.
        with patch.object(time, "time", return_value=now+62*86400):
            prove.side_effect = TimeoutError
            with self.assertRaises(RuntimeError):
                c.renew(self.config, self.root, prove, c.SERVER)
        self.assertEqual(prove.call_count, 9)
        prove.side_effect = None
        with patch.object(time, "time", return_value=now+62*86400+4):
            c.renew(self.config, self.root, prove)
        self.assertEqual(prove.call_count, 11)
        c.confirmed(self.root)
        # Reuse a disposable laboratory issuer. No site key is copied.
        from tools.cert_autorenew import table
        ca = self.root/c.SERVER
        leaf, key = self.root/"listener.pem", self.root/"listener.key"
        self.config["gateway"].update(hostname="catalog-lab", trust=str(ca/"ca.pem"),
                                      listener=str(leaf), key=str(key))
        with patch.object(table, "issuer_path", return_value=ca/"issuer.key"):
            c.listener(self.config, self.root)
            original = identity.fingerprint(leaf)
            c.listener(self.config, self.root)
            self.assertEqual(identity.fingerprint(leaf), original)
            end, = c.expiry.dates(leaf)
            with patch.object(time, "time", return_value=end):
                c.listener(self.config, self.root)
            self.assertNotEqual(identity.fingerprint(leaf), original)


if __name__ == "__main__":
    unittest.main()
