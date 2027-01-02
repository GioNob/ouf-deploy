"""The installed flow with disposable in-memory signing keys and no sockets."""
import base64
from contextlib import nullcontext, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
except ImportError:
    rsa = None

from tools import issuer_public_key as keys
from tools.site_profile import renewal, renew, renewal_state as state


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


@unittest.skipUnless(rsa, "cryptography for disposable signatures")
class Rotation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signers = {kid: rsa.generate_private_key(public_exponent=65537, key_size=2048) for kid in "AB"}

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now, self.lifetime = 1800000000, 900
        self.enterContext(patch.object(renewal.time, "time", side_effect=lambda: self.now))
        self.enterContext(patch.object(state, "clock", side_effect=lambda: (self.now, self.now, "boot")))
        self.root = self.base/"onboarding"
        self.root.mkdir()
        self.target = self.root/"catalog"
        self.key = self.base/"issuer.pem"
        self.profile = dict(issuer="https://issuer.test/realms/lab", client="onboarding", audience="gateway",
                            tenant="demo", gid=os.getgid() if os.name == "posix" else 10,
                            files={"catalog":"read"}, generation="test", directory=str(self.root),
                            credential=str(self.base/"clients/test"), interval=45, ca=str(self.base/"ca"),
                            endpoint="https://issuer.test/realms/lab/protocol/openid-connect/token",
                            keeper=dict(member="catalog", publicKeyFile=str(self.key)))
        self.kid, self.published, self.sign, self.offset = "A", "A", None, 0
        self.fetch = self.enterContext(patch.object(keys, "fetch", side_effect=self.jwks))
        self.grant = self.enterContext(patch.object(renewal, "grant", side_effect=self.issue))
        self.enterContext(patch.dict(sys.modules, {"tools.semantic_policy_token_owner.producer":
                          SimpleNamespace(protected_directory=lambda *a, **k: nullcontext())}))
        self.enterContext(patch.object(renew, "publish", side_effect=self.publish))

    def publish(self, target, token, gid, guard):
        guard()
        target.write_text(token, "ascii")

    def jwks(self, url, *_):
        self.assertEqual(url, self.profile["issuer"]+"/protocol/openid-connect/certs")
        rows = [dict(kid=k, kty="RSA", alg="RS256", use="sig",
                     n=b64(self.signers[k].public_key().public_numbers().n.to_bytes(256, "big")), e="AQAB")
                for k in self.published]
        return 200, None, json.dumps(dict(keys=rows)).encode()

    def issue(self, profile, scope, *_):
        claims = dict(typ="Bearer", iss=profile["issuer"], aud="gateway", azp="onboarding", sub="service",
                      tenant_id="demo", scope=scope, ouf_actor_type="SERVICE", iat=self.now+self.offset,
                      exp=self.now+self.offset+self.lifetime)
        value = ".".join(b64(json.dumps(part).encode()) for part in (dict(alg="RS256", kid=self.kid), claims))
        signature = self.signers[self.sign or self.kid].sign(value.encode(), padding.PKCS1v15(), hashes.SHA256())
        return value+"."+b64(signature), self.lifetime

    def cycle(self, expected=0, guard=lambda: True):
        self.assertEqual(renewal.cycle(self.profile, object(), guard), expected)
        return json.loads(state.record(self.profile, "catalog").read_bytes())

    def check_key(self, kid):
        self.assertEqual(self.key.read_bytes(), self.signers[kid].public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def test_renew_check_and_version(self):
        (self.root/"csv").mkdir()
        members = ["csv/"+renew.CHECK_SCOPE, renew.VERSION_FILE]
        self.profile["files"].update(dict.fromkeys(members, renew.CHECK_SCOPE))
        self.cycle()
        initial = [(self.root/k).read_bytes() for k in members]
        self.now += self.profile["interval"]
        self.cycle()
        for member, old in zip(members, initial):
            self.assertNotEqual((self.root/member).read_bytes(), old)
            record = json.loads(state.record(self.profile, member).read_bytes())
            self.assertEqual((record["state"], record["iat"]), ("CURRENT", self.now))

    def test_short_lifetime_renews_at_one_quarter(self):
        self.lifetime = 60
        row = self.cycle()
        self.assertEqual(row["next"], self.now+15)
        self.now += 14
        self.cycle()
        self.assertEqual(self.grant.call_count, 1)
        self.now += 1
        self.cycle()
        self.assertEqual(self.grant.call_count, 2)

    def test_initial_overlap_reversed_then_retirement_and_repair(self):
        self.published = "BA"
        self.assertEqual(self.cycle()["delay"], 45)
        self.check_key("A")
        self.now += 46
        self.published, self.kid = "AB", "B"
        self.cycle()
        self.check_key("B")
        self.now += 46
        self.published = "B"
        self.cycle()
        self.key.unlink()
        self.cycle()
        self.check_key("B")
        self.assertEqual(self.fetch.call_count, 4)

    def test_unknown_key_then_iam_outage_and_return(self):
        self.cycle()
        old = self.target.read_bytes()
        self.now += 46
        self.kid = "B"
        self.assertEqual(self.cycle(75)["reason"], "KEY")
        self.now += 10
        self.fetch.side_effect = TimeoutError
        self.assertEqual(self.cycle(75)["reason"], "IAM")
        self.check_key("A")
        self.assertEqual(old, self.target.read_bytes())
        self.now += 20
        self.published, self.fetch.side_effect = "AB", self.jwks
        self.cycle()
        self.check_key("B")

    def test_invalid_signature_even_with_known_kid_and_independent_peer(self):
        self.cycle()
        old = self.target.read_bytes()
        self.now += 46
        self.sign = "B"
        self.assertEqual(self.cycle(75)["reason"], "SIGNATURE")
        self.check_key("A")
        self.assertEqual(old, self.target.read_bytes())
        self.sign = None
        self.profile["files"]["other"] = "policy"
        def mixed(profile, scope, *args):
            if scope == "read":
                raise state.Retry("DENIED", refused=True)
            return self.issue(profile, scope, *args)
        self.grant.side_effect = mixed
        self.assertEqual(self.cycle(75)["state"], "REFUSED")
        self.assertTrue((self.root/"other").is_file())
        self.assertEqual(old, self.target.read_bytes())
        self.grant.side_effect = self.issue
        Path(self.profile["credential"]).parent.mkdir()
        Path(self.profile["credential"]).touch()
        self.cycle()

    def test_client_revocation_pauses_all_scopes_and_reopens_once(self):
        self.profile["files"]["other"] = "policy"
        self.grant.side_effect = state.Retry("CLIENT", refused=True)
        self.cycle(75)
        self.now += 60
        self.cycle(75)
        self.assertEqual(self.grant.call_count, 1)
        self.assertEqual(len(list(state.summaries(self.profile, "tokens-onboarding.json"))), 1)
        self.grant.side_effect = self.issue
        self.now += 4200
        self.cycle()
        self.assertEqual(self.grant.call_count, 3)
        self.assertTrue(all(ok for _, ok, _ in state.summaries(self.profile, "tokens-onboarding.json")))

    def test_late_grant_and_changed_input_cannot_replace(self):
        self.cycle()
        old = self.target.read_bytes()
        self.now += 46
        self.published, self.kid, self.offset = "AB", "B", -60
        self.assertEqual(self.cycle(75)["reason"], "STALE")
        self.now += 10
        self.offset = 0
        self.assertEqual(self.cycle(75, lambda: False)["reason"], "CHANGED")
        self.check_key("A")
        self.assertEqual(old, self.target.read_bytes())

    def test_retry_after_on_jwks_and_status_without_response(self):
        self.fetch.side_effect = lambda *_: (429, "1200", b"never-display")
        self.assertEqual(self.cycle(75)["delay"], 1200)
        self.now += 400
        self.cycle(75)
        self.assertEqual(self.grant.call_count, 1)
        path = self.base/"tokens-onboarding.json"
        path.write_text(json.dumps(self.profile))
        files = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()}
        batch = self.base/"d213.json"
        batch.write_text(json.dumps(dict(access=dict(files=files))))
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(state.status(self.base, hashlib.sha256(batch.read_bytes()).hexdigest()), 1)
        self.assertIn("chiave IAM", output.getvalue())
        self.assertEqual(output.getvalue().count("AVVISO"), 1)
        self.assertNotIn("never-display", output.getvalue())

    def test_collation_uses_live_jwks_only_for_overlapping_kid(self):
        from tools.collaudo.readers import verify_token
        from tools.collaudo.report import Drift
        self.published, self.kid = "BA", "B"
        with patch.object(keys.ssl, "create_default_context", return_value=object()):
            verify_token(self.issue(self.profile, "read")[0], self.profile, "read", self.key, self.now,
                         current_kid="A")
            self.sign = "A"
            with self.assertRaises(Drift):
                verify_token(self.issue(self.profile, "read")[0], self.profile, "read", self.key, self.now,
                             current_kid="A")

    def test_clock_ahead_and_failed_key_rename(self):
        self.cycle()
        first = self.target.read_bytes()
        self.now += 46
        self.published, self.kid, self.offset = "AB", "B", 300
        self.assertEqual(self.cycle(75)["reason"], "CLOCK")
        self.now += 10
        self.offset = 0
        replace = os.replace

        def fail_key(source, dest):
            if dest == self.key:
                raise OSError
            replace(source, dest)

        with patch.object(os, "replace", side_effect=fail_key):
            self.assertEqual(self.cycle(75)["reason"], "STORAGE")
        self.check_key("A")
        self.assertEqual(first, self.target.read_bytes())
        self.now += 20
        self.cycle()
        self.check_key("B")


class Trial(unittest.TestCase):
    def setUp(self):
        from tools.collaudo import rotation
        from tools.collaudo.wire import Patience
        from unittest.mock import Mock
        self.rotation, self.patience = rotation, Patience(seconds=1)
        self.src = SimpleNamespace(bench=True, base=Path("ouf-lab-test/new"), site=dict(
            realm="lab", tenant="lab", iamHost="iam.ouf-lab-test.test", domain="api.ouf-lab-test.test",
            access=dict(iamKind="keycloak-ouf", storage=dict(generation="ouf-lab-test"))))
        self.rows = []
        self.session = Mock(issuer="https://iam.ouf-lab-test.test/realms/lab")
        self.session.send.return_value.json.return_value = {"keys":[dict(kid=k, use="sig") for k in "AB"]}
        self.session.admin.side_effect = self.admin
        self.events = []
        self.enterContext(patch.object(rotation, "observe", side_effect=self.observe))

    def observe(self, src, kid):
        self.assertEqual(kid, "B" if self.rows else "A")
        self.events.append(kid)
        return kid.encode()

    def admin(self, path, method="GET", **kwargs):
        ident = "12345678-2222-4444-8888-222222222222"
        if path == "keys":
            active = "B" if self.rows else "A"
            rows = [dict(kid=active, providerId=ident if self.rows else "original", providerPriority=100)]
            return SimpleNamespace(json=lambda: dict(active=dict(RS256=active), keys=rows))
        if method == "POST":
            self.assertEqual(path, "components")
            self.rows.append(dict(kwargs["json"], id=ident))
        if method == "DELETE":
            self.assertEqual(path, "components/"+ident)
            self.rows.clear()
        return SimpleNamespace(json=lambda: self.rows)

    def test_restore_even_when_csv_fails(self):
        with self.assertRaises(InterruptedError):
            with self.rotation.rotation(self.src, self.session, self.patience) as kid:
                self.assertEqual(kid, "B")
                raise InterruptedError
        self.assertEqual(self.events, list("ABA"))
        self.assertFalse(self.rows)

    def test_unconfirmed_creation_is_reconciled_without_replaying(self):
        def ambiguous(path, method="GET", **kwargs):
            result = self.admin(path, method, **kwargs)
            if method == "POST":
                raise TimeoutError
            return result
        self.session.admin.side_effect = ambiguous
        with self.assertRaises(TimeoutError), self.rotation.rotation(self.src, self.session, self.patience):
            self.fail()
        self.assertFalse(self.rows)
        self.assertEqual(self.events, list("AA"))

    def test_no_rotation_outside_bench(self):
        from tools.collaudo.report import Drift
        self.src.bench = False
        with self.assertRaises(Drift), self.rotation.rotation(self.src, self.session, self.patience):
            self.fail()
        self.session.admin.assert_not_called()
