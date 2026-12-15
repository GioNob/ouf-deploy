"""Synthetic tokens, real RSA signatures, simulated HTTP and Keycloak."""
from base64 import urlsafe_b64encode
from copy import deepcopy
import json
import ssl
import time
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from site_profile_fixture import v1, sha
from tools.iam_conformance import suite, keycloak


def encode(data):
    return urlsafe_b64encode(data).rstrip(b"=").decode()


def bindings(site):
    first = next(iter(site["tenants"]))
    second = first + "-second"
    site["tenants"][second] = deepcopy(site["tenants"][first])
    iam = site["iam"]
    clients = iam["clients"]
    # A second declared client in a different tenant, without changing module dependencies.
    clients["peer"] = dict(clients["mcp"], clientId="peer", secretRef="ref:peer", claims={"tenant": second})
    cases = {}
    for key, client in clients.items():
        users = [{"sub": key + str(i), "mandate": key + "-case-" + str(i),
                  "tokenRef": "ref:sample/" + key + str(i)} for i in range(2)]
        cases[key] = {"tenant": client["claims"]["tenant"], "users": users, "denied": "private.write"}
    settings = {k: {"callbacks": ["gateway"] if k == "gateway" else [],
                    "serviceRoles": ["reader"] if k == "mcp" else [], "serviceAccount": k == "mcp"} for k in clients}
    return {"clients": settings, "cases": cases, "reader": "mcp", "ids": {}, "providerId": iam["providerId"],
            "adminRef": "ref:observation", "decisionEndpointId": "identity"}


def existing_ids(site, config):
    managed = deepcopy(site)
    managed["iam"]["kind"] = "keycloak-ouf"
    model = keycloak.representation(managed, config)
    ids = {"realm": model["id"]}
    for kind, group in (("role", model["roles"]["realm"]), ("scope", model["clientScopes"])):
        ids.update({kind + "/" + r["name"]: r["id"] for r in group})
    for key, client in zip(sorted(site["iam"]["clients"]), model["clients"]):
        ids["client/" + key] = client["id"]
        if client["serviceAccountsEnabled"]:
            ids["service/" + key] = next(u["id"] for u in model["users"]
                                         if u["serviceAccountClientId"] == client["clientId"])
        ids.update({"mapper/" + key + "/" + m["name"]: m["id"] for m in client["protocolMappers"]})
    config["ids"] = ids


class Probe:
    def __init__(self, iam, cases):
        self.iam, self.cases = iam, cases
        self.key = rsa.generate_private_key(65537, 2048)
        public = self.key.public_key().public_numbers()
        self.jwks = {"keys": [{"kid": "probe", "kty": "RSA", "alg": "RS256",
                                "e": encode(public.e.to_bytes(3, "big")), "n": encode(public.n.to_bytes(256, "big"))}]}
        self.metadata = {"issuer": iam["issuer"], "jwks_uri": iam["jwks"],
                         "token_endpoint": iam["tokenEndpoint"], "introspection_endpoint": iam["introspection"]}
        self.revoked, self.failure = False, ""
        self.expires = int(time.time()) + 600
        self.issue()

    def issue(self, change=None):
        self.tokens, self.docs = {}, {}
        head = encode(b'{"kid":"probe","alg":"RS256"}')
        for key, case in self.cases.items():
            c = self.iam["clients"][key]
            for i, user in enumerate(case["users"]):
                doc = {"iss": self.iam["issuer"], "sub": user["sub"], "exp": self.expires, "azp": c["clientId"],
                       "scope": " ".join(c["scopes"]), "aud": c["audience"], **c["claims"]}
                if change:
                    change(doc)
                message = head + "." + encode(json.dumps(doc).encode())
                sig = self.key.sign(message.encode(), padding.PKCS1v15(), hashes.SHA256())
                token = message + "." + encode(sig)
                self.tokens[user["tokenRef"]] = token
                self.docs[token] = (doc, i, user)

    def discovery(self):
        return self.metadata

    def keys(self):
        return self.jwks

    def bearer(self, ref):
        return self.tokens[ref]

    def introspect(self, client, token):
        doc, index, _ = self.docs[token]
        return dict(doc, active=not (self.revoked and index == 0 and self.failure != "stale"))

    def permits(self, token, mandate, tenant, permission):
        doc, index, user = self.docs[token]
        if self.revoked and index == 0:
            return self.failure == "revoked"
        if tenant != doc["tenant"]:
            return self.failure == "tenant"
        if mandate != user["mandate"]:
            return self.failure == "mandate"
        return self.failure == "excess" or permission in doc["scope"].split()


class Conformance(unittest.TestCase):
    def setUp(self):
        self.site = v1()
        self.iam = self.site["iam"]
        self.config = bindings(self.site)
        self.cases = self.config["cases"]
        self.p = Probe(self.iam, self.cases)

    def sample(self, active=None):
        return suite.sample(self.p, self.iam, self.cases, active=active)

    def test_signed_and_revoked(self):
        first = self.sample()
        self.p.revoked = True
        self.assertEqual(self.sample(first), dict(first, phase="revoked"))
        self.p.expires += 1
        self.p.issue()
        with self.assertRaisesRegex(ValueError, "IAM_TOKEN_DRIFT"):
            self.sample(first)

    def test_discovery_and_jwks(self):
        for field in self.p.metadata:
            with self.subTest(field=field), patch.dict(self.p.metadata, {field: "wrong"}), self.assertRaises(ValueError):
                self.sample()
        self.p.jwks["keys"] *= 2
        with self.assertRaisesRegex(ValueError, "IAM_JWKS"):
            self.sample()

    def test_signature_and_signed_lies(self):
        token = next(iter(self.p.tokens.values()))
        with patch.object(self.p, "bearer", return_value=token[:-5] + "aaaaA"), self.assertRaisesRegex(
                ValueError, "IAM_SIGNATURE"):
            self.sample()
        for code, change in (("AUDIENCE", lambda d: d.pop("aud")), ("ISSUER", lambda d: d.update(iss="wrong")),
                             ("EXPIRY", lambda d: d.update(exp=0)), ("TENANT", lambda d: d.update(tenant="other")),
                             ("SCOPE", lambda d: d.update(scope=d["scope"] + " extra")),
                             ("SUBJECT", lambda d: d.update(sub="other"))):
            self.p.issue(change)
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "IAM_" + code):
                self.sample()

    def test_refuse_permissions_or_ineffective_revocation(self):
        first = self.sample()
        for fault, code in (("excess", "EXCESS"), ("mandate", "MANDATE_SWAP"), ("tenant", "TENANT_SWAP"),
                            ("stale", "REVOCATION"), ("revoked", "PERMISSION")):
            self.p.revoked = fault in ("stale", "revoked")
            self.p.failure = fault
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "IAM_" + code):
                self.sample(first if self.p.revoked else None)

    def test_every_subject_mandate_tenant_in_both_phases(self):
        first = self.sample()
        users = [user for case in self.cases.values() for user in case["users"]]
        tenants = {case["tenant"] for case in self.cases.values()}
        for active in (None, first):
            self.p.revoked = bool(active)
            for cases in (self.cases, dict(reversed(self.cases.items()))):
                with patch.object(self.p, "permits", wraps=self.p.permits) as decisions:
                    suite.sample(self.p, self.iam, cases, active=active)
                expected = {(self.p.bearer(u["tokenRef"]), other["mandate"], tenant, permission)
                            for key, case in cases.items() for u in case["users"] for other in users
                            for tenant in tenants for permission in [*self.iam["clients"][key]["scopes"], case["denied"]]}
                self.assertEqual(len(decisions.call_args_list), len(expected))
                self.assertEqual({call.args for call in decisions.call_args_list}, expected)

    def test_same_index_foreign_grant_is_denied(self):
        first = self.sample()
        peer = self.cases["peer"]
        permits = self.p.permits

        def faulty(token, mandate, tenant, permission):
            _, index, user = self.p.docs[token]
            if (user == self.cases["mcp"]["users"][index] and tenant == peer["tenant"]
                    and mandate == peer["users"][index]["mandate"]):
                return True
            return permits(token, mandate, tenant, permission)

        with patch.object(self.p, "permits", faulty):
            for active in (None, first):
                self.p.revoked = bool(active)
                with self.subTest(revoked=bool(active)), self.assertRaisesRegex(ValueError, "IAM_MANDATE_SWAP"):
                    self.sample(active)

    def test_interface_uses_verified_https_and_no_write(self):
        self.iam["kind"] = "existing-iam"
        existing_ids(self.site, self.config)
        spec = dict(self.config, realm=keycloak.representation(self.site, self.config), iam=self.iam,
                    timeout=4, decision="https://controller.invalid/check")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        adapter = keycloak.Keycloak(spec, context, lambda ref: self.p.tokens.get(ref, "fixture"))
        wire = Mock()
        response = wire.getresponse.return_value
        response.status = 200

        def request(method, path, data, headers):
            if method == "POST":
                self.assertEqual(path, urlsplit(self.iam["introspection"]).path)
                reply = self.p.introspect({}, parse_qs(data.decode())["token"][0])
            elif path.startswith("/check?"):
                query = {k: v[0] for k, v in parse_qs(urlsplit(path).query).items()}
                reply = dict(query, allowed=self.p.permits(headers["Authorization"][7:], **query))
            else:
                reply = self.p.metadata if ".well-known" in path else self.p.jwks
            response.read.return_value = json.dumps(reply).encode()

        wire.request.side_effect = request
        with patch.object(keycloak.http.client, "HTTPSConnection", return_value=wire) as connection:
            self.assertEqual(suite.sample(adapter, self.iam, self.cases), self.sample())
            self.assertIs(connection.call_args.kwargs["context"], context)
            self.assertEqual(wire.close.call_count, wire.request.call_count)
            with self.assertRaisesRegex(ValueError, "IAM_READ_ONLY"):
                adapter.create(sha("plan"), self.fail)
            wire.request.side_effect = ssl.SSLError()
            with self.assertRaisesRegex(ValueError, "IAM_TLS"):
                adapter.keys()
            self.assertFalse(wire.connect.called)


class Admin(unittest.TestCase):
    def setUp(self):
        site = v1()
        policy = bindings(site)
        model = self.model = keycloak.representation(site, policy)
        spec = dict(policy, realm=model, iam=site["iam"], timeout=3)
        self.adapter = keycloak.Keycloak(spec, None, lambda ref: "synthetic-private")
        self.realm = dict(model, attributes={"ouf.plan": sha("plan")})
        self.rows = {}

    def read(self, url, headers):
        return deepcopy(self.rows[url.removeprefix(self.adapter.admin)])

    def populate(self):
        model = self.realm
        prefix = "/" + model["realm"]
        self.rows = {"": [model], prefix: model, prefix + "/client-scopes": model["clientScopes"]}
        for role in model["roles"]["realm"]:
            self.rows[prefix + "/roles-by-id/" + role["id"]] = role
        for client in model["clients"]:
            name = client["clientId"]
            self.rows[prefix + "/clients?clientId=" + name + "&search=false"] = [client]
            path = prefix + "/clients/" + client["id"]
            self.rows[path] = dict(client, protocolMappers=list(reversed(client["protocolMappers"])))
            if client["serviceAccountsEnabled"]:
                uid = model["users"][0]["id"]
                self.rows[path + "/service-account-user"] = dict(model["users"][0], id=uid)
                self.rows[prefix + "/users/" + uid + "/role-mappings/realm/composite"] = model["roles"]["realm"]

    def test_readback_and_homonym(self):
        self.populate()
        with patch.object(self.adapter, "request", self.read):
            self.assertEqual(self.adapter.inventory()["configurationSha256"], sha(self.model))
            listing = next(k for k in self.rows if "/clients?" in k)
            self.rows[listing] = [dict(self.rows[listing][0], id=str(UUID(int=4)))]
            with self.assertRaisesRegex(ValueError, "IAM_CLIENT_FOREIGN"):
                self.adapter.inventory()
            self.rows[""] = []
            self.assertEqual(self.adapter.inventory(), {})

    def test_replaced_service_account_with_same_roles(self):
        self.populate()
        path = next(k for k in self.rows if k.endswith("/service-account-user"))
        user = self.rows[path]
        roles = next(k for k in self.rows if "/users/" in k)
        replacement = str(UUID(int=92))
        self.rows[roles.replace(user["id"], replacement)] = self.rows[roles]
        user["id"] = replacement
        with patch.object(self.adapter, "request", self.read), self.assertRaisesRegex(ValueError, "IAM_SERVICE_ACCOUNT"):
            self.adapter.inventory()

    def test_single_import_after_guard(self):
        wire = Mock()
        wire.getresponse.return_value.status = 201
        wire.getresponse.return_value.read.return_value = b""
        order = []
        wire.connect.side_effect = lambda: order.append("tls")
        wire.request.side_effect = lambda *a: order.append("post")
        with patch.object(keycloak.http.client, "HTTPSConnection", return_value=wire):
            self.adapter.create(sha("intent"), lambda: order.append("guard"))
        self.assertEqual(order, ["tls", "guard", "post"])
        method, path, raw, _ = wire.request.call_args.args
        self.assertEqual((method, path), ("POST", "/admin/realms"))
        self.assertEqual(json.loads(raw)["clients"][0]["secret"], "synthetic-private")
        self.assertNotIn("synthetic-private", str(self.model))
