"""D-213 policy delivery. No sockets or credentials."""
import copy
import os
from pathlib import Path
import unittest
from uuid import uuid4

import test_site_access as fixtures
from tools.row_model_profiles import load
from tools.site_profile import authorization as auth
from tools.site_profile.authorization_step import check_policy, next_action

ROLES = dict(titolare="csv", vocabolari="esperto", openData="csv",
             scadenza="archivio", amministratore="custode", lettore="lettura")


class Authorization(unittest.TestCase):
    def setUp(self):
        fixtures.Access.setUp(self)
        self.site["authorization"] = dict(roles=ROLES.copy())
        self.plan = dict(tenant=self.site["tenant"], roles=ROLES, issuer="https://iam.example",
                         clients=self.a["clients"], registrations=[], target=dict(database="new"))
        auth.compile_policy(self.site, self.plan)
        self.routes = auth.access.controls(self.site, auth.access.origins(self.site))["routes"]
        self.iam = dict(issuer=self.plan["issuer"], bootstrap=True, roles=list(set(ROLES.values())))
        self.db = dict(database="new", closed=False, versions=0, bindings=[], registered=[],
                       active=None, roles=[], drafts=[], proposals=[])

    def advance(self):
        return next_action(self.plan, self.db, self.iam)

    def published(self, count=0):
        self.iam["bootstrap"] = False
        self.db.update(active=copy.deepcopy(self.plan["bundle"]), closed=True, versions=count+1, drafts=[],
                       bindings=[dict(tenant=self.plan["tenant"], issuer=self.plan["issuer"],
                                      role=ROLES["amministratore"], revision=0)])
        if count:
            self.db["roles"] = [dict(tenant=self.plan["tenant"],
                                     payload=self.plan["proposals"][0]["arguments"]["roleCatalogue"])]
        self.db["active"]["version"] = count+1
        for step in self.plan["proposals"][:count]:
            self.db["active"]["grants"].extend(copy.deepcopy(step["members"]))

    def test_certificate_roles(self):
        self.a["certificateSettings"] = dict(enabled=True)
        self.a["clients"]["certificates"] = "app-cert"
        auth.compile_policy(self.site, self.plan)
        self.published(11)
        grants = self.db["active"]["grants"]
        self.assertEqual([g["servicePrincipalId"] for g in grants if g["capabilityId"] == auth.access.READ],
                         ["app-cert"])
        self.assertEqual([g["constraints"]["externalRoleRef"] for g in grants
                          if g["capabilityId"] == auth.access.MANAGE],
                         [ROLES["amministratore"]])

    def test_draft_recovery_and_latch(self):
        self.assertEqual(self.advance()["action"], "CREATE_DRAFT")
        self.db["drafts"] = [dict(tenant=self.plan["tenant"], base="NONE", policy=self.plan["bundle"],
                                 id=str(uuid4()), revision=0)]
        result = self.advance()
        self.assertEqual(result["action"], "HUMAN_PUBLISH")
        self.assertEqual(result["headers"], {"If-Match": '"0"'})
        self.assertEqual(result, self.advance())
        self.db["closed"] = True
        with self.assertRaises(TimeoutError):
            self.advance()
        self.published()
        self.iam["bootstrap"] = True
        self.assertEqual(self.advance()["action"], "REMOVE_TEMPORARY_SCOPE")

    def test_no_blind_registration(self):
        item = dict(ownerRef="authorization", descriptor=dict(capabilityId=auth.ADMIN))
        self.plan["registrations"] = [item]
        self.assertEqual(self.advance()["bodies"], [item])
        self.db["registered"] = [dict(item, ownerRef="other")]
        with self.assertRaisesRegex(ValueError, "Collisione"):
            self.advance()
        self.db["registered"] = [item]
        self.assertEqual(self.advance()["action"], "CREATE_DRAFT")

    def test_each_prefix_and_replay(self):
        for i, step in enumerate(self.plan["proposals"]):
            self.published(i)
            result = self.advance()
            self.assertEqual(result["action"], "PROPOSE")
            self.assertEqual(result, self.advance())
            self.assertEqual(result["sha256"], auth.digest(step["arguments"]))
            self.assertEqual(result["arguments"]["commandKey"][14], "4")
        self.published(11)
        self.assertEqual(self.advance()["action"], "ALIGNED")
        self.assertEqual(self.advance(), self.advance())

    def test_pending_expired_rejected(self):
        self.published(1)
        result = self.advance()
        change = self.plan["proposals"][1]
        proposed = copy.deepcopy(self.db["active"])
        proposed["version"] += 1
        proposed["grants"].extend(change["members"])
        pending = dict(tenant=self.plan["tenant"], id=str(uuid4()), state="PENDING", revision=0,
                       base=result["policyRef"], change=change["arguments"], policy=proposed, hash="sha256:"+"a"*64)
        self.db["proposals"] = [pending]
        self.assertEqual(self.advance()["action"], "HUMAN_THS")
        self.assertNotIn("confirm", str(self.advance()))
        pending["state"] = "EXPIRED"
        self.assertNotEqual(self.advance()["arguments"]["commandKey"], result["arguments"]["commandKey"])
        pending["state"] = "REJECTED"
        with self.assertRaises(ValueError):
            self.advance()

    def test_route_bijection(self):
        auth.check_routes(self.plan, self.routes)
        for routes in (self.routes[1:], self.routes+self.routes[:1], self.routes+[dict(self.routes[0], scope="other")]):
            with self.assertRaises(ValueError):
                auth.check_routes(self.plan, routes)
        self.plan["proposals"][5]["members"].pop(0)
        with self.assertRaises(ValueError):
            auth.check_routes(self.plan, self.routes)

    def test_deny_escalation_or_missing_grant_for_every_principal(self):
        self.published(11)
        policy = self.db["active"]
        grants = policy["grants"]
        identities = set()
        for i, grant in enumerate(grants):
            identity = grant.get("servicePrincipalId") or grant["constraints"]["externalRoleRef"]
            identities.add(identity)
            with self.assertRaises(ValueError):
                check_policy(self.plan, dict(policy, grants=grants[:i]+grants[i+1:]), 12)
            extra = dict(grant, grantId="unexpected", capabilityId=auth.ADMIN)
            with self.assertRaises(ValueError):
                check_policy(self.plan, dict(policy, grants=grants+[extra]), 12)
        self.assertEqual(identities, set(ROLES.values()) | {self.a["clients"][r] for r in
                         ("mcp", "semantic", "onboarding", "authorization", "udp", "ingestion")})
        grants[-1]["constraints"].pop("resourceType")
        with self.assertRaises(ValueError):
            self.advance()

    def test_retry_and_wrong_target(self):
        self.published()
        self.db["versions"] += 1
        with self.assertRaises(TimeoutError):
            self.advance()
        self.db["database"] = "old"
        with self.assertRaises(ValueError):
            self.advance()
        self.iam = None
        with self.assertRaises(TimeoutError):
            self.advance()

    def test_inseparable_publisher(self):
        self.site["authorization"]["roles"]["openData"] = "other"
        with self.assertRaisesRegex(ValueError, "inseparabili"):
            auth.prepare(self.site, None, None, None)

    @unittest.skipUnless(os.getenv("OUF_AUTHORIZATION_SOURCES"), "Three read-only checkouts")
    def test_bootstrap(self):
        sources = list(map(Path, os.environ["OUF_AUTHORIZATION_SOURCES"].split(os.pathsep)))
        matrix = load(sources[2] / "contracts/ouf.codelist-exchange.v1/routes.json")
        root = self.root / "real"
        root.mkdir()
        site = fixtures.synthetic(root, matrix)
        site["authorization"] = dict(roles=ROLES)
        batch = fixtures.d213.build(site, root, self.stage, sources)
        plan = load(self.stage / "authorization.json")
        self.assertIn("authorization.json", batch["access"]["files"])
        self.assertEqual(plan["confirmations"], 11)
        self.assertEqual([len(s["members"]) for s in plan["proposals"][4:6]], [5, 27])
        self.assertIn("ouf.authorization.bootstrap.superadmin-role=custode",
                      (self.stage / "onboarding.properties").read_text())
        self.assertFalse(auth.THS_ONLY.intersection(plan["scopes"]["human"]))
        self.assertTrue(auth.THS_ONLY.issubset(plan["scopes"]["ths"]))
        self.assertNotIn(auth.BOOT, str(plan["scopes"]))
        self.assertNotIn("ouf.source.api.cadence.set", str(plan))
        self.assertIsNone(plan["target"])
        self.assertEqual(len(matrix["routes"]), 48)
        again = root / "again"
        again.mkdir()
        fixtures.d213.build(site, root, again, sources)
        self.assertEqual(plan, load(again / "authorization.json"))

    def test_keycloak_projection(self):
        from integration.site_authorization_iam import project

        self.plan["scopes"] = {"human": ["mcp.connect"], "ths": sorted(auth.THS_ONLY)}
        clients = {c: str(uuid4()) for c in self.plan["clients"].values()}
        optional = {clients[c]: list(self.plan["scopes"].get(k, [])) for k, c in self.plan["clients"].items()}

        attributes = {}
        def get(path, fields, query=None):
            if path == "roles":
                return [{"name": query.split("=")[1]}]
            if path == "clients":
                name = query.split("=")[1]
                return [dict(clientId=name, id=clients[name], enabled=True, attributes=attributes)]
            if path.endswith("default-client-scopes"):
                return []
            return [dict(name=v) for v in optional[path.split("/")[1]]]

        chat = optional[clients[self.plan["clients"]["human"]]]
        chat.append(auth.BOOT)
        self.assertTrue(project(self.plan, get)["bootstrap"])
        chat.remove(auth.BOOT)
        self.assertFalse(project(self.plan, get)["bootstrap"])
        attributes["tls.client.certificate.bound.access.tokens"] = "true"
        with self.assertRaises(ValueError):
            project(self.plan, get)
        attributes.clear()
        chat.append("codelist.doubt.read")
        with self.assertRaises(ValueError):
            project(self.plan, get)
        chat.clear()
        with self.assertRaises(TimeoutError):
            project(self.plan, get)

    def test_delayed_active(self):
        self.published()
        with self.assertRaises(TimeoutError):
            next_action(self.plan, self.db, self.iam, {"policy": {"version": 0}})

    def test_cli_snapshot(self):
        import json
        import io
        from contextlib import redirect_stdout, redirect_stderr
        from tools.site_profile import authorization_step as cli

        def write(name, obj):
            (self.root / name).write_text(json.dumps(obj), encoding="utf-8")
        self.published(11)
        write("authorization.json", self.plan)
        write("d213.json", dict(access=dict(files={"authorization.json": auth.sha(json.dumps(self.plan))})))
        write("db", self.db)
        write("iam", self.iam)
        args = [str(self.root), str(self.root / "db"), str(self.root / "iam")]
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(args), 75)
            write("active", dict(policy=self.db["active"], policyRef=self.db["active"]["bundleId"]+":12"))
            args.extend(["--active", str(self.root / "active")])
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["action"], "ALIGNED")
            write("authorization.json", {})
            self.assertEqual(cli.main(args), 2)
