"""D-213 policy delivery. No sockets or credentials."""
import copy
from datetime import datetime, timedelta, timezone
import json
from unittest.mock import patch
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
        self.db.update(active=copy.deepcopy(self.plan["bundle"]), closed=True, versions=count+1, drafts=[], roles=[],
                       bindings=[dict(tenant=self.plan["tenant"], issuer=self.plan["issuer"],
                                      role=ROLES["amministratore"], revision=0)])
        if count:
            self.db["roles"] = [dict(tenant=self.plan["tenant"],
                                     payload=self.plan["proposals"][0]["arguments"]["entries"][0]["roleCatalogue"])]
        self.db["active"]["version"] = count+1
        for step in self.plan["proposals"][:count]:
            self.db["active"]["grants"].extend(copy.deepcopy(step["members"]))

    def test_certificate_roles(self):
        self.a["certificateSettings"] = dict(enabled=True)
        self.a["clients"]["certificates"] = "app-cert"
        auth.compile_policy(self.site, self.plan)
        self.published(1)
        grants = self.db["active"]["grants"]
        self.assertEqual([g["servicePrincipalId"] for g in grants if g["capabilityId"] == auth.access.READ],
                         ["app-cert"])
        self.assertEqual([g["constraints"]["externalRoleRef"] for g in grants
                          if g["capabilityId"] == auth.access.MANAGE],
                         [ROLES["amministratore"]])

    def test_policy_watched_after_installation(self):
        watched = auth.access.installed_policy(self.plan)
        self.published(1)
        active = self.db["active"]
        catalogue = self.db["roles"][0]["payload"]
        self.assertEqual(watched, dict(target=self.plan["target"], bundle=active["bundleId"], version=active["version"],
                                       assignments=len(catalogue["assignments"]), grants=len(active["grants"])))

    def installed(self):
        from tools.site_profile import first_site
        from tools.module_release.contract import digest
        start = datetime(2032, 1, 1, 12, tzinfo=timezone.utc)
        self.site = first_site.issue(self.site, start)
        self.routes = auth.access.controls(self.site, auth.access.origins(self.site))["routes"]
        self.plan["routesSha256"] = digest(self.routes)
        auth.compile_policy(self.site, self.plan)
        self.published(1)
        end = self.site["access"]["policyUntil"]
        def snapshot(day):
            now = start + timedelta(days=day)
            row = dict(auth.access.installed_policy(self.plan), complete=True, until=end,
                       completedAt=now.isoformat(), active=self.db["active"], roles=self.db["roles"],
                       bindings=self.db["bindings"])
            return now.timestamp(), copy.deepcopy(row)
        return snapshot

    def test_same_validity_for_every_authorization(self):
        for select in (lambda p: p["bundle"]["grants"][-1],
                       lambda p: p["proposals"][0]["members"][-1],
                       lambda p: p["proposals"][0]["arguments"]["entries"][0]["roleCatalogue"]["assignments"][0],
                       lambda p: p["proposals"][0]["arguments"]["entries"][1]["grant"]):
            plan = copy.deepcopy(self.plan)
            select(plan)["validUntil"] = "2030-01-01T00:00:00Z"
            with self.assertRaises(ValueError):
                next_action(plan, self.db, self.iam)

    def test_renewal_window_and_revocation(self):
        from scripts.a5 import policy
        snapshot = self.installed()
        def review(day):
            now, state = snapshot(day)
            return policy.observe(self.plan, state, self.routes, now)["review"]
        self.assertIsNone(review(59))
        card = review(60)
        self.assertFalse(card["enabled"])
        self.assertEqual(card["planSha256"], review(89)["planSha256"])
        now, state = snapshot(60 + 8/24)
        with self.assertRaises(ValueError):
            policy.candidate(card, self.plan, state, self.routes, now)
        card = review(89)
        self.assertIsNone(review(90))
        self.assertIsNone(review(91))
        now, state = snapshot(91)
        with self.assertRaises(ValueError):
            policy.candidate(card, self.plan, state, self.routes, now)
        for day in (89, 89.25):
            now, state = snapshot(day)
            draft = policy.candidate(card, self.plan, state, self.routes, now)
            self.assertFalse(draft["enabled"])
            end = now + 90*86400
            self.assertEqual([policy.expiry.instant(r["policyUntil"]) for r in draft["routes"]
                              if r["operation"] == "PREFLIGHT"], [end])
            for item in draft["policy"]["grants"] + draft["roles"][0]["payload"]["assignments"]:
                self.assertEqual(policy.expiry.instant(item["validFrom"]), now)
                self.assertEqual(policy.expiry.instant(item["validUntil"]), end)
            self.assertEqual(state, snapshot(day)[1])
            for change in (lambda s: s["active"]["grants"].pop(),
                           lambda s: s["active"]["grants"][0].update(servicePrincipalId="other"),
                           lambda s: s["roles"][0]["payload"]["assignments"].pop(),
                           lambda s: s["bindings"].clear(), lambda s: s.update(version=3)):
                altered = copy.deepcopy(state)
                change(altered)
                with self.assertRaises(ValueError):
                    policy.candidate(card, self.plan, altered, self.routes, now)

    def test_reader_is_bound_to_the_installed_plan(self):
        from scripts.a5 import policy
        from pathlib import PurePosixPath
        self.installed()
        inv = dict(root="/site", generation="test", policy=auth.access.installed_policy(self.plan),
                   policyUntil=self.site["access"]["policyUntil"])
        files = {"authorization.json": json.dumps(self.plan).encode(),
                 "tls.json": json.dumps(dict(inventory=inv)).encode()}
        pins = {k:policy.sha256(v).hexdigest() for k,v in files.items()}
        batch = dict(access=dict(files=pins), instanceReceipt=dict(planSha256="a"*64, journal="/journal"),
                     receipts=dict(onboarding=dict(role="reader")))
        def generate():
            return policy.unit(PurePosixPath("/site"), PurePosixPath("/code"), batch)
        with (patch.object(policy.expiry, "read", side_effect=lambda path: files[path.name]),
              patch.object(PurePosixPath, "mkdir", create=True),
              patch.object(policy.foundation, "put") as put):
            unit = generate()
            self.assertIn(b"WantedBy=ouf-certificati.service", unit)
            self.assertIn(b"Before=ouf-certificati.service", unit)
            source = json.loads(put.call_args.args[1])
            self.assertEqual(source["expected"]["policy"], inv["policy"])
            self.assertIn(policy.contract.digest(source).encode(), unit)
            files["authorization.json"] += b" "
            with self.assertRaises(ValueError):
                generate()

    def test_durable_observer_wait_and_reboot_after_expiry(self):
        from scripts.a5 import policy
        from tools.site_profile import expiry
        from tools.module_release.contract import digest
        snapshot = self.installed()
        journal = self.root/"journal"
        (journal/"policy").mkdir(parents=True)
        live = self.root/"servizi/live"
        live.mkdir(parents=True)
        (live/"authorization.json").write_text(json.dumps(self.plan))
        (self.root/"rotte.json").write_text(json.dumps(dict(routes=self.routes)))
        expected = auth.access.installed_policy(self.plan)
        cfg = dict(root=str(self.root), policyUntil=self.site["access"]["policyUntil"], policy=None, generation="test")
        binding = dict(generation="test", policy=expected, until=cfg["policyUntil"])
        source = dict(expected=binding, plan=digest(self.plan))
        (journal/"policy-source.json").write_text(json.dumps(source))
        for day, expected_state in ((0, "ACTIVE"), (60, "DECISION_REQUIRED"),
                                    (89, "DECISION_REQUIRED"), (91, "EXPIRED")):
            now, state = snapshot(day)
            if day == 91:
                with self.assertRaises(ValueError):
                    expiry.policy(cfg, now)
            with patch.object(policy, "read", return_value=state), patch.object(policy.time, "time", return_value=now):
                self.assertEqual(policy.refresh(source, journal), 0)
            end = expiry.policy(cfg, now)
            row = dict(until=cfg["policyUntil"], level=expiry.threshold(end-now))
            expiry.policy_notice(row, now)
            self.assertEqual(row["state"], expected_state)
            verified = journal/"policy/verified.json"
            last = verified.read_bytes()
            self.assertNotIn(b"servicePrincipalId", last)
            if day == 60:
                with patch.object(policy, "read", side_effect=TimeoutError):
                    self.assertEqual(policy.refresh(source, journal), 75)
                with self.assertRaises((ValueError, KeyError)):
                    expiry.policy(cfg, now)
                self.assertEqual(last, verified.read_bytes())
        state["active"]["grants"].pop()
        with patch.object(policy, "read", return_value=state), patch.object(policy.time, "time", return_value=now):
            self.assertEqual(policy.refresh(source, journal), 2)
        self.assertEqual(last, verified.read_bytes())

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

    def test_card_and_uncertain_post(self):
        self.published()
        card, = self.plan["proposals"]
        self.assertEqual(self.plan["confirmations"], 1)
        change = card["arguments"]
        self.assertEqual(change["operation"], "INSTALL_CSV_POLICY")
        self.assertEqual(len(change["entries"]), 11)
        self.assertEqual([x.get("grantId") for x in change["entries"][4:6]], ["csv-draft-v2", "csv-execution-v2"])
        self.assertTrue(all(x["reason"] for x in change["entries"]))
        post = self.advance()
        self.assertEqual(post["method"], "POST")
        self.assertEqual(post["body"], {"Arguments":change})
        self.assertEqual(post["headers"]["Idempotency-Key"][14], "4")
        self.assertEqual(self.advance(), post)
        self.record(post)
        self.assertEqual(self.advance()["method"], "GET")
        self.assertTrue(self.advance()["path"].endswith(self.q["id"]))

    def record(self, post):
        card = self.plan["proposals"][0]
        self.published(1)
        self.q = dict(id=str(uuid4()), tenant=self.plan["tenant"], base=post["policyRef"],
                      change=card["arguments"], policy=self.db["active"], hash="sha256:"+"a"*64,
                      state="PENDING", revision=0, key=post["headers"]["Idempotency-Key"])
        self.db["proposals"] = [self.q]
        self.published()
        self.status = dict(state="PENDING", proposalId=self.q["id"], revision=0,
                           approvalPath=auth.access.origins(self.site)["public"]+
                           "/trusted-human/authorization/?proposal="+self.q["id"])

    def current(self, **kw):
        active = self.db["active"]
        return next_action(self.plan,self.db,self.iam,dict(policy=active,
            policyRef=active["bundleId"]+":"+str(active["version"])), self.status, **kw)

    def test_decision_and_correction(self):
        self.published()
        post = self.advance()
        self.record(post)
        self.assertEqual(self.current()["approvalPath"], self.status["approvalPath"])
        self.q.update(state="REJECTED",revision=1)
        self.status.update(state="REJECTED",revision=1,reviewOutcome="CHANGES_REQUESTED",
                           feedback=dict(entry=4,comment="confirm\n$(exit)"))
        result = self.current()
        self.assertEqual(result["action"], "CHANGES_REQUESTED")
        self.assertEqual(result["untrustedFeedback"], self.status["feedback"])
        new = self.current(prepare_after=self.q["id"])
        self.assertNotEqual(new["headers"],post["headers"])
        self.assertEqual(self.current(prepare_after=self.q["id"]),new)

    def test_published_and_active(self):
        self.published()
        self.record(self.advance())
        self.published(1)
        self.assertNotEqual(self.advance()["action"],"ALIGNED")
        self.q.update(state="PUBLISHED",revision=1)
        self.status.update(state="PUBLISHED",revision=1,finalPolicyRef=self.plan["bundle"]["bundleId"]+":2")
        self.assertEqual(self.current()["action"],"ALIGNED")
        wrong = dict(policy=dict(self.db["active"], grants=[]), policyRef=self.status["finalPolicyRef"])
        with self.assertRaises(ValueError):
            next_action(self.plan, self.db, self.iam, wrong, self.status)
        self.db["active"]["grants"].pop()
        with self.assertRaises(ValueError):
            self.current()

    def test_post_lost_then_get_after_restart(self):
        from tools.site_profile import authorization_step as step
        from unittest.mock import Mock
        self.published()
        calls = []
        def send(url, method, headers, json):
            calls.append(method)
            if method == "POST":
                post = self.advance()
                self.assertEqual(headers, post["headers"])
                self.assertEqual(json, post["body"])
                self.record(post)
                raise TimeoutError
            if url.endswith("/active"):
                active = self.db["active"]
                body = dict(policy=active, policyRef=active["bundleId"]+":1")
            else:
                self.assertTrue(url.endswith(self.q["id"]))
                body = self.status
            return Mock(status_code=200, headers={}, **{"json.return_value":body})
        def request(action):
            return step.administrative(action, self.plan["publicOrigin"], lambda scopes:{}, send)
        path = self.root/"budget"
        with self.assertRaises(TimeoutError), step.wait_budget(path, now=10):
            step.advance(self.plan, lambda: self.db, self.iam, request)
        with step.wait_budget(path, now=16):
            action = step.advance(self.plan, lambda: self.db, self.iam, request)
        self.assertEqual(calls, ["GET","POST","GET","GET"])
        self.assertEqual(action["action"], "HUMAN_THS")

    def test_post_receipt_requires_get_and_snapshot(self):
        from tools.site_profile import authorization_step as step
        self.published()
        calls = []
        def request(action):
            calls.append(action["method"])
            if action["path"].endswith("/active"):
                return dict(policy=self.db["active"], policyRef=self.plan["bundle"]["bundleId"]+":1")
            if action["method"] == "POST":
                self.record(action)
                return dict(proposalId=self.q["id"])
            self.assertTrue(action["path"].endswith(self.q["id"]))
            return self.status
        action = step.advance(self.plan, lambda: self.db, self.iam, request)
        self.assertEqual(calls, ["GET", "POST", "GET"])
        self.assertEqual(action["action"], "HUMAN_THS")

    def test_no_new_key_on_iam_or_server_wait(self):
        self.published()
        post = self.advance()
        for unavailable in (None, {}, {"status":"RETRY"}, {"status":502,"headers":{"Retry-After":"bad"}}):
            with self.assertRaises(TimeoutError):
                next_action(self.plan,self.db,unavailable)
        self.assertEqual(self.advance(),post)

    def test_superseded_does_not_replay(self):
        self.published()
        post = self.advance()
        self.record(post)
        self.status = dict(status=409, body=dict(code="AUTH_ACTIVE_CHANGED_NEW_PROPOSAL_REQUIRED"))
        self.assertEqual(self.current()["action"], "NEW_PREPARATION_REQUIRED")

    def test_expired_and_untrusted_path(self):
        self.published()
        post = self.advance()
        self.record(post)
        self.status["approvalPath"] += "&other"
        with self.assertRaises(ValueError):
            self.current()
        self.status.update(state="EXPIRED")
        self.q.update(state="EXPIRED")
        self.assertEqual(self.current()["action"], "NEW_PREPARATION_REQUIRED")
        self.assertNotEqual(self.current(prepare_after=self.q["id"])["headers"],post["headers"])

    def test_persistent_wait(self):
        from tools.site_profile import authorization_step as step
        path = self.root/"wait"
        for code in range(500,600):
            with self.assertRaises(TimeoutError):
                step.http_result(code, "broken")
        with self.assertRaises(TimeoutError):
            with step.wait_budget(path, now=10):
                step.http_result(503,"31")
        with self.assertRaises(TimeoutError):
            with step.wait_budget(path, now=30):
                self.fail()
        with self.assertRaises(TimeoutError), step.wait_budget(path, now=41):
            step.http_result(599, "9"*5000)
        self.assertEqual(load(path), dict(start=10, waited=36, resume=46))
        with step.wait_budget(path, now=46):
            pass

    def test_generated_local_profile(self):
        del self.site["authorization"]
        batch = fixtures.Access.build(self)
        props = (self.stage/"onboarding.properties").read_text()
        for value in ("ouf.onboarding.row-control.enabled=true", "ouf.onboarding.row-control.routes-file=/csv/rotte.json",
                      "ouf.onboarding.row-model.enabled=true", "ouf.onboarding.row-model.v2-enabled=true",
                      "ouf.authorization.analysis-mandate.mcp-workload="+self.a["clients"]["mcp"]):
            self.assertIn(value, props)
        binds = batch["modules"]["onboarding"]["install"]["binds"]
        self.assertIn(("/csv/rotte.json","ro"), {(b["target"],b["mode"]) for b in binds})
        routes = load(self.stage/"rotte.json")["routes"]
        auth.check_routes(self.plan,routes)
        self.assertEqual({r["producer"] for r in routes}, {"ONBOARDING","AUTHORIZATION"})

    def test_route_bijection(self):
        auth.check_routes(self.plan, self.routes)
        for routes in (self.routes[1:], self.routes+self.routes[:1], self.routes+[dict(self.routes[0], scope="other")]):
            with self.assertRaises(ValueError):
                auth.check_routes(self.plan, routes)
        self.plan["proposals"][0]["members"].clear()
        with self.assertRaises(ValueError):
            auth.check_routes(self.plan, self.routes)

    def test_deny_escalation_or_missing_grant_for_every_principal(self):
        self.published(1)
        policy = self.db["active"]
        grants = policy["grants"]
        identities = set()
        for i, grant in enumerate(grants):
            identity = grant.get("servicePrincipalId") or grant["constraints"]["externalRoleRef"]
            identities.add(identity)
            with self.assertRaises(ValueError):
                check_policy(self.plan, dict(policy, grants=grants[:i]+grants[i+1:]), 2)
            extra = dict(grant, grantId="unexpected", capabilityId=auth.ADMIN)
            with self.assertRaises(ValueError):
                check_policy(self.plan, dict(policy, grants=grants+[extra]), 2)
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
        self.assertEqual(plan["confirmations"], 1)
        self.assertEqual(len(plan["proposals"][0]["arguments"]["entries"]), 11)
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

    @unittest.skipUnless(os.getenv("OUF_D213_ONBOARDING_PGSERVICE"), "PostgreSQL riservato all’architetto")
    def test_empty_onboarding_postgresql(self):
        """Read only, after migrations and before the first registration in the new lab."""
        import json
        import subprocess
        service = os.environ["OUF_D213_ONBOARDING_PGSERVICE"]
        self.assertRegex(service, r"^[A-Za-z0-9_-]+$")
        script = Path(__file__).parent/"integration/site_authorization.sql"
        result = subprocess.run(["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-d",
                                 "service="+service+" sslmode=verify-full connect_timeout=5", "-f", script],
                                capture_output=True, timeout=15, check=True)
        snapshot = json.loads(result.stdout)
        self.assertTrue(snapshot["marker"].startswith("module-bootstrap/"))
        self.assertFalse(snapshot["closed"])
        self.assertEqual(snapshot["versions"], 0)
        self.assertIsNone(snapshot["active"])
        self.assertTrue(all(not snapshot[k] for k in ("bindings","roles","drafts","proposals")))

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
        self.published()
        self.record(self.advance())
        self.published(1)
        self.q.update(state="PUBLISHED",revision=1)
        self.status.update(state="PUBLISHED",revision=1,finalPolicyRef=self.plan["bundle"]["bundleId"]+":2")
        write("status",self.status)
        write("authorization.json", self.plan)
        write("d213.json", dict(access=dict(files={"authorization.json": auth.sha(json.dumps(self.plan))})))
        write("db", self.db)
        write("iam", self.iam)
        args = [str(self.root), str(self.root / "db"), str(self.root / "iam")]
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            from unittest.mock import patch
            with patch.object(cli.time, "time", return_value=100):
                self.assertEqual(cli.main(args), 75)
            write("active", dict(policy=self.db["active"], policyRef=self.db["active"]["bundleId"]+":2"))
            args.extend(["--status",str(self.root/"status"),"--active", str(self.root / "active")])
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["action"], "ALIGNED")
            write("authorization.json", {})
            self.assertEqual(cli.main(args), 2)
