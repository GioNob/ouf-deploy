"""D-213 policy delivery. No sockets or credentials."""
import copy
from datetime import datetime, timedelta, timezone
import json
from unittest.mock import patch
import os
import re
import shutil
import tempfile
from pathlib import Path
import unittest
from uuid import uuid4

import test_site_access as fixtures
from tools.row_model_profiles import load
from tools.site_profile import permission
from tools.site_profile import authorization as auth
from tools.site_profile.authorization_step import check_policy, next_action

# CanonicalHash.of(PolicyBundle) computed by Onboarding (Java) on fixtures/published-policy.json.
PUBLISHED = "96e11f918e7fc9bf6b68347e9a638f112bf19581d54d70962b05737a6bfff03f"

ROLES = dict(titolare="csv", vocabolari="esperto", openData="csv",
             riferimenti="riferimenti", scadenza="archivio", amministratore="custode", lettore="lettura")


class Authorization(unittest.TestCase):
    def test_onboarding_policy_after_jsonb(self):
        # Onboarding a55c7f25 authorization-sdk/src/test/resources/permission-validity-v1.json
        # Identical to MCP 1387737 internal/authorization/testdata/permission-validity-v1.json.
        from scripts.a5 import policy
        vectors = load(Path(__file__).parent / "fixtures/permission-validity-v1.json")
        for vector in vectors:
            with self.subTest(vector=vector["name"]):
                # jsonb does not retain record property order.
                active = json.loads(json.dumps(json.loads(vector["canonical"]), sort_keys=True))
                plan = dict(self.plan, tenant="tenant-a", bundle=dict(active, version=1),
                            proposals=[dict(members=[])], routesSha256=policy.contract.digest([]))
                catalogue = dict(issuer=plan["issuer"], roles=[], assignments=[])
                row = dict(target=plan["target"], bundle="conformance", version=7, latest=7,
                           active=active, contentHash="sha256:" + vector["sha256"], closed=True,
                           completedAt=active["publishedAt"], roles=[dict(tenant="tenant-a", payload=catalogue)],
                           bindings=[dict(tenant="tenant-a", issuer=plan["issuer"], role="custode", revision=0)])
                now = policy.expiry.instant(row["completedAt"])
                result = policy.observe(plan, row, [], now)
                self.assertEqual(result["temporary"], [] if vector["name"] == "until-revoked"
                                 else ["2026-09-17T00:00:00Z"])
                active["grants"][0]["subjectId"] = "changed"
                with self.assertRaisesRegex(policy.Difference, "Impronta"):
                    policy.observe(plan, row, [], now)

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
        self.iam.update(bootstrap=False, bootstrapSessionClosed=True)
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

    def test_policy_hash_matches_onboarding(self):
        from tools.site_profile import permission
        path = Path(__file__).with_name("fixtures")/"published-policy.json"
        bundle = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(permission.policy_hash(bundle), PUBLISHED)
        bundle["grants"][0]["capabilityId"] += "x"
        self.assertNotEqual(permission.policy_hash(bundle), PUBLISHED)

    def installed(self):
        from tools.site_profile import first_site, permission
        from tools.module_release.contract import digest
        start = datetime(2032, 1, 1, 12, tzinfo=timezone.utc)
        self.site = first_site.issue(self.site, start)
        self.routes = auth.access.controls(self.site, auth.access.origins(self.site))["routes"]
        self.plan["routesSha256"] = digest(self.routes)
        card, = self.plan["proposals"]
        ids = sorted({g["capabilityId"] for g in self.plan["bundle"]["grants"] + card["members"]})
        self.plan["registrations"] = [
            dict(descriptor=dict(capabilityId=key, operation="READ", requiredScope=key,
                                 allowedActors=["HUMAN", "SERVICE"])) for key in ids]
        auth.compile_policy(self.site, self.plan)
        self.published(1)
        # PostgreSQL contains the published records, including null selectors
        # and empty collections absent from the draft sent to Onboarding.
        for grant in self.db["active"]["grants"]:
            for key in ("subjectId", "servicePrincipalId", "organizationId"):
                grant.setdefault(key, None)
            if "constraints" in grant:
                grant["constraints"] = dict(dict(externalRoleRef=None, resourceType=None, resourceId=None,
                    resourceAttributes={}, allowedDataLabels=[], allowedDetailLevels=[], requiredAcr=None,
                    requiredAmr=[], maxAuthenticationAgeSeconds=None), **grant["constraints"])

        def snapshot(day):
            now = start + timedelta(days=day)
            row = dict(auth.access.installed_policy(self.plan), closed=True, latest=2,
                       contentHash=permission.policy_hash(self.db["active"]),
                       completedAt=now.isoformat(), active=self.db["active"], roles=self.db["roles"],
                       bindings=self.db["bindings"])
            return now.timestamp(), copy.deepcopy(row)
        return snapshot

    def test_utc_permissions(self):
        from scripts.a5 import policy
        now, state = self.installed()(0)
        assignment = state["roles"][0]["payload"]["assignments"][0]
        assignment["validFrom"] = "2032-01-01t13:00:00+01:00"
        state["active"]["grants"][0]["validFrom"] = "2032-01-01T11:00:00.000000000-01:00"
        self.assertEqual(policy.observe(self.plan, state, self.routes, now)["temporary"], [])
        assignment["validFrom"] = "2032-01-01T13:00:00.000000001+01:00"
        with self.assertRaisesRegex(policy.Difference, "assegnazione"):
            policy.observe(self.plan, state, self.routes, now)

    def test_reserved_instant(self):
        # MCP 1387737 internal/authorization/validity_test.go, plus both
        # sides of the same UTC boundary with positive and negative offsets.
        last = "2099-01-01T00:59:59.999999999+01:00"
        window = permission.window
        self.assertEqual(window(dict(validFrom="2026-01-01t00:00:00z", validUntil=last))[1],
                         4_070_908_799_999_999_999)
        window(dict(validFrom="2098-12-31T23:59:59.999999998Z", validUntil=last))
        window(dict(validFrom=last, validUntil="UNTIL_REVOKED"))
        for bad in ("2099-01-01T00:00:00Z", "2098-12-31T23:00:00-01:00",
                    "2099-01-01T01:00:00.000000001+01:00", "2026-01-01T00:00:00+18:01",
                    "2026-01-01T00:00:00.1234567890Z", "2026-01-01T00:00:00"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                window(dict(validFrom=bad, validUntil="UNTIL_REVOKED"))
            with self.assertRaises(ValueError):
                window(dict(validFrom="2025-01-01T00:00:00Z", validUntil=bad))
        with self.assertRaises(ValueError):
            window(dict(validFrom=last, validUntil="2098-12-31T23:59:59.999999999Z"))

    def test_policy_record_and_attribute_order(self):
        # Extend the SDK mixed vector with revision and GrantConstraints.
        # Java MessageDigest over the compact record with sorted attributes.
        vectors = load(Path(__file__).parent / "fixtures/permission-validity-v1.json")
        active = json.loads(next(v["canonical"] for v in vectors if v["name"] == "mixed"))
        active["capabilities"][0]["revision"] = 2
        grant = active["grants"][0]
        grant["constraints"] = dict(requiredAmr=[], resourceAttributes={"z": "2", "alfa": "1"},
                                    resourceType=None, resourceId=None, requiredAcr=None,
                                    allowedDataLabels=[], allowedDetailLevels=[], maxAuthenticationAgeSeconds=None,
                                    externalRoleRef="citt\u00e0", effect="ALLOW")
        pin = "280e4521d3f237a9c608d46fa69f6456b1c16c796b3f94be114bb24ab28844bf"
        self.assertEqual(permission.policy_hash(active), pin)
        grant["constraints"]["unexpected"] = True
        with self.assertRaises(ValueError):
            permission.policy_hash(active)
        del grant["constraints"]["unexpected"]
        active["grants"].reverse()
        self.assertNotEqual(permission.policy_hash(active), pin)

    def test_java_role_id(self):
        # OufRoleCatalogue.grantId, Java SHA-256 UTF-8.
        self.assertEqual(auth.role_grant_id("tenant-a", "reader", "read"),
                         "ouf-role:80a707af7dc77ee1:b852dbfd59ab3de86512a6ac9ddb51f8637e5d2657563648425f2d49cfe5e76c")
        # CsvRule.java uses UUID.nameUUIDFromBytes on the UTF-8 tenant.
        auth.compile_policy(dict(self.site, tenant="tenant-a"), self.plan)
        members = self.plan["proposals"][0]["members"]
        self.assertTrue(any(g["grantId"].startswith("csv-draft-v2:d114be92-bb1b-302e-8c91-60286ecd5c9f:")
                            for g in members))

    def test_same_validity_for_every_authorization(self):
        for select in (lambda p: p["bundle"]["grants"][-1],
                       lambda p: p["proposals"][0]["members"][-1],
                       lambda p: p["proposals"][0]["arguments"]["entries"][0]["roleCatalogue"]["assignments"][0],
                       lambda p: p["proposals"][0]["arguments"]["entries"][1]["grant"]):
            plan = copy.deepcopy(self.plan)
            select(plan)["validUntil"] = "2030-01-01T00:00:00Z"
            with self.assertRaises(ValueError):
                next_action(plan, self.db, self.iam)

    def test_later_policy_and_revocation(self):
        from scripts.a5 import policy
        snapshot = self.installed()
        for day in (0, 60, 90, 91, 365):
            now, state = snapshot(day)
            self.assertEqual(policy.observe(self.plan, state, self.routes, now)["temporary"], [])
        active = state["active"]
        state["latest"] = state["version"] = active["version"] = 4
        state["bindings"][0].update(revision=2, role="nuovo")
        revoked = next(g for g in active["grants"] if g["capabilityId"] in auth.FIRST)
        active["grants"].remove(revoked)
        def observe():
            # The published bundle changes at each step. Its fingerprint follows it,
            # as Onboarding writes both together.
            state["contentHash"] = permission.policy_hash(active)
            return policy.observe(self.plan, state, self.routes, now)
        self.assertEqual(observe()["grants"], len(active["grants"]))
        before = observe()["assignments"]
        assignment = state["roles"][0]["payload"]["assignments"].pop()
        with self.assertRaisesRegex(ValueError, "revoca del ruolo"):
            observe()
        active["grants"] = [g for g in active["grants"]
                            if g["grantId"] != auth.role_grant_id(self.plan["tenant"], assignment["assignmentId"],
                                                                  g["capabilityId"])]
        self.assertEqual(observe()["assignments"], before-1)
        self.assertNotIn(revoked, active["grants"])
        temporary = next(g for g in active["grants"] if g["capabilityId"] in auth.FIRST)
        temporary["validUntil"] = "2033-01-03T00:00:00Z"
        service = active["grants"][0]
        service["validUntil"] = "2033-01-02T00:00:00Z"
        self.assertEqual(observe()["temporary"], [service["validUntil"], temporary["validUntil"]])
        # Exercise invalid windows without changing the pinned bundle.
        temporary = dict(assignment, assignmentId="extra")
        state["roles"][0]["payload"]["assignments"].append(temporary)
        for end in (None, "", "forever", "2033-01-01", "2030-01-01T00:00:00Z", "2098-12-31T23:00:00-01:00"):
            temporary["validUntil"] = end
            with self.assertRaises(ValueError):
                observe()
        del temporary["validUntil"]
        with self.assertRaises(ValueError):
            observe()

    def test_observer_rejects_drift(self):
        from scripts.a5 import policy
        snapshot = self.installed()
        for change in (lambda s: s.update(latest=3), lambda s: s.update(closed=False),
                       lambda s: s["bindings"].clear(), lambda s: s["roles"][0]["payload"]["assignments"].pop(),
                       lambda s: s.update(target={}), lambda s: s["active"]["grants"][0].update(servicePrincipalId="other"),
                       lambda s: s["active"]["grants"].pop()):
            now, state = snapshot(365)
            change(state)
            if len(state["active"]["grants"]) != len(self.db["active"]["grants"]):
                state["contentHash"] = "ab90830b2bc897aa5feac4ac9b01df68f7ebc8eeac391fe598ebf61e3bcef84b"
            elif state["active"]["grants"][0]["servicePrincipalId"] == "other":
                state["contentHash"] = "a3e6c48c8868e4f2dfc4c2ee3ad391391a21a4e2cf00fe676755814b09b7a4e8"
            with self.assertRaises(ValueError):
                policy.observe(self.plan, state, self.routes, now)

    def test_reader_is_bound_to_the_installed_plan(self):
        from scripts.a5 import policy
        from pathlib import PurePosixPath
        self.installed()
        inv = dict(root="/site", generation="test", policy=auth.access.installed_policy(self.plan))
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

    def test_durable_observer_wait_and_reason(self):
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
        cfg = dict(root=str(self.root), policy=None, generation="test")
        binding = dict(generation="test", policy=expected)
        source = dict(expected=binding, plan=digest(self.plan))
        (journal/"policy-source.json").write_text(json.dumps(source))
        for day in (0, 365):
            now, state = snapshot(day)
            with patch.object(policy, "read", return_value=state), patch.object(policy.time, "time", return_value=now):
                self.assertEqual(policy.refresh(source, journal), 0)
            self.assertEqual(expiry.policy(cfg, now), [])
            verified = journal/"policy/verified.json"
            last = verified.read_bytes()
            self.assertNotIn(b"servicePrincipalId", last)
            if day == 0:
                with patch.object(policy, "read", side_effect=TimeoutError):
                    self.assertEqual(policy.refresh(source, journal), 75)
                with self.assertRaises((ValueError, KeyError)):
                    expiry.policy(cfg, now)
                self.assertEqual(last, verified.read_bytes())
        state["active"]["grants"].pop()
        with patch.object(policy, "read", return_value=state), patch.object(policy.time, "time", return_value=now):
            self.assertEqual(policy.refresh(source, journal), 2)
        self.assertEqual(last, verified.read_bytes())
        self.assertIn("Impronta", load(journal/"policy/status.json")["reason"])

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
        self.assertEqual(self.advance(), dict(action="REMOVE_TEMPORARY_SCOPE", scope=auth.BOOT,
                                              client=self.plan["clients"]["ths"]))

    def test_interruption_after_delete(self):
        from tools.site_profile import authorization_step as step
        from unittest.mock import Mock
        self.published()
        self.iam["bootstrapSessionClosed"] = False
        request = Mock()
        self.assertEqual(step.advance(self.plan, lambda:self.db, self.iam, request)["action"], "CLOSE_BOOTSTRAP_SESSION")
        request.assert_not_called()
        del self.iam["bootstrapSessionClosed"]
        with self.assertRaises(TimeoutError):
            self.advance()
        self.iam["bootstrapSessionClosed"] = True
        self.assertEqual(self.advance()["action"], "PREPARE")

    def test_resume_after_logout_and_before_readback(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from scripts.a5 import ingresso
        self.published()
        session = Mock()
        session.project.side_effect = [dict(self.iam,bootstrapSessionClosed=False),self.iam]
        host = SimpleNamespace(work=self.root,root=self.root,plan="installation")
        args = SimpleNamespace(conferma=None)
        person = dict(id=str(uuid4()),roles=["amministratore"])
        (self.root/"pubblica.decision.json").touch()
        self.enterContext(patch.object(ingresso.services,"private",return_value=person))
        self.enterContext(patch.object(ingresso.lettura,"service"))
        self.enterContext(patch.object(ingresso.ontopia_check,"query",return_value=self.db))
        self.enterContext(patch.object(os,"fchown",create=True))
        retire = self.enterContext(patch.object(ingresso,"retire",side_effect=TimeoutError))
        with self.assertRaises(TimeoutError):
            ingresso.authorize(host,{"receipts":{"onboarding":{}}},self.plan,session,args,False)
        target = self.root/"human-bootstrap.sha256"
        self.assertFalse(target.exists())
        resume = load(self.root/"authorization.wait")["resume"]
        with patch("time.time",return_value=resume):
            ingresso.authorize(host,{"receipts":{"onboarding":{}}},self.plan,session,args,False)
        retire.assert_called_once_with(session,"CLOSE_BOOTSTRAP_SESSION",person)
        self.assertEqual(target.read_text().strip(),
                         ingresso.digest(dict(stage="bootstrap",installation=host.plan,authorization=self.plan)))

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
        self.assertEqual(len(change["entries"]), 12)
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
                           feedback=dict(entry=12,comment="confirm\n$(exit)"))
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

    def test_check_and_csv_version_only_share_the_grant(self):
        scope = "ouf.udp.mapping.check"
        pair = [r for r in self.routes if r["scope"] == scope]
        self.assertEqual([r["operation"] for r in pair], ["CHECK", "CSV_VERSION"])
        check, version = pair
        self.assertNotEqual(check["tokenFile"], version["tokenFile"])
        self.assertEqual(sum(r["capabilityId"] == scope for r in self.plan["proposals"][0]["members"]), 1)
        auth.check_routes(self.plan, self.routes)
        for change in (dict(tokenFile=check["tokenFile"]), dict(operation="CHECK"),
                       dict(url=check["url"]), dict(recipient="INGESTION_RUNTIME"),
                       dict(url=version["url"].replace("https://", "http://")), dict(sslBundle="other")):
            with self.assertRaises(ValueError):
                auth.check_routes(self.plan, [dict(r, **change) if r is version else r for r in self.routes])
        for bad in (self.routes + [version], [r for r in self.routes if r is not check],
                    [r for r in self.routes if r is not version]):
            with self.assertRaises(ValueError):
                auth.check_routes(self.plan, bad)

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

    def test_reference_grants(self):
        from tools.site_profile.first_site import first_roles
        roles = first_roles(dict(operatorRole="operator", adminRole="admin"))
        roles.update(titolare="owner", recuperoFile="owner", openData="owner", riferimenti="reviewer")
        self.plan["roles"] = roles
        auth.compile_policy(self.site, self.plan)
        card, = self.plan["proposals"]
        catalogue = card["arguments"]["entries"][0]["roleCatalogue"]
        members = {g["grantId"]: g for g in card["members"]}
        self.assertEqual(len(members), len(card["members"]))
        self.assertIn("Chi carica gli elenchi", card["arguments"]["reason"])
        groups = {r["roleId"]: r["permissions"] for r in catalogue["roles"]}
        restricted = []
        for assignment in catalogue["assignments"]:
            key = assignment["roleId"]
            ref = assignment["externalRoleRef"]
            self.assertEqual(ref, roles[key.split(".")[0]])
            for p in groups[key]:
                cap = p["capabilityId"]
                grant = members[auth.role_grant_id(self.plan["tenant"], assignment["assignmentId"], cap)]
                limits = dict(effect="ALLOW", externalRoleRef=ref)
                limits.update(p.get("constraints", {}))
                self.assertEqual(grant["tenantId"], self.plan["tenant"])
                self.assertEqual(grant["constraints"], limits)
                if cap.startswith("urban.") and limits.get("allowedDataLabels"):
                    self.assertEqual(limits, dict(effect="ALLOW", externalRoleRef=ref,
                                                  resourceType="relationship", allowedDataLabels=["RESTRICTED"]))
                    restricted.append((ref, cap))
        self.assertCountEqual(restricted, [("owner", "urban.relationship.read"),
                                          ("owner", "urban.object.related_search"),
                                          ("reviewer", "urban.relationship.read")])
        groups["titolare"].append(next(p for p in groups["titolare"] if p["capabilityId"] == "urban.relationship.read"))
        with self.assertRaisesRegex(ValueError, "Permesso duplicato"):
            auth.check_installation(card["arguments"])
        with patch.dict(auth.first_features.FEATURES, references=(False, *auth.first_features.FEATURES["references"][1:])):
            auth.compile_policy(self.site, self.plan)
        self.assertNotIn("collegamenti riservati", json.dumps(self.plan["proposals"]))
        self.assertFalse(any(g.get("constraints", {}).get("resourceType") == "relationship"
                             for g in self.plan["proposals"][0]["members"]))

    def check_reference_permissions(self, plan):
        # AuthorizationPolicy.evaluate for the selectors used by this installation.
        bundle = plan["bundle"]
        grants = bundle["grants"] + plan["proposals"][0]["members"]
        now = permission.instant(bundle["publishedAt"])
        descriptors = {d["capabilityId"]: d for d in bundle["capabilities"]}
        roles = plan["roles"]
        owner, reviewer = roles["titolare"], roles["riferimenti"]
        both = {owner, reviewer}
        csv = dict(sourceMode="CSV", sourceState="APPROVED")
        self.assertIn("mcp.connect", plan["scopes"]["human"])

        def verify(client, cap, op, resource, expected, label=None, detail=None, **attributes):
            service = client == "service"
            actor = "SERVICE" if service else "HUMAN"
            with self.subTest(client=client, cap=cap, resource=resource, label=label, detail=detail):
                desc = descriptors[cap]
                self.assertEqual((desc["operation"], desc["allowedActors"], desc["requiredScope"]),
                                 (op, [actor], cap))
                allowed, denied = set(), set()
                for grant in grants:
                    if grant["capabilityId"] != cap or grant["tenantId"] != plan["tenant"]:
                        continue
                    start, end = permission.window(grant)
                    if start > now or end is not None and end <= now:
                        continue
                    c = grant.get("constraints", {})
                    if service:
                        who = next((k for k,v in plan["clients"].items() if v == grant.get("servicePrincipalId")), None)
                        if resource in ("source", "published-configuration") and not grant["grantId"].startswith("csv-execution-v2:"):
                            continue
                    else:
                        if grant.get("servicePrincipalId"):
                            continue
                        who = c.get("externalRoleRef")
                    if not who or cap not in plan["scopes"][who if service else client]:
                        continue
                    if (grant.get("subjectId") or grant.get("organizationId") or c.get("resourceId")
                            or c.get("resourceType", resource) != resource
                            or not c.get("resourceAttributes", {}).items() <= attributes.items()):
                        continue
                    labels, levels = c.get("allowedDataLabels", []), c.get("allowedDetailLevels", [])
                    if labels and label not in labels or levels and detail not in levels:
                        continue
                    if c.get("effect") == "DENY":
                        denied.add(who)
                    elif ((label in (None, "OPEN", "ANONYMOUS") or label in labels)
                          and (detail in (None, "PUBLIC_OPERATIONAL") or detail in levels)):
                        allowed.add(who)
                self.assertEqual(allowed - denied, expected)

        for cap, op in (("ouf.managed-source.onboarding.read","READ"),
                        ("ouf.managed-source.onboarding.review.prepare","COMMAND"),
                        ("ouf.onboarding.configuration.write","COMMAND")):
            verify("ths", cap, op, "source", {owner})
        for action in ("propose","review.prepare","proposal.read","approval.request","review","approve","publish"):
            op = "READ" if action in ("proposal.read","review") else "COMMAND"
            verify("ths", "ouf.semantic."+action, op, "capability", {owner})
            if action not in ("review","approve","publish"):
                verify("ths", "ouf.semantic."+action, op, "semantic.proposalcommand", {owner}, module="SEMANTIC")
        for cap in ("ouf.udp.onboarding.references.preview","ouf.udp.onboarding.references.write",
                    "ouf.udp.mapping.check","ouf.udp.lot.onboarding.install","ouf.udp.onboarding.decisions.write",
                    "ouf.udp.onboarding.withdrawals.write"):
            verify("service", cap, "COMMAND", "source", {"onboarding"}, **csv)
        for action in ("installed", "head"):
            verify("service", "ouf.udp.lot.onboarding."+action+".read", "READ", "source", {"onboarding"}, **csv)
        verify("service", "ouf.onboarding.lot-candidate.read", "READ", "source", {"udp","ingestion"}, **csv)
        definition = "ouf.semantic.reference-definition.read"
        verify("service", definition, "READ", "source", {"onboarding"}, **csv)
        verify("service", definition, "READ", "semantic.reference-definition", {"onboarding","udp"}, module="SEMANTIC")
        verify("service", "ouf.onboarding.configuration.read", "READ", "published-configuration",
               {"udp","ingestion"}, module="ONBOARDING", **csv)
        verify("service", "udp.candidate.write", "COMMAND", "ingestion-intake", {"ingestion"}, module="UDP")
        for client in ("ths","human"):
            verify(client, "urban.object.search", "SEARCH", "object", set(), "RESTRICTED")
            for label in (None,"OPEN","RESTRICTED"):
                verify(client, "urban.object.read", "READ", "capability" if label is None else "object",
                       set() if label == "RESTRICTED" else both, label)
        for client, cap, op, holders in (("ths","urban.relationship.read","READ",both),
                                          ("human","urban.object.related_search","SEARCH",{owner})):
            verify(client, cap, op, "capability", holders)
            for label in ("OPEN","RESTRICTED"):
                verify(client, cap, op, "relationship", holders, label)
            verify(client, cap, op, "object", set(), "RESTRICTED")
            verify(client, cap, op, "relationship", set(), "PERSONAL")
            verify(client, cap, op, "relationship", set(), "RESTRICTED", "TENANT_OPERATIONAL")
        for action, op in (("read","READ"), ("decide","COMMAND")):
            verify("ths", "reference.doubt."+action, op, "source", {reviewer})
        for cap in ("authority.override","lineage.raw.read"):
            self.assertNotIn(cap, {g["capabilityId"] for g in grants})
        verify("ths", "resolution.issue.read", "READ", "resolution-issues", {roles["operatore"]},
               "RESTRICTED", "TENANT_OPERATIONAL")
        from tools.site_profile import continuity, human
        self.assertEqual(continuity.roles(plan, "urban.object.related_search"), {owner})
        active = dict(bundle, version=2, grants=grants)
        for page in ("onboarding", "reference-doubts"):
            human.rights(page, plan, active)
            for grant in grants:
                limits = grant.get("constraints", {})
                if (limits.get("externalRoleRef") == (owner if page == "onboarding" else reviewer)
                        and grant["capabilityId"] in ("urban.relationship.read", "urban.object.related_search")):
                    with self.assertRaises(ValueError):
                        human.rights(page, plan, dict(active, grants=[g for g in grants if g != grant]))

    def check_service_contract(self, onboarding, plan):
        # PermissionProposalService.compile checks affected grants after expansion.
        # Base grants and human assignments are outside this uniqueness check.
        root = onboarding / "src/main/java/it/comune/trieste/ouf/onboarding/authorization"
        service = (root/"PermissionProposalService.java").read_text(encoding="utf-8")
        self.assertIn("services.add(List.of(g.servicePrincipalId(),g.capabilityId()))",
                      re.sub(r"\s+", "", service))
        proposal, = plan["proposals"]
        entries = proposal["arguments"]["entries"]
        limit = re.search(r"entries\.size\(\)\s*>\s*(\d+)", service)
        self.assertLessEqual(len(entries), int(limit[1]))
        self.assertEqual(len(entries), len({row.get("grantId") for row in entries}))
        rule = (root/"CsvExecutionRule.java").read_text(encoding="utf-8")
        constants = dict(re.findall(r'String\s+(\w+)\s*=\s*"([^"]+)"', rule))

        def capabilities(name):
            values = re.search(rf"\b{name}\s*=\s*List\.of\((.*?)\);", rule, re.S)[1]
            return [item.strip('"') if item.startswith('"') else constants[item]
                    for item in map(str.strip, values.split(","))]

        expected = [("authorization" if ".authorization." in cap else "onboarding", cap)
                    for cap in capabilities("OUTBOUND") + capabilities("REMINDERS")]
        for role in ("ingestion", "udp"):
            expected.extend((role, cap) for cap in capabilities(role.upper()))
        if auth.first_features.enabled("openData"):
            expected.append(("onboarding", constants["INTERNET"]))
        if auth.first_features.enabled("references"):
            expected.extend(("onboarding", cap) for cap in capabilities("REFERENCES"))
        prefix = constants["ID"] + ":"
        members = [g for g in proposal["members"] if g.get("servicePrincipalId")]
        self.assertCountEqual([(plan["clients"][role], cap) for role, cap in expected],
                              [(g["servicePrincipalId"], g["capabilityId"]) for g in members
                               if g["grantId"].startswith(prefix)])
        pairs = [(g["servicePrincipalId"], g["capabilityId"]) for g in members]
        self.assertCountEqual(pairs, set(pairs), "AUTH_POLICY_SERVICE_CONFLICT")

    @unittest.skipUnless(os.getenv("OUF_AUTHORIZATION_SOURCES"), "Three read-only checkouts")
    def test_bootstrap(self):
        checkouts = list(map(Path, os.environ["OUF_AUTHORIZATION_SOURCES"].split(os.pathsep)))
        # The site never sees the checkouts, only the files carried by the delivery.
        from scripts.a5 import consegna
        shipped = Path(self.enterContext(tempfile.TemporaryDirectory()))
        sources = [shipped/role for role in ("onboarding", "mcp", "gateway")]
        for source, target in zip(checkouts, sources):
            for part in consegna.SOURCES[target.name]:
                if part != "control-endpoints.json":  # Generated by the collector.
                    (target/part).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source/part, target/part)
        matrix = load(sources[2] / "contracts/ouf.codelist-exchange.v1/routes.json")
        from test_gateway_release import first_install
        from tools.module_release.contract import digest
        from tools.site_profile import d213, first_site, human
        with patch.dict(os.environ, OUF_GATEWAY_SOURCE=str(checkouts[2])):
            fixture, site, _ = first_install(self)
        site = first_site.issue(site, datetime.fromisoformat(fixture.data["created"]))
        site["origin"]["networkId"] = "b"*64
        site["files"].update({"ca.pem":"a"*64, "truststore":"d"*64})
        a = site["access"]
        a["catalogHash"] = "sha256:"+digest("tables")
        a["exchangeSha256"] = digest(matrix)
        inbox = fixture.folder/"inbox"
        (inbox/(a["exchangeSha256"]+".json")).write_bytes(
            (sources[2]/"contracts/ouf.codelist-exchange.v1/routes.json").read_bytes())

        def compile_at(stage):
            _, permissions = auth.prepare(site, *sources)
            ctx = auth.access.prepare(site, inbox, stage, {k:v[0] for k,v in d213.MODULES.items()})
            ctx["bootstrap"] = permissions["bootstrap"]
            auth.finish(site, ctx, stage, permissions)
            d213.application(site, "onboarding", site["modules"]["onboarding"], stage, [], ctx=ctx)
            return load(stage/"authorization.json")

        plan = compile_at(self.stage)
        self.check_service_contract(checkouts[0], plan)
        self.check_reference_permissions(plan)
        # Onboarding also registers functions that are still off. They are expected, never granted.
        off = {row["descriptor"]["capabilityId"] for row in plan["released"]}
        self.assertLessEqual({"ouf.source.api.prepare", "ouf.onboarding.visibility.close-others"}, off)
        self.assertFalse(off & {row["descriptor"]["capabilityId"] for row in plan["registrations"]})
        self.assertFalse(off & {row["capabilityId"] for row in plan["bundle"]["capabilities"]})
        self.assertFalse(off & {g["capabilityId"] for g in plan["bundle"]["grants"] + plan["proposals"][0]["members"]})
        with patch.object(auth, "UNRELEASED", set()), self.assertRaisesRegex(ValueError, "Cataloghi registrati"):
            auth.released(sources[0], plan["registrations"], True)
        grants = plan["bundle"]["grants"] + plan["proposals"][0]["members"]
        for op in ("preview","write"):
            scope = "ouf.udp.onboarding.references."+op
            grant, = [g for g in grants if g["capabilityId"] == scope]
            self.assertEqual(grant["servicePrincipalId"],plan["clients"]["onboarding"])
            self.assertEqual(grant["constraints"],dict(effect="ALLOW",resourceType="source",
                             resourceAttributes=dict(sourceMode="CSV",sourceState="APPROVED")))
        scope = "ouf.semantic.reference-definition.read"
        readers = [g["servicePrincipalId"] for g in grants if g["capabilityId"] == scope
                   and g["constraints"] == dict(effect="ALLOW",resourceType="semantic.reference-definition",
                                                 resourceAttributes={"module":"SEMANTIC"})]
        self.assertCountEqual(readers,[plan["clients"][k] for k in ("onboarding","udp")])
        self.assertEqual({k for k,v in plan["scopes"].items() if scope in v},{"onboarding","udp"})
        self.assertEqual({k for k,v in plan["scopes"].items() if "authority.override" in v},{"ths"})
        self.assertNotIn("authority.override",{g["capabilityId"] for g in grants})
        for role, scope in (("onboarding","ouf.udp.mapping.check"), ("ingestion","udp.candidate.write")):
            self.assertEqual(plan["scopes"][role].count(scope), 1)
            self.assertEqual([g["servicePrincipalId"] for g in grants if g["capabilityId"] == scope],
                             [plan["clients"][role]])
        self.assertIn("ouf.managed-source.onboarding.read", plan["scopes"]["mcp"])
        for scope in ("ouf.ingestion.onboarding.quarantines.read", "ouf.udp.lot.onboarding.quarantine.read"):
            self.assertEqual([r for r, scopes in plan["scopes"].items() if scope in scopes], ["onboarding"])
            grants = plan["bundle"]["grants"] + plan["proposals"][0]["members"]
            self.assertEqual([g["servicePrincipalId"] for g in grants if g["capabilityId"] == scope],
                             [plan["clients"]["onboarding"]])
        self.assertEqual(plan["confirmations"], 1)
        self.assertEqual(len(plan["proposals"][0]["arguments"]["entries"]), 12)
        self.assertIn("ouf.authorization.bootstrap.superadmin-role="+site["authorization"]["roles"]["amministratore"],
                      (self.stage / "onboarding.properties").read_text())
        for page in human.MATRIX:
            human.rights(page, plan)
        for client, scopes in plan["scopes"].items():
            if client != "ths":
                self.assertFalse(auth.THS_ONLY.intersection(scopes), client)
        self.assertTrue(auth.THS_ONLY.issubset(plan["scopes"]["ths"]))
        self.assertNotIn(auth.BOOT, str(plan["scopes"]))
        self.assertNotIn("ouf.source.api.cadence.set", str({k: v for k, v in plan.items() if k != "released"}))
        self.assertIsNone(plan["target"])
        self.assertEqual(len(matrix["routes"]), 48)
        again = self.root / "again"
        again.mkdir()
        self.assertEqual(plan, compile_at(again))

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
        sessions = [{"id":"synthetic"}]
        def get(path, fields, query=None):
            if path == "roles":
                return [{"name": query.split("=")[1]}]
            if path == "clients":
                name = query.split("=")[1]
                return [dict(clientId=name, id=clients[name], enabled=True, consentRequired=False, attributes=attributes)]
            if path.endswith("user-sessions"):
                return sessions
            if path.endswith("default-client-scopes"):
                return []
            return [dict(name=v) for v in optional[path.split("/")[1]]]

        chat = optional[clients[self.plan["clients"]["human"]]]
        pages = optional[clients[self.plan["clients"]["ths"]]]
        pages.append(auth.BOOT)
        self.assertTrue(project(self.plan, get)["bootstrap"])
        pages.remove(auth.BOOT)
        self.assertFalse(project(self.plan, get)["bootstrap"])
        self.assertFalse(project(self.plan, get)["bootstrapSessionClosed"])
        sessions.clear()
        self.assertTrue(project(self.plan, get)["bootstrapSessionClosed"])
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
