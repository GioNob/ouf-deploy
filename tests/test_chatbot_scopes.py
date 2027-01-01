"""Composizione del pacchetto e dei client, senza servizi né credenziali."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from tools.collaudo import people, prove_access
from tools.collaudo.report import Drift, Report
from tools.collaudo.wire import Reply

from test_site_access import package
from tools.site_profile import access, authorization, foundation

ISSUER = "https://iam.example/realms/lab"
PUBLIC = "https://chat.example"
CONNECT = "mcp.connect"
SEARCH = "ouf.semantic.search"
PRIVATE = "ouf.semantic.approve"
META = "gateway.publicMcpMetadataJson"
CHALLENGE = "gateway.publicMcpChallenge"


def routes(scopes):
    return [
        dict(kind="routes", id="public-mcp-endpoint", body=dict(uri="/mcp", plugins={
            "openid-connect": dict(scope=" ".join(scopes)),
            "response-rewrite": dict(headers=dict(set={"WWW-Authenticate": {"$installation": CHALLENGE}}))})),
        dict(kind="routes", id="public-mcp-oauth-protected-resource", body=dict(
            uri="/.well-known/oauth-protected-resource", plugins={
                "mocking": dict(response_example={"$installation": META})}))]


class Publication(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def test_metadata_and_challenge_follow_the_zip_including_previous(self):
        scopes = [CONNECT, SEARCH]
        candidate = package(self.folder, routes(scopes), "a", types={META:"string", CHALLENGE:"string"})
        values = {"gateway.issuerUrl":ISSUER, "gateway.publicApiBaseUrl":PUBLIC}
        result = access.verified(self.folder, candidate, values)
        endpoint, metadata = (r["body"]["plugins"] for r in result["resources"])
        message = metadata["mocking"]["response_example"]
        self.assertEqual(json.loads(message)["scopes_supported"], scopes)
        challenge = endpoint["response-rewrite"]["headers"]["set"]["WWW-Authenticate"]
        self.assertTrue(challenge.endswith('scope="mcp.connect ouf.semantic.search"'))
        candidate["values"] = {"gateway.issuerUrl":ISSUER, META:message}
        self.assertEqual(result, access.verified(self.folder, candidate, {}))
        candidate["values"][META] = message.replace(SEARCH, PRIVATE)
        with self.assertRaises(ValueError):
            access.verified(self.folder, candidate, {})

    def test_chat_cannot_request_an_extra_or_default_scope(self):
        for field, name in (("optional", PRIVATE), ("optional", "obsolete"), ("default", SEARCH)):
            facts = {"client/chat/flow":"authorization_code", "client/chat/"+field+"/"+name:True}
            with self.subTest(field=field, name=name), self.assertRaisesRegex(ValueError, name):
                access.plan.csv_additions("existing-iam", ISSUER, dict(issuer=ISSUER, facts=facts),
                    dict(human="chat"), dict(human=[CONNECT, SEARCH]), "api", "lab", PUBLIC)

    def test_invalid_publication_and_mismatch_name_the_scope(self):
        for scope in sorted(authorization.human.THS_ONLY | {authorization.BOOT, CONNECT, "profile"}):
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, scope):
                access.published(routes([CONNECT, scope]))
        for expected, actual in (([CONNECT], [SEARCH, CONNECT]), ([CONNECT, SEARCH], [CONNECT])):
            with self.assertRaisesRegex(ValueError, SEARCH):
                access.same_scopes(expected, actual, "Authorization")
        for value in ([], [CONNECT, CONNECT], ["invalid scope"], [SEARCH]):
            with self.assertRaises(ValueError):
                access.oauth(ISSUER, PUBLIC, value)

    def test_external_iam_includes_already_present_scopes_and_exact_client_lists(self):
        facts = {"client/chat/flow":"authorization_code", "client/chat/optional/"+SEARCH:True}
        clients = dict(human="chat", ths="pages")
        delta = access.plan.csv_additions("existing-iam", ISSUER, dict(issuer=ISSUER, facts=facts),
                    clients, dict(human=[CONNECT, SEARCH], ths=[PRIVATE]), "api", "lab", PUBLIC)
        self.assertEqual(delta["keycloak"]["creareSeAssenti"],
                         sorted([CONNECT, SEARCH, PRIVATE]))
        self.assertEqual(delta["keycloak"]["facoltativi"], dict(chat=[CONNECT, SEARCH], pages=[PRIVATE]))
        self.assertNotIn("client/chat/optional/"+SEARCH, {r["path"] for r in delta["additions"]})
        self.assertEqual(delta["keycloak"]["chatbot"]["predefiniti"], [])

    def test_realm_rechecks_the_publication_not_just_the_plan(self):
        clients = dict(human="chat", ths="pages")
        observed = dict(issuer=ISSUER, facts={"client/chat/flow":"authorization_code"})
        site = dict(realm="lab", access=dict(observation=observed))
        for scope in (SEARCH, "other"):
            scopes = dict(human=[CONNECT, scope], ths=[PRIVATE])
            delta = access.plan.csv_additions("keycloak-ouf", ISSUER, observed, clients, scopes, "api", "lab", PUBLIC)
            plan = dict(tenant="lab", clients=clients, roles={}, audience="api", scopes=scopes,
                        iamAfterAccess=dict(additions=[]))
            for name, value in (("authorization", plan), ("iam-additions", delta),
                                ("gateway", dict(resources=routes([CONNECT, SEARCH])))):
                (self.folder/(name+".json")).write_text(json.dumps(value))
            if scope == SEARCH:
                realm = foundation.realm(site, self.folder, lambda _: None, PUBLIC)
                chat, pages = realm["clients"][:2]
                self.assertIs(chat.get("consentRequired"), False)
                self.assertEqual(chat["defaultClientScopes"], [])
                self.assertEqual(chat["optionalClientScopes"], [CONNECT, SEARCH])
                self.assertEqual(pages["optionalClientScopes"], [PRIVATE, authorization.BOOT])
            else:
                with self.assertRaisesRegex(ValueError, SEARCH):
                    foundation.realm(site, self.folder, lambda _: None, PUBLIC)


class Connector(unittest.TestCase):
    def test_admin_and_bootstrap_use_the_same_ths_client(self):
        from prova_iam import Lab
        lab = Lab.__new__(Lab)
        lab.public = PUBLIC
        lab.authorize = Mock(return_value={"access_token":"synthetic"})
        for scopes in ([authorization.ADMIN], [authorization.BOOT, authorization.ADMIN]):
            lab.bearer(scopes)
            lab.authorize.assert_called_with(scopes, "amministratore", "ths", PUBLIC+"/login/oauth2/code/ouf-ths")

    def test_only_keycloak_invalid_scope_is_a_refusal(self):
        session = people.Session.__new__(people.Session)
        session.issuer, session.callback, session.clients = ISSUER, PUBLIC, {"human":"chat"}
        def redirect(url, *args):
            query = parse_qs(urlsplit(url).query)
            self.assertEqual(query["scope"], ["openid "+CONNECT+" "+PRIVATE])
            self.assertEqual(query["code_challenge_method"], ["S256"])
            return PUBLIC+"?state="+query["state"][0]+"&"+result
        session.login = redirect
        for result in ("error=invalid_scope", "code=wrong", "error=access_denied", "error=invalid_scope&code=wrong"):
            if result == "error=invalid_scope":
                session.authorize([CONNECT, PRIVATE], reject=True)
            else:
                with self.assertRaises(Drift):
                    session.authorize([CONNECT, PRIVATE], reject=True)

    def test_first_question_already_uses_the_registered_return_address(self):
        session = people.Session.__new__(people.Session)
        session.issuer, session.callback, session.clients = ISSUER, None, {"human":"chat"}
        session.admin = Mock(return_value=Mock(json=lambda:[dict(redirectUris=["https://chat.test/*", PUBLIC])]))
        def redirect(url, callback, *args):
            query = parse_qs(urlsplit(url).query)
            self.assertEqual((callback, query["redirect_uri"]), (PUBLIC, [PUBLIC]))
            return PUBLIC+"?state="+query["state"][0]+"&error=invalid_scope"
        session.login = redirect
        for _ in range(2):
            session.authorize([CONNECT, PRIVATE], reject=True)
        session.admin.assert_called_once()

    def probe(self, *, refusal="correct", missing=False, error=False):
        obj = prove_access.Access.__new__(prove_access.Access)
        obj.declared = None
        obj.report = Report("prova")
        scopes = [CONNECT, SEARCH, "ouf.semantic.read"]
        metadata = access.oauth(ISSUER, PUBLIC, scopes)[access.META]
        obj.plan = dict(scopes=dict(human=scopes, ths=["codelist.doubt.decide"]))
        obj.public = Mock()
        obj.public.call.return_value = Reply(200, {}, metadata.encode())
        obj.people = Mock(issuer=ISSUER, public=PUBLIC)
        obj.users = {prove_access.NOBODY:"empty", "allowed":"holder"}
        obj.patience = lambda f, *args: f(*args)
        def issue(user, client, requested):
            self.assertEqual(client, "human")
            self.assertEqual(set(requested), set(scopes))
            return user
        obj.people.token.side_effect = issue
        obj.parts = lambda _: ({}, dict(scope="openid "+" ".join(scopes[:-1] if missing else scopes)))
        census = {names[0]:dict(permission=SEARCH, roles=["allowed"]) for names in prove_access.FAMILIES.values()}
        docs = {"gateway.json": dict(resources=routes(scopes)), "strumenti.json":census}
        obj.src = Mock(document=docs.__getitem__)
        def rpc(token, method, **params):
            if method == "tools/list":
                return 200, dict(tools=[dict(name=k, inputSchema=dict(type="object"),
                                       annotations=dict(readOnlyHint=True)) for k in census])
            if token == "holder":
                return 200, dict(isError=error, structuredContent={"count":1})
            if refusal == "generic":
                return 403, {}
            return 200, dict(isError=True, structuredContent=dict(authorizationPhase="MCP_PRE_ADMISSION",
                              requiredCapability=SEARCH if refusal == "correct" else "other",
                              reasonCode="NO_APPLICABLE_GRANT"))
        obj.rpc = rpc
        obj.connector()
        obj.public.call.assert_called_once_with("GET", "/.well-known/oauth-protected-resource")
        obj.people.authorize.assert_called_once_with([*sorted(scopes), "codelist.doubt.decide"], "empty", reject=True)
        return obj.report

    def test_tools_reserved_to_the_pages_are_not_expected_in_the_chat(self):
        rows = {"semantic.propose":dict(client="ths"), "semantic.search":{}}
        self.assertEqual(list(prove_access.chat_tools(Mock(document=lambda name: rows))), ["semantic.search"])

    def test_all_families_require_success_and_a_named_denial(self):
        report = self.probe()
        self.assertEqual(report.result()["codice"], 0)
        self.assertEqual(len(report.rows), len(prove_access.FAMILIES)+1)
        for refusal in ("generic", "wrong"):
            self.assertEqual(self.probe(refusal=refusal).result()["codice"], 2)
        failed = self.probe(error=True).result()
        self.assertEqual(failed["codice"], 3)
        self.assertGreater(failed["incomplete"], 0)
        self.assertEqual(failed["attese"], 0)
        with self.assertRaises(Drift):
            self.probe(missing=True)
