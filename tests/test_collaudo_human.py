"""Collaudo HUMAN in memoria, compresa la risposta persa dopo il salvataggio."""
import copy
import unittest
from unittest.mock import Mock, patch

from tools.collaudo import checks
from tools.collaudo.report import Drift, Report, BAD


class Certificates:
    def __init__(self):
        self.version = 3
        self.original = dict(defaults=dict(frequencyMinutes=60), rows={})
        self.current = copy.deepcopy(self.original)
        self.writes = []
        self.fail = False

    def read(self):
        return self.version, copy.deepcopy(self.current)

    def save(self, version, settings):
        if version != self.version:
            raise TimeoutError
        self.version += 1
        self.writes.append(version)
        self.current = copy.deepcopy(settings)
        if self.fail:
            self.fail = False
            raise TimeoutError


class Human(unittest.TestCase):
    def test_refusal_shows_only_status_and_fixed_code(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from scripts.a5 import diagnostics
        from tools.collaudo.people import Session
        session = Session.__new__(Session)
        session.public, session.internal, session.iam = "https://site.test", "https://inside.test", "https://iam.test"
        session.identity = ("leaf", "key")
        session.http = Mock()
        response = session.http.request.return_value = SimpleNamespace(status_code=404, headers={}, json=Mock())
        path = "/utenti/Mario.Rossi@x?token=private"
        for body, shown in ((dict(code="ONB_BAD_REQUEST", detail="AUTH_POLICY_SERVICE_CONFLICT"),
                             "HTTP 404 AUTH_POLICY_SERVICE_CONFLICT"),
                            (dict(code="APP_123", detail="secret value"), "HTTP 404 APP_123"),
                            (dict(code="A"*60), "HTTP 404 "+"A"*60),
                            (dict(code="A"*61), "HTTP 404"), (dict(code="AB"), "HTTP 404"),
                            (dict(code="BAD\n"), "HTTP 404"), (dict(code=123), "HTTP 404"),
                            (dict(correlationId="SECRET"), "HTTP 404"), ([], "HTTP 404")):
            response.json.return_value = body
            with self.assertRaises(ValueError) as caught:
                session.send(session.internal+path, "POST")
            self.assertEqual(str(caught.exception), shown)
            self.assertEqual(diagnostics.reason(caught.exception), shown)
            self.assertEqual(session.http.request.call_args.kwargs["cert"], ("leaf", "key"))
            report = Report("prova")
            with report.reading(1, "permessi"):
                session.send(session.public+path)
            self.assertEqual(report.rows[0]["motivo"], shown)
        from integration import prova_generale
        response.status_code = 400
        response.json.return_value = dict(code="ONB_BAD_REQUEST", detail="AUTH_POLICY_SERVICE_CONFLICT")
        with self.assertRaises(ValueError) as caught:
            session.send(session.internal+path, "POST")
        with patch("builtins.print") as output:
            prova_generale.position(caught.exception)
        output.assert_called_once_with("Motivo", "HTTP 400 AUTH_POLICY_SERVICE_CONFLICT", flush=True)
        response.status_code = 404
        response.json.side_effect = ValueError("private")
        with self.assertRaisesRegex(ValueError, "^HTTP 404$"):
            session.send(session.public+"/x")
        response.json.side_effect = None
        response.status_code, response.headers = 429, {"Retry-After":"15"}
        response.json.return_value = dict(code="RATE_LIMIT")
        with self.assertRaises(TimeoutError) as retry:
            session.send(session.public+path)
        self.assertEqual(retry.exception.retry_after, "15")
        report = Report("prova")
        with report.reading(1, "permessi"):
            session.send(session.public+path)
        self.assertEqual(report.result()["codice"], 75)
        self.assertIn("HTTP 429 RATE_LIMIT", report.rows[0]["motivo"])
        self.assertIs(session.send(session.public+path, expected=(429,)), response)
        self.assertNotIn("cert", session.http.request.call_args.kwargs)
        self.assertFalse(diagnostics.public("HTTP 404 /utenti/Mario.Rossi@x"))
        with self.assertRaisesRegex(ValueError, "estranea"):
            session.send("https://elsewhere.test/x")

    def test_table_page_requires_session_assets_and_mcp_response(self):
        from tools.collaudo import pages
        from tools.site_profile import human
        if "table-review" not in human.PAGES:
            self.assertFalse(human.TABLE_ROUTES)
            self.assertNotIn("table-review", pages.surfaces.ACTIONS)
            return
        url = "https://site.test/trusted-human/table-review/"
        for code, result in (("TABLE_REVIEW_NOT_FOUND", 0), ("NOT_FOUND", 2)):
            session = Mock(plan=dict(roles=dict(titolare="owner")), users={"owner":"owner"},
                           refs=[], report=Report("prova"))
            person = session.people
            person.public = "https://site.test"
            person.login.return_value = person.public+"/callback"

            def send(path, **kwargs):
                if path == url and not person.login.called:
                    return Mock(status_code=401)
                if path.startswith(url+"api/"):
                    response = Mock(status_code=404)
                    response.json.return_value = dict(code=code)
                    return response
                return Mock(status_code=200, content=b"page")

            person.send.side_effect = send
            with patch.object(human, "PAGES", {"table-review":human.PAGES["table-review"]}), \
                    patch.object(pages, "session_rights", return_value=True), \
                    patch.object(pages, "review_denials"), patch.object(pages, "review_routes"):
                pages.probe(session)
            self.assertEqual(session.report.result()["codice"], result, session.report.rows)
            self.assertEqual([c.args[0] for c in person.send.call_args_list][2:5],
                             [url, url+"review.js", url+"review.css"])

    def test_denials_for_review_and_recovery(self):
        from tools.collaudo import pages, prove_access
        from tools.site_profile import human
        session = Mock(plan=dict(roles=dict(operatore="op", titolare="csv"),
                                  scopes=dict(ths=human.THS_ONLY, human=["mcp.connect"], onboarding=[
                                      "ouf.ingestion.onboarding.quarantines.read",
                                      "ouf.udp.lot.onboarding.quarantine.read"])),
                       users={prove_access.NOBODY:"none", "op":"op", "csv":"csv"},
                       report=Report("prova"), patience=lambda f:f())
        person = session.people
        person.public = "https://site.test"
        person.login.return_value = person.public+"/callback"
        pages.review_denials(session)
        self.assertLessEqual(set(human.TABLE_ROUTES.values()), {c.args[0][-1] for c in person.authorize.call_args_list})
        for call in person.authorize.call_args_list:
            self.assertTrue(call.kwargs["reject"])
        denied = {c.args[0][-1] for c in person.authorize.call_args_list}
        self.assertIn("ouf.semantic.propose", denied)
        self.assertLessEqual(set(session.plan["scopes"]["onboarding"]), denied)
        for role in ("ths", "ingestion", "udp"):
            with patch.dict(session.plan["scopes"], {role:list(session.plan["scopes"].get(role, [])) +
                                                     session.plan["scopes"]["onboarding"]}):
                with self.assertRaises(Drift):
                    pages.review_denials(session)
        for leak in ("scrittura", "elenco", None):
            posted = []
            def reply(url, method="GET", **kwargs):
                actor = person.login.call_args.args[-1]
                status = 200
                if method == "POST":
                    posted.append(url)
                    status = 200 if leak == "scrittura" else 403
                elif actor == "none" and url.endswith(("quarantine", "discovery")):
                    status = 403
                elif url.endswith("/reminders") and actor == "csv":
                    status = 403
                elif "term-plan" in url:
                    status = 400 if "?" in url else 404
                answer = Mock(status_code=status)
                answer.json.return_value = dict(items=[], code="CSV_TERM_NOT_VISIBLE",
                    canWrite=leak == "elenco" if url.endswith("materialization") else actor=="op")
                return answer
            person.send.side_effect = reply
            if leak:
                with self.assertRaises(Drift):
                    pages.review_routes(session)
            else:
                pages.review_routes(session)
                self.assertIn(person.public+"/trusted-human/onboarding/recoveries/api/reminders",
                              [c.args[0] for c in person.send.call_args_list])
                self.assertEqual(len(set(posted)), 7+len(human.TABLE_ROUTES))
                self.assertEqual(any("/table-review/" in url for url in posted), bool(human.TABLE_ROUTES))
        session.plan["scopes"]["human"].append("ouf.semantic.proposal.read")
        with self.assertRaises(Drift):
            pages.review_denials(session)


    def test_return_even_if_reply_is_lost(self):
        from tools.collaudo import pages
        for fail in (True, False):
            with self.subTest(fail=fail):
                c = Certificates()
                c.fail = fail
                if fail:
                    with self.assertRaises(TimeoutError):
                        pages.round_trip(c.read, c.save)
                else:
                    pages.round_trip(c.read, c.save)
                self.assertEqual(c.current, c.original)
                self.assertEqual(c.writes, [3, 4])

    def test_do_not_replace_another_decision(self):
        from tools.collaudo import pages
        c = Certificates()

        def save(version, settings):
            c.save(version, settings)
            c.version += 1
            c.current["defaults"]["frequencyMinutes"] = 120
        with self.assertRaises(Drift):
            pages.round_trip(c.read, save)
        self.assertEqual(c.writes, [3])
        self.assertEqual(c.current["defaults"]["frequencyMinutes"], 120)

    def test_never_accept_disabled_snapshot(self):
        from tools.site_profile import access
        rows = [dict(kind="routes", id=k, body=dict(status=0)) for k in access.NATIVE]
        src = Mock(site=dict(access=dict(control=dict(nativeMode="disabled", sources={}))))
        src.document.return_value = dict(resources=rows)
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                rows[0]["body"]["status"] = int(enabled)
                src.routes.return_value = [(r["id"], r["body"]) for r in rows]
                report = Report("leggi")
                checks.routes(src, report)
                self.assertEqual(any(r["esito"] == BAD for r in report.rows), enabled)

    def test_session_role_and_scope(self):
        from tools.collaudo import pages
        session = Mock(plan=dict(tenant="ente", roles=dict(operatore="op", titolare="csv"),
                                 scopes=dict(ths=["profile","ingestion.run.resume"])),
                       users={"op":"operatore", "senza-ruolo":"nessuno"})
        session.people.document.return_value = {"access_token":object()}
        for roles, scope, user, ok in [(["op"],"ingestion.run.resume","op",True),
                                       ([],"ingestion.run.resume","senza-ruolo",True),
                                       (["csv"],"ingestion.run.resume","op",False),
                                       (["op"],"ingestion.run.resume","senza-ruolo",False),
                                       (["op"],"profile","op",False)]:
            session.parts.return_value = {}, dict(tenant_id="ente", ouf_actor_type="HUMAN",
                                                   externalRoleRefs=roles, scope=scope)
            with self.subTest(user=user, roles=roles, scope=scope):
                self.assertEqual(pages.session_rights(session,user),ok)

    def test_preview_and_bench_only_restore(self):
        from tools.collaudo import pages
        for bench in (False, True):
            with self.subTest(bench=bench):
                c = Certificates()
                person = Mock()
                seen = []

                def send(url, method="GET", **kwargs):
                    if method == "GET":
                        v, settings = c.read()
                        response = Mock()
                        response.json.return_value = dict(page=dict(changes=[dict(version=v,to=settings)]),
                                                          csrfHeader="header", csrfToken=object())
                        return response
                    data = kwargs["json"]
                    if url.endswith("/preview"):
                        seen.append(data["defaults"]["frequencyMinutes"])
                        return Mock(status_code=204 if seen[-1] else 422)
                    self.assertTrue(data["confirmed"])
                    c.save(data["expectedVersion"],data["settings"])
                    return Mock(status_code=204)

                person.send.side_effect = send
                pages.certificates(person,"/",bench)
                self.assertEqual(seen,[60,0])
                self.assertEqual(c.writes, [3,4] if bench else [])
                self.assertEqual(c.current,c.original)

    def test_the_first_cycle_after_a_start_is_awaited(self):
        import time
        from tools.collaudo import pages
        for results, status in ((["exit-code", "success"], "conforme"), (["exit-code"]*99, "difforme")):
            left, now, report = iter(results), [0], Report("leggi")
            def show(args, **_):
                key = args[args.index("--property")+1]
                return {"UnitFileState": "enabled", "ActiveState": "active",
                        "ExecMainExitTimestampMonotonic": str(int(time.monotonic()*1e6))}.get(key) or next(left)
            def pause(seconds):
                now[0] += seconds
            with patch.object(pages, "read", return_value=b'{"python":"/usr/bin/python3"}'), \
                 patch.object(pages.recovery, "maintenance_units", return_value={}), \
                 patch.object(pages, "expect"), patch.object(pages.subprocess, "check_output", side_effect=show):
                pages.maintenance(report, lambda: now[0], pause)
            self.assertEqual(report.rows[-1]["esito"], status)
            self.assertLessEqual(now[0], 150)

    def test_maintenance_stale(self):
        from tools.collaudo import pages
        self.assertTrue(pages.healthy("active", "success", 100, 145))
        self.assertFalse(pages.healthy("inactive", "success", 100, 110))
        self.assertFalse(pages.healthy("active", "exit-code", 100, 110))
        self.assertFalse(pages.healthy("active", "success", 100, 400))
