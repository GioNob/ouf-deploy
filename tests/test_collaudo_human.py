"""Collaudo HUMAN in memoria, compresa la risposta persa dopo il salvataggio."""
import copy
import unittest
from unittest.mock import Mock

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

    def test_maintenance_stale(self):
        from tools.collaudo import pages
        self.assertTrue(pages.healthy("active", "success", 100, 145))
        self.assertFalse(pages.healthy("inactive", "success", 100, 110))
        self.assertFalse(pages.healthy("active", "exit-code", 100, 110))
        self.assertFalse(pages.healthy("active", "success", 100, 400))
