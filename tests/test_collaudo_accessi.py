"""Users, tokens and permissions against local servers that accept what they should refuse."""
import json
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from test_collaudo_prova import FOREIGN_USERS, Installation, Pair, quick
from tools.collaudo import main, people, prove_access, prove_network
from tools.collaudo.report import BAD, OK, UNKNOWN, Drift, Report


class Access(Pair):
    def setUp(self):
        self.server, public = self.serve()
        _, private = self.serve(private=True)
        self.src = Installation(public, private)
        self.report = Report("prova")

    def prove(self, *flaws, expiry=False):
        self.server.flaws = set(flaws)
        access = prove_access.Access(self.src, self.report, quick())
        with access.open():
            access.matrix()
            access.tokens()
            if expiry:
                access.expiry(sleep=lambda seconds: time.sleep(min(seconds, .2)))
        return access

    def untouched(self):
        self.assertEqual(self.src.users["rows"], FOREIGN_USERS)

    def test_a_correct_installation(self):
        self.src.life = 4
        with patch.object(prove_access, "SKEW", 1):
            self.prove(expiry=True)
        self.assertEqual(self.rows(self.report), [])
        proved = self.rows(self.report, OK)
        # Two roles, another tenant, a service, no token and a foreign key, for each capability that can be observed.
        for cap in ("search", "approve", "count"):
            self.assertEqual(sum(p.startswith("capacità "+cap+" ") for p in proved), 6, proved)
        for name in ("token mancante", "firma alterata", "chiave estranea", "chiave estranea, scaduto",
                     "chiave estranea, altro destinatario", "chiave estranea, altro emittente",
                     "destinatario diverso, emesso da IAM,"):
            for way in ("Gateway", "MCP"):
                self.assertIn(f"{name} su {way}", proved)
        for name in ("ruolo revocato, nuovo accesso", "uscita, rinnovo della sessione", "token dopo uscita e scadenza"):
            self.assertIn(name, proved)
        self.assertEqual({r["punto"]: r["casi"] for r in self.report.rows if r["esito"] == UNKNOWN},
                         {"capacità upload": 6, "emittente diverso con firma valida": 1})
        self.untouched()

    def test_the_matrix_never_repeats_a_question_and_the_tokens_wait(self):
        access = prove_access.Access(self.src, self.report, quick())
        with access.open():
            access.matrix()
            self.assertEqual(self.server.stalls, 0)
            access.tokens()
        self.assertGreater(self.server.stalls, 0)
        self.assertEqual(self.rows(self.report), [])

    def test_every_accepting_server_is_noticed(self):
        for flaw, words in dict(everyone="ruolo", tenant="altro ente", service="account di servizio",
                                missing="token mancante su Gateway", signature="firma alterata su MCP",
                                nobody="capacità").items():
            with self.subTest(flaw):
                self.report = Report("prova")
                self.prove(flaw)
                self.assertTrue(any(words in p for p in self.rows(self.report)), self.report.rows)
                self.assertEqual(self.report.result()["codice"], 2)
                self.untouched()

    def test_a_refusal_for_another_reason_does_not_prove_the_audience(self):
        self.prove("audience")
        self.assertEqual(self.rows(self.report), [])
        for way in ("Gateway", "MCP"):
            self.assertIn("destinatario diverso, emesso da IAM, su "+way, self.rows(self.report, UNKNOWN))

    def test_an_expired_token_that_still_works(self):
        self.src.life = 4
        with patch.object(prove_access, "SKEW", 1):
            self.prove("expiry", expiry=True)
        self.assertEqual(self.rows(self.report), ["token dopo uscita e scadenza"])

    def test_a_session_that_survives_logout(self):
        self.src.users["immortal"] = True
        self.prove()
        self.assertEqual(self.rows(self.report), ["uscita, rinnovo della sessione"])

    def test_a_stopped_service_is_never_a_refusal(self):
        self.prove("stopped")
        self.assertEqual((self.rows(self.report), self.rows(self.report, OK)), ([], []))
        self.assertEqual(self.report.result()["codice"], 75)
        self.assertGreater(self.report.result()["attese"], 0)
        self.untouched()

    def test_users_are_removed_after_an_interruption(self):
        access = prove_access.Access(self.src, self.report, quick())
        with self.assertRaises(KeyboardInterrupt), access.open():
            self.assertEqual(len(self.src.users["rows"]), len(FOREIGN_USERS)+4)
            raise KeyboardInterrupt
        self.untouched()

    def test_a_service_token_needs_its_own_certificate(self):
        self.src.table["rows"].update(ingestion={}, udp={})
        for bound, state in ((True, OK), (False, BAD)):
            report = Report("prova")
            def listener(table, role, owner):
                self.assertEqual(role, "gateway")
                call = lambda method, path, headers: SimpleNamespace(
                    status=200 if owner == "ingestion" or not bound else 403)
                return SimpleNamespace(named=lambda host: SimpleNamespace(call=call))
            with patch.object(self.src, "listener", listener):
                prove_access.Access(self.src, report, quick()).workloads()
            self.assertEqual([(r["punto"], r["esito"]) for r in report.rows],
                             [("rotta inside certificato di ingestion usato da udp", state)] + (
                                 [] if bound else [("legame token e certificato di ingestion", UNKNOWN)]))

    def test_the_whole_command_leaves_no_user(self):
        def stop(*_):
            raise KeyboardInterrupt
        self.src.life = 4
        with patch.object(prove_access, "SKEW", 1):
            main.prove(self.src, self.report, quick())
        self.assertIn("ruolo revocato, nuovo accesso", self.rows(self.report, OK))
        self.untouched()
        with patch.object(prove_network, "routes", stop), self.assertRaises(KeyboardInterrupt):
            main.prove(self.src, self.report, quick())
        self.untouched()

    def test_other_areas_run_without_iam(self):
        self.src.users["stop"] = True
        main.prove(self.src, self.report, quick())
        self.assertIn("rotta interna inside", self.rows(self.report, OK))
        self.assertEqual(self.rows(self.report), [])
        self.assertGreater(self.report.result()["attese"], 0)

    def test_leftovers_carry_the_mark_and_a_stranger_keeps_the_name(self):
        name = people.PREFIX+"1"
        self.src.users["rows"].append(dict(id=str(uuid4()), username=name, email=name+"@"+people.DOMAIN,
                                           lastName=people.MARK, roles=[]))
        self.prove()
        self.untouched()
        stranger = dict(id=str(uuid4()), username=name, email="persona@ente.test", lastName="Bianchi", roles=[])
        self.src.users["rows"].append(stranger)
        with self.assertRaisesRegex(Drift, "estraneo"):
            self.prove()
        self.assertEqual(self.src.users["rows"], [*FOREIGN_USERS, stranger])

    def test_failed_removal_is_declared(self):
        access = prove_access.Access(self.src, self.report, quick())
        with self.assertRaises(Drift), access.open():
            self.src.users["stop"] = True
        self.assertEqual(self.rows(self.report), ["rimozione utenti di prova"])

    def test_nothing_private_in_the_receipt(self):
        access = self.prove("everyone")
        text = json.dumps(self.report.result())
        self.assertTrue(access.people.known())
        for _, value in access.people.known():
            self.assertNotIn(value, text)


if __name__ == "__main__":
    unittest.main()
