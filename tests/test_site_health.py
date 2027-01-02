"""Sorveglianza A5. Solo dati sintetici, nessuna connessione."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from tools.site_health import checks, monitor, owners
from scripts.a5 import tls_pubblico


NOW = 1800000000
DAY = 86400


def date(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


class Checks(unittest.TestCase):
    def test_growth_warmup_reclaim_and_full(self):
        points = []
        self.assertIn("campioni", checks.disk(points, NOW, 100, 50).cause)
        alert = checks.disk(points, NOW+DAY, 100, 40)
        self.assertEqual(alert.level, 1)
        self.assertIn("4.0 giorni", alert.cause)
        self.assertEqual(checks.disk(points, NOW+2*DAY, 100, 60).level, 0)
        self.assertEqual(checks.disk(points, NOW+3*DAY, 100, 0).level, 2)
        for i in range(1000):
            checks.disk(points, NOW+4*DAY+i*3600, 100, 50)
        self.assertLessEqual(len(points), 170)

    def test_services(self):
        row = dict(status="in esecuzione", recent=[], count=1)
        self.assertEqual(checks.service(row, NOW).level, 0)
        self.assertEqual(checks.service(dict(row, recent=[NOW]*3), NOW).level, 1)
        self.assertEqual(checks.service(dict(row, status="fermo"), NOW).level, 2)
        self.assertEqual(checks.service(dict(row, status="verifica sospesa"), NOW).level, 1)

    def test_certificates_public_and_internal(self):
        row = dict(until=date(NOW+DAY), level=7, automatic=True)
        self.assertEqual(checks.certificate(row, NOW, NOW).level, 1)
        self.assertEqual(checks.certificate(dict(row, until=date(NOW-1), level=0), NOW, NOW).level, 2)
        public = dict(phase="in attesa", automatic=True, completedAt=date(NOW),
                      until={"api": NOW+90*DAY, "iam": NOW+90*DAY}, reason="testo riservato")
        notice = checks.public(public, NOW)
        self.assertEqual(notice.level, 1)
        self.assertNotIn("riservato", notice.cause)
        public.update(phase="attivo")
        self.assertEqual(checks.public(public, NOW).level, 0)
        with self.assertRaises(ValueError):
            checks.public(public, NOW+DAY)

    def test_token_clock(self):
        row = dict(state="CURRENT", exp=NOW+20, since=NOW-30, boot="boot", mono=100, delay=20, reason="OK")
        self.assertEqual(checks.token(row, (NOW, 100, "boot")).level, 0)
        self.assertEqual(checks.token(row, (NOW+21, 121, "boot")).level, 2)
        self.assertEqual(checks.token(dict(row, state="REFUSED", reason="DENIED"), (NOW, 100, "boot")).level, 1)

    def test_owner_aggregate_and_bounds(self):
        source = dict(table="modulo.episodi", since="aperto", closed="chiuso")
        sql = owners.query(source, 900)
        self.assertIn("IS NULL", sql)
        self.assertIn("count(*)", sql)
        self.assertNotIn("SELECT *", sql)
        self.assertIn("IN (", owners.query(dict(table="modulo.coda", since="avanzamento",
                                               state="stato", values=["WAITING"]), 900))
        for key in ("table", "since", "closed"):
            with self.assertRaises(ValueError):
                owners.query(dict(source, **{key: "x; DELETE"}), 900)
        self.assertEqual(owners.result([0, None], NOW, "incidenti").level, 0)
        notice = owners.result([3, NOW-1000], NOW, "incidenti")
        self.assertEqual((notice.level, notice.since), (1, NOW-1000))


class Episodes(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/"salute.json"
        self.bad = checks.Result(1, "problema", "riprova", "controllare")
        self.good = checks.Result(0, "regolare")
        self.mail = Mock()

    def tick(self, i, result, enabled=True):
        return monitor.update(self.path, {"prova":result}, {}, NOW+i, self.mail if enabled else None)

    def test_one_open_and_one_close_across_restarts(self):
        self.tick(0, self.bad, False)
        self.mail.assert_not_called()
        self.tick(1, self.bad)
        self.tick(2, self.bad)
        self.assertEqual(self.mail.call_count, 1)
        self.assertIn(date(NOW), monitor.read(self.path, NOW+2)[1])
        self.tick(3, self.good)
        self.tick(4, self.good)
        self.assertEqual(self.mail.call_count, 2)
        self.assertIn("chiusura", self.mail.call_args.args[0])
        self.tick(5, self.bad)
        self.assertEqual(self.mail.call_count, 3)

    def test_interrupt_before_open_and_close(self):
        for i, result, event in ((0, self.bad, "apertura"), (10, self.good, "chiusura")):
            with self.subTest(event=event):
                self.mail.reset_mock()
                def cut(path, data):
                    original(path, data)
                    raise SystemExit
                original = monitor.save
                with patch.object(monitor, "save", side_effect=cut), self.assertRaises(SystemExit):
                    self.tick(i, result)
                self.mail.assert_not_called()
                self.tick(i+1, result)
                self.tick(i+2, result)
                self.mail.assert_called_once()
                self.assertIn(event, self.mail.call_args.args[0])
                self.assertFalse(monitor.previous(self.path)["pending"])

    def test_lost_confirmation_reuses_message_id(self):
        for i, result in ((0, self.bad), (10, self.good)):
            self.mail.reset_mock()
            self.mail.side_effect = SystemExit
            with self.assertRaises(SystemExit):
                self.tick(i, result)
            self.mail.side_effect = None
            self.tick(i+1, result)
            self.tick(i+2, result)
            first, retry = self.mail.call_args_list
            self.assertEqual(first, retry)
            self.assertTrue(first.kwargs["message_id"])
            self.assertFalse(monitor.previous(self.path)["pending"])

    def test_order_during_outage_and_missing_sources(self):
        self.mail.side_effect = monitor.Uncertain
        self.tick(0, self.bad)
        self.assertFalse(monitor.previous(self.path)["sent"])
        self.tick(1, self.good)
        self.tick(2, self.bad)
        self.tick(3, self.good)
        self.tick(900, self.good, enabled=False)
        self.mail.assert_called_once()
        self.mail.side_effect = None
        for i in range(901, 907):
            monitor.update(self.path, {"other":self.good}, {}, NOW+i, self.mail)
        first, *calls = self.mail.call_args_list
        self.assertEqual(calls[0], first)
        self.assertEqual([c.args[0].split()[0] for c in calls],
                         ["apertura", "chiusura", "apertura", "chiusura"])
        self.assertEqual(len({c.kwargs["message_id"] for c in calls}), 4)
        self.assertEqual(monitor.read(self.path, NOW+907)[0], 0)

    def test_rejected_close_is_retried_before_reopening(self):
        self.tick(0, self.bad)
        self.mail.side_effect = OSError
        self.tick(1, self.good)
        self.tick(2, self.bad)
        self.mail.side_effect = None
        for i in range(901, 905):
            self.tick(i, self.bad)
        opening, closing, retry, reopened = self.mail.call_args_list
        self.assertEqual(closing, retry)
        self.assertIn("chiusura", retry.args[0])
        self.assertIn("apertura", reopened.args[0])
        self.assertNotEqual(opening.kwargs["message_id"], reopened.kwargs["message_id"])

    def test_legacy_uncertain_open_is_reconfirmed_before_close(self):
        monitor.save(self.path, dict(sent={"prova":NOW}, retry=0, pending=True, rows={}, samples={}))
        self.tick(1, self.good)
        self.tick(2, self.good)
        first, second = self.mail.call_args_list
        self.assertIn("apertura", first.args[0])
        self.assertIn("chiusura", second.args[0])
        self.assertFalse(monitor.previous(self.path)["sent"])

    def test_missing_source_cannot_close_a_confirmed_episode(self):
        self.tick(0, self.bad)
        monitor.update(self.path, {"other":self.good}, {}, NOW+1, self.mail)
        self.tick(2, self.bad)
        self.mail.assert_called_once()
        self.tick(3, self.good)
        self.assertIn("chiusura", self.mail.call_args.args[0])
        self.assertIn(date(NOW), self.mail.call_args.args[0])

    def test_backlog_larger_than_one_source_is_still_deliverable(self):
        # A long relay outage can accumulate more than the 1 MiB source limit.
        self.mail.side_effect = OSError
        for i in range(10):
            result = checks.Result(2, "x"*4096) if i % 2 == 0 else self.good
            monitor.update(self.path, {str(k):result for k in range(52)}, {}, NOW+i, self.mail)
        self.assertGreater(self.path.stat().st_size, 1 << 20)
        self.mail.side_effect = None
        for i in range(5):
            self.tick(900+i, self.good)
        self.assertEqual(self.mail.call_count, 11)
        self.assertFalse(monitor.previous(self.path)["pending"])

    def test_checkpoint_with_another_link_is_not_consumed(self):
        self.tick(0, self.bad)
        self.path.with_suffix(".other").hardlink_to(self.path)
        with self.assertRaises(ValueError):
            self.tick(1, self.good)
        self.mail.assert_called_once()

    def test_stale_and_missing_summary_never_green(self):
        self.assertEqual(monitor.read(self.path, NOW)[0], 1)
        self.tick(0, self.good)
        self.assertEqual(monitor.read(self.path, NOW)[0], 0)
        self.assertEqual(monitor.read(self.path, NOW+3600)[0], 1)
        self.path.write_text("{", encoding="utf-8")
        self.assertEqual(monitor.read(self.path, NOW)[0], 1)

    def test_delivery_unavailable_is_visible_and_throttled(self):
        self.mail.side_effect = OSError("testo privato")
        self.tick(0, self.bad)
        self.tick(60, self.bad)
        self.assertEqual(self.mail.call_count, 1)
        output = monitor.read(self.path, NOW+60)[1]
        self.assertNotIn("privato", output)
        self.assertIn("posta", output)
        self.mail.side_effect = None
        self.tick(1800, self.bad)
        self.assertEqual(self.mail.call_count, 2)


class Public(unittest.TestCase):
    def test_only_empty_public_response(self):
        from test_tls_pubblico import settings
        from ipaddress import IPv4Address
        data = tls_pubblico.caddyfile(settings(), dict.fromkeys(("iam", "public"), IPv4Address(1)), "prova")
        self.assertEqual(data.count(b"respond /salute 204"), 1)
        workflow = (Path(__file__).parents[1]/".github/workflows/salute-esterna.yml").read_text()
        for key in ("schedule:", "vars.OUF_PUBLIC_HOST != ''", "permissions: {}", "/salute", "204"):
            self.assertIn(key, workflow)
        for key in ("secrets.", "checkout", "self-hosted", "--insecure"):
            self.assertNotIn(key, workflow)
