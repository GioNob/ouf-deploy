import io
import json
import os
import subprocess
import time
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.site_profile import expiry, renew


class Expiry(unittest.TestCase):
    def test_duration(self):
        self.assertEqual(renew.initial_days({}), 90)

    def test_boundaries(self):
        for d, outside in ((60, None), (30, 60), (14, 30), (7, 14), (0, 7)):
            self.assertEqual(expiry.threshold(d*86400), d)
            self.assertEqual(expiry.threshold(d*86400+1), outside)
        self.assertEqual(expiry.threshold(-1), 0)

    def test_policy(self):
        until = "2027-01-01T00:00:00Z"
        now = expiry.instant(until)
        expected = dict(target={"databaseOid": "22"}, version=12, grants=100, assignments=6, bundle="a")
        cfg = dict(root="/site", generation="new", policyUntil=until, policy=expected)
        routes = dict(routes=[dict(operation="PREFLIGHT", policyUntil=until)])
        data = dict(expected, completedAt=until, complete=True, until=until)
        def check(**override):
            with patch.object(expiry, "read", side_effect=[json.dumps(routes), json.dumps(dict(data, **override))]):
                return expiry.policy(cfg, now)
        self.assertEqual(check(), now)
        for change in (dict(target={}), dict(grants=99), dict(complete=False), dict(version=11),
                       dict(completedAt="2026-12-29T00:00:00Z"), dict(until="2027-01-02T00:00:00Z")):
            with self.assertRaises(ValueError):
                check(**change)
        routes["routes"][0]["policyUntil"] = "2028-01-01T00:00:00Z"
        with self.assertRaises(ValueError):
            check()

    @unittest.skipUnless("OUF_EXPIRY_TLS" in os.environ, "Linux, new Onboarding database and final site profile")
    def test_postgres(self):
        cfg = json.loads(Path(os.environ["OUF_EXPIRY_TLS"]).read_bytes())["inventory"]
        sql = Path(expiry.__file__).with_suffix(".sql")
        output = subprocess.check_output(["psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1",
                                          "-f", str(sql)], timeout=20)
        read = expiry.read
        def snapshot(path):
            return output if path == Path(cfg["root"])/"journal/policy/status.json" else read(path)
        with patch.object(expiry, "read", side_effect=snapshot):
            self.assertEqual(expiry.policy(cfg, time.time()), expiry.instant(cfg["policyUntil"]))
            bad = dict(cfg["policy"], target={})
            with self.assertRaises(ValueError):
                expiry.policy(dict(cfg, policy=bad), time.time())

    def test_stale_status(self):
        with patch("sys.stdout", new_callable=io.StringIO) as log:
            with patch.object(expiry, "read", return_value=json.dumps(dict(
                    checkedAt="2026-01-01T00:00:00Z", items=dict.fromkeys(expiry.IMPACT, {})))):
                self.assertEqual(expiry.summary(None, expiry.instant("2026-01-03T00:00:00Z")), 75)
            self.assertIn("da verificare", log.getvalue())

    def test_read_only(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"tls.json"
            path.write_bytes(b'{"inventory":{}}')
            with patch.object(
                    expiry, "monitor", return_value=75) as monitor, patch.dict(renew.os.environ, STATE_DIRECTORY=tmp):
                self.assertEqual(renew.main(path, hashlib.sha256(path.read_bytes()).hexdigest(), True), 75)
                monitor.assert_called_once()

    def test_owners_and_chain(self):
        now = expiry.instant("2026-01-01T00:00:00Z")
        ends = ["2026-01-08T00:00:00Z", "2026-02-01T00:00:00Z"]
        cfg = dict(root="/site", storageRoot="/storage", storageTls="config/tls",
                   caSha256="a", postgresSha256="b", generation="new", policyUntil=ends[0])
        profile = dict(inventory=cfg, rows={},
                       certificates={k: dict(certificate="/cert", chain="/chain", sha256="d")
                       for k in "mcp iam postgres public gateway control authorization m8 udp ingestion semantic onboarding".split()})
        def dates(path, *args, **kwargs):
            if path.name == "chain":
                return map(expiry.instant, ends)
            return iter([expiry.instant(ends[int(path.name == "ca.pem")])])
        storage = dict(status="OK", served=dict(leafNotAfter=ends[0], caNotAfter=ends[1]))
        with patch("tools.cert_autorenew.identity.future", return_value=False), \
                patch.object(expiry, "dates", side_effect=dates), patch.object(
                expiry, "fresh", side_effect=[storage]) as fresh, patch.object(expiry, "policy", return_value=now):
            rows = expiry.observe(profile, now, {})
        self.assertEqual(len(rows), len(expiry.required({}))+2)
        self.assertFalse(any(row["level"] == expiry.UNKNOWN for row in rows.values()))
        fresh.assert_called_once_with(Path(cfg["storageRoot"])/"state/status.json", now)
        self.assertIn("semantic", rows)
        self.assertFalse(any(k.startswith("r3-") for k in rows))
        self.assertEqual(rows["policy"]["level"], 0)
        self.assertTrue(rows["storage-ca"]["automatic"])
        self.assertEqual(rows["storage"]["level"], 7)
        self.assertEqual(rows["storage-ca"]["level"], 60)

        profile["rows"] = {key: {} for key in ("r3-provider", "r3-southbound", "r3-ca")}
        r3 = dict(status="OK", leafDates=ends, lastRenewal="RITORNO", renewalAt="2025-12-31T00:00:00Z")
        with patch("tools.cert_autorenew.identity.future", return_value=False), \
                patch.object(expiry, "dates", side_effect=dates), patch.object(
                expiry, "fresh", side_effect=[storage, r3]), patch.object(expiry, "policy", return_value=now):
            rows = expiry.observe(profile, now, {})
        self.assertEqual(rows["r3-provider"]["level"], 7)
        self.assertEqual(rows["r3-southbound"]["level"], 60)
        self.assertEqual(rows["r3-provider"]["lastRenewal"], "RITORNO")
        self.assertFalse(rows["r3-ca"]["automatic"])

    def test_summary_requires_all_local_roles(self):
        now = expiry.instant("2026-01-01T00:00:00Z")
        items = {k: dict(level=None, until="2026-05-01T00:00:00Z")
                 for k in expiry.IMPACT if not k.startswith("r3-")}
        with patch("sys.stdout", new_callable=io.StringIO), patch.object(expiry, "read", side_effect=lambda _: json.dumps(
                dict(checkedAt="2026-01-01T00:00:00Z", items=items))):
            self.assertEqual(expiry.summary(None, now), 0)
            self.assertEqual(expiry.summary(None, now, {"r3-ca": {}}), 75)
            saved = items.pop("control")
            self.assertEqual(expiry.summary(None, now), 75)
            items["control"] = saved
            del items["semantic"]
            self.assertEqual(expiry.summary(None, now), 75)

    def test_csv_reminder_repeats_at_thresholds_and_keeps_last_verified_deadline(self):
        until = "2032-04-01T12:00:00Z"
        deadline = expiry.instant(until)
        with tempfile.TemporaryDirectory() as tmp, patch("sys.stdout", new_callable=io.StringIO) as log:
            directory = Path(tmp)
            for days in (31, 30, 30, 1, -1):
                now = deadline - days*expiry.DAY
                row = dict(until=until, level=expiry.threshold(deadline-now),
                           owner="amministratore", impact=expiry.IMPACT["policy"], automatic=False)
                if days == -1:
                    row.update(level=expiry.UNKNOWN, until=None, plannedUntil=until, plannedLevel=0)
                expiry.policy_notice(row, now)
                with patch.object(expiry, "observe", return_value={"policy":row}):
                    self.assertEqual(expiry.monitor({}, directory, {}), 75 if days == -1 else 0)
                saved = json.loads((directory/"scadenze.json").read_bytes())["items"]["policy"]
                self.assertEqual(saved["lastVerifiedUntil"], until)
                if days == 30:
                    self.assertFalse(saved["review"]["enabled"])
            self.assertEqual(log.getvalue().count("occorre confermare"), 2)
            self.assertIn("Termine previsto superato", saved["notice"])
            self.assertNotIn("review", saved)

    def test_read_failure_and_recovery(self):
        cfg = dict(root="/site", storageRoot="/storage", storageTls="config/tls",
                   caSha256="a", postgresSha256="b", generation="new", policyUntil="2027-01-01T00:00:00Z")
        profile = dict(inventory=cfg, rows={k: {} for k in expiry.R3_ROLES},
                       certificates={k: dict(certificate="/cert", chain="/chain", sha256="d")
                       for k in "mcp iam postgres public gateway control authorization m8 udp ingestion semantic onboarding".split()})
        with patch.object(expiry, "read", side_effect=OSError("private")):
            items = expiry.observe(profile, 0, {})
        self.assertTrue(expiry.required({}) <= items.keys())
        self.assertTrue(all(i["level"] == expiry.UNKNOWN for i in items.values()))
        self.assertNotIn("private", json.dumps(items))
        with tempfile.TemporaryDirectory() as tmp, patch("sys.stdout", new_callable=io.StringIO) as log:
            for level in (expiry.UNKNOWN, expiry.UNKNOWN, 60, 60, 30, 30, 14, 7, 0, 0):
                row = dict(items["mcp"], level=level)
                if level == 60:
                    row["lastRenewal"] = "in attesa"
                with patch.object(expiry, "observe", return_value={"mcp": row}):
                    self.assertEqual(expiry.monitor(profile, Path(tmp), {}), 75 if level == expiry.UNKNOWN else 0)
            self.assertEqual(len(log.getvalue().splitlines()), 6)
            state = json.loads((Path(tmp)/"scadenze.json").read_bytes())
            self.assertEqual(state["items"]["mcp"]["lastRenewal"], "in attesa")
