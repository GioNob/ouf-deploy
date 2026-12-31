"""Synthetic dates and effects. Exercise the journal, not a second renewal driver."""
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests import test_authority
from tools.cert_autorenew import adapters, authority as ca, manager, table
from tools.site_profile import expiry

DAY = ca.DAY


class Rotation(unittest.TestCase):
    def setUp(self):
        f = self.fixture = test_authority.Authority()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.ends = {f.pin: 401*DAY}
        self.start = {f.pin: -DAY}
        self.live = {role: (f.pin, 90*DAY) for role in ("mcp", "udp")}
        self.stopped = {"mcp"}
        self.fenced = True
        self.signer = f.pin
        self.now = 0

        def custody(folder, tx, action):
            f.actions.append(action)
            if action == "create":
                raw = tx["attempt"].encode()
                (folder/"successor.pem").write_bytes(raw)
                pin = ca.digest(raw)
                self.start.setdefault(pin, self.now)
                self.ends.setdefault(pin, self.now+tx["days"]*DAY)
            self.signer = tx["new"] if action == "activate" else tx["old"]

        def dates(path, *args, **kw):
            if path.name in self.live:
                return iter([self.live[path.name][1]])
            return iter([self.ends[ca.digest(path.read_bytes())]])

        def trust(folder, role, mode):
            f.actions.append((role, mode))
            if mode == "stage" and role in self.stopped and not self.fenced:
                raise ca.flow.MissingAck

        def future(path, now):
            return self.start[ca.digest(path.read_bytes())] > now

        class Leaf:
            def __init__(obj, folder, role, row, inv, child):
                obj.tx, obj.role = child, role

            def issue(obj):
                tx = obj.tx
                end = self.now+tx["days"]*DAY
                if end >= self.ends[self.signer]:
                    raise ValueError("LEAF_OUTLIVES_CA")
                if tx["signer"] != self.signer or self.start[self.signer] > self.now:
                    raise ValueError("invalid signer")
                tx.update(new=str(self.now), hashes=[[], [str(end)]], start=self.now, end=end)

            def refresh_expired(obj, before=None):
                if obj.tx["start"] <= self.now and obj.tx["end"] > (before or self.now):
                    return False
                obj.issue()
                return True

            def capture(obj):
                obj.tx["old"] = None

            def publish(obj, back=False):
                self.live[obj.role] = obj.tx["signer"], obj.tx["end"]

            def verify(obj, back=False):
                if obj.role in self.stopped:
                    raise ca.flow.MissingAck

        self.enterContext(patch.multiple(ca, custody=custody, future=future, trust=trust))
        self.enterContext(patch.object(expiry, "monitor", return_value=0))
        self.enterContext(patch.object(ca.expiry, "dates", dates))
        self.enterContext(patch.object(manager, "validate"))
        self.enterContext(patch.object(adapters, "Internal", Leaf))
        self.enterContext(patch.object(manager, "Internal", Leaf))
        self.enterContext(patch.dict(manager.ADAPTERS, internal=Leaf))

    def tick(self, now, request=None):
        self.now = now
        # The certificate check reads the clock itself: both must live in the simulated time.
        with patch.object(ca.time, "time", return_value=now):
            manager.cycle(self.fixture.table, self.fixture.home, request, now=now)
        return json.loads(expiry.read(self.fixture.home/"giornale.json"))["items"]["ca"]

    def test_short_successor_in_ack(self):
        first = self.tick(0, "ca")
        for day in (60, 120, 180, 240):
            self.tick(day*DAY)
        self.assertEqual(self.live["udp"], (first["new"], 330*DAY))
        tx = self.tick(301*DAY)
        self.assertNotEqual(tx["new"], first["new"], tx.get("reason"))
        self.assertIn(first["new"], tx["expired"])
        self.assertEqual(tx["phase"], ca.ACK)
        self.assertEqual(tx["passed"], ["udp"])
        self.assertEqual(self.live["udp"], (tx["new"], 391*DAY))
        self.assertEqual(self.fixture.actions.count(("udp", "stage")), 2)
        self.assertNotIn("finish", self.fixture.actions)

    def test_replaced_before_switch_allows_only_valid_previous(self):
        self.fenced = False
        self.tick(0, "ca")
        tx = self.tick(366*DAY)
        self.assertEqual(tx["phase"], ca.DUAL)
        self.assertTrue(tx["forwardOnly"])
        self.assertEqual(self.live["udp"], (self.fixture.pin, 400*DAY))
        pauses = self.fixture.actions.count("pause")
        self.start[self.fixture.pin] = 370*DAY
        self.tick(367*DAY, "udp")
        self.tick(387*DAY, "udp")
        self.assertEqual(self.fixture.actions.count("pause"), pauses)

    def test_day_366_and_367_after_ordinary_delivery_and_candidate_replacement(self):
        self.fenced = False
        self.ends[self.fixture.pin] = 600*DAY
        self.tick(0, "ca")
        for day in (300, 366, 367):
            tx = self.tick(day*DAY, "udp")
            self.assertTrue(tx["forwardOnly"])
            self.assertEqual(tx["phase"], ca.DUAL)
            self.assertEqual(self.live["udp"], (self.fixture.pin, (day+90)*DAY))
        self.assertNotIn("finish", self.fixture.actions)

    def test_no_previous_after_first_switch(self):
        self.tick(0, "ca")
        self.fenced = False
        self.tick(366*DAY, "udp")
        self.assertNotIn("pause", self.fixture.actions)

    def test_interrupted_replacement_survives_clock_correction(self):
        first = self.tick(0, "ca")
        for day in (60, 120, 180, 240):
            self.tick(day*DAY)
        custody = ca.custody

        def lost_reply(folder, tx, action):
            custody(folder, tx, action)
            if action == "revert":
                raise test_authority.PowerLoss

        # Exact boundary: a 90-day leaf would end on the CA deadline.
        with patch.object(ca, "custody", lost_reply), self.assertRaises(test_authority.PowerLoss):
            self.tick(275*DAY)
        self.tick(260*DAY)
        tx = self.tick(260*DAY+1)
        self.assertNotEqual(tx["new"], first["new"])
        self.assertEqual(tx["expired"], [first["new"]])
        self.assertEqual(self.live["udp"][0], tx["new"])
        self.assertEqual((tx["phase"], tx["passed"]), (ca.ACK, ["udp"]))

    def test_generated_restarts(self):
        # Durable journal in memory. A stopped service is fenced for staging
        # only. There is always at least one missing live vote until recovery.
        f = self.fixture
        journal = f.home/"giornale.json"
        read = expiry.read
        saved = None
        cuts = 0

        def persist(path, value):
            nonlocal saved, cut, cuts
            if path != journal:
                return adapters.save(path, value)
            saved = json.dumps(value)
            cut -= 1
            if not cut:
                cuts += 1
                raise test_authority.PowerLoss

        def state(path):
            if path == journal and saved:
                return saved
            return read(path)

        self.enterContext(patch.object(manager, "save", persist))
        self.enterContext(patch.object(expiry, "read", state))
        self.enterContext(patch("builtins.print"))
        for seed in range(8):
            rng = random.Random(seed)
            saved, cut = None, -1
            self.signer = f.pin
            self.stopped = {"mcp"}
            self.tick(0, "ca")
            day = 0
            while day < 800:
                day += rng.randint(1, 15)
                self.stopped = set(rng.sample(sorted(self.live), rng.randint(1, 2)))
                times = [day*DAY]
                if rng.randrange(3) == 0:
                    times = [(day+rng.randint(1, 12))*DAY, day*DAY, day*DAY+1]
                for now in times:
                    # Check before the tick too: repairing an already expired
                    # certificate would conceal a gap between timer runs.
                    for role in self.live.keys()-self.stopped:
                        self.assertGreater(self.live[role][1], now, (seed, day, role))
                    cut = rng.randint(1, 12)
                    try:
                        tx = self.tick(now)
                    except test_authority.PowerLoss:
                        tx = self.tick(now+1)
                    if now == day*DAY and len(times) > 1:
                        continue  # First sample of a backward correction.
                    for role in self.live.keys()-self.stopped:
                        signer, end = self.live[role]
                        context = seed, day, role, tx["phase"], tx.get("reason")
                        self.assertLessEqual(self.start[signer], now+1, context)
                        self.assertGreater(end, now, context)
                        self.assertLess(end, self.ends[signer], context)
                    self.assertNotIn(tx["phase"], (ca.REMOVE, ca.SINGLE, ca.FINISH, manager.DONE))
            self.stopped.clear()
            cut = -1
            self.assertEqual(self.tick((day+1)*DAY)["phase"], ca.HOLD)
        self.assertGreater(cuts, 0)


class Storage(unittest.TestCase):
    def test_corrected_clock_after_completed_publication(self):
        with patch.object(sys, "path", [str(Path(ca.__file__).parent), *sys.path]):
            import deposit as d
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        targets = {name: (root/name, 0) for name in ("server.pem", "ca.pem")}
        for name, (path, _) in targets.items():
            path.write_bytes(name.encode())
        self.enterContext(patch.multiple(d.site, create=True, WORK=root, TARGETS=targets,
                         CLIENTS=[], LEAF_THRESHOLD=30, CA_THRESHOLD=120, LEAF_DAYS=90))
        self.enterContext(patch.multiple(d, utc_now=lambda: now, sync_dir=lambda p: None,
                         private_dir=lambda p: None, atomic_json=lambda p,t,m: p.write_text(json.dumps(t))))
        self.enterContext(patch.object(d.certs, "fingerprint", return_value="fixture"))
        timing = dict(renewCA=False, force=False, authority=dict(overlapDays=91))
        for future, phase in ((b"server.pem", ca.PRODUCE), (b"ca.pem", ca.CREATE), (None, None)):
            pending = root/str(phase)
            result = {}
            def dates(raw):
                start = now+timedelta(days=60 if raw == future else 0)
                return start, start+timedelta(days=365 if raw == b"ca.pem" else 90)
            with self.subTest(future=future), patch.object(d.certs, "dates", dates), \
                    patch.object(d.flow, "drive", side_effect=test_authority.PowerLoss):
                if phase:
                    with self.assertRaises(test_authority.PowerLoss):
                        d.cycle(None, result, "test", pending, timing)
                    self.assertEqual(d.read_json(pending)["phase"], phase)
                    self.assertNotEqual(result.get("status"), "OK")
                else:
                    d.cycle(None, result, "test", pending, timing)
                    self.assertEqual(result["status"], "OK")


class Inventory(unittest.TestCase):
    def test_generation(self):
        renewal = dict(host="store", server=dict(uid=1), clients={}, leafDays=90,
                       leafThresholdDays=30, caDays=365, caThresholdDays=120)
        store = dict(modules={"mcp": 1}, renewal=renewal, root="/storage")
        pins = {k: table.pin("spiffe://test/ouf/"+k) for k in ("gateway", "m8", "mcp")}
        access = dict(pins=pins, certificates={}, installationId="test",
                      codeRoot="/code", privateHost="gw", exchangeHost="api", m8Host="m8",
                      storage=store, m8Uid=1, m8Port=1, privatePort=1, statePort=1)
        site = dict(root="/site", access=access, modules=dict(mcp=dict(container="mcp", port=1)), origin=dict(networkId="net"),
                    postgres=dict(container="db", network="net"), iamHost="iam", domain="test",
                    gatewayPort=1, iamPort=1, dockerSocket="/unused", realm="test")
        for role in ("gateway", "m8", "mcp", "postgres", "iam", "public"):
            access["certificates"][role] = dict(chain="/site/ca.pem", uid=1,
                certificate="/site/"+("m8-test/config/m8" if role == "m8" else role)+".pem")
        profiles = dict(mcp=dict(gate=dict(command=[]), ci=dict(imageId="sha256:0"), readiness="/ready"))
        for present in (False, True):
            with self.subTest(present=present), tempfile.TemporaryDirectory() as tmp:
                if present:
                    site["semanticR3"] = {}
                inventory = dict(storageRoot="/storage", storageTls="tls", generation="test")
                table.generate(site, dict(mounts=dict(mcp=[dict(source="/site", target="/config")])), inventory, Path(tmp), profiles, dict(certFile="/site/postgres.pem"))
                rows = json.loads((Path(tmp)/"tls.json").read_bytes())["rows"]
                roles = {k for k in rows if k.startswith("r3-")}
                self.assertEqual(roles, {"r3-ca", "r3-provider", "r3-southbound"} if present else set())
                self.assertEqual((Path(tmp)/"ouf-r3-cert-renewal.service").exists(), present)
                if present:
                    self.assertEqual(rows["r3-ca"]["adapter"], "r3")

    def test_monitor_and_summary(self):
        now = expiry.instant("2026-01-01T00:00:00Z")
        until = "2027-01-01T00:00:00Z"
        inv = dict(root="/site", storageRoot="/store", storageTls="tls", caSha256="a")
        status = dict(status="OK", served=dict(leafNotAfter=until, caNotAfter=until))
        profile = dict(inventory=inv, certificates={}, rows={})
        for future in (None, "server.pem", "ca.pem"):
            with self.subTest(future=future), patch.object(expiry, "policy", return_value=expiry.instant(until)), \
                    patch.object(expiry, "dates", side_effect=lambda *a, **k: iter([expiry.instant(until)])) as read, \
                    patch.object(expiry.ssl._ssl, "_test_decode_cert", side_effect=lambda p: dict(
                        notBefore="Jan 1 00:00:00 %s GMT" % (2027 if Path(p).name == future else 2025))), \
                    patch.object(expiry, "fresh", return_value=status) as fresh:
                items = expiry.observe(profile, now, {})
                for role, name in (("storage", "server.pem"), ("storage-ca", "ca.pem")):
                    self.assertEqual(items[role]["level"], expiry.UNKNOWN if future == name else None)
                self.assertFalse(any(k.startswith("r3-") for k in items))
                self.assertFalse(any(c.args[0].name == "ca.crt" for c in read.call_args_list))
                fresh.assert_called_once()
        items = {k: dict(level=None, until=until) for k in expiry.IMPACT if not k.startswith("r3-")}
        data = dict(checkedAt="2026-01-01T00:00:00Z", items=items)
        with patch.object(expiry, "read", return_value=json.dumps(data)):
            self.assertEqual(expiry.summary(None, now), 0)
            self.assertEqual(expiry.summary(None, now, {"r3-ca": {}}), 75)
