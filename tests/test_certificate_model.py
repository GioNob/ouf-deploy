"""Exhaustive bounded paths with exact multiplicities, plus fixed point reachability."""
from collections import Counter
import unittest

from tools.cert_autorenew import model as m


class Model(unittest.TestCase):
    def check(self, s, event, t, full=3, authority=True):
        authority = authority or t.promoted
        self.assertLessEqual(t.writers, 1, "concurrent writers")
        self.assertEqual(len(t.destroyed), len(set(t.destroyed)), "duplicate destruction")
        if len(t.destroyed) > len(s.destroyed):
            self.assertIn(s.phase, (m.FINISH, m.DISCARD))
            self.assertEqual(t.destroyed, ("old",) if s.phase == m.FINISH else ("new",))
            self.assertTrue(set(t.keys).isdisjoint(t.destroyed))
        if s.sealed:
            self.assertNotIn(t.phase, m.BACKWARD)
        self.assertFalse(t.acknowledged & (~t.loaded | t.stopped), "stale vote")
        if event in ("restart", "restart-old") and s.phase not in m.TERMINAL:
            self.assertFalse(t.acknowledged & 1)
        if t.delivered & ~s.delivered:
            self.assertEqual(t.made, full)
            if authority and not s.refreshing:
                self.assertEqual(t.dual, full, "trust gap")
        if s.phase == m.REMOVE and t.single & ~s.single:
            self.assertEqual(s.acknowledged & s.loaded & s.dual, full, "missing quorum")
            self.assertFalse(s.stopped)
        if event == "off" and s.phase == m.DUAL and s.valid_old:
            self.assertEqual(t.ordinary, full & ~1, "starvation")
        if t.phase == m.DONE and s.phase != m.DONE and authority:
            self.assertTrue(t.sealed)
            self.assertEqual(t.destroyed, ("old",))

    def escape(self, s, count=2, authority=True):
        t = s
        for _ in range(20):
            if t.phase in m.TERMINAL:
                return
            event = "correct" if t.future else "time" if t.phase == m.HOLD else "ok"
            t = m.step(t, event, count, authority)
        self.fail(f"stuck {s}")

    def test_injected_faults(self):
        # Each mutant must be rejected for its own reason.
        s = m.State(m.DUAL, made=3)
        for reason, before, event, after in (
            ("trust gap", s, "ok", s._replace(delivered=3, dual=2)),
            ("starvation", s, "off", s),
            ("concurrent writers", s, "repeat", s._replace(writers=2)),
            ("missing quorum", s._replace(phase=m.REMOVE, acknowledged=2, loaded=2),
             "ok", s._replace(single=3)),
            ("duplicate destruction", s._replace(phase=m.FINISH, destroyed=("old",)),
             "destroy-again", s._replace(destroyed=("old","old"))),
            ("stale vote", s, "restart-old", s._replace(acknowledged=1))):
            with self.subTest(reason=reason), self.assertRaisesRegex(AssertionError, reason):
                self.check(before, event, after)
        with self.assertRaisesRegex(AssertionError, "stuck"):
            self.escape(s._replace(retry=100))

    def test_ordinary_without_issuer_promotes_before_production(self):
        expired = m.step(m.State(m.PRODUCE), "ca-expired", authority=False)
        self.assertTrue(expired.promoted)
        self.assertEqual(expired.phase, m.CREATE)
        self.escape(expired, authority=False)

    def test_same_signer_renewal_survives_stopped_dual_peer(self):
        s = m.State(m.ACK, made=3, delivered=3, loaded=3, dual=3)
        for event in ("off", "leaf-expired", "off", "off", "off"):
            s = m.step(s, event)
        self.assertEqual(s.generation(1), "current")
        self.assertEqual(s.acknowledged, 2)
        self.assertEqual(s.phase, m.ACK)

    def test_effect_lost_receipt_then_replay(self):
        for phase, key in ((m.FINISH,"old"), (m.DISCARD,"new")):
            before = m.State(phase, sealed=phase == m.FINISH)
            cut = m.step(before, "after-effect")
            self.assertEqual(cut.phase, phase)
            self.assertNotIn(key, cut.keys)
            retried = m.step(cut, "destroy-again")
            self.assertTrue(retried.replayed)
            self.assertEqual(m.step(retried, "ok").destroyed, (key,))

    def test_alternating_replies_and_restart(self):
        s = m.State(m.PROVE, made=3, delivered=3, loaded=3, acknowledged=3, dual=3)
        a = m.step(s, "off-last")
        self.assertEqual(a.acknowledged, 1)
        lost = m.step(a, "restart-old")
        self.assertEqual(lost.generation(0), "old")
        self.assertEqual(lost.trust_gaps(2), 0)  # its only peer is offline
        self.assertEqual(m.step(s, "restart-old").trust_gaps(2), 1)
        self.assertFalse(s.trust_gaps(2))
        b = m.step(a, "off")
        self.assertEqual(b.acknowledged, 2)
        self.assertEqual(b.phase, m.PROVE)
        stale = m.step(lost, "off")
        self.assertEqual(stale.phase, m.TRUST)
        self.assertFalse(stale.acknowledged)
        stopped = m.step(s, "off")
        self.assertEqual(stopped.dual, 3)
        self.assertIsNone(stopped.generation(0))
        self.assertEqual(m.step(m.step(s, "jump"), "correct").retry, 1)

    def explore(self, count, authority):
        initial = m.State() if authority else m.State(m.PRODUCE)
        full = (1 << count)-1
        # All subsets through three roles. On ten roles, project outages
        # onto the two boundary roles and keep the full quorum.
        events = m.EVENTS + (tuple(range(1 << count)) if count <= 3 else ())
        layer = Counter({initial: 1})
        edges = {}
        states = {initial: initial}
        pending = [initial]
        while pending:
            s = pending.pop()
            self.escape(s, count, authority)
            edges[s] = []
            for event in events:
                t = m.step(s, event, count, authority, event if type(event) is int else None)
                self.check(s, event, t, full, authority)
                if t not in states:
                    pending.append(t)
                    states[t] = t
                edges[s].append(states[t])
        self.assertEqual(states.keys(), edges.keys())
        for depth in range(1, 21):
            after = Counter()
            for s, weight in layer.items():
                for t in edges[s]:
                    after[t] += weight
            self.assertEqual(sum(after.values()), len(events)**depth)
            layer = after
        print(count, authority, len(edges), len(edges)*len(events), sum(layer.values()))

    def test_graph(self):
        for size in (2, 3, 10):
            self.explore(size, True)
        self.explore(2, False)

    def test_cut_between_effect_and_checkpoint(self):
        from tools.cert_autorenew import flow
        for phase in (m.DELIVER, m.REMOVE):
            effects = []
            tx = dict(phase=phase, sealed=phase == m.REMOVE)
            def effect(p):
                effects.append(p)
                if p in (m.DUAL, m.PROVE):
                    raise flow.MissingAck
            with self.assertRaises(flow.MissingAck):
                flow.drive(tx, {p:lambda p=p:effect(p) for p in m.CA},
                           lambda: None, elapsed=lambda: True)
            self.assertNotIn(phase, effects)

    def test_local_error_does_not_vote_against_successor(self):
        from tools.cert_autorenew import adapters, manager
        from unittest.mock import Mock
        target = Mock(spec=adapters.Internal)
        target.verify.side_effect = PermissionError
        target.valid_old.return_value = True
        tx = dict(role="mcp", phase=m.ACK)
        manager.transition(tx, target, lambda: None, 10, [1])
        target.publish.assert_not_called()
        self.assertEqual(tx["resume"], m.ACK)

    def test_saturated_retry_and_no_head_of_line_blocking(self):
        from tools.cert_autorenew import flow
        tx = {}
        attempts = []
        def send(role):
            attempts.append(role)
            if role == "stopped":
                raise flow.MissingAck
        for now, expected in ((0, 60), (30, 60), (60, 180), (180, 300), (300, 420)):
            with self.assertRaises(flow.MissingAck):
                flow.each(tx, ("stopped", "live"), send, lambda: None, now, [1, 2])
            self.assertEqual(tx["waiting"]["stopped"]["retry"], expected)
            self.assertEqual(tx["waiting"]["stopped"]["since"], 0)
        self.assertEqual(attempts, ["stopped", "live", "stopped", "stopped", "stopped"])

    def test_driver_crash_after_effect_before_saving(self):
        import copy
        from tools.cert_autorenew import flow
        class Cut(BaseException):
            pass
        for target in (m.DELIVER, m.REMOVE, m.FINISH):
            durable = dict(phase=m.CREATE)
            effects = []
            deleted = []
            keys = {"old"}
            def effect(phase):
                effects.append(phase)
                if phase == m.FINISH and "old" in keys:
                    keys.remove("old")
                    deleted.append("old")
                if phase == target and effects.count(target) == 1:
                    raise Cut
            def save():
                nonlocal durable
                durable = copy.deepcopy(tx)
            for _ in range(6):
                tx = copy.deepcopy(durable)
                try:
                    flow.drive(tx, {p:lambda p=p:effect(p) for p in m.CA}, save, elapsed=lambda:True)
                except Cut:
                    self.assertEqual(durable["phase"], target)
            self.assertEqual(durable["phase"], m.DONE)
            self.assertEqual(deleted, ["old"])
            self.assertEqual(effects.count(target), 2)
            if target == m.REMOVE:
                self.assertIn(m.PROVE, effects[effects.index(target)+1:])

    def test_driver_at_every_commit(self):
        from tools.cert_autorenew import flow
        import copy
        class Cut(BaseException):
            pass
        for back in (False, True):
            durable = dict(phase=m.CREATE)
            effects = []
            cuts = set()
            def effect(phase):
                effects.append(phase)
                if back and phase == m.ACK:
                    raise flow.NegativeAck
            def save():
                nonlocal durable
                durable = copy.deepcopy(tx)
                # Re-entering a barrier needs one uninterrupted fresh sweep.
                if tx["phase"] not in cuts:
                    cuts.add(tx["phase"])
                    raise Cut
            for _ in range(20):
                tx = copy.deepcopy(durable)
                try:
                    flow.drive(tx, {p:lambda stage=p: effect(stage) for p in (*m.CA, *m.BACKWARD)},
                               save, can_return=lambda: True, elapsed=lambda: True)
                except Cut:
                    continue
                break
            self.assertEqual(durable["phase"], m.RETURNED if back else m.DONE)
            self.assertEqual(effects.count(m.FINISH), int(not back))
            self.assertEqual(effects.count(m.DISCARD), int(back))

    def test_quorum_requires_one_current_snapshot(self):
        from unittest.mock import patch
        from tools.cert_autorenew import ack
        roles = {r:ack.observation(r, "new", ["old","new"]) for r in ("a","b")}
        def ask(loaded):
            def probe(query):
                self.assertEqual(set(query), {"schema","challenge","roles","authority"})
                return dict(query, status="running", loaded=loaded)
            with patch.object(ack, "exchange", side_effect=probe):
                ack.quorum("ca", roles)
        for partial in ({"a":roles["a"]}, {"b":roles["b"]},
                        dict(roles, a=ack.observation("stale","old",["old"]))):
            with self.assertRaises(ack.MissingAck):
                ask(partial)
        ask(roles)

    def test_local_challenge(self):
        from unittest.mock import patch
        from tools.cert_autorenew import ack
        def ask(staging=False):
            ack.confirm("udp", "ca", "leaf", "issuer", ["issuer"], challenge="nonce", staging=staging)
        query = ack.request("udp", "ca", "nonce")
        with patch.object(ack, "exchange") as send:
            send.return_value = dict(query, status="running", issuerSha256="issuer",
                                     leafSha256="leaf", anchors=["issuer"])
            ask()
            send.assert_called_with(query)
            for key in ("challenge", "role", "issuerSha256", "leafSha256", "anchors"):
                with patch.dict(send.return_value, {key:"stale"}), self.assertRaises((ack.NegativeAck, ack.MissingAck)):
                    ask()
            send.return_value = dict(query, status="stopped-fenced", anchors=["issuer"])
            ask(True)
            with self.assertRaises(ack.MissingAck):
                ask()
