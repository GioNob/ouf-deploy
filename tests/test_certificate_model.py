"""Exhaustive bounded paths with exact multiplicities, plus fixed point reachability."""
from collections import Counter
import unittest

from tools.cert_autorenew import model as m


class Model(unittest.TestCase):
    def explore(self, count, authority):
        initial = m.State() if authority else m.State(m.PRODUCE)
        full = (1 << count)-1
        # Include every subset of successful effects for a two/three-role cohort.
        # The larger projection distinguishes the two boundary recipients.
        events = m.EVENTS + (tuple(range(1 << count)) if count <= 3 else ())
        layer = Counter({initial: 1})
        edges = {}
        for depth in range(1, 21):
            after = Counter()
            for s, weight in layer.items():
                if s not in edges:
                    edges[s] = [m.step(s, event, count, authority, event if type(event) is int else None)
                                for event in events]
                for t in edges[s]:
                    after[t] += weight
            self.assertEqual(sum(after.values()), len(events)**depth)
            layer = after
        self.assertEqual(set(layer), set(edges))  # graph closed, including self-loops
        for s, children in edges.items():
            for event, t in zip(events, children):
                self.assertIn(t, edges)
                if event in ("interrupt", "restart", "repeat"):
                    self.assertEqual(t, s)
                if t.delivered:
                    self.assertEqual(t.made, full)
                    if authority:
                        self.assertEqual(t.dual, full)
                self.assertFalse(t.acknowledged & ~t.delivered)
                if t.phase == m.DONE or t.phase in (m.REMOVE, m.SINGLE, m.FINISH):
                    self.assertEqual(t.acknowledged, full)
                    if authority:
                        self.assertTrue(t.sealed)
                if t.sealed and not s.sealed:
                    self.assertEqual(s.phase, m.PROVE)
                if t.phase == m.UNDO:
                    self.assertFalse(t.delivered)
                if t.destroyed and not s.destroyed:
                    self.assertEqual(s.phase, m.FINISH)
                    self.assertEqual(t.phase, m.DONE)
                if s.destroyed:
                    self.assertEqual(t, s)
                if s.sealed:
                    self.assertNotIn(t.phase, m.BACKWARD)
                if event == "off" and s.phase == m.ACK:
                    self.assertEqual(t.acknowledged & ~1, full & ~1)
            # Deterministic fair suffix from every reachable state, no operator event.
            t = s
            for _ in range(16):
                if t.phase in m.TERMINAL:
                    break
                t = m.step(t, "time" if t.phase == m.HOLD else "ok", count, authority)
            self.assertIn(t.phase, m.TERMINAL, s)
        print(count, authority, len(edges), len(edges)*len(events), sum(layer.values()))

    def test_graph(self):
        for size in (2, 3, 10):
            self.explore(size, True)
        self.explore(2, False)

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

    def test_driver_at_every_commit(self):
        from tools.cert_autorenew import flow
        import copy
        class Cut(BaseException):
            pass
        for back in (False, True):
            durable = dict(phase=m.CREATE)
            effects = []
            def effect(phase):
                effects.append(phase)
                if back and phase == m.ACK:
                    raise flow.NegativeAck
            def save():
                nonlocal durable
                durable = copy.deepcopy(tx)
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
