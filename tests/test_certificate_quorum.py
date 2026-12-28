"""Offline ack tests. Only public certificate fixtures and disposable journals."""
import unittest
from unittest.mock import patch

from tests import test_authority
from tools.cert_autorenew import authority as ca, manager


class Quorum(unittest.TestCase):
    def test_ack_sweep_restarts_after_failed_journal_replace(self):
        fixture = test_authority.Authority()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.simulate()
        persist = manager.save

        def fail_once(path, log):
            tx = log["items"]["ca"]
            if tx["phase"] == ca.ACK and tx["passed"] == ["mcp"] and "retry" not in tx:
                with patch.object(ca.adapters.os, "replace", side_effect=PermissionError):
                    persist(path, log)
            else:
                persist(path, log)

        with patch.object(manager, "save", fail_once):
            self.assertEqual(fixture.cycle(), 75)
        tx = fixture.state()
        self.assertEqual((tx["phase"], tx["reason"]), (ca.ACK, "PermissionError"))
        self.assertEqual(fixture.target.verify.call_count, 1)
        self.assertEqual(fixture.cycle(tx["retry"]), 75)
        self.assertEqual(fixture.target.verify.call_count, 3)
        self.assertEqual(fixture.state()["phase"], ca.HOLD)

    def test_documented_quorum_vectors(self):
        import json
        import re
        from pathlib import Path
        from tools.cert_autorenew import ack, identity
        doc = Path(ack.__file__).parent/"docs"/"ouf.tls-quorum.v1.md"
        query, reply = map(json.loads, re.findall(r"```json\n(.*?)\n```", doc.read_text("utf8"), re.S))
        fixtures = Path(__file__).parent/"tls-identity"
        signer = identity.fingerprint(fixtures/"ca.pem")
        leaf = identity.fingerprint(fixtures/"rinnovato.pem")
        old = "1"*64
        expected = {role: ack.observation(None, None, [signer, old]) for role in ("udp", "onboarding")}
        expected["storage"] = ack.observation(leaf, signer, [signer])
        with patch.object(ack.os, "urandom", return_value=bytes(range(16))), \
                patch.object(ack, "exchange", return_value=reply) as send:
            ack.quorum("storage-ca", expected)
            send.assert_called_once_with(query)
            loaded = reply["loaded"]
            for target, changes in (
                (reply, dict(challenge="0"*32)), (reply, dict(epoch=1)),
                (reply, dict(status="stopped-fenced")),
                (reply, dict(loaded={k:v for k,v in loaded.items() if k != "udp"})),
                (loaded["storage"], dict(leafSha256=identity.fingerprint(fixtures/"primo.pem"))),
                (loaded["storage"], dict(issuerSha256=old)),
                (loaded["udp"], dict(anchors=[signer, old])), (loaded["udp"], dict(anchors=[signer])),
            ):
                with self.subTest(changes=changes), patch.dict(target, changes), self.assertRaises(ack.MissingAck):
                    ack.quorum("storage-ca", expected)
