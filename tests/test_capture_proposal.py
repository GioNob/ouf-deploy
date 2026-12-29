"""Task 972. Only synthetic inventory and private temporary files."""
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import test_capture as old
from capture import live, contract


class Proposal(TestCase):
    def test_decisions_and_no_environment_in_draft(self):
        from capture import proposal
        inv = dict(containers=[dict(name="pg", cid="a", mounts=[["volume", "pg-v", "/var/lib/postgresql/data", True]]),
                               dict(name="etcd", cid="b", mounts=[["bind", "/myconf", "/etc/conf", False]])],
                   volumes=[["pg-v", "local", "local", "/volumes/db"]],
                   parameters={"pg": {"Config": {"Image": "postgres:17", "Env": {"PASSWORD": [old.SECRET]}}},
                               "etcd": {"Config": {"Image": "etcd:3"}}})
        with patch.object(proposal, "tools", return_value={}), \
                patch.object(proposal.Host, "engine_inventory", return_value=inv), \
                patch.object(proposal.Host, "database_list", return_value=[["iam", True, 10]]), \
                patch.object(proposal, "units", return_value=["ouf-fixture.service"]), \
                patch.object(live, "sql", return_value=[]):
            draft = proposal.propose({})
        self.assertNotIn(old.SECRET, str(draft))
        for name in ("ouf-fixture.service", "iam", "/myconf", "pg-v", "recipients", "secretOwners", "docker"):
            self.assertIn(name, str(draft))
        self.assertEqual(draft["postgres"]["container"], "pg")
        self.assertEqual(draft["survey"]["keycloak"], {"mode": "postgres"})
        self.assertTrue(draft["proposal"]["decisions"])
        self.assertTrue(draft["proposal"]["reasons"])

    def test_proposal_can_be_used_without_retyping_pins(self):
        from capture import proposal
        base = contract.read_json(contract.ROOT / "config/capture-profile-v2.example.json")
        seed = dict(outputRoot="/private", custodian="lab", recipients=["age1" + "q"*58],
                    survey=dict(omissions={"file /keys": "D072"}, roots=["/site"], denied=["/keys"], gatewayPrefix="/apisix/",
                                sources={"gateway": [], "keycloak": []},
                                storage=base["survey"]["storage"], proxy=base["survey"]["proxy"]))
        inv = dict(containers=[dict(name=n, cid=n, mounts=[]) for n in ("pg", "etcd")],
                   volumes=[], parameters={n: {"Config": {"Image": n}} for n in ("pg", "etcd")})
        tables = [dict(schemaname="public", tablename=t) for t in live.IAM_TABLES]
        with patch.object(proposal, "tools", return_value={k: base[k] for k in ("nice", "age", "docker")}), \
                patch.object(proposal.Host, "engine_inventory", return_value=inv), \
                patch.object(proposal.Host, "database_list", return_value=[["iam", True, 10]]), \
                patch.object(proposal, "units", return_value=[]), patch.object(live, "sql", return_value=tables), \
                patch.object(contract, "private_dir"):
            draft = proposal.propose(seed)
            self.assertEqual(draft["proposal"]["decisions"], {})
            draft["survey"]["workflows"] = "/checkout/.github/workflows"
            cfg = contract.survey_profile(draft, "/profile")
            self.assertEqual(cfg["survey"]["iamDatabase"], "iam")
            self.assertEqual(cfg["age"], base["age"])

    def test_readers_continue_without_admin(self):
        host = old.Host(dict(postgres={"container": "pg"}, etcd={"container": "kv"},
                        survey=dict(keycloak={"mode": "postgres"}, iamDatabase="iam",
                                    gatewayPrefix="/gw/", workflows="/none")))
        inv = dict(containers=[dict(name=n, cid=n) for n in ("pg", "kv")])
        issues = []
        host.read = lambda *a: '{"members":[1]}'
        with patch.object(live, "databases", return_value={"keycloak": {"mode": "postgres"}}), \
                patch.object(live, "etcd", return_value={"routes": {}}), \
                patch.object(live, "realms", side_effect=AssertionError) as admin, \
                patch.object(live, "command", side_effect=OSError), patch.object(live, "workflows", return_value={"ok": 1}):
            data = live.collect(host, inv, None, lambda *args: issues.append(args))
        admin.assert_not_called()
        self.assertEqual(data["actions"], {"ok": 1})
        self.assertTrue({"storage", "proxy", "network", "kernel"} <= {i[0] for i in issues})

    def test_approval_is_bound_to_report(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp, patch.object(old.cli, "custody"):
            path = Path(tmp) / "approved"
            path.write_text("Solo sul server\nPiano SHA256 " + "1"*64 + "\n")
            self.assertEqual(old.cli.approved(path), "1"*64)
            for trailing in ("\nBLOCCATO", "\nPiano SHA256 " + "2"*64):
                path.write_text("Solo sul server\nPiano SHA256 " + "1"*64 + trailing + "\n")
                with self.assertRaises(contract.Held):
                    old.cli.approved(path)
