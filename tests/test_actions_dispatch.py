"""Offline Gateway contention and operator commands."""
import json
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import Mock, call, patch

from test_gateway_release import REQ, invoke_client
from tools.site_profile import operations


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def gateway(self, responses):
        self.wires = []
        def execute(args, *, input, stdout, check=False):
            self.wires.append(input)
            result = next(responses)
            if check:
                result.check_returncode()
            return result
        invoke_client(None, self.root/"summary", self.root/"output", executor=execute)

    def test_busy_then_retry(self):
        busy = CompletedProcess([], 75, b"A2_LOCK_BUSY\n")
        retry = CompletedProcess([], 0, json.dumps(dict(status="RETRY", digest=REQ["digest"])))
        with patch("time.sleep") as sleep, self.assertRaises(SystemExit) as end:
            self.gateway(iter([busy, busy, retry, retry, retry]))
        self.assertEqual(end.exception.code, 75)
        self.assertEqual(sleep.call_args_list, [call(5), call(10), call(5), call(10)])
        self.assertEqual(self.wires, [self.wires[0]] * 5)
        self.assertIn(REQ["digest"], (self.root/"summary").read_text())

    def test_busy_deadline(self):
        with patch("time.monotonic", side_effect=[0, 2096]), patch("time.sleep") as sleep, self.assertRaises(SystemExit) as end:
            self.gateway(iter([CompletedProcess([], 75, b"A2_LOCK_BUSY")]))
        self.assertEqual(end.exception.code, 75)
        sleep.assert_not_called()

    def test_busy_then_plan(self):
        planned = dict(status="PLANNED", digest="c"*64, counts=dict(create=1, update=2, unchanged=3))
        with patch("time.sleep") as sleep:
            self.gateway(iter([CompletedProcess([], 75, b"A2_LOCK_BUSY"), CompletedProcess([], 0, json.dumps(planned))]))
        sleep.assert_called_once_with(5)
        self.assertEqual(self.wires[0], self.wires[1])
        self.assertIn("digest="+planned["digest"], (self.root/"output").read_text())

    def test_retry_does_not_restart_clock(self):
        retry = CompletedProcess([], 0, json.dumps(dict(status="RETRY", digest=REQ["digest"])))
        with patch("time.monotonic", side_effect=[0, 2092, 2097]), patch("time.sleep") as sleep, self.assertRaises(SystemExit) as end:
            self.gateway(iter([retry, CompletedProcess([], 75, b"A2_LOCK_BUSY")]))
        self.assertEqual(end.exception.code, 75)
        sleep.assert_called_once_with(5)

    def test_other_clients_keep_backoff(self):
        from runpy import run_path
        dispatch = run_path(".github/scripts/release_review.py")["dispatch_when_free"]
        busy = CompletedProcess([], 75, b"A2_LOCK_BUSY")
        with patch("subprocess.run", side_effect=[busy]*6+[CompletedProcess([], 0, b"{}")]), patch("time.sleep") as sleep:
            self.assertEqual(dispatch(b"request"), {})
        self.assertEqual(sleep.call_args_list, [call(n) for n in (5, 10, 20, 40, 60, 60)])

    def test_other_errors_are_not_retried(self):
        for code, message in [(75, b"OTHER"), (1, b"A2_LOCK_BUSY")]:
            with self.subTest(code=code), patch("time.sleep") as sleep, self.assertRaises(SystemExit) as end:
                self.gateway(iter([CompletedProcess([], code, message)]))
            self.assertEqual(end.exception.code, "GATEWAY_WORKFLOW_REQUEST_FAILED")
            sleep.assert_not_called()
            self.assertEqual(len(self.wires), 1)

    def test_host_command(self):
        from scripts.a5.services import Host
        host = Mock(local=False, a2=dict(repository="ente/deploy", branch="prove/gennaio"))
        row = dict(step="banche", workflow="d213-databases.yml", inputs=dict(until="$END"), done=False)
        with patch("builtins.print") as log, self.assertRaises(TimeoutError):
            Host.next_job(host, {}, flow=dict(next=row))
        log.assert_any_call("Comando per il responsabile autorizzato",
                            'gh workflow run d213-databases.yml -R ente/deploy --ref prove/gennaio -f until="${END:?}"')
        host.register.assert_called_once_with()

    def test_operator_commands(self):
        profile = dict(repository="ente/deploy", branch="prove/gennaio")
        (self.root/"a2.json").write_text(json.dumps(profile))
        batch = dict(strategy="D-213", modules=dict.fromkeys(operations.MODULES), status="DRAFT",
                     instanceReceipt=None, origin={}, transport={}, instancePlan={})
        with patch.object(operations.window, "ordinary_batch", return_value=True):
            flow = operations.window.window(batch, self.root)
        flow["next"] = dict(workflow="module-install.yml", run="80")
        flow["steps"][3]["run"] = "80"
        with patch.object(operations.window, "window", return_value=flow):
            plan = operations.plan(batch, self.root, folder=self.root)
        commands = [c for row in plan["steps"] for c in row["commands"] if c.startswith("gh ")]
        target = ' -R ente/deploy --ref prove/gennaio'
        self.assertIn('gh workflow run '+flow["transportWorkflow"]+target+' -f site_sha256="${SITE_SHA:?}"', commands)
        self.assertIn("gh run view 80 -R ente/deploy", commands)
        for command in commands:
            if command.startswith("gh workflow run"):
                self.assertIn(target, command)
        self.assertEqual(plan["nextA2"]["inspect"], "gh run view 80 -R ente/deploy")
        self.assertEqual(plan["nextA2"]["onlyOnRetry"], "gh run rerun 80 -R ente/deploy --failed")
