import importlib.util
import json
import ssl
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import change
import java_tls
import probes
import rotation
import s3get
import site_profile as site
from common import Held

APPLICATIONS = {"onboarding": "OnboardingApplication", "udp": "UdpApplication"}

def setUpModule():
    clients = [dict(name=label, label=label, cid=str(i), application=application)
               for i, (label, application) in enumerate(APPLICATIONS.items(), 1)]
    targets = {name: (Path("live") / name, 41)
               for name in ("server.key", "server.pem", "ca.pem", "issuer.key",
                            "onboarding.p12", "udp.p12")}
    profile = patch.multiple(site, create=True, CLIENTS=clients, TARGETS=targets,
                             SERVER=dict(cid="0", name="storage", label="seaweedfs"))
    profile.start()
    unittest.addModuleCleanup(profile.stop)



class RotationTest(unittest.TestCase):
    def test_leaf_backup_does_not_link_issuer(self):
        with TemporaryDirectory() as temp, patch.object(rotation, "frame", return_value=[1]), \
                patch.object(rotation, "sync_dir"), patch.object(rotation.os, "link") as link:
            state = dict(old={name: [1] for name in site.TARGETS}, new={"server.pem": [1]})
            rotation.backups(Path(temp), state)
            self.assertNotIn("issuer.key", [c.args[0].name for c in link.call_args_list])

    def test_target_modes_and_ownership(self):
        for name, mode in (("server.key", 0o600), ("server.pem", 0o600),
                           ("ca.pem", 0o600), ("onboarding.p12", 0o400),
                           ("udp.p12", 0o400)):
            with self.subTest(name=name), patch.object(rotation, "canonical"), \
                    patch.object(rotation, "regular") as regular:
                info = SimpleNamespace(st_uid=41, st_gid=41, st_mode=mode, st_dev=1,
                                       st_ino=2, st_size=3, st_mtime_ns=4)
                regular.return_value = info
                self.assertEqual(rotation.target_mode(name), mode)
                self.assertEqual(rotation.frame(Path(name), 41, mode), [1, 2, 3, 4])
                info.st_mode ^= 0o200
                with self.assertRaisesRegex(Held, "FILE_OWNER_OR_MODE"):
                    rotation.frame(Path(name), 41, mode)

    def restore(self, replace, commands):
        ctx = Mock()
        state = {"old": {name: [1, 2] for name in site.TARGETS}, "new": dict(site.TARGETS), "previous": {"leafSha256": "old"}}
        with patch.object(change, "frame", return_value=[1, 2]), \
                patch.object(change, "replace", replace), patch.object(change, "inspect"), \
                patch.object(change, "verify_backup"), \
                patch.object(change, "docker", commands.docker), \
                patch.object(change, "startup_frame", return_value=(False, 1, "2026-12-06T12:21:00Z")), \
                patch.object(change, "wait_application"), \
                patch.object(change, "accept", commands.accept), \
                patch.object(change, "wait_listener", return_value=True) as waited:
            result = change.restore(ctx, Path("window"), state, Path("backup"))
            if waited.called:
                self.assertEqual(waited.call_args.args[1:], (Path("backup") / "ca.pem", "old"))
            return result

    def test_restore_failure_attempts_remaining_files_without_restarting(self):
        replace = Mock(side_effect=[OSError(), *[None] * (len(site.TARGETS) - 1)])
        commands = Mock()
        self.assertEqual(self.restore(replace, commands), "RESTORE_FILES_FAILED")
        self.assertEqual(replace.call_count, len(site.TARGETS))
        self.assertEqual(commands.mock_calls, [])

    def test_server_restart_failure_skips_both_jvms_and_probes(self):
        commands = Mock()
        commands.docker.side_effect = Held("DOCKER_RESTART_EXIT_1")
        self.assertEqual(self.restore(commands.replace, commands), "SEAWEEDFS_RESTART_FAILED")
        self.assertEqual(commands.mock_calls[-1],
                         call.docker("DOCKER_RESTART", "restart", "--time", "10",
                                     site.SERVER["cid"], timeout=45))
        self.assertEqual(len(commands.mock_calls), len(site.TARGETS) + 1)

    def test_successful_restore_restarts_in_order_then_probes(self):
        commands = Mock()
        self.assertIsNone(self.restore(commands.replace, commands))
        file_count = len(site.TARGETS)
        self.assertTrue(all(entry[0] == "replace" for entry in commands.mock_calls[:file_count]))
        self.assertEqual([entry.args[-1] for entry in commands.mock_calls[file_count:-1]],
                         [row["cid"] for row in (site.SERVER, *site.CLIENTS)])
        self.assertEqual(commands.mock_calls[-1][0], "accept")
        self.assertEqual(commands.mock_calls[-1].kwargs, {"use_jvm": True, "after_restart": True})

    def test_change_rollback_then_retry_from_new_workspace(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            name = "server.pem"
            live = root / "live"
            live.write_bytes(b"old")

            def file_frame(path, *_):
                info = path.stat()
                return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]

            old = file_frame(live)
            targets = {name: (live, 10001)}
            probe = Mock(side_effect=[False, True, True])
            with patch.object(site, "TARGETS", targets), \
                    patch.multiple(rotation, frame=file_frame, sync_dir=Mock()), \
                    patch.multiple(change, frame=file_frame, verify_backup=Mock(), inspect=Mock(),
                                   docker=Mock(), wait_listener=Mock(return_value=True),
                                   startup_frame=Mock(return_value=(False, 1, "2026-12-06T12:21:00Z")),
                                   wait_application=Mock(), accept=probe):
                for i, expected in enumerate((("ROLLED_BACK", "POST_CHANGE_PROBE_FAILED"),
                                              ("CHANGED", None))):
                    window = root / str(i)
                    window.mkdir()
                    (window / name).write_bytes(b"new")
                    state = {"old": {name: old}, "new": {name: file_frame(window / name)},
                             "next": {"leafSha256": "new"}, "previous": {"leafSha256": "old"}}
                    backup = rotation.backups(window, state)
                    self.assertEqual(change.change(Mock(), window, state, backup), expected)
                    self.assertEqual(file_frame(backup / name), old)
                    if i == 0:
                        self.assertEqual(file_frame(live), old)
            self.assertEqual(live.read_bytes(), b"new")



class StartupTest(unittest.TestCase):
    def setUp(self):
        self.time = 0
        self.sleeps = []
        self.ctx = Mock()

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.time += seconds

    def accept(self, get, tls, **kwargs):
        with patch.multiple(probes, get=get, tls=tls, sleep=self.sleep, monotonic=lambda: self.time):
            return probes.accept(self.ctx, Path("ca.pem"), "old", set(), **kwargs)

    def test_java_store_requires_each_active_anchor_even_at_first_boot(self):
        import stores
        pem = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
        other = pem.replace(b"YQ==", b"Yg==")
        listing = b"Your keystore contains 1 entry\nAlias name: lab\nEntry type: trustedCertEntry\n"+pem
        with TemporaryDirectory() as tmp, patch("common.run", return_value=Mock(stdout=listing)):
            path = Path(tmp).resolve()/"store"
            path.touch()
            stores.check_anchors(path, pem)
            for bundle in (other, pem+other, b""):
                with self.assertRaises(Held):
                    stores.check_anchors(path, bundle)

    def test_spring_structured_log_requires_current_start_message(self):
        since = "2026-12-06T12:21:00.1Z"
        row = dict(cid="fixture", application="UdpApplication")
        line = b' {"message":"Started UdpApplication in 5.2 seconds","level":"INFO"}'
        with patch.object(change, "docker", return_value=Mock(stderr=b"")) as logs:
            logs.return_value.stdout = b"2026-12-06T12:21:00.01Z"+line+b"\n"+since.encode()+line.replace(b"message", b"error")
            self.assertIsNone(change.started_log(row, since, None))
            logs.return_value.stdout = since.encode()+line
            self.assertEqual(change.started_log(row, since, None), dict(application="UdpApplication", time=since))

    def test_transient_failures_retry_only_pending_probes(self):
        for use_jvm in (False, True):
            with self.subTest(use_jvm=use_jvm):
                self.time = 0
                self.sleeps.clear()
                get = Mock(side_effect=["TLS_CONNECTION_REFUSED", None, None])
                tls = Mock(side_effect=["TLS_HANDSHAKE_TIMEOUT", None, None])
                self.assertTrue(self.accept(get, tls, use_jvm=use_jvm, after_restart=True))
                self.assertEqual(self.sleeps, [3])
                self.assertEqual(get.call_args_list[0], get.call_args_list[1])
                self.assertEqual(tls.call_args_list[0], tls.call_args_list[1])
                self.assertEqual(tls.call_args.kwargs["deadline"], 123)

    def test_transient_failure_expires_at_client_deadline(self):
        get = Mock(return_value="TLS_CONNECTION_REFUSED")
        tls = Mock(return_value=None)
        self.assertFalse(self.accept(get, tls, after_restart=True))
        self.assertEqual(self.sleeps, [3] * 40)
        self.assertEqual(get.call_count, 40)
        self.assertEqual(tls.call_count, 1)
        self.ctx.event.assert_any_call("startup probes exhausted", target="onboarding",
                                       reason="STARTUP_PROBE_DEADLINE")

    def test_both_slow_jvms_have_their_own_budget(self):
        tls = Mock(side_effect=(["JAVA_PROCESS_NOT_STARTED"] * 38 + [None]
                                + ["JSSE_HANDSHAKE_TIMEOUT"] * 38 + [None]))
        get = Mock(side_effect=["TLS_CONNECTION_REFUSED", "S3_GET_TIMEOUT", None, None])
        self.assertTrue(self.accept(get, tls, use_jvm=True, after_restart=True))
        deadlines = [probe.kwargs["deadline"] for probe in tls.call_args_list]
        self.assertEqual(deadlines, [120] * 39 + [234] * 39)
        self.assertEqual(self.time, 228)
        self.assertEqual([probe.args[1]["name"] for probe in get.call_args_list],
                         ["onboarding"] * 3 + ["udp"])

    def test_server_waits_for_slow_listener_before_restarting_clients(self):
        state = Mock()
        state.peer.side_effect = [Held("TLS_CONNECTION_REFUSED")] * 38 + ["expected"]
        with patch.multiple(probes, inspect=Mock(return_value=(123, {"IPAddress": "192.0.2.2"}, {})),
                            openssl_peer=state.peer, sleep=self.sleep, monotonic=lambda: self.time), \
                patch.multiple(change, inspect=Mock(), docker=state.docker, wait_application=Mock(),
                               startup_frame=Mock(return_value=(False, 1, "2026-12-06T12:21:00Z"))):
            self.assertIsNone(change.restart(self.ctx, listener=(Path("ca"), "expected")))
        self.assertEqual(self.time, 114)
        self.assertEqual(state.mock_calls[0].args[-1], site.SERVER["cid"])
        self.assertEqual(state.mock_calls[1], call.peer(123, "192.0.2.2", Path("ca"), 120))
        self.assertEqual([entry.args[-1] for entry in state.mock_calls[40:]],
                         [row["cid"] for row in site.CLIENTS])

    def run_gated_change(self, rollback_failure=None, ungated=(), already_open=(), restart_errors=None,
                         read_errors=(), gate=change.GATED_ENTRYPOINT):
        clients = {row["cid"]: row["name"] for row in site.CLIENTS}
        generations, released, ready, restarting = {}, {}, set(), set()
        restart_errors = restart_errors or {}
        signals, probes_run = [], []
        stale = "2026-12-06T12:21:00.01Z"
        failures_left = set(read_errors)

        def docker(label, command, *args, **kwargs):
            cid = args[0] if command == "top" else args[-1]
            if command == "restart":
                if cid in clients:
                    number = generations.get(cid, (0,))[0] + 1
                    generations[cid] = number, 100 + len(clients) * number + list(clients).index(cid), self.time
                    released.pop(cid, None)
                    ready.discard(cid)
                    if clients[cid] in already_open:
                        released[cid] = self.time - 2
                    if error := restart_errors.get((clients[cid], number)):
                        restarting.add(cid)
                        raise Held(error)
                return
            number, pid, restarted = generations.get(cid, (0, 0, self.time))
            since = f"2026-12-06T12:21:00.{number}Z"
            gated = clients[cid] not in ungated
            read = (clients[cid], number, command)
            if read in failures_left:
                self.assertNotIn(cid, released)
                failures_left.remove(read)
                raise Held(label + "_EXIT_1")
            if command == "inspect":
                entry = gate if gated else ["/opt/java/openjdk/bin/java"]
                if cid in restarting:
                    restarting.remove(cid)
                    return SimpleNamespace(stdout=json.dumps([entry, False, 0, since]).encode())
                return SimpleNamespace(stdout=json.dumps([entry, True, pid, since]).encode())
            if command == "kill":
                self.assertEqual(args, ("-s", "USR1", cid))
                self.assertTrue(gated)
                self.assertGreater(self.time, restarted)
                self.assertNotIn(cid, released)
                released[cid] = self.time
                signals.append((clients[cid], number))
                return
            failed = number == 2 and clients[cid] == "onboarding"
            release = released.get(cid, float("inf")) if gated else restarted
            if command == "top":
                self.assertEqual(args, (cid, "-o", "pid,comm"))
                process = "java" if self.time > release and not (failed and rollback_failure == "sh") else "sh"
                return SimpleNamespace(stdout=f"PID COMMAND\n{pid} {process}\n".encode())
            self.assertEqual(command, "logs")
            self.assertEqual(args, ("--since", since, "--timestamps", cid))
            app = APPLICATIONS[clients[cid]]
            old = f"{stale} INFO private detail : Started {app} in 1.0 seconds\n"
            fresh = ""
            if self.time > release + 1 and not (failed and rollback_failure == "stale-log"):
                fresh = f"{since} INFO private detail : Started {app} in 1.0 seconds\n"
                ready.add(cid)
            return SimpleNamespace(stdout=old.encode(), stderr=fresh.encode())

        def armed(pid):
            return any(pid == recorded and self.time > restarted and cid not in released
                       for cid, (_, recorded, restarted) in generations.items())

        def tls(ctx, row, ca, leaf, use_jvm, deadline):
            self.assertEqual(ready, set(clients))
            self.assertTrue(use_jvm)
            probes_run.append(("JSSE", row["name"], leaf))
            return "TLS_LEAF_FINGERPRINT" if leaf == "new" else None

        def get(ctx, row, ca, leaf, opaque, deadline):
            self.assertEqual(ready, set(clients))
            probes_run.append(("GET", row["name"], leaf))

        old = {name: [1, 2] for name in site.TARGETS}
        state = {"old": old, "new": dict(old),
                 "previous": {"leafSha256": "old"}, "next": {"leafSha256": "new"}}
        with patch.multiple(change, verify_backup=Mock(),
                            frame=Mock(return_value=[1, 2]), replace=Mock(), inspect=Mock(),
                            docker=docker, gate_armed=armed, wait_listener=Mock(return_value=True),
                            sleep=self.sleep, monotonic=lambda: self.time), \
                patch.object(java_tls, "docker", docker), \
                patch.multiple(probes, tls=tls, get=get, monotonic=lambda: self.time):
            result = change.change(self.ctx, Path("window"), state, Path("backup"))
        records = [entry.kwargs for entry in self.ctx.event.call_args_list
                   if entry.args == ("client startup",)]
        self.assertFalse(failures_left)
        return result, signals, probes_run, records

    def test_change_and_rollback_reopen_each_gate_before_probes(self):
        result, signals, checks, records = self.run_gated_change()
        self.assertEqual(result, ("ROLLED_BACK", "POST_CHANGE_PROBE_FAILED"))
        clients = list(APPLICATIONS)
        self.assertEqual(signals, [(client, generation) for generation in (1, 2) for client in clients])
        self.assertEqual(checks, [("JSSE", clients[0], "new")] +
                         [(probe, client, "old") for client in clients for probe in ("JSSE", "GET")])
        for record, (client, generation) in zip(records, signals, strict=True):
            self.assertEqual(record, dict(client=client, reason=None, gateOpened=True, javaStarted=True,
                                          startedLogLine={"application": APPLICATIONS[client],
                                                          "time": f"2026-12-06T12:21:00.{generation}Z"}))

    def test_supervised_gate_is_reopened_in_change_and_rollback(self):
        path = Path(__file__).resolve().parents[1] / "module_release/supervised_gate.py"
        spec = importlib.util.spec_from_file_location("supervised_gate", path)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        result, signals, _, records = self.run_gated_change(gate=gate.ENTRY)
        self.assertEqual(result, ("ROLLED_BACK", "POST_CHANGE_PROBE_FAILED"))
        self.assertEqual(signals, [(name, number) for number in (1, 2) for name in APPLICATIONS])
        self.assertTrue(all(row["gateOpened"] and row["javaStarted"] and row["startedLogLine"] for row in records))
        for entry in ([*gate.ENTRY[:2], gate.GATE + " ", gate.ENTRY[3]], ["/bin/bash", *gate.ENTRY[1:]], gate.ENTRY + ["x"]):
            answer = SimpleNamespace(stdout=json.dumps([entry, True, 7, "2026-12-06T12:21:00.1Z"]).encode())
            with self.subTest(entry=entry), patch.object(change, "docker", return_value=answer), \
                    self.assertRaisesRegex(Held, "CLIENT_GATE_ENTRYPOINT_UNPROVEN"):
                change.startup_frame({"cid": "client"}, None)

    def test_ungated_client_waits_for_start_without_usr1(self):
        result, signals, _, records = self.run_gated_change(ungated=("udp",))
        self.assertEqual(result, ("ROLLED_BACK", "POST_CHANGE_PROBE_FAILED"))
        self.assertEqual(signals, [("onboarding", 1), ("onboarding", 2)])
        self.assertTrue(all(not row["gateOpened"] and row["javaStarted"] and row["startedLogLine"]
                            for row in records if row["client"] == "udp"))

    def test_return_retries_top_and_logs_before_signaling_and_checks_fresh_started(self):
        errors = [("onboarding", 2, command) for command in ("top", "logs")]
        result, signals, checks, records = self.run_gated_change(read_errors=errors)
        self.assertEqual(result, ("ROLLED_BACK", "POST_CHANGE_PROBE_FAILED"))
        self.assertEqual(signals, [(client, generation) for generation in (1, 2)
                                   for client in APPLICATIONS])
        self.assertEqual(len(checks), 5)
        self.assertEqual(records[-2]["startedLogLine"], {"application": APPLICATIONS["onboarding"],
                                                        "time": "2026-12-06T12:21:00.2Z"})

    def test_gate_already_open_checks_new_java_and_started_log_immediately(self):
        result, signals, checks, records = self.run_gated_change(already_open=tuple(APPLICATIONS))
        self.assertEqual(result, ("ROLLED_BACK", "POST_CHANGE_PROBE_FAILED"))
        self.assertEqual(self.sleeps, [])
        self.assertEqual(signals, [])
        self.assertEqual(len(checks), 5)
        self.assertEqual(len(records), 4)
        self.assertTrue(all(not row["gateOpened"] and row["javaStarted"] and row["startedLogLine"]
                            for row in records))

    def test_restart_timeout_or_error_still_releases_gates_in_change_and_rollback(self):
        errors = {("onboarding", 1): "DOCKER_RESTART_TIMEOUT",
                  ("udp", 2): "DOCKER_RESTART_EXIT_1"}
        result, signals, checks, records = self.run_gated_change(restart_errors=errors)
        self.assertEqual(result, ("ROLLED_BACK", "POST_CHANGE_PROBE_FAILED"))
        self.assertEqual(signals, [(client, generation) for generation in (1, 2)
                                   for client in APPLICATIONS])
        self.assertEqual(len(checks), 5)
        self.assertEqual(len(records), 4)
        self.assertTrue(all(row["gateOpened"] and row["javaStarted"] and row["startedLogLine"]
                            and row["reason"] is None for row in records))
        for (client, _), error in errors.items():
            self.ctx.event.assert_any_call("restart", container=client, reason=error)

    def test_wait_rejects_live_previous_generation_after_restart(self):
        evidence = dict(gateOpened=False, javaStarted=False, startedLogLine=None)
        started = "2026-12-06T12:21:00Z"
        with patch.multiple(change, startup_frame=Mock(return_value=(True, 123, started)),
                            gate_armed=Mock(), java_pids=Mock(), sleep=self.sleep,
                            monotonic=lambda: self.time) as mocks:
            with self.assertRaisesRegex(Held, "CLIENT_START_GENERATION_UNPROVEN"):
                change.wait_application(site.CLIENTS[0], evidence, started)
            change.gate_armed.assert_not_called()
            change.java_pids.assert_not_called()

    def test_restore_refuses_stuck_shell_or_stale_log_and_attempts_other_client(self):
        for failure in ("sh", "stale-log"):
            with self.subTest(failure=failure):
                self.time = 0
                self.sleeps.clear()
                self.ctx.reset_mock()
                result, signals, checks, records = self.run_gated_change(rollback_failure=failure)
                self.assertEqual(result, ("ROLLBACK_FAILED", "CLIENT_APPLICATION_NOT_RESTARTED_onboarding"))
                self.assertEqual(signals[-2:], [("onboarding", 2), ("udp", 2)])
                self.assertEqual(checks, [("JSSE", "onboarding", "new")])
                self.assertEqual(self.time, 129)
                self.assertEqual(records[-2], dict(client="onboarding",
                                                  reason="CLIENT_APPLICATION_STARTUP_DEADLINE",
                                                  gateOpened=True, javaStarted=failure == "stale-log",
                                                  startedLogLine=None))
                self.assertTrue(records[-1]["javaStarted"])

    def test_client_restarts_are_skipped_if_listener_deadline_or_wrong_leaf(self):
        for expected_time, peer in ((120, Mock(side_effect=Held("TLS_HANDSHAKE_TIMEOUT"))),
                                    (0, Mock(return_value="wrong"))):
            with self.subTest(expected_time=expected_time):
                self.time = 0
                restart = Mock()
                with patch.multiple(probes, inspect=Mock(return_value=(123, {"IPAddress": "192.0.2.2"}, {})),
                                    openssl_peer=peer, sleep=self.sleep, monotonic=lambda: self.time), \
                        patch.multiple(change, inspect=Mock(), docker=restart):
                    self.assertEqual(change.restart(self.ctx, listener=(Path("ca"), "expected")),
                                     "SEAWEEDFS_LISTENER_FAILED")
                    restart.assert_called_once()
                self.assertEqual(self.time, expected_time)

    def test_permanent_failure_stops_retry_even_with_pending_startup_error(self):
        for detail in ("TLS_LEAF_FINGERPRINT", "TLS_CERT_VERIFICATION", "S3_GET_FAILED",
                       "S3_OBJECT_SHA_MISMATCH"):
            with self.subTest(detail=detail):
                get = Mock(return_value=detail)
                tls = Mock(return_value="JAVA_PROCESS_NOT_STARTED")
                self.assertFalse(self.accept(get, tls, use_jvm=True, after_restart=True))
                self.assertEqual(self.sleeps, [])
                get.assert_called_once()

    def test_preflight_has_no_retry(self):
        get = Mock(return_value="TLS_CONNECTION_REFUSED")
        tls = Mock(return_value=None)
        self.assertFalse(self.accept(get, tls))
        self.assertEqual(self.sleeps, [])

    def test_http_errors_do_not_read_body(self):
        for status in (403, 503):
            with self.subTest(status=status), patch.object(s3get.ssl, "create_default_context") as ca, \
                    patch.object(s3get.socket, "create_connection"), \
                    patch.object(s3get.http.client, "HTTPConnection") as http:
                tls = ca.return_value.wrap_socket.return_value.__enter__.return_value
                tls.getpeercert.return_value = b"leaf"
                response = http.return_value.getresponse.return_value.__enter__.return_value
                response.status = status
                response.read.side_effect = TimeoutError
                leaf = s3get.hashlib.sha256(b"leaf").hexdigest()
                result = s3get.get("127.0.0.1", 9002, "server", "ca", leaf, "region",
                                   "bucket", "key", "access", "secret")
                self.assertEqual(result, {"http": str(status), "bodySha256": None, "reason": None})
                response.read.assert_not_called()

    def test_s3_startup_failures_return_fixed_reasons(self):
        for connect, handshake, expected in (
            (ConnectionRefusedError(), None, "TLS_CONNECTION_REFUSED"),
            (None, TimeoutError(), "TLS_HANDSHAKE_TIMEOUT"),
            (None, ssl.SSLCertVerificationError(), "TLS_CERT_VERIFICATION"),
        ):
            with self.subTest(expected=expected), patch.object(s3get.ssl, "create_default_context") as ca, \
                    patch.object(s3get.socket, "create_connection", side_effect=connect):
                ca.return_value.wrap_socket.side_effect = handshake
                result = s3get.get("127.0.0.1", 9002, "server", "ca", "leaf", "region",
                                   "bucket", "key", "access", "secret")
                self.assertEqual(result, {"http": "000", "bodySha256": None, "reason": expected})


class TransientInspectTest(unittest.TestCase):
    def test_transient_inspect_failure_still_opens_gate(self):
        frames = [RuntimeError("inspect"), (True, 7, "2026-12-06T13:00:01Z"),
                  (True, 7, "2026-12-06T13:00:01Z"), (True, 7, "2026-12-06T13:00:01Z")]
        evidence = {"gateOpened": False, "javaStarted": False, "startedLogLine": None}
        killed = []

        def frame(*_):
            value = frames.pop(0) if frames else (True, 7, "2026-12-06T13:00:01Z")
            if isinstance(value, Exception):
                raise value
            return value

        def fake_docker(label, *args, **_):
            killed.append(args)

        java_calls = iter([[], [7]])
        with patch.object(change, "startup_frame", side_effect=frame), \
                patch.object(change, "gate_armed", return_value=True), \
                patch.object(change, "docker", side_effect=fake_docker), \
                patch.object(change, "java_pids", side_effect=lambda *a, **k: next(java_calls, [7])), \
                patch.object(change, "started_log", side_effect=[None, {"application": "X", "time": "t"}]), \
                patch.object(change, "sleep"):
            change.wait_application({"cid": "c"}, evidence, "2026-12-06T13:00:00Z")
        self.assertTrue(evidence["gateOpened"])
        self.assertTrue(any(a[:2] == ("kill", "-s") for a in killed))


class TransientConfirmTest(unittest.TestCase):
    def test_transient_failure_on_confirmation_still_opens_gate(self):
        ok = (True, 7, "2026-12-06T13:00:01Z")
        frames = [ok, RuntimeError("inspect"), ok, ok, ok]
        evidence = {"gateOpened": False, "javaStarted": False, "startedLogLine": None}
        killed = []

        def frame(*_):
            value = frames.pop(0) if frames else ok
            if isinstance(value, Exception):
                raise value
            return value

        java_calls = iter([[], [7]])
        with patch.object(change, "startup_frame", side_effect=frame), \
                patch.object(change, "gate_armed", return_value=True), \
                patch.object(change, "docker", side_effect=lambda label, *a, **k: killed.append(a)), \
                patch.object(change, "java_pids", side_effect=lambda *a, **k: next(java_calls, [7])), \
                patch.object(change, "started_log", side_effect=[None, {"application": "X", "time": "t"}]), \
                patch.object(change, "sleep"):
            change.wait_application({"cid": "c"}, evidence, "2026-12-06T13:00:00Z")
        self.assertTrue(evidence["gateOpened"])
