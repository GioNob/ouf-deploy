"""Offline D-049 tests: synthetic credentials and loopback TLS only."""
import base64
from contextlib import nullcontext, redirect_stdout
import copy
import http.server
import io
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock, mock_open

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from test_semantic_b1_acceptance import fixture as acceptance_fixture
from test_semantic_lease_kernel_g3_boot import NOW
from test_semantic_lease_kernel_g3_tick import Scenario as LeaseScenario
from tools.semantic_lease_kernel_migration import boot_dispatcher as boot, g3_contract as g3, g3_journal as J
from tools.semantic_provider_c import probe as C
from tools.semantic_provider_r3 import lease_kernel_g3 as K, semantic_identity_v25 as S
from tools.semantic_provider_r3.lease_kernel_g3 import Runtime as LeaseRuntime

SECRET = "synthetic-secret-C-DO-NOT-RECORD"


def jwt(exp):
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp, "scope": "search fetch"}).encode()).decode().rstrip("=")
    return "e30." + payload + "." + "c3ludGhldGljLXNpZ25hdHVyZQ"


def r3():
    return {"configurationSha256": "a" * 64, "authorization": {"sequence": 11, "sha256": "b" * 64, "decision": "OPERATE"},
        "candidates": {r: {"cid": r, "epoch": {"epoch": 1, "state": "STARTED", "live": True},
                           "docker": {"Status": "running", "Running": True, "Pid": 123}} for r in C.R.ROLES},
        "supervisor": {"state": "ACTIVE", "unit": {"ActiveState": "active", "SubState": "running"},
                       "authorizationSequence": 11, "epochs": {r: 1 for r in C.R.ROLES}},
        "lease": {"state": "LEASE_READY", "leaseAuthorized": True},
        "tables": {r: {"tableName": r, "inet": True, "bridge": True} for r in C.R.ROLES}}


def state(port=443, adapter_port=9443):
    return {"r3": r3(), "semantic": {"containerId": "a" * 64, "generation": {"pid": 123}},
            "configuration": {"GATEWAY_BASE_URL": f"https://south.test:{port}", "SEARCH_PATH": "/search", "FETCH_PATH": "/fetch",
                "TOKEN_ENDPOINT": f"https://token.test:{port}/token", "CLIENT_ID": "synthetic-client",
                "WORKLOAD_SCOPE": "search fetch", "CLIENT_SECRET_FILE": "/run/secrets/client"},
            "targets": {"southboundHost": "south.test", "southboundAddress": "127.0.0.1", "southboundPort": port,
                "adapterAddress": "127.0.0.1", "adapterHost": "adapter.test", "adapterPort": adapter_port,
                "backendNetwork": "test-backend", "backendSubnets": ["127.0.0.0/8"], "tokenHost": "token.test",
                "tokenPort": port, "tokenPath": "/token", "tokenTls": True,
                "namespacePrefixes": ["https://example.test/item/"]},
            "resolver": {"nameserver": "127.0.0.11", "sha256": "c" * 64}, "inputHashes": {}}


class FakeClock:
    def __init__(self):
        self.now = time.monotonic()
        self.waits = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.calls.append((self.command, self.path))
        if self.path == "/slow":
            try:
                self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                for _ in range(40):
                    self.wfile.write(b"a")
                    self.wfile.flush()
                    time.sleep(.03)
                self.wfile.write(b"\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            return
        auth = self.headers.get("Authorization")
        if self.path == "/token":
            from urllib.parse import parse_qs
            fields = parse_qs(data.decode())
            assert fields["client_secret"] == [SECRET]
            assert fields["grant_type"] == ["client_credentials"]
            status, body = 200, {"access_token": self.server.token, "token_type": "Bearer",
                                 "scope": "search fetch", "expires_in": self.server.expires}
        elif self.command == "GET" and self.path == "/search":
            status, body = 400, {"error": "METHOD"}
        elif auth != "Bearer " + self.server.token or self.server.exp < time.time():
            status, body = 401, {"error": "UNAUTHORIZED"}
        elif self.path == "/search":
            from urllib.parse import parse_qs
            form = parse_qs(data.decode("ascii"), strict_parsing=True)
            assert self.headers.get("Content-Type") == "application/x-www-form-urlencoded"
            assert set(form) == {"query", "format"} and form["format"] == ["application/sparql-results+json"]
            assert form["query"][0].endswith(" } ORDER BY ?resource LIMIT 50")
            # First result outside the declared namespace (as env/onto on the VPS), second inside.
            status, body = 200, {"results": {"bindings": [
                {"resource": {"type": "uri", "value": "https://example.test/other/0"}},
                {"resource": {"type": "uri", "value": "https://example.test/item/1"}}]}}
        elif self.path.startswith("/fetch?uri="):
            status, body = 200, {"statements": []}
        else:
            status, body = 404, {}
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class LocalTls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        openssl = shutil.which("openssl")
        if openssl is None:
            raise RuntimeError("openssl required for offline test certificates")
        def run(*args):
            subprocess.run([openssl, *args], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=C-probe-test-CA",
            "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE")
        run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=south.test", "-keyout", "server.key", "-out", "server.csr")
        (root / "ext").write_text("subjectAltName=DNS:south.test,DNS:token.test,DNS:adapter.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
        run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "2", "-extfile", "ext", "-out", "server.pem")
        cls.ca = (root / "ca.pem").read_bytes()
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(str(root / "server.pem"), str(root / "server.key"))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = self.context.wrap_socket(self.server.socket, server_side=True)
        self.server.calls = []
        self.server.exp = time.time() + 3600
        self.server.expires = 3600
        self.server.token = jwt(self.server.exp)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # Keep a bound but non-listening socket: deterministic adapter refusal.
        self.adapter = socket.socket()
        self.adapter.bind(("127.0.0.1", 0))
        self.input = state(self.server.server_port, self.adapter.getsockname()[1])
        self.clock = FakeClock()

    def tearDown(self):
        self.adapter.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def run_suite(self, config=None, verified=True, wall=time.time):
        original_budget = C.Budget
        clock = self.clock
        ca = self.ca
        class LocalTransport(C.Transport):
            def addresses(self, host):
                return ["127.0.0.1"]
            def __init__(self, *args):
                super().__init__(*args)
                if verified:
                    # Test-only stand-in for the host system trust store.
                    self.token_context = ssl.create_default_context(cadata=ca.decode())
        self.secret_reader = Mock(return_value=SECRET.encode())
        with patch.object(C, "Budget", lambda deadline, **kw: original_budget(deadline, clock, clock.sleep, **kw)):
            return C.suite(config or self.input, self.ca, clock() + 900,
                           self.secret_reader, LocalTransport, wall=wall)

    def test_loopback_tls_positive_negative_cases_and_redaction(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            result = self.run_suite()
        self.assertEqual(result["failedCases"], [], result)
        self.assertEqual(result["secretsRead"], 1)
        self.assertEqual(result["southboundHttpRequests"], 7)
        self.assertEqual(result["cases"]["P2"]["rows"], 2)
        self.assertEqual(result["cases"]["N6"]["outcome"], "REFUSED")
        self.assertEqual(result["cases"]["N7"]["outcome"], "TLS_FAILED")
        self.assertEqual(result["cases"]["N4"]["outcome"], "SKIPPED")
        self.assertEqual(result["cases"]["P1"]["bodyLength"], len(json.dumps({"access_token": self.server.token,
            "token_type": "Bearer", "scope": "search fetch", "expires_in": 3600}).encode()))
        for secret in (SECRET, self.server.token, "Authorization", "statements", "https://example.test/item/1"):
            self.assertNotIn(secret, stdout.getvalue() + C.canonical(result).decode())

    def test_expired_token_n4_is_used_after_exp_plus_five(self):
        observed = []
        # Wall clock advances independently of the synthetic pause clock. Server
        # expiry is switched only on the N4 wait, after the earlier cases.
        def wall():
            observed.append(True)
            self.server.exp = time.time() - 1
            return self.exp + 6
        self.exp = self.server.exp
        self.server.expires = 20
        result = self.run_suite(wall=wall)
        self.assertTrue(observed)
        self.assertEqual(result["failedCases"], [], result)
        self.assertEqual(result["southboundHttpRequests"], 8)
        self.assertEqual(result["cases"]["N4"]["httpStatus"], 401)

    def test_expired_token_denial_may_come_from_admission(self):
        # VPS 18/11: openid-connect clock skew lets the strict admission Lua deny with 403.
        http = {"outcome": "HTTP"}
        self.assertTrue(C.expected("N4", {**http, "httpStatus": 401}))
        self.assertTrue(C.expected("N4", {**http, "httpStatus": 403}))
        self.assertFalse(C.expected("N4", {**http, "httpStatus": 200}))
        for case in ("N1", "N2", "N3"):
            self.assertFalse(C.expected(case, {**http, "httpStatus": 403}))

    def test_tls_preflight_failure_is_held_before_secret(self):
        self.input["targets"]["southboundHost"] = "wrong.test"
        result = self.run_suite()
        self.assertTrue(result["held"])
        self.assertEqual(result["reason"], "C_SOUTHBOUND_TLS_UNPROVEN")
        self.assertEqual(result["secretsRead"], 0)
        self.assertEqual(self.server.calls, [])
        self.secret_reader.assert_not_called()

    def test_token_https_requires_system_trust(self):
        result = self.run_suite(verified=False)
        self.assertEqual(result["cases"]["P1"]["outcome"], "TLS_FAILED")
        self.assertEqual(result["failedCases"][0], "P1")
        self.assertEqual(self.server.calls, [])

    def test_http_token_outside_backend_is_held_without_secret(self):
        self.input["targets"].update(tokenTls=False, backendSubnets=["192.0.2.0/24"])
        result = self.run_suite()
        self.assertEqual(result["reason"], "C_TOKEN_HTTP_OUTSIDE_BACKEND")
        self.secret_reader.assert_not_called()
        self.assertEqual(self.server.calls, [])

    def test_http_token_on_backend_is_recorded(self):
        # Use a separate loopback plain HTTP IAM endpoint, same handler.
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.calls, server.exp, server.expires, server.token = [], self.server.exp, 3600, self.server.token
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.input["targets"].update(tokenTls=False, tokenPort=server.server_port)
            result = self.run_suite()
            self.assertEqual(result["failedCases"], [], result)
            self.assertTrue(result["tokenTransport"]["httpBackendOnly"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_body_limit_fails_without_saving_response(self):
        with patch.object(C, "MAX_BODY", 20):
            result = self.run_suite()
        self.assertIn("P1", result["failedCases"])
        self.assertEqual(result["cases"]["P1"]["outcome"], "REQUEST_FAILED")
        self.assertNotIn(SECRET, C.canonical(result).decode())

    def test_absolute_timeout_includes_trickling_response_headers(self):
        with patch.object(C, "REQUEST_SECONDS", .15):
            budget = C.Budget(time.monotonic() + 5)
            transport = C.Transport("127.0.0.11", self.ca, budget)
            start = time.monotonic()
            result, _ = transport.request("127.0.0.1", self.server.server_port, "south.test", "GET", "/slow",
                                           context=transport.south_context, sni="south.test", southbound=True)
        self.assertEqual(result["outcome"], "TIMEOUT", result)
        self.assertTrue(result["connectionEstablished"])
        self.assertFalse(C.expected("N6", result))
        self.assertLess(time.monotonic() - start, 1)

    def test_apply_stdout_and_evidence_do_not_contain_credentials(self):
        result = self.run_suite()
        with tempfile.TemporaryDirectory() as temp:
            args = SimpleNamespace(plan=False, apply=True, plan_sha256=None,
                                   output_directory=str(Path(temp) / "evidence"))
            plan = C.proposal(args, self.input)
            args.plan_sha256 = plan["planSha256"]
            with patch.object(C, "arguments", return_value=args), patch.object(C.sys, "platform", "linux"), \
                    patch.object(C.os, "geteuid", return_value=0, create=True), patch.object(C.os, "getegid", return_value=0, create=True), \
                    patch.object(C, "deadline_guard", return_value=closing_context()), \
                    patch.object(C, "observation", return_value=(self.input, self.ca)), patch.object(C, "child_probe", return_value=result), \
                    patch.object(C.I, "module_scope", return_value=closing_context()), \
                    patch.object(C.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)), \
                    patch.object(C.I.os, "fchmod", lambda *_: None, create=True), patch.object(C.I.os, "O_NOFOLLOW", 0, create=True):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(C.main([]), 0)
            public = output.getvalue() + "".join(p.read_text() for p in Path(args.output_directory).iterdir())
            self.assertEqual(json.loads(output.getvalue())["status"], "C_PROBE_PASSED")
            for value in (SECRET, self.server.token, "Authorization", "https://example.test/item/1"):
                self.assertNotIn(value, public)


def closing_context():
    from contextlib import nullcontext
    return nullcontext()


class Contracts(unittest.TestCase):
    def test_v27_inputs_from_authenticated_issuance(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            source = "/etc/ouf/deploy-snapshots/semantic-provider-r3-source."
            (home / ".ouf-r3-v11-state").write_bytes((source + "OLDstate 11\n").encode())
            current = home / ".ouf-r3-v27-state"
            current.write_bytes((source + "NEWstate 27\n").encode())
            args = SimpleNamespace(inputs=None, inputs_sha256=None, issuance_home=temp)
            accepted = b"v27 acceptance"
            head = {"sequence": 27, "authorization": {"issuedAt": 27, "acceptanceSha256": C.sha(accepted)}}
            index = {"schema": "ouf.semantic-provider-r3-inputs.v1",
                     "files": dict.fromkeys(C.I.C.DATA_INPUTS, {"path": "/fixture", "sha256": C.sha(accepted)})}
            raw = C.canonical(index)
            reader = Mock()
            reader.read.return_value = raw
            reader.bound.return_value = accepted
            with patch.object(C, "issuance_pointer", Path.read_bytes), patch.object(C.I, "native_switch") as switch, \
                    patch.object(C.I.C.ACCEPT, "decode_manifest", return_value={}) as decode:
                switch.return_value.custody.return_value = (raw, None)
                self.assertEqual(C.accepted_inputs(args, head, reader), (index, {}))
                reader.read.assert_called_once_with(source + "NEWstate/inputs.json", C.sha(raw))
                decode.assert_called_once_with(accepted)
                current.write_bytes((source + "OLDstate 11\n").encode())
                with self.assertRaisesRegex(Exception, "C_R3_ISSUANCE_UNPROVEN"):
                    C.accepted_inputs(args, head, reader)
                args.inputs, args.inputs_sha256 = "/override", C.sha(raw)
                reader.bound.return_value = b"old acceptance"
                with self.assertRaisesRegex(Exception, "C_R3_ACCEPTANCE_DRIFT"):
                    C.accepted_inputs(args, head, reader)
                reader.read.assert_called_with("/override", C.sha(raw))

    def test_explicit_g3_inputs_use_the_successors_acceptance_and_installed_runtime(self):
        acceptance = acceptance_fixture()
        old = C.canonical(acceptance)
        acceptance["issuedAt"] += 1
        current = C.canonical(acceptance)
        spec = {"profile": {}, "containerId": "southbound", "table": "southbound"}
        transport = {"tableName": "southbound",
                     "transport": [{"peerIngress": {"kind": "SEMANTIC_PROFILE", "declaration": {}}}]}
        head = {"sequence": 38, "sha256": "b" * 64, "decision": "OPERATE",
                "authorization": {"compositionCeiling": 27, "lease": {"generation": 3},
                                  "acceptanceSha256": C.sha(current), "roles": {
                                      "southbound": {"transportSha256": C.sha(C.canonical(transport))}}}}
        index = {"schema": "ouf.semantic-provider-r3-inputs.v1",
                 "files": dict.fromkeys(C.I.C.transition_inputs(C.I.C.DATA_INPUTS_V25)[0], {})}
        index["files"]["acceptance"] = {"path": "/fixture/current-acceptance", "sha256": C.sha(current)}
        args = SimpleNamespace(inputs="/fixture/probe-inputs", inputs_sha256="a" * 64, install_root="/fixture",
                               wrapper="/fixture/wrapper", wrapper_sha256=C.sha(b"wrapper"))
        observed = r3()
        observed["authorization"].update(sequence=38, compositionCeiling=27)
        observed["configurationSha256"] = C.sha(b"runtime-config")
        observed["supervisor"]["semanticEpoch"] = "c" * 64
        kernel = {"generation": 3, "bootId": "current"}
        runtime = Mock()
        broker = {"preparerTemplate": {"commands": {"ip": "fixture-ip"}, "commandHashes": {"ip": "pin"}},
                  "transportBinding": transport}
        coordinator = {"nftBinding": {}}
        runtime.load_configuration.return_value = ({"candidates": observed["candidates"],
            "admissionConfigurations": {"southbound": broker}, "registryRoot": "/fixture/registry",
            "leaseQuiesce": {"configuration": {"semanticIngress": spec, "coordinator": coordinator}}},
            b"runtime-config")
        epochs = Mock()
        epochs.current.return_value = {"authorizationSha256": head["sha256"], "epoch": 1, "state": "STARTED",
                                       "bootId": kernel["bootId"], "driverHash": "d" * 64}
        runtime.operation_modules.return_value = (Mock(), epochs)
        runtime.authorization_head.return_value = head
        runtime.bound_bytes.side_effect = C.canonical
        reader = Mock()
        reader.read.side_effect = lambda path, _: (C.canonical(index) if path == args.inputs
                                                   else C.canonical({"profile": {"expectedFootprint": "current"}}))
        reader.bound.return_value = current
        with patch.object(C.I, "native_switch") as switch, patch.object(C.I.V, "absolute", side_effect=Path), \
                patch.object(C.I, "wrapper_code_root", return_value=Path("/fixture/versions/38")), \
                patch.object(C.I, "installed_runtime_hashes", return_value={C.sha(b"runtime")}), \
                patch.object(C.I, "compiled", return_value=runtime), \
                patch.object(C, "g3_journal", return_value=kernel) as prove:
            switch.return_value.custody.side_effect = [(b"wrapper", None), (b"runtime", None)] * 5
            with self.assertRaisesRegex(Exception, "C_R3_INPUTS_UNPROVEN"):
                C.installed(args, observed, reader)  # D-114 index alone
            index["files"]["coordinationJournal"] = {"path": "/fixture/g3/journal", "sha256": "e" * 64}
            peer, _, _ = C.installed(args, observed, reader)
            self.assertEqual((peer["leaseKernel"], peer["footprint"]), (kernel, "current"))
            prove.assert_called_once_with(coordinator, index["files"], head, deadline=None)
            runtime.load_configuration.assert_called_with(Path("/fixture/versions/38/runtime-configuration.json"))
            self.assertEqual(runtime.authorization_head.call_count, 4)
            reader.bound.return_value = old
            with self.assertRaisesRegex(Exception, "C_R3_ACCEPTANCE_DRIFT"):
                C.installed(args, observed, reader)
            args.inputs = None
            with self.assertRaisesRegex(Exception, "C_R3_G3_EXPLICIT_INPUTS_REQUIRED"):
                C.installed(args, observed, reader)

    def g3_scenario(self):
        live_boot = self.enterContext(patch.object(J, "current_boot_id", return_value=NOW))
        self.enterContext(patch.object(J, "private_directory", lambda api, p: api.need(p.is_dir(), g3.BINDING)))
        temp = self.enterContext(tempfile.TemporaryDirectory(dir=ROOT))
        scenario = LeaseScenario(Path(temp), "1.1.3")
        scenario.ready()
        self.enterContext(patch.object(boot, "private", side_effect=scenario.api.private))
        lock = self.enterContext(patch.object(boot, "lock", side_effect=AssertionError("C contends with tick")))
        self.enterContext(patch.object(C.time, "monotonic", return_value=100.0))
        writer_read = LeaseRuntime.read_pair
        pair = Mock(side_effect=lambda _: scenario.api.current)
        self.enterContext(patch.object(LeaseRuntime, "read_pair", lambda state, deadline=None:
            pair(deadline) if state.api is boot else writer_read(state, deadline)))
        files = {"coordinator": scenario.coordinator["ownerConfiguration"], "coordinationJournal": {
            "path": scenario.coordinator["journalPath"], "sha256": C.sha(scenario.api.private(scenario.root / "journal"))}}
        return scenario, files, live_boot, pair, lock

    def test_g3_journal_is_bound_to_the_selected_head_and_current_boot(self):
        s, files, live_boot, _, lock = self.g3_scenario()
        prove = lambda: C.g3_journal(s.coordinator, files, s.head)
        self.assertEqual(prove()["bootId"], NOW)
        lock.assert_not_called()
        with self.assertRaisesRegex(ValueError, "G3_BINDING"):
            C.g3_journal(s.coordinator, files, {**s.head, "sha256": "f" * 64})
        live_boot.return_value = "00000000-0000-4000-8000-000000000003"
        with self.assertRaisesRegex(ValueError, "G3_JOURNAL_DENIED"):
            prove()
        live_boot.return_value = NOW
        bound = files["coordinationJournal"]
        files["coordinationJournal"] = {**bound, "path": str(s.root / "copy")}
        with self.assertRaisesRegex(Exception, "C_R3_JOURNAL_BINDING_DRIFT"):
            prove()
        files["coordinationJournal"] = {**bound, "sha256": "e" * 64}
        with self.assertRaisesRegex(Exception, "C_R3_JOURNAL_HASH_DRIFT"):
            prove()
        files["coordinationJournal"] = bound
        journal = s.root / "journal"
        journal.write_bytes(journal.read_bytes() + b"\n")
        with self.assertRaisesRegex(C.I.A.OperationDenied, "C_R3_JOURNAL_HASH_DRIFT"):
            prove()
        raw = boot.canonical({**s.journal(), "startAuthorized": True})
        journal.write_bytes(raw)
        files["coordinationJournal"] = {**bound, "sha256": C.sha(raw)}
        with self.assertRaisesRegex(ValueError, "G3_JOURNAL_DENIED"):
            prove()
        journal.unlink()
        with self.assertRaises(FileNotFoundError):
            prove()

    def test_g3_tick_can_publish_during_probe_and_probe_rechecks_identical_journal_bytes(self):
        s, files, _, pair, lock = self.g3_scenario()
        original_journal = (s.root / "journal").read_bytes()
        original_read = pair.side_effect

        def renew_during_read(deadline):
            # The next lease publication has the same journal bytes, with a different inode.
            self.assertEqual(s.tick()["state"], "LEASE_READY")
            self.assertEqual((s.root / "journal").read_bytes(), original_journal)
            pair.side_effect = original_read
            return s.api.current

        pair.side_effect = renew_during_read
        self.assertEqual(C.g3_journal(s.coordinator, files, s.head)["bootId"], NOW)
        self.assertEqual(pair.call_count, 2)
        self.assertEqual(s.batch_count, 1)
        lock.assert_not_called()

    def test_g3_rejects_bad_seal_admission_and_live_nft_members(self):
        s, files, _, pair, _ = self.g3_scenario()
        prove = lambda: C.g3_journal(s.coordinator, files, s.head)
        self.assertEqual(prove()["sealSha256"], C.sha(s.seal.read_bytes()))

        for path, code in ((s.seal, g3.SEAL_DRIFT), (s.root / "admission", g3.BINDING)):
            with self.subTest(path=path):
                original = path.read_bytes()
                value = boot.document(original)
                value["bootId"] = "00000000-0000-4000-8000-000000000003"
                path.write_bytes(boot.canonical(value))
                with self.assertRaisesRegex(Exception, code):
                    prove()
                path.write_bytes(original)

        for drift, code in (("handle", g3.SEAL_DRIFT), ("member", g3.MEMBERS), ("expiry", g3.TTL)):
            with self.subTest(drift=drift):
                modified = copy.deepcopy(s.api.current)
                entry = next(r["set"] for r in modified["bridge"]["nftables"] if "set" in r)
                if drift == "handle":
                    entry["handle"] += 1
                elif drift == "member":
                    entry["elem"] = []
                else:
                    entry["elem"][0]["elem"]["expires"] = 0
                pair.side_effect = lambda _: modified
                with self.assertRaisesRegex(ValueError, code):
                    prove()

    def test_child_denies_lease_closed_during_namespace_entry_before_suite(self):
        s, files, _, _, _ = self.g3_scenario()
        kernel = C.g3_journal(s.coordinator, files, s.head)
        proof = {"namespaceInode": 42}
        probe_state = {"semantic": {"generation": proof, "bootId": NOW}, "leaseKernel": kernel, "r3": r3()}
        journal = s.root / "journal"
        args = object()

        def close_lease(*_):
            journal.write_bytes(boot.canonical({**s.journal(), "state": "QUIESCING", "leaseAuthorized": False}))

        host_proof = {"leaseKernel": kernel, "leaseContext": (s.coordinator, files, s.head)}
        with (patch.object(C, "installed", return_value=(host_proof, (), {})) as installed,
              patch.object(C, "check_process"),
              patch.object(C, "open", mock_open(), create=True),
              patch.object(C, "os", SimpleNamespace(setns=close_lease, stat=lambda _: SimpleNamespace(st_ino=42))),
              patch.object(C, "suite") as run):
            with self.assertRaisesRegex(C.I.A.OperationDenied, "G3_JOURNAL_DENIED"):
                C.probe_in_namespace(args, probe_state, b"ca", 110, 9)
            installed.assert_called_once()
            run.assert_not_called()

    def test_n4_does_not_send_when_live_g3_members_expire_during_wait_or_connect(self):
        s, files, _, pair, lock = self.g3_scenario()
        context = (s.coordinator, files, s.head)
        kernel = C.g3_journal(*context)
        publication_paths = (Path(s.coordinator["bootPointer"]), s.root / "journal", s.root / "admission")
        publications = [path.read_bytes() for path in publication_paths]
        probe_state = state()
        probe_state["semantic"].update(bootId=NOW)
        probe_state["semantic"]["generation"]["namespaceInode"] = 42
        probe_state["leaseKernel"] = kernel
        host_proof = {"leaseKernel": kernel, "leaseContext": context}
        expired = copy.deepcopy(s.api.current)
        for table in expired.values():
            for entry in table["nftables"]:
                if "set" in entry:
                    entry["set"].pop("elem", None)
        token = json.dumps({"access_token": jwt(1100), "token_type": "Bearer", "expires_in": 100}).encode()
        rows = b'{"results":{"bindings":[{"resource":{"type":"uri","value":"https://example.test/item/1"}}]}}'
        host, semantic = 7, 9
        open_ns = mock_open()
        open_ns.return_value.fileno.return_value = host
        for when in ("wait", "connect", "still-live"):
            with self.subTest(when=when):
                ns, live, wall = host, s.api.current, 1000

                def setns(fd, _):
                    nonlocal ns
                    ns = fd

                def read_pair(_):
                    self.assertEqual(ns, host)
                    return live

                def wait(_budget, _seconds):
                    nonlocal live, wall
                    self.assertEqual(ns, semantic)
                    if when == "wait":
                        live = expired
                    wall = 1105

                def connect(*_):
                    nonlocal live
                    self.assertEqual(ns, semantic)
                    if when == "connect":
                        live = expired
                    return Mock()

                def installed(*_, **kwargs):
                    self.assertEqual(C.g3_journal(*context, deadline=kwargs["deadline"]), kernel)
                    return host_proof, (), {}

                def transport_factory(nameserver, ca, budget):
                    transport = C.Transport(nameserver, ca, budget)
                    transport.connect = connect
                    transport.addresses = Mock(return_value=["127.0.0.1"])
                    transport.tls = Mock(return_value=C.metadata(outcome="TLS_VERIFIED"))
                    earlier = iter(((200, token), (200, rows), (200, b""), (401, b""), (401, b""),
                                    (401, b""), (404, b""), (403, b""), (400, b"")))
                    request = transport.request

                    def send(*args, **kwargs):
                        if wall == 1105:
                            return request(*args, **kwargs)
                        status, body = next(earlier)
                        return C.metadata(status), body

                    transport.request = send
                    return transport

                run_suite = C.suite
                budget_init = C.Budget.__init__
                pair.side_effect = read_pair
                with (patch.object(C, "installed", side_effect=installed), patch.object(C, "check_process"),
                      patch.object(C, "open", open_ns, create=True),
                      patch.object(C, "os", SimpleNamespace(path=os.path, setns=setns,
                                                           stat=lambda _: SimpleNamespace(st_ino=42))),
                      patch.object(C.Budget, "__init__", lambda budget, deadline, **kw:
                                   budget_init(budget, deadline, clock=C.time.monotonic, **kw)),
                      patch.object(C.Budget, "wait", wait),
                      patch.object(C.ssl, "create_default_context"), patch.object(C, "pem_certificates"),
                      patch.object(C.http.client, "HTTPConnection") as http, patch.object(C.threading, "Timer"),
                      patch.object(C.I, "public", wraps=C.I.public) as public,
                      patch.object(C, "suite", side_effect=lambda *a, **kw: run_suite(
                          *a, **kw, wall=lambda: wall, secret_reader=lambda *_: SECRET.encode(),
                          transport_factory=transport_factory))):
                    http.return_value.request.side_effect = lambda *a, **kw: self.assertEqual(ns, semantic)
                    http.return_value.getresponse.return_value = SimpleNamespace(status=401, fp=None, length=0,
                                                                                 read1=lambda _: b"")
                    result = C.probe_in_namespace(object(), probe_state, b"ca", 110, semantic)
                if when == "still-live":
                    self.assertTrue(result["cases"]["N4"]["passed"], result)
                    http.return_value.request.assert_called_once()
                else:
                    self.assertEqual(result["cases"]["N4"]["outcome"], "NOT_RUN", result)
                    self.assertEqual(str(public.call_args.args[0]), g3.MEMBERS)
                    self.assertEqual(result["southboundHttpRequests"], 0)
                    http.return_value.request.assert_not_called()
                self.assertEqual(ns, semantic)
                self.assertEqual([path.read_bytes() for path in publication_paths], publications)
        lock.assert_not_called()

    def test_g3_nft_read_never_spools_to_disk(self):
        s, _, _, _, _ = self.g3_scenario()
        _, receipt = boot.sealed_receipt(s.coordinator["bootPointer"])
        runtime = LeaseRuntime(receipt, s.coordinator, boot)
        spawn = subprocess.Popen

        def emit(argv, **kwargs):
            child = spawn([sys.executable, "-I", "-B", "-c", 'print("{\\"nftables\\":[]}")'], **kwargs)
            child.wait(timeout=5)
            return child

        # Windows selectors cannot register pipes. The child has already exited.
        select_pipe = patch.object(selectors, "DefaultSelector") if os.name == "nt" else nullcontext()
        with (patch.object(boot, "executable", return_value=s.owner["nftPath"]) as executable,
              patch.object(tempfile, "TemporaryFile", side_effect=AssertionError("nft output spooled to disk")),
              patch.object(subprocess, "Popen", side_effect=emit) as popen,
              select_pipe as selector,
              patch.object(C.R.V, "executable_hash", return_value=s.owner["nftPath"])):
            if selector is not None:
                selector.return_value.__enter__.return_value.select.return_value = [True]
            self.assertEqual(runtime.read_nft(110, "tables"), {"nftables": []})
            self.assertEqual(C.R.decode(C.R.command(s.owner["nftPath"], "a" * 64, ["-j", "list", "tables"], 10)),
                             {"nftables": []})
            observed = {"binding": {"hostIfindex": 4}}
            row = {}
            context = {"spec": {"table": "test_nft", "commands": {}, "profile": {"ipv4": "192.0.2.1"}},
                       "nft": runtime.nft, "footprint": "test", "epochHash": S.semantic_digest(observed)}

            def gate(_table, _profile, read, _observe):
                self.assertEqual(boot.document(read(["-j", "-n", "list", "table", "inet", "test_nft"])),
                                 {"nftables": []})
                return Mock(read=Mock(return_value=([4], ["192.0.2.1"], ["192.0.2.1"])))

            with (patch.object(S, "semantic_executable"), patch.object(S, "SemanticGate", side_effect=gate),
                  patch.object(S, "semantic_observe", return_value=(observed, row))):
                self.assertEqual(C.current_semantic(context), (observed, row))
        self.assertEqual([call.kwargs["stdout"] for call in popen.call_args_list], [subprocess.PIPE] * 3)
        self.assertEqual(executable.call_count, 2)

    def test_nft_pipe_stops_and_reaps_on_limit_or_timeout(self):
        argv = ["/nft", "-j", "list", "tables"]
        for ready in (True, False):
            with (self.subTest(ready=ready),
                  patch.object(K.subprocess, "Popen") as popen,
                  patch.object(K.selectors, "DefaultSelector") as selector,
                  patch.object(K.os, "read", return_value=b"x" * 5) as read):
                child = popen.return_value
                child.poll.return_value = None
                selector.return_value.__enter__.return_value.select.return_value = [True] if ready else []
                opts = {"deadline": time.monotonic() + 10, "limit": 4, "env": {}}
                if ready:
                    self.assertEqual(K.read_output(argv, **opts), (None, b"x" * 5))
                    read.assert_called_once_with(child.stdout.fileno(), 5)
                else:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        K.read_output(argv, **opts)
                    read.assert_not_called()
                child.stdout.close.assert_called_once()
                child.kill.assert_called_once()
                child.wait.assert_called_once()

    def test_endpoints_are_derived_from_profile_and_bound_transport(self):
        env = state()["configuration"]
        peer = {"binding": {"ipv4": "10.10.0.2", "bridge": "br-test", "hostIfindex": 9}}
        profile = {"schema": "ouf.semantic-provider-installation.v1", "ports": {"southbound": 443, "adapter": 9443},
                   "providerNamespaces": [{"endpointRef": "schema-gov",
                                           "namespacePrefixes": ["https://example.test/item/"]}],
                   "networks": {"backend": {"bridge": "br-test", "subnets": ["10.10.0.0/24"]}},
                   "roles": {"semantic": {"networks": {"backend": {"ipv4": "10.10.0.2"}}},
                       "southbound": {"networks": {"backend": {"ipv4": "10.10.0.3", "aliases": ["south.test"], "dnsNames": ["south.test"]},
                                                  # As on the VPS: the alias repeats on every southbound network.
                                                  "relay": {"ipv4": "10.11.0.3", "aliases": ["south.test"], "dnsNames": ["south.test"]}}},
                       "adapter": {"containerName": "adapter.test", "networks": {"relay": {"ipv4": "10.11.0.2", "dnsNames": ["adapter.test"]}}}}}
        transport = {"transport": [{"source": "10.10.0.2", "destination": "10.10.0.3", "port": 443,
                                  "peerIngress": {"kind": "BRIDGE_PORT", "ifindex": 9}},
                                  {"source": "10.11.0.3", "destination": "10.11.0.2", "port": 9443}]}
        target = C.targets(profile, env, peer, transport)
        self.assertEqual((target["southboundAddress"], target["adapterAddress"]), ("10.10.0.3", "10.11.0.2"))
        for mutation in ("port", "alias", "ingress"):
            changed, flows = copy.deepcopy(profile), copy.deepcopy(transport)
            if mutation == "port": changed["ports"]["southbound"] = 444
            if mutation == "alias": changed["roles"]["southbound"]["networks"]["backend"].update(aliases=[], dnsNames=[])
            if mutation == "ingress": flows["transport"][0]["peerIngress"]["ifindex"] = 10
            with self.subTest(mutation=mutation), self.assertRaises(Exception):
                C.targets(changed, env, peer, flows)

    def test_delivery_hashes_are_git_blob_hashes_and_entrypoint_imports(self):
        import hashlib
        import re
        script = (ROOT / "ops/vps/c-probe.sh").read_text()
        commit = re.search(r"(?m)^C=([0-9a-f]{40})$", script)
        self.assertIsNotNone(commit)
        self.assertNotEqual(commit[1], "0" * 40)
        self.assertIn("&& $C != 0000000000000000000000000000000000000000", script)
        rows = re.findall(r"^  fetch (\S+) ([0-9a-f]{64})$", script, re.M)
        self.assertGreater(len(rows), 3)
        candidates = json.loads((ROOT / "tests/fixtures/r3-g3-candidate-source-sha256.json").read_bytes())
        r3_release = (ROOT / 'ops/vps/r3-operate.sh').read_text(encoding='utf-8')
        r3_sources = dict(re.findall(r"^  fetch (\S+) ([0-9a-f]{64})$", r3_release, re.M))
        self.assertLessEqual(candidates.keys(), dict(rows).keys() | r3_sources.keys())
        # Probe retains its historical quota controllers. Check both
        # deliveries against their own Git blobs, and the candidate against
        # the working LF bytes even before its new operate pin is published.
        from test_r3_runbooks import generation, PIN
        deploy = PIN.search(r3_release)[1]
        with generation.git_sources(deploy) as source:
            for path, digest in r3_sources.items():
                self.assertEqual(hashlib.sha256(source.read(path)).hexdigest(), digest, path)
        from test_semantic_provider_r3_autostart import OLD_BOOKS
        for path, expected in candidates.items():
            if path in r3_sources:
                # The pre-correction operate still matches the published probe.
                pending = deploy == OLD_BOOKS and path == "tools/semantic_provider_r3/operate.py"
                self.assertEqual(r3_sources[path], dict(rows)[path] if pending else expected, path)
            raw = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected, path)
        for path in ("tools/semantic_provider_routes/quota_b1.py",
                     "tools/semantic_provider_routes/quota_migration.py"):
            self.assertIn(path, dict(rows))
            self.assertEqual(r3_sources[path], candidates[path], path)
        with tempfile.TemporaryDirectory() as temp:
            for path, expected in rows:
                raw = subprocess.check_output(["git", "cat-file", "blob", f"{commit[1]}:{path}"], cwd=ROOT)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), expected, path)
                # Host tools may have a separate candidate seal until release.
                current = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
                self.assertEqual(hashlib.sha256(current).hexdigest(), candidates.get(path, expected), path)
                target = Path(temp) / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            probe = "probe-semantic-provider-c.py"
            for version, entrypoints in (
                ("pinned", (probe, "issue-semantic-provider-operation-authorization.py")),
                ("candidate", (probe,)),
            ):
                if version == "candidate":
                    for path in candidates.keys() & dict(rows).keys():
                        (Path(temp) / path).write_bytes((ROOT / path).read_bytes().replace(b"\r\n", b"\n"))
                for entrypoint in entrypoints:
                    with self.subTest(version=version, entrypoint=entrypoint):
                        run = subprocess.run(
                            [sys.executable, "-I", "-B", str(Path(temp) / "scripts" / entrypoint), "--help"],
                            capture_output=True, timeout=20)
                        self.assertEqual(run.returncode, 0, run.stderr.decode())

    def test_container_dns_does_not_use_host_resolver(self):
        class DnsSocket:
            def __enter__(self): return self
            def __exit__(self, *_): pass
            def settimeout(self, value): self.timeout = value
            def connect(self, address): self.destination = address
            def send(self, raw): self.query = raw
            def recv(self, _):
                return self.query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + self.query[12:] + \
                       b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("192.0.2.9")
        dns = DnsSocket()
        with patch.object(C.socket, "socket", return_value=dns), patch.object(C.socket, "getaddrinfo", side_effect=AssertionError("host resolver")):
            addresses = C.resolve("south.test", "127.0.0.11", C.Budget(time.monotonic() + 20))
        self.assertEqual(addresses, ["192.0.2.9"])
        self.assertEqual(dns.destination, ("127.0.0.11", 53))
        self.assertLessEqual(dns.timeout, 10)
        for raw in (b"\xc0", b"\xff", b"\x40" + b"a" * 64):
            with self.assertRaises(Exception):
                C.dns_name(raw, 0)

    def test_all_r3_preconditions_fail_closed(self):
        C.preconditions(r3())
        changes = [("epoch", "state", "DELETED"), ("epoch", "live", False), ("docker", "Running", False)]
        fixtures = []
        for role in C.R.ROLES:
            for section, name, value in changes:
                item = r3()
                item["candidates"][role][section][name] = value
                fixtures.append(item)
        for section, name, value in (("supervisor", "state", "WAITING"), ("lease", "state", "QUIESCED"),
                                      ("lease", "leaseAuthorized", False)):
            item = r3()
            item[section][name] = value
            fixtures.append(item)
        for role in C.R.ROLES:
            for family in ("inet", "bridge"):
                item = r3()
                item["tables"][role][family] = False
                fixtures.append(item)
        for item in fixtures:
            with self.subTest(item=item), patch.object(C.R, "observe", return_value=item), patch.object(C, "installed") as loader, \
                    patch.object(C, "child_probe") as child, patch.object(C.Transport, "request") as request:
                with self.assertRaisesRegex(Exception, "C_R3_PRECONDITIONS_UNSATISFIED"):
                    C.observation(SimpleNamespace())
                loader.assert_not_called()
                child.assert_not_called()
                request.assert_not_called()

    def test_lease_updating_is_waited_out_and_volatile_supervisor_fields_ignored(self):
        updating = r3(); updating["lease"] = {"state": "LEASE_UPDATING", "leaseAuthorized": False}
        ready = r3()
        sleeps = []
        with patch.object(C.R, "observe", side_effect=[updating, updating, ready]):
            self.assertEqual(C.r3_settled(SimpleNamespace(), sleep=sleeps.append), ready)
        self.assertEqual(sleeps, [C.SETTLE_PAUSE_SECONDS] * 2)
        with patch.object(C.R, "observe", return_value=updating):
            self.assertEqual(C.r3_settled(SimpleNamespace(), sleep=lambda _: None)["lease"]["state"], "LEASE_UPDATING")
        a, b = r3(), r3()
        a["supervisor"].update(reason=None, activationsLastHour=0)
        b["supervisor"].update(reason="DNS_WINDOW_TOO_SHORT", activationsLastHour=1)
        self.assertEqual(C.r3_stable(a), C.r3_stable(b))
        b["supervisor"]["state"] = "WAITING"
        self.assertNotEqual(C.r3_stable(a), C.r3_stable(b))
        c = r3(); c["candidates"]["adapter"]["epoch"]["epoch"] = 2
        self.assertNotEqual(C.r3_stable(a), C.r3_stable(c))

    def test_plan_observation_reads_only_resolver_and_not_secret(self):
        item = state()
        row = {"Config": {"Env": ["OUF_SCHEMA_GOV_" + k + "=" + v for k, v in item["configuration"].items()]}}
        reader = Mock()
        reader.read.side_effect = [b"profile", b"ca"]
        reader.hashes = {}
        peer = {"containerId": "a" * 64, "generation": {"pid": 123}, "bootId": "test-boot"}
        args = SimpleNamespace(installation_profile="profile", installation_profile_sha256="a" * 64,
                               southbound_ca="ca", southbound_ca_sha256="b" * 64)
        with patch.object(C.R, "observe", return_value=r3()), patch.object(C.I, "Reader", return_value=reader), \
                patch.object(C, "installed", return_value=(peer, (), {})), patch.object(C, "semantic", return_value=row), \
                patch.object(C.I.C, "document", return_value={}), patch.object(C, "targets", return_value={}), \
                patch.object(C.ssl, "create_default_context"), patch.object(C, "pem_certificates", return_value="pem"), \
                patch.object(C, "proc_read", return_value=b"nameserver 127.0.0.11\n") as read:
            observed, _ = C.observation(args)
            read.assert_called_once_with(123, "/etc/resolv.conf", 65536)
        self.assertEqual(observed["configuration"], item["configuration"])

    def test_final_r3_readback_checks_the_g3_selection(self):
        item = state()
        row = {"Config": {"Env": [f"OUF_SCHEMA_GOV_{k}={v}" for k, v in item["configuration"].items()]}}
        reader = Mock(hashes={})
        reader.read.side_effect = [b"profile", b"ca"]
        peer = {"containerId": "a" * 64, "generation": {"pid": 123}, "bootId": NOW}
        kernel = {"generation": 3, "bootId": NOW, "selectionSha256": "a" * 64}
        context = ({"bootPointer": "pointer"}, {}, {})
        installed = {"spec": {}, "leaseKernel": kernel, "leaseContext": context, "epochHash": "c" * 64}
        args = SimpleNamespace(installation_profile="profile", installation_profile_sha256="a" * 64,
                               southbound_ca="ca", southbound_ca_sha256="b" * 64)
        reads = Mock()
        reads.attach_mock(Mock(return_value=r3()), "r3")
        reads.attach_mock(Mock(return_value={**kernel, "selectionSha256": "b" * 64}), "g3")
        with (patch.object(C, "r3_settled", reads.r3), patch.object(C, "g3_journal", reads.g3),
              patch.object(C.I, "Reader", return_value=reader),
              patch.object(C, "installed", return_value=(installed, (), {"transport": []})),
              patch.object(C, "current_semantic", return_value=(peer, row)),
              patch.object(C.I.C, "document", return_value={}), patch.object(C, "targets", return_value={}),
              patch.object(C.ssl, "create_default_context"), patch.object(C, "pem_certificates", return_value="pem"),
              patch.object(C, "proc_read", return_value=b"nameserver 127.0.0.11\n")):
            with self.assertRaisesRegex(C.I.A.OperationDenied, "C_R3_G3_PUBLICATION_CHANGED"):
                C.observation(args)
        self.assertEqual([entry[0] for entry in reads.mock_calls], ["r3", "r3", "g3"])
        reads.g3.assert_called_once_with(*context, deadline=None)

    def test_a4_index_writer_checks_receipt_directory_before_writing(self):
        import stat

        guide = (ROOT / "docs/OUF_PLATFORM_REBOOT.md").read_text(encoding="utf-8")
        block = guide.split("## A4 g3", 1)[1].split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        receipts = ROOT / "unsafe-parent" / "receipts"
        safe = {"st_mode": stat.S_IFDIR | 0o700, "st_uid": 0, "st_gid": 0}
        for path, defect, reason in (
            (receipts, {"st_gid": 10}, "G3_PRIVATE_DIRECTORY"),
            (receipts, {"st_mode": stat.S_IFDIR | 0o750}, "G3_PRIVATE_DIRECTORY"),
            (receipts.parent, {"st_uid": 10}, "ROOT_ANCESTOR_REQUIRED"),
            (receipts.parent, {"st_mode": stat.S_IFDIR | 0o770}, "ROOT_ANCESTOR_REQUIRED"),
            (receipts.parent, {"st_mode": stat.S_IFLNK | 0o700}, "ROOT_ANCESTOR_REQUIRED"),
        ):
            with (self.subTest(defect=defect), patch.object(boot, "safe", side_effect=Path),
                  patch.object(Path, "lstat", lambda p: SimpleNamespace(**(safe | (defect if p == path else {})))),
                  patch.object(sys, "argv", ["-", str(ROOT), "index", "digest", str(receipts), "output"]),
                  patch.object(sys, "path", sys.path.copy()),
                  patch.object(boot, "private") as read, patch.object(boot, "write_once") as write):
                with self.assertRaisesRegex(ValueError, reason):
                    exec(block, {})
                read.assert_not_called()
                write.assert_not_called()

    def test_configuration_does_not_copy_unrelated_secrets(self):
        env = state()["configuration"]
        row = {"Config": {"Env": ["OUF_SCHEMA_GOV_" + k + "=" + v for k, v in env.items()] + ["PASSWORD=" + SECRET]}}
        self.assertNotIn(SECRET, C.canonical(C.configuration(row)).decode())
        row["Config"]["Env"].append("OUF_SCHEMA_GOV_CLIENT_ID=duplicate")
        with self.assertRaises(Exception):
            C.configuration(row)

    def test_identity_drift_is_specific_and_does_not_inspect_secret(self):
        peer = {"containerId": "a" * 64, "generation": {"pid": 123}, "startedAt": "t", "image": "image"}
        row = {"Id": "a" * 64, "State": {"Running": True, "Status": "running", "Pid": 124, "StartedAt": "t"}, "Image": "image"}
        with patch.object(C.R, "docker", return_value=json.dumps([row]).encode()):
            with self.assertRaisesRegex(Exception, "C_SEMANTIC_IDENTITY_DRIFT"):
                C.semantic(SimpleNamespace(), peer, (), inspector=Mock())

    def test_budget_pause_request_limit_and_deadline(self):
        clock = FakeClock()
        budget = C.Budget(clock() + 900, clock, clock.sleep)
        for _ in range(12):
            budget.begin(True)
            budget.finish()
        self.assertAlmostEqual(sum(clock.waits), 11)
        with self.assertRaisesRegex(Exception, "C_SOUTHBOUND_REQUEST_LIMIT"):
            budget.begin(True)
        with self.assertRaisesRegex(Exception, "C_TOTAL_TIMEOUT"):
            budget.wait(900)
        clock.now += 901
        with self.assertRaisesRegex(Exception, "C_TOTAL_TIMEOUT"):
            budget.remaining()

    def test_lease_denial_after_connect_sends_no_http(self):
        check = Mock(side_effect=[None, C.I.A.OperationDenied("G3_JOURNAL_DENIED")])
        budget = C.Budget(time.monotonic() + 10, before_request=check)
        with patch.object(C.ssl, "create_default_context"), patch.object(C, "pem_certificates"):
            transport = C.Transport("127.0.0.11", b"ca", budget)
        with (patch.object(transport, "connect", return_value=Mock()),
              patch.object(C.http.client, "HTTPConnection") as http, patch.object(C.threading, "Timer")):
            with self.assertRaisesRegex(C.I.A.OperationDenied, "G3_JOURNAL_DENIED"):
                transport.request("127.0.0.1", 443, "south.test", "GET", "/fetch", southbound=True)
            http.return_value.request.assert_not_called()
        self.assertEqual(check.call_count, 2)
        self.assertEqual(budget.southbound_http, 0)

    def test_results_reject_permissive_negatives_and_missing_cases(self):
        for case in C.CASES:
            self.assertFalse(C.expected(case, C.metadata()))
        for case in ("N1", "N2", "N3", "N4"):
            self.assertTrue(C.expected(case, C.metadata(401)))
            # N4 only: an expired token may be denied by the strict admission Lua (403).
            self.assertEqual(C.expected(case, C.metadata(403)), case == "N4")
        self.assertTrue(C.expected("P3", C.metadata(200)))
        for status in (400, 404):
            self.assertTrue(C.expected("N5", C.metadata(status)))
        self.assertFalse(C.expected("N6", C.metadata(outcome="TLS_FAILED")))
        self.assertFalse(C.expected("N7", C.metadata(outcome="TIMEOUT")))

    def test_first_uri_and_token_validation(self):
        env = state()["configuration"]
        token = jwt(time.time() + 60)
        raw = json.dumps({"access_token": token, "token_type": "bearer", "expires_in": 60}).encode()
        self.assertTrue(C.parse_token(raw, env)[3]["scopeGranted"])
        for body in (b"{}", b'{"results":{"bindings":[]}}',
                     b'{"results":{"bindings":[{"resource":{"type":"literal","value":"secret"}}]}}'):
            with self.assertRaises(Exception):
                C.first_uri(body)

    def test_exclusive_evidence_hash_drift_and_after_readback(self):
        with tempfile.TemporaryDirectory() as temp:
            args = SimpleNamespace(plan=False, apply=True, plan_sha256=None, output_directory=str(Path(temp) / "evidence"))
            before = state()
            plan = C.proposal(args, before)
            args.plan_sha256 = plan["planSha256"]
            success = {"failedCases": [], "cases": {name: {"passed": True} for name in C.CASES}, "secretsRead": 1}
            observe, run = Mock(return_value=(before, b"ca")), Mock(return_value=success)
            with patch.object(C.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)), \
                    patch.object(C.I.os, "fchmod", lambda *_: None, create=True), patch.object(C.I.os, "O_NOFOLLOW", 0, create=True):
                report = {}
                C.apply(args, plan, report, observe, run)
                C.I.write_once(Path(args.output_directory) / "result.json", C.canonical(report), report)
                self.assertEqual(report["status"], "C_PROBE_PASSED")
                for path in Path(args.output_directory).iterdir():
                    self.assertNotIn(SECRET, path.read_text())
                    with self.assertRaises(FileExistsError):
                        C.I.write_once(path, b"overwrite", report)
                with self.assertRaises(FileExistsError):
                    C.apply(args, plan, {}, observe, run)
            self.assertEqual(run.call_count, 1)
            args.output_directory += "-drift"
            with self.assertRaisesRegex(Exception, "C_PLAN_DIGEST_CHANGED"):
                C.apply(args, plan, {}, observe, run)
            self.assertFalse(Path(args.output_directory).exists())

    def test_changed_r3_after_probe_is_failed_even_when_cases_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            before = state()
            after = copy.deepcopy(before)
            after["r3"]["supervisor"]["epochs"]["adapter"] = 2
            args = SimpleNamespace(output_directory=str(Path(temp) / "out"), plan=False, apply=True, plan_sha256=None)
            plan = C.proposal(args, before)
            args.plan_sha256 = plan["planSha256"]
            with patch.object(C.I, "mkdir_once", side_effect=lambda path, _: path.mkdir()), patch.object(C.I, "write_once"):
                report = {}
                C.apply(args, plan, report, Mock(side_effect=[(before, b"ca"), (after, b"ca")]), Mock(return_value={"failedCases": []}))
            self.assertEqual(report["status"], "C_PROBE_FAILED")
            self.assertFalse(report["r3Unchanged"])

    def test_apply_precondition_failure_makes_zero_requests(self):
        args = SimpleNamespace(plan_sha256="a" * 64)
        run = Mock()
        with self.assertRaisesRegex(Exception, "C_R3_PRECONDITIONS_UNSATISFIED"):
            C.apply(args, {"planSha256": "a" * 64}, {},
                    Mock(side_effect=C.I.A.OperationDenied("C_R3_PRECONDITIONS_UNSATISFIED")), run)
        run.assert_not_called()

    @unittest.skipUnless(os.environ.get("OUF_C_NETNS_NATIVE") == "1", "Linux netns boundary runs separately in CI")
    def test_real_netns_child_and_parent_isolation(self):
        self.assertEqual(sys.platform, "linux")
        self.assertEqual(os.geteuid(), 0)
        original_ns = os.stat("/proc/self/ns/net").st_ino
        holder = subprocess.Popen([sys.executable, "-I", "-B", "-c",
            "import os,time;os.unshare(os.CLONE_NEWNET);print(os.getpid(),flush=True);time.sleep(60)"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            line = holder.stdout.readline()
            self.assertTrue(line, holder.stderr.read() if holder.poll() is not None else b"namespace not created")
            pid = int(line)
            ns = os.stat(f"/proc/{pid}/ns/net")
            ticks = int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
            current = state()
            current["semantic"] = {"generation": {"pid": pid, "startTicks": ticks,
                "namespaceDevice": ns.st_dev, "namespaceInode": ns.st_ino},
                "bootId": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
            def inside(*_, **kwargs):
                kwargs["identity_check"]()
                return {"namespaceInode": os.stat("/proc/self/ns/net").st_ino, "childPid": os.getpid(), "secretsRead": 0}
            with patch.object(C, "suite", side_effect=inside):
                result = C.child_probe(current, b"unused", time.monotonic() + 10)
            self.assertEqual(result["namespaceInode"], ns.st_ino)
            self.assertNotEqual(result["namespaceInode"], original_ns)
            self.assertNotIn(result["childPid"], (os.getpid(), pid))
            self.assertEqual(os.stat("/proc/self/ns/net").st_ino, original_ns)
        finally:
            holder.terminate()
            holder.communicate(timeout=10)


if __name__ == "__main__":
    unittest.main()
