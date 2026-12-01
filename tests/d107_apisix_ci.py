"""D-107 HTTP acceptance against APISIX and a local synthetic provider."""

from collections import Counter
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest

from d107_qualification_profile import PROFILE, QUOTA, gateway_reader
from d107_southbound_fixture import apisix_config
from test_gateway_release_native import docker
from test_semantic_provider_quota_d107 import M, Q, R, api_bytes


class Provider(BaseHTTPRequestHandler):
    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.respond()

    def respond(self):
        self.server.requests[self.command] += 1
        throttle = self.headers.get("X-D107-Force-Provider-429") == "yes"
        self.send_response(429 if throttle else 204)
        self.send_header("X-D107-Provider", "yes")
        if throttle:
            self.send_header("Retry-After", str(QUOTA["timeWindowSeconds"] + 1))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class QuotaHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reader = gateway_reader()
        candidate, _ = M.route_delta(api_bytes(), reader, M.STATE_TARGET)
        routes = R.parse_routes(candidate)["routes"]
        cls.routes = {route["methods"][0]: route["uri"] for route in routes}
        if len(routes) != 2 or set(cls.routes) != {"POST", "GET"}:
            raise AssertionError("expected exactly the search and fetch routes")

        cls.host = socket.gethostbyname(PROFILE["loopbackName"])
        cls.provider = ThreadingHTTPServer((cls.host, 0), Provider)
        cls.addClassCleanup(cls.provider.server_close)
        cls.provider.requests = Counter()
        thread = Thread(target=cls.provider.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.provider.shutdown)

        for route in routes:
            plugin = route["plugins"]["serverless-post-function"]
            quota = plugin["functions"][-1]
            route["plugins"] = {"serverless-post-function": {
                "phase": plugin["phase"],
                "functions": [
                    'return function() ngx.header["X-D107-Route"] = "yes" end',
                    quota,
                ],
            }}
            route["upstream"] = {"type": "roundrobin", "scheme": "http", "nodes": {
                f"{cls.host}:{cls.provider.server_port}": 1,
            }}

        root = Path(cls.enterClassContext(TemporaryDirectory()))
        root.chmod(0o755)
        cls.data, cls.state = root / "data", root / "state"
        cls.data.mkdir(mode=0o755)
        cls.state.mkdir(mode=0o755)
        for name in ("search", "fetch"):
            folder = cls.state / name
            folder.mkdir()
            folder.chmod(0o777)
            (folder / "window").write_bytes(b"0 0\n")

        with socket.socket() as listener:
            listener.bind((cls.host, 0))
            cls.port = listener.getsockname()[1]
        config, apisix = root / "config.yaml", root / "apisix.yaml"
        config.write_bytes(apisix_config(cls.port, ["serverless-post-function"], bind=cls.host))
        apisix.write_bytes(R.canonical({"routes": routes}) + b"\n" + R.TRAILER)
        cid = docker(
            "run", "--pull=never", "-d", "--network", "host",
            "-v", f"{config}:/usr/local/apisix/conf/config.yaml:ro",
            "-v", f"{apisix}:/usr/local/apisix/conf/apisix.yaml:ro",
            "-v", f"{cls.data}:{M.TARGET_DIR}:ro", "-v", f"{cls.state}:{M.STATE_TARGET}:rw",
            PROFILE["apisixImage"],
        )
        cls.addClassCleanup(docker, "rm", "-f", cid)

        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            try:
                if cls.request("POST")[:2] == (503, "yes"):
                    return
            except OSError:
                pass
            time.sleep(0.2)
        raise AssertionError("APISIX did not load the D-107 routes")

    def setUp(self):
        (self.data / Q.DATA).unlink(missing_ok=True)
        for state in self.state.glob("*/window"):
            self.replace(state, b"0 0\n")
        self.provider.requests.clear()

    @staticmethod
    def replace(path, raw):
        temporary = path.with_suffix(".next")
        temporary.write_bytes(raw)
        temporary.chmod(0o644)
        temporary.replace(path)

    @classmethod
    def request(cls, method, provider_limit=False):
        headers = {"X-D107-Force-Provider-429": "yes"} if provider_limit else {}
        body = None
        if method == "POST":
            body = b"SELECT * WHERE { ?s ?p ?o } LIMIT 1"
            headers["Content-Type"] = "application/sparql-query"
        conn = http.client.HTTPConnection(cls.host, cls.port, timeout=4)
        try:
            conn.request(method, cls.routes[method], body=body, headers=headers)
            response = conn.getresponse()
            response.read()
            return (response.status, response.getheader("X-D107-Route"),
                    response.getheader("X-D107-Provider"), response.getheader("Retry-After"))
        finally:
            conn.close()

    def denial(self, method, invalid):
        if invalid:
            self.replace(self.data / Q.DATA, R.canonical(QUOTA | {"count": 0}))
        self.assertEqual(self.request(method), (503, "yes", None, None))
        self.assertEqual(self.provider.requests[method], 0)

    def test_post_search_missing_file(self):
        self.denial("POST", invalid=False)

    def test_get_fetch_missing_file(self):
        self.denial("GET", invalid=False)

    def test_post_search_invalid_file(self):
        self.denial("POST", invalid=True)

    def test_get_fetch_invalid_file(self):
        self.denial("GET", invalid=True)

    def fill_window(self, method):
        self.replace(self.data / Q.DATA, Q.encoded(QUOTA))
        started = time.monotonic()
        for ordinal in range(1, QUOTA["count"] + 1):
            self.assertEqual(self.request(method), (204, "yes", "yes", None), f"request {ordinal}")
        status, route, origin, retry = self.request(method)
        self.assertLess(time.monotonic() - started, QUOTA["timeWindowSeconds"])
        self.assertEqual((status, route, origin), (429, "yes", None))
        self.assertIsNotNone(retry)
        self.assertTrue(retry.isdecimal())
        self.assertIn(int(retry), range(1, QUOTA["timeWindowSeconds"] + 1))
        self.assertEqual(self.provider.requests[method], QUOTA["count"])
        return int(retry)

    def test_post_search_201_and_independent_fetch(self):
        self.fill_window("POST")
        self.assertEqual(self.request("GET"), (204, "yes", "yes", None))

    def test_get_fetch_201_and_independent_search(self):
        self.fill_window("GET")
        self.assertEqual(self.request("POST"), (204, "yes", "yes", None))

    def window_reset(self, method):
        retry = self.fill_window(method)
        time.sleep(retry + 1)
        self.assertEqual(self.request(method), (204, "yes", "yes", None))
        self.assertEqual(self.provider.requests[method], QUOTA["count"] + 1)

    def test_post_search_window_reset(self):
        self.window_reset("POST")

    def test_get_fetch_window_reset(self):
        self.window_reset("GET")

    def provider_limit(self, method):
        self.replace(self.data / Q.DATA, Q.encoded(QUOTA))
        self.assertEqual(self.request(method, provider_limit=True),
                         (429, "yes", "yes", str(QUOTA["timeWindowSeconds"] + 1)))
        self.assertEqual(self.provider.requests[method], 1)
        self.assertEqual(self.request(method), (204, "yes", "yes", None))

    def test_post_search_distinguishes_provider_429(self):
        self.provider_limit("POST")

    def test_get_fetch_distinguishes_provider_429(self):
        self.provider_limit("GET")
