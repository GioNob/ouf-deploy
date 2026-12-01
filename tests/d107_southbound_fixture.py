"""Serve the signed test route bytes on a synthetic southbound APISIX."""

from base64 import urlsafe_b64encode
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from subprocess import run
from threading import Thread
import time

from d107_qualification_profile import PROFILE
from tools.semantic_provider_routes import custody as C, quota_migration as M, routes as R


def apisix_config(port, plugins, *, bind=None):
    listener = port if bind is None else [{"ip": bind, "port": port}]
    return R.canonical({
        "apisix": {"node_listen": listener, "enable_admin": False, "enable_control": False,
                   "ssl": {"enable": False}},
        "nginx_config": {"user": PROFILE["apisixWorker"], "worker_processes": 1},
        "deployment": {"role": "data_plane", "role_data_plane": {"config_provider": "yaml"}},
        "plugins": plugins,
    })


APISIX_ROUTES = "/usr/local/apisix/conf/apisix.yaml"


def runtime_mounts(root, routes):
    document = R.parse_routes(routes.read_bytes())
    plugins = sorted({name for route in document["routes"] for name in route["plugins"]})
    root.mkdir(mode=0o700)
    config = root / "config.yaml"
    C.write_once(config, apisix_config(PROFILE["apisixPort"], plugins), (0, 0, 0o444))
    return [M.mount(config, "/usr/local/apisix/conf/config.yaml"), M.mount(routes, APISIX_ROUTES)]


def b64(raw):
    return urlsafe_b64encode(raw).rstrip(b"=")


class FixtureIssuer(BaseHTTPRequestHandler):
    def do_GET(self):
        issuer = self.server.issuer
        if self.path == "/.well-known/openid-configuration":
            document = {"issuer": issuer, "jwks_uri": issuer + "/jwks",
                        "id_token_signing_alg_values_supported": ["RS256"]}
        elif self.path == "/jwks":
            document = {"keys": [self.server.jwk]}
        else:
            self.send_error(404)
            return
        raw = R.canonical(document)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_):
        pass


def fixture_token(case, address, root):
    server = case.enterContext(ThreadingHTTPServer((address, 0), FixtureIssuer))
    # The issuer and its short-lived signing key exist inside this CI fixture.
    server.issuer = f"http://{address}:{server.server_port}"
    key = root / "fixture-jwt.pem"
    run(["openssl", "genpkey", "-algorithm", "RSA", "-out", key], check=True, capture_output=True, timeout=10)
    modulus = run(["openssl", "rsa", "-in", key, "-noout", "-modulus"],
                  check=True, capture_output=True, timeout=10).stdout.strip().split(b"=", 1)[1]
    server.jwk = {"kid": "d107-ci", "use": "sig", "kty": "RSA", "alg": "RS256",
                  "n": b64(bytes.fromhex(modulus.decode())).decode(), "e": "AQAB"}
    now = int(time.time())
    header = {"typ": "JWT", "alg": "RS256", "kid": "d107-ci"}
    payload = {"iss": server.issuer, "sub": "d107-ci", "aud": "synthetic-client",
               "iat": now, "exp": now + PROFILE["windowSeconds"], "scope": "gateway.test"}
    message = b".".join(b64(R.canonical(part)) for part in (header, payload))
    signature = run(["openssl", "dgst", "-sha256", "-sign", key], input=message,
                    check=True, capture_output=True, timeout=10).stdout
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    case.addCleanup(thread.join)
    case.addCleanup(server.shutdown)
    return server.issuer, b".".join((message, b64(signature))).decode()


def request(host, port, method, path, *, token=None):
    connection = HTTPConnection(host, port, timeout=3)
    try:
        headers = {"Authorization": "Bearer " + token} if token else {}
        connection.request(method, path, body=b"SELECT * WHERE { ?s ?p ?o }" if method == "POST" else None,
                           headers=headers)
        response = connection.getresponse()
        body = response.read()
        headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, body, headers
    finally:
        connection.close()


def await_probe(host, port, method, path, *, token=None):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            reply = request(host, port, method, path, token=token)
            if reply[0] == 200:
                return reply
        except OSError:
            pass
        time.sleep(0.2)
    raise AssertionError(f"southbound {method} did not reach the fixture Semantic provider")
