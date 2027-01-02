"""Local servers that accept what they should refuse. The checks must notice each of them."""
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from tools.collaudo import main, people, prove_data, prove_network, readers, samples
from tools.collaudo.report import BAD, OK, UNKNOWN, Drift, Report
from tools.collaudo.wire import ADMITTED, REFUSED, UNCLEAR, Endpoint, Patience, ResumeLater, twin

ISSUER_KEY = b"only this fake issuer"
HUMAN_CODE = "if claims.ouf_actor_type ~= 'HUMAN' then return ngx.exit(403) end"


def quick():
    return Patience(3, sleep=lambda _: None)


def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def issue(claims):
    text = encoded(json.dumps(dict(alg="RS256", kid="k")).encode())+"."+encoded(json.dumps(claims).encode())
    return text+"."+encoded(hmac.digest(ISSUER_KEY, text.encode(), "sha256"))


def route(key, uri, methods, capability=None, scope=None, host=None, **labels):
    plugins = {}
    if scope:
        plugins["openid-connect"] = dict(required_scopes=[scope])
        plugins["serverless-post-function"] = dict(functions=[HUMAN_CODE])
    labels.setdefault("ouf-exposure", "public")
    if capability:
        labels["ouf-capability"] = capability
    return dict(kind="routes", id=key, body=dict(uri=uri, methods=methods, plugins=plugins, labels=labels,
                                                 **({"host": host} if host else {})))


ROUTES = [
    route("metadata", prove_network.METADATA, ["GET"], **{"ouf-exposure": "public"}),
    route("mcp", "/mcp", ["POST"], **{"ouf-exposure": "public", "ouf-mcp-workload": "mcp"}),
    route("search", "/api/search", ["GET"], "search", "search"),
    route("approve", "/api/approvals/*", ["POST"], "approve", "approve"),
    route("upload", "/api/files", ["POST"], "upload", "upload"),
    route("inside", "/api/internal/pin", ["GET"], "svc", "svc", host="private.test",
          **{"ouf-exposure": "internal", "ouf-caller": "ingestion"}),
]


CHAT_SCOPES = ["mcp.connect", "search", "approve", "upload", "count"]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, status, value=None):
        body = b"" if value is None else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def claims(self, flaws):
        header = self.headers.get("Authorization")
        if not header:
            return {} if "missing" in flaws else None
        try:
            text, signature = header.removeprefix("Bearer ").rsplit(".", 1)
            data = json.loads(base64.urlsafe_b64decode(text.split(".")[1]+"=="))
        except (ValueError, IndexError):
            return None
        good = encoded(hmac.digest(ISSUER_KEY, text.encode(), "sha256")) == signature
        if (good or "signature" in flaws) and (data["exp"] > time.time() or "expiry" in flaws) and (
                data["aud"] == "app" or "audience" in flaws):
            return data

    def decide(self, claims, capability, flaws):
        if claims is None:
            return 401
        if not claims:
            return 200
        if claims["actor"] != "HUMAN":
            return 200 if "service" in flaws else 403
        if claims["tenant"] != "A":
            return 200 if "tenant" in flaws else 403
        allowed = "everyone" in flaws or claims["roles"] & self.server.grants[capability]
        return 200 if allowed and "nobody" not in flaws else 403

    def answer(self):
        flaws = self.server.flaws
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        if "stopped" in flaws:
            return self.reply(503)
        path, method = self.path, self.command
        internal = self.headers["Host"].startswith("private.test")
        if path == prove_network.METADATA and method == "GET":
            from tools.site_profile import access
            return self.reply(200, json.loads(access.oauth("https://iam.test", "https://public.test",
                                                         CHAT_SCOPES)[access.META]))
        if path == "/api/internal/pin" and (self.server.private or "internal" in flaws):
            return self.reply(401)
        if not internal:
            if path == "/api/search" and (method == "GET" or "method" in flaws):
                return self.reply(self.decide(self.roles(), "search", flaws))
            if path.startswith("/api/approvals/") and method == "POST":
                status = self.decide(self.roles(), "approve", flaws)
                return self.reply(404 if status == 200 and "everyone" not in flaws else status)
            if path == "/api/files" and method == "POST":
                return self.reply(self.decide(self.roles(), "upload", flaws))
            if path == "/mcp" and method == "POST":
                return self.tools(body, flaws)
        self.reply(200 if "unknown" in flaws else 404)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = answer

    def roles(self):
        claims = self.claims(self.server.flaws)
        return claims and dict(claims, roles=set(claims["roles"]))

    def repeated(self, claims):
        """Like MCP: the third identical question of a person in a minute waits for the next one."""
        asked = self.server.asked
        asked[claims.get("sub")] = asked.get(claims.get("sub"), 0)+1
        if asked[claims.get("sub")] < 3:
            return False
        asked[claims.get("sub")] = 0
        self.server.stalls += 1
        return True

    def tools(self, body, flaws):
        claims = self.roles()
        if not claims:
            return self.reply(401)
        if body["method"] == "tools/list":
            schema = dict(type="object", additionalProperties=False, required=["id"],
                          properties=dict(id=dict(type="string", format="uuid")))
            result = dict(tools=[dict(name="counts", inputSchema=schema, annotations=dict(readOnlyHint=True)),
                                 dict(name="write", inputSchema=schema)])
        elif body["params"]["name"] == "write":
            raise AssertionError("a tool with effects was called")
        elif self.decide(claims, "count", flaws) == 403:
            result = dict(isError=True, content=[dict(type="text", text=json.dumps(dict(
                authorizationPhase="MCP_PRE_ADMISSION", reasonCode="NO_APPLICABLE_GRANT",
                requiredCapability="count")))])
        elif self.repeated(claims):
            result = dict(isError=True, structuredContent=dict(
                code="TOOL_SELECTION_STALL", dimension="EQUIVALENT_ATTEMPTS", retryable=True, retryAfterSeconds=1,
                next=dict(action="POLL", tool="ouf.wait", reasonCode="TOOL_SELECTION_STALL", pollAfterSeconds=1)))
        else:
            result = dict(structuredContent=dict(count=1))
        self.reply(200, dict(jsonrpc="2.0", id=body["id"], result=result))


class Quiet(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client):
        pass


class Answer:
    def __init__(self, value=None, status=200):
        self.value, self.status_code = value, status

    def json(self):
        return self.value


class Directory(people.People):
    """The IAM of the installation, in memory, with users that belong to somebody else."""
    def __init__(self, src, plan, patience):
        self.base, self.site = Path("unused"), src.site
        self.public = "https://public.test"
        self.issuer = "https://iam.test"
        self.callback, self.clients = "https://chat.test/return", plan["clients"]
        self.plan, self.patience = plan, patience
        self.passwords, self.tokens, self.issued = {}, {}, []
        self.users, self.life, self.closed = src.users, src.life, set()

    def admin(self, path, method="GET", json=None, accept=()):
        if self.users.get("stop"):
            raise TimeoutError
        parts = path.split("?")[0].split("/")
        if parts == ["users"] and method == "GET":
            return Answer([dict(u) for u in self.users["rows"]])
        if parts == ["users"]:
            self.users["rows"].append(dict(json, id=str(uuid4()), roles=[]))
            return Answer(status=201)
        if parts[0] == "roles":
            return Answer(dict(name=parts[1]))
        row, = [u for u in self.users["rows"] if u["id"] == parts[1]]
        if parts[-1] == "logout":
            self.closed.add(row["username"])
        elif parts[-1] == "realm":
            names = [r["name"] for r in json]
            row["roles"] = [r for r in row["roles"] if r not in names]+(names if method == "POST" else [])
        elif method == "DELETE":
            self.users["rows"].remove(row)
        return Answer(row)

    def claims(self, **kw):
        now = int(time.time())
        return dict(dict(iss="https://iam.test", aud="app", iat=now, exp=now+self.life), **kw)

    def authorize(self, scopes, user, client="human", callback=None):
        row, = [u for u in self.users["rows"] if u["username"] == user]
        if row["credentials"][0]["value"] != self.password(user):
            raise ValueError
        token = issue(self.claims(actor="HUMAN", scope=" ".join(scopes), tenant=row["attributes"]["tenant_id"][0], roles=row["roles"],
                                  sub=user))
        return dict(access_token=token, refresh_token=user, expires_in=self.life)

    def renew(self, client, document):
        if document["refresh_token"] in self.closed and not self.users.get("immortal"):
            return None
        return document

    def workload(self, role, scope=None):
        token = issue(self.claims(actor="SERVICE", tenant="A", roles=["one", "two"],
                                  aud="other" if role == "identity" else "app"))
        self.issued.append(token)
        return token


FOREIGN_USERS = [dict(id=str(uuid4()), username="titolare", email="titolare@ente.test", lastName="Lab", roles=["one"]),
                 dict(id=str(uuid4()), username="ouf-collaudo-vecchio", email="persona@ente.test", lastName="Rossi",
                      roles=[])]


class Installation:
    """Only what the checks of access and routes ask of the readers."""
    life = 900

    def __init__(self, public, private):
        self.public, self.private = public, private
        self.users = dict(rows=[dict(u) for u in FOREIGN_USERS])
        self.site = dict(access=dict(privateHost="private.test", exchangeHost="exchange.test"))
        self.batch = dict(modules={"ingestion": {}, "udp": {}})
        def cap(key, operation="READ", actor="HUMAN"):
            return dict(capabilityId=key, operation=operation, requiredScope=key, allowedActors=[actor])
        def grant(key, role):
            return dict(capabilityId=key, tenantId="A", constraints=dict(externalRoleRef=role))
        scopes = CHAT_SCOPES
        plan = dict(tenant="A", audience="app", roles=dict(amministratore="one", lettore="two"),
                    clients=dict.fromkeys(("human", "ths", "identity", "ingestion", "udp"), "client"),
                    scopes=dict(human=scopes, ths=["search"], ingestion=["svc"], udp=["svc"]),
                    bundle=dict(capabilities=[cap("search"), cap("approve", "COMMAND"), cap("upload", "COMMAND"),
                                              cap("count"), cap("svc", actor="SERVICE")],
                                grants=[grant("search", "one"), grant("search", "two")]),
                    proposals=[dict(members=[grant("approve", "one"), grant("upload", "one"), grant("count", "two")])])
        routes = json.loads(json.dumps(ROUTES))
        endpoint, = [r for r in routes if r["body"].get("uri") == "/mcp"]
        endpoint["id"] = "public-mcp-endpoint"
        endpoint["body"]["plugins"]["openid-connect"] = {"scope":" ".join(scopes)}
        self.docs = {"authorization.json": plan, "gateway.json": dict(resources=routes)}
        self.table = dict(rows=dict(gateway=dict(verify="ingestion")), inventory=dict(docker={}))

    def document(self, name):
        return self.docs[name]

    def ingress(self, role):
        return self.public

    def tls_table(self):
        return self.table

    def listener(self, table, role, owner):
        return self.private

    def people(self, plan, patience):
        return Directory(self, plan, patience)


class Pair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        for name in ("server", "client"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                            "-keyout", str(cls.folder/(name+".key")), "-out", str(cls.folder/(name+".pem")),
                            "-subj", "/CN="+name, "-addext", "subjectAltName=DNS:localhost,DNS:exchange.test,DNS:private.test"],
                           check=True, capture_output=True, timeout=60)

    def serve(self, private=False, context=None, **state):
        server = Quiet(("127.0.0.1", 0), Handler)
        server.flaws, server.private = set(), private
        server.asked, server.stalls = {}, 0
        server.grants = dict(search={"one", "two"}, approve={"one"}, upload={"one"}, count={"two"})
        for key, value in state.items():
            setattr(server, key, value)
        if context is None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.folder/"server.pem", self.folder/"server.key")
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=.02), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, Endpoint("127.0.0.1", server.server_port, "localhost", str(self.folder/"server.pem"))

    def rows(self, report, state=BAD):
        return [r["punto"] for r in report.rows if r["esito"] == state]


class Names(Pair):
    def test_a_real_client_uses_one_name(self):
        seen = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.sni_callback = lambda channel, name, ctx: seen.append(name)
        _, endpoint = self.serve(context=context)
        endpoint.named("exchange.test").call("GET", "/")
        endpoint.call("GET", "/")
        self.assertEqual(seen, ["exchange.test", "localhost"])


class Routes(Pair):
    def prove(self, *flaws):
        server, public = self.serve()
        server.flaws = set(flaws)
        _, private = self.serve(private=True)
        report = Report("prova")
        prove_network.routes(Installation(public, private), report, quick())
        return report

    def test_declared_and_undeclared(self):
        report = self.prove()
        self.assertEqual((self.rows(report), self.rows(report, UNKNOWN)), ([], []))
        self.assertIn("rotta interna inside", self.rows(report, OK))
        self.assertIn("rotta search metodo DELETE", self.rows(report, OK))
        for flaw, point in dict(unknown="rotta non dichiarata", method="rotta search metodo PUT",
                                internal="rotta interna inside").items():
            with self.subTest(flaw):
                self.assertIn(point, self.rows(self.prove(flaw)))

    def test_a_stopped_ingress_waits(self):
        report = self.prove("stopped")
        self.assertEqual((self.rows(report), self.rows(report, OK)), ([], []))
        self.assertEqual(report.result()["codice"], 75)

    def test_ports(self):
        local, wide = ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("0.0.0.0")
        host = {("tcp", wide, 22), ("tcp", wide, 443), ("tcp", local, 9180)}
        src = SimpleNamespace(declared_ports=lambda: dict(host=dict(ssh=22, public=443), services=dict(m8={8443})),
                              listeners=lambda role=None: {("tcp", wide, 8443)} if role else host)
        def prove():
            report = Report("prova")
            prove_network.ports(src, report, quick())
            return report
        self.assertEqual(prove().result()["codice"], 0)
        host.add(("tcp", wide, 9180))
        self.assertEqual(self.rows(prove()), ["porta host tcp 9180"])
        host.clear()
        self.assertEqual(self.rows(prove(), UNKNOWN), ["porta dichiarata public", "porta dichiarata ssh"])


class Certificates(Pair):
    def prove(self, context, optional=False):
        _, endpoint = self.serve(private=True, context=context)
        client = (str(self.folder/"client.pem"), str(self.folder/"client.key"))
        table = dict(rows=dict(udp=dict(verify="gateway", uri="spiffe://prova/ouf/udp", names=["localhost"]),
                               gateway=dict(verify="none", uri="spiffe://prova/ouf/gateway")),
                     inventory=dict(docker=dict(udp={})))
        src = SimpleNamespace(
            batch=dict(modules=dict(udp={}, semantic={})), tls_table=lambda: table, pair=lambda *_: client,
            listener=lambda *_: endpoint._replace(pair=client), optional_certificate=lambda _: optional,
            store_listener=lambda _: endpoint._replace(pair=client))
        report = Report("prova")
        prove_network.certificates(src, report, quick())
        return report

    def mutual(self, required=ssl.CERT_REQUIRED):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.verify_mode = required
        if required:
            context.load_verify_locations(self.folder/"client.pem")
        return context

    def test_a_listener_that_requires_its_authority(self):
        report = self.prove(self.mutual())
        self.assertEqual(self.rows(report), [])
        proved = self.rows(report, OK)
        self.assertIn("ascolto udp senza certificato", proved)
        self.assertIn("ascolto udp certificato di un'altra autorità", proved)
        # Another service shares the authority. The listener alone cannot tell, and says so.
        self.assertIn("ascolto udp certificato di semantic", self.rows(report, UNKNOWN))

    def test_a_listener_that_accepts_anybody(self):
        report = self.prove(self.mutual(ssl.CERT_NONE))
        self.assertEqual(self.rows(report), ["ascolto udp senza certificato",
                                             "ascolto udp certificato di un'altra autorità"])
        report = self.prove(self.mutual(ssl.CERT_NONE), optional=True)
        self.assertEqual(self.rows(report), ["ascolto udp certificato di un'altra autorità"])

    def test_old_versions(self):
        client = self.folder/"client.pem", self.folder/"client.key"
        if not prove_network.able(client):
            self.skipTest("OpenSSL senza TLS 1.1")
        for context, expected in ((self.mutual(), OK), (prove_network.old(self.mutual()), None)):
            if expected is None:
                context.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
            report = self.prove(context)
            self.assertIn("TLS precedente a 1.2 su udp", self.rows(report, expected or BAD))

    def test_a_closed_port_waits(self):
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        endpoint = Endpoint("127.0.0.1", port, "localhost", str(self.folder/"server.pem"))
        for work in (lambda: endpoint.knock(), lambda: prove_network.handshake(endpoint, endpoint.context()),
                     lambda: prove_network.plain(endpoint, "r", "d")):
            with self.assertRaises(TimeoutError):
                quick()(work)

    def test_database_without_tls(self):
        for answer, expected in ((b"E\0\0\0\x20SFATAL\0C28000\0Mno entry\0\0", REFUSED), (b"R\0\0\0\x08\0\0\0\0", ADMITTED),
                                 (b"E\0\0\0\x20SFATAL\0C3D000\0Mdb\0\0", UNCLEAR)):
            with socket.create_server(("127.0.0.1", 0)) as server:
                def once():
                    peer, _ = server.accept()
                    with peer:
                        peer.recv(1024)
                        peer.sendall(answer)
                threading.Thread(target=once, daemon=True).start()
                endpoint = Endpoint("127.0.0.1", server.getsockname()[1], "localhost", "")
                self.assertEqual(prove_network.plain(endpoint, "role", "db"), expected)


class Data(unittest.TestCase):
    def database(self, *, attempts=None, **changes):
        facts = dict(objects=9, owned=9, foreign=0, extra=0, inert=0, defaults=0, connects=True, reachable=[]) | changes
        rows = attempts or [["own", "lettura", True], ["out", "creazione di un ruolo", False]]
        src = SimpleNamespace(batch=dict(modules=dict(a={}, b={}), receipts=dict(a=dict(database="da"), b=dict(database="db"))),
                              sql=lambda module, statement: facts if statement == prove_data.GRANTS else rows)
        report = Report("prova")
        prove_data.databases(src, report, quick())
        return report.result()

    def test_database(self):
        self.assertEqual(self.database()["codice"], 0)
        for change in (dict(extra=1), dict(foreign=1), dict(defaults=1), dict(reachable=["db"]),
                       dict(reachable=["postgres"]),
                       dict(attempts=[["own", "lettura", True], ["out", "creazione di un ruolo", True]])):
            with self.subTest(change):
                self.assertEqual(self.database(**change)["codice"], 2)
        # A role that cannot even use its own schema proves nothing about the others.
        blind = self.database(attempts=[["own", "lettura", None], ["out", "creazione di un ruolo", False]])
        self.assertEqual(blind["codice"], 3)
        self.assertEqual(self.database(connects=False, reachable=[])["codice"], 2)

    def test_every_write_is_rolled_back(self):
        self.assertTrue(prove_data.ATTEMPTS.strip().endswith("ROLLBACK;"))
        self.assertNotIn("COMMIT", prove_data.ATTEMPTS)
        self.assertIn("READ ONLY", prove_data.GRANTS.split(";")[0])

    def deposit(self, decide):
        store = {("a", "known"): b"probe", ("b", "known"): b"probe", ("a", "x/w"): b"probe", ("b", "y/w"): b"probe"}
        written = []
        cfg = dict(identities=dict(a="A", b="B"), prefixes=dict(a="x/", b="y/"), writeProbe="w", deniedProbe="d",
                   renewal=dict(clients={k: dict(bucket=k, knownKey="known") for k in "ab"}))
        entry = lambda name: dict(name=name, credentials=[dict(accessKey=name, secretKey="secret"+name)])

        def request(cfg, auth, method, bucket, key, body):
            status = decide(auth, method, bucket)
            if status == 200 and method == "PUT":
                written.append((bucket, key, body))
                store[bucket, key] = body
            if status == 200 and method == "DELETE":
                store.pop((bucket, key))
            if status == 200 and method == "GET" and (bucket, key) not in store:
                return 404, b""
            return status, store.get((bucket, key), b"") if status == 200 else b""
        src = SimpleNamespace(document=lambda _: cfg, storage=lambda _: dict(identities=[entry("A"), entry("B")]),
                              deposit=request)
        report = Report("prova")
        prove_data.deposit(src, report, quick())
        self.assertEqual(set(store), {("a", "known"), ("b", "known"), ("a", "x/w"), ("b", "y/w")})
        return report.result(), written

    def test_deposit(self):
        def correct(auth, method, bucket):
            return 200 if auth == (bucket.upper(), "secret"+bucket.upper()) else 403
        doc, written = self.deposit(correct)
        self.assertEqual(doc["codice"], 0, doc)
        self.assertEqual(written, [("a", "x/w", b"probe"), ("b", "y/w", b"probe")])
        self.assertEqual(self.deposit(lambda auth, *_: 200)[0]["codice"], 2)
        self.assertEqual(self.deposit(lambda *_: 403)[0]["codice"], 2)
        def stopped(*_):
            raise ConnectionError
        doc, _ = self.deposit(stopped)
        self.assertEqual((doc["codice"], doc["aree"]["Deposito e reti"]["provato"]), (75, 0))

    def secrets(self, *, log=b"", command=b"", variable=b"", quiet=False):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            (root/"clients").mkdir()
            value = hashlib.sha256(b"synthetic").hexdigest().encode()
            (root/"clients/human").write_bytes(value)
            (root/"cid").write_bytes(b"c"*64)
            (root/"nota.json").write_text("{}")
            src = SimpleNamespace(
                batch=dict(recovery=dict(services=dict(iam={}, public={}))), document=lambda _: {},
                storage=lambda _: dict(identities=[]), secret_folders=lambda: ([root], set()),
                identifiers=lambda: {b"c"*64}, logs=lambda: ["iam", "public"],
                log=lambda name: [b"GET /sonda-di-prova-1234 404" if name == "public" and not quiet else b"avvio",
                                  log.replace(b"@", value)],
                commands=lambda: [b"python sonda-di-prova-1234", b"shim "+b"c"*64, command.replace(b"@", value)],
                variables=lambda role: (b"PATH=/bin "+variable.replace(b"@", value), 0))
            report = Report("prova")
            # Windows reports every file as readable by others.
            (root/"clients/human").chmod(0o600)
            files = [("clients/human", root/"clients/human"), ("cid", root/"cid")]
            with patch.object(prove_data, "private_files", lambda *_: files):
                prove_data.confidential(src, report, quick(), "sonda-di-prova-1234")
            self.assertNotIn(value.decode(), json.dumps(report.result()))
            return [r["punto"] for r in report.rows if r["esito"] == BAD], [
                r["punto"] for r in report.rows if r["esito"] == UNKNOWN]

    def test_secrets(self):
        always = "memoria dei processi e copie di sicurezza"
        self.assertEqual(self.secrets(), ([], [always]))
        self.assertEqual(self.secrets(log=b'{"secret":"@"}')[0],
                         ["registro iam clients/human", "registro public clients/human"])
        self.assertEqual(self.secrets(command=b"run --key=@")[0], ["righe di comando clients/human"])
        self.assertEqual(self.secrets(variable=b"KEYx@")[0],
                         ["variabili inattese di iam clients/human", "variabili inattese di public clients/human"])
        # A log that does not even show our own request cannot be declared clean.
        self.assertEqual(self.secrets(quiet=True), ([], ["registro iam", "registro public", always]))


class Readers(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.src = src = readers.Installed.__new__(readers.Installed)
        src.base, src.out, src.bench, src.files = self.root, self.root, False, {}
        src.site = dict(dockerSocket="/run/test.sock", gatewayPort=443, iamPort=8443, domain="api.test",
                        iamHost="id.test", realm="r", access=dict(
                            privateHost="private.test", privatePort=1, exchangeHost="exchange.test",
                            m8Host="state.test", m8Port=2, certificates=dict(public=dict(chain="p.pem"),
                                                                                  iam=dict(chain="i.pem"))))
        src.batch = dict(recovery=dict(services=dict(iam=dict(name="iam-1", port=8080), storage=dict(name="s-1"))))
        rows = dict(udp=dict(names=["udp"], files=[dict(path="u.pem"), dict(path="u.key")]),
                    storage=dict(names=["store"], authority="ca"), ca=dict(files=[dict(path="ca.pem")]))
        self.table = dict(rows=rows, inventory=dict(docker=dict(udp=dict(port=9443))))

    def test_people_use_caddy_and_a_broken_edge_cannot_pass(self):
        from io import BytesIO
        from urllib3 import HTTPResponse

        src = self.src
        src.site["access"]["clients"] = {}
        src.site["iamPort"] = 443
        (self.root/"servizi").mkdir()
        src.iam_environment().write_text("KC_BOOTSTRAP_ADMIN_USERNAME=lab")
        direct = src.people({}, quick())
        self.addCleanup(direct.http.close)
        for origin in (direct.public, direct.issuer):
            self.assertIs(direct.http.get_adapter(origin+"/"), direct.http.adapters["https://"])

        src.site["recovery"] = dict(caddy={})
        (self.root/"servizi/caddy.json").write_text(json.dumps(dict(address="192.0.2.10",
            tls=dict(profilo="catena-fornita", api="api.test", iam="id.test"))))
        with patch("ssl.get_default_verify_paths", return_value=SimpleNamespace(cafile="system.pem")):
            person = src.people({}, quick())
        self.addCleanup(person.http.close)
        for url in (person.iam+"/admin/", person.iam+"/realms/master/", person.iam+"/realms/r2/",
                    person.internal+"/"):
            self.assertIs(person.http.get_adapter(url), person.http.adapters["https://"])
        self.assertEqual(person.http.verify, str(self.root/"ca.pem"))

        for url, name in ((person.public+"/login/oauth2/code/ouf-ths", "api.test"),
                          (person.issuer+"/protocol/openid-connect/auth", "id.test")):
            report = Report("prova")
            adapter = person.http.get_adapter(url)
            with patch.object(adapter, "cert_verify") as verify, patch("urllib3.HTTPSConnectionPool.urlopen",
                    autospec=True, return_value=HTTPResponse(status=502, body=BytesIO(), preload_content=False)) as send:
                with report.reading(1, "login"):
                    person.send(url)
                    report.add(1, "login", OK)
            self.assertEqual(report.result()["codice"], 75)
            pool = send.call_args.args[0]
            self.assertEqual((pool.host, pool.port, pool.assert_hostname), ("192.0.2.10", 443, name))
            self.assertEqual(pool.conn_kw["server_hostname"], name)
            self.assertEqual(send.call_args.kwargs["headers"]["Host"], name)
            self.assertEqual(verify.call_args.args[2], "system.pem")

    def test_a_renewal_under_way_is_read_again(self):
        from tools.collaudo.checks import settled
        busy, done = ("udp/policy", False, "", "REQUESTING"), ("udp/policy", True, "", "READY")
        reads, pauses = [[busy], [busy], [done]], []
        self.assertEqual(settled(lambda: iter(reads.pop(0)), "REQUESTING", pauses.append), [done])
        self.assertEqual(pauses, [5, 5])
        # One that never ends stays a wait, and the check goes on.
        pauses.clear()
        self.assertEqual(settled(lambda: iter([busy]), "REQUESTING", pauses.append), [busy])
        self.assertEqual(len(pauses), 4)

    def test_both_caddy_listeners_required(self):
        wide = ipaddress.ip_address("192.0.2.1")
        seen = {("tcp", wide, 80)}
        self.src.declared_ports = lambda: dict(host={}, services=dict(caddy={80, 443}))
        self.src.listeners = lambda role=None: seen if role else set()
        for code in (75, 0):
            report = Report("prova")
            prove_network.ports(self.src, report, quick())
            self.assertEqual(report.result()["codice"], code)
            seen.add(("tcp", wide, 443))

    def test_addresses(self):
        with patch.object(readers.runtime, "inspect", return_value=("c", 7, "192.0.2.5", {})), \
                patch.object(self.src, "document", return_value=dict(ip="192.0.2.6", renewal=dict(port=8333))):
            self.assertEqual(self.src.listener(self.table, "udp", "udp"),
                             Endpoint("192.0.2.5", 9443, "udp", str(self.root/"ca.pem"), ("u.pem", "u.key")))
            self.assertEqual(self.src.listener(self.table, "udp", None).pair, ())
            self.assertEqual(self.src.store_listener(self.table["rows"]), Endpoint("192.0.2.6", 8333, "store", "ca.pem"))
        public, iam = self.src.ingress("public"), self.src.ingress("iam")
        self.assertEqual((public.host, public.port, public.ca), ("api.test", 443, "p.pem"))
        self.assertEqual((iam.host, iam.port, iam.ca), ("id.test", 8443, "i.pem"))

    def test_ports(self):
        docs = {"tls.json": dict(inventory=dict(docker=dict(udp=dict(port=9443)))),
                "storage.json": dict(master=1, volume=2, filer=3, renewal=dict(port=4))}
        with patch.object(self.src, "document", docs.get), patch("subprocess.run") as run:
            run.return_value.stdout = b"port 2222\naddressfamily any\n"
            self.assertEqual(self.src.declared_ports(), dict(host=dict(ssh=2222, public=443, iam=8443),
                             services=dict(iam={8080}, storage={4}, udp={9443})))
        table = """  sl  local_address rem_address st
   0: 0100007F:1F90 00000000:0000 0A x
   1: 00000000:0016 00000000:0000 0A x
   2: 0200A8C0:C000 0100A8C0:01BB 01 x
"""
        self.assertEqual({(k, str(a), p) for k, a, p in readers.sockets("tcp", table, 32768)},
                         {("tcp", "127.0.0.1", 8080), ("tcp", "0.0.0.0", 22)})
        table = "header\n 0: 0000000000000000FFFF00000100007F:0050 0:0 07 x\n 1: "+"0"*32+":FFFF 0:0 07 x\n"
        self.assertEqual({(k, str(a), p) for k, a, p in readers.sockets("udp6", table, 32768)},
                         {("udp", "127.0.0.1", 80)})

    def test_optional_certificate_is_read_from_the_pinned_file(self):
        self.assertFalse(self.src.optional_certificate("udp"))
        data = b"a=b\nserver.ssl.client-auth=want\n"
        self.src.files = {"udp.properties": readers.d213.sha(data)}
        with patch.object(readers, "read", return_value=data):
            self.assertTrue(self.src.optional_certificate("udp"))
        with patch.object(readers, "read", return_value=data+b"#"), self.assertRaises(Drift):
            self.src.optional_certificate("udp")

    def test_a_log_that_stops_is_not_clean(self):
        real_popen = subprocess.Popen
        for code in (0, 1):
            def fake(args, **kw):
                return real_popen([sys.executable, "-c", f"print('riga'); raise SystemExit({code})"], **kw)
            with patch("subprocess.Popen", fake):
                rows = self.src.log("sistema")
                if code:
                    with self.assertRaises(TimeoutError):
                        list(rows)
                else:
                    self.assertEqual([r.strip() for r in rows], [b"riga"])

    def test_a_log_damaged_by_a_power_cut_is_read_to_the_end(self):
        def row(text):
            return json.dumps(dict(log=text+"\n", stream="stdout", time="2026-12-31T18:28:00Z")).encode()+b"\n"
        self.src.batch = dict(recovery=dict(services=dict(iam=dict(name="prova-iam"))))
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"abc-json.log"
            path.write_bytes(row("prima")+b"\0"*40+b'{"log":"mozz\n'+row('dopo "a" <b>'))
            path.with_name(path.name+".1").write_bytes(row("ruotata"))
            with patch.object(readers.runtime, "docker", return_value=str(path).encode()+b"\n") as docker:
                rows = [r.strip() for r in self.src.log("iam")]
            self.assertEqual(rows, [b"ruotata", b"prima", b'{"log":"mozz', b'dopo "a" <b>'])
            self.assertEqual(docker.call_args.args[1:], ("inspect", "-f", "{{.LogPath}}", "prova-iam"))
            path.unlink()
            with patch.object(readers.runtime, "docker", return_value=str(path).encode()+b"\n"), self.assertRaises(Drift):
                list(self.src.log("iam"))


class Common(unittest.TestCase):
    def test_only_private_configuration_is_inventoried(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            for name, mode in {"clients/human": 0o600, "tls/a.key": 0o640, "a.json": 0o600, "open": 0o644,
                               "pg-data/x": 0o600, "skipped/x": 0o600}.items():
                path = root/name
                path.parent.mkdir(exist_ok=True)
                path.write_text("x"*32)
                path.chmod(mode)
            if (root/"clients/human").stat().st_mode & 0o004:
                self.skipTest("permessi POSIX assenti")
            found = [name for name, _ in prove_data.private_files([root], {root/"skipped"})]
            self.assertEqual(found, ["clients/human", "tls/a.key"])

    def test_a_refusal_needs_its_twin(self):
        table = {(ADMITTED, ADMITTED): BAD, (ADMITTED, UNCLEAR): BAD, (REFUSED, REFUSED): BAD, (REFUSED, ADMITTED): OK,
                 (REFUSED, UNCLEAR): UNKNOWN, (UNCLEAR, ADMITTED): UNKNOWN}
        for (negative, positive), expected in table.items():
            report = Report("prova")
            twin(report, 1, "punto", negative, positive)
            self.assertEqual(report.rows[0]["esito"], expected)

    def test_patience_is_shared_and_returns(self):
        slept = []
        patience = Patience(10, sleep=slept.append)
        calls = iter([TimeoutError, ConnectionError, None])
        def work():
            error = next(calls)
            if error:
                raise error
            return "fatto"
        self.assertEqual(patience(work), "fatto")
        self.assertEqual((slept, patience.left), ([1, 2], 10))
        def never():
            raise TimeoutError
        for _ in range(2):
            with self.assertRaises(TimeoutError):
                patience(never)
        self.assertLess(sum(slept), 14)

    def test_patience_waits_as_long_as_the_service_says(self):
        def refused(after):
            error = ResumeLater("HTTP 429")
            error.retry_after = after
            return error
        slept = []
        calls = iter([refused("40"), None])
        def work():
            error = next(calls)
            if error:
                raise error
            return "fatto"
        self.assertEqual(Patience(240, sleep=slept.append)(work), "fatto")
        self.assertEqual(slept, [40])
        for after in ("900", "Fri, 01 Jan 2027 05:00:00 GMT", None):
            with self.assertRaisesRegex(ResumeLater, "429"):
                Patience(240, sleep=self.fail)(Mock(side_effect=refused(after)))
        with self.assertRaisesRegex(TimeoutError, "HTTP 503"):
            Patience(3, sleep=lambda _: None)(Mock(side_effect=TimeoutError("HTTP 503")))

    def test_a_repeated_question_waits_the_seconds_named_by_mcp(self):
        from tools.collaudo import prove_access
        stall = dict(code="TOOL_SELECTION_STALL", dimension="EQUIVALENT_ATTEMPTS", retryable=True, retryAfterSeconds=34,
                     next=dict(action="POLL", tool="ouf.wait", reasonCode="TOOL_SELECTION_STALL", pollAfterSeconds=34))
        slept, answers = [], iter([stall, dict(items=[])])
        ask = lambda: prove_access.refusal(dict(structuredContent=next(answers)))
        self.assertEqual(Patience(240, sleep=slept.append)(ask), (200, {}))
        self.assertEqual(slept, [34])
        # Work that goes on elsewhere names no seconds: it belongs to a new run.
        waiting = dict(structuredContent=dict(next=dict(action="BLOCKED", reasonCode="WAIT_BACKGROUND")))
        with self.assertRaises(ResumeLater):
            Patience(240, sleep=self.fail)(prove_access.refusal, waiting)

    def test_the_census_outlives_one_token(self):
        from tools.collaudo import prove_access
        proof, tokens = Mock(src=Mock(site={})), iter(["a", "b", "c"])
        proof.connector_token.side_effect = lambda role: next(tokens)
        proof.list_tools.return_value = [dict(name=n, inputSchema={"type": "object"},
                                              annotations={"readOnlyHint": True}) for n in ("one", "two")]
        proof.patience.side_effect = lambda work, token, name, given: (403, {"requiredCapability": token+name})
        self.assertEqual(list(prove_access.Access.tool_map(proof)), ["bone", "ctwo"])

    def test_samples_follow_the_declaration(self):
        for pattern in (r"^/a/[0-9a-fA-F-]{36}/x$", r"^sha256:[0-9a-f]{64}$", r"^(?:one|two)-[A-Z]{2}\d+$"):
            self.assertRegex(samples.example(pattern), pattern)
        self.assertIsNone(samples.example(r"^(?=b)a$"))
        schema = {"type": "object", "required": ["id", "kind"], "oneOf": [{"$ref": "#/$defs/x"}],
                  "properties": {"id": {"type": "string", "format": "uuid"}},
                  "$defs": {"x": {"required": ["n"], "properties": {"n": {"type": "integer", "minimum": 3},
                                                                       "kind": {"enum": ["K"]}}}}}
        value = samples.instance(schema)
        self.assertEqual((value["n"], value["kind"]), (3, "K"))
        self.assertIsNone(samples.instance({"type": "string", "pattern": "^(?=b)a$"}))

    def test_read_mode_never_reaches_the_checks_with_effects(self):
        with patch.object(main, "prove", side_effect=AssertionError):
            main.run(None, "leggi", factory=lambda *_: SimpleNamespace(site={}, batch={}, bench=False))


if __name__ == "__main__":
    unittest.main()
