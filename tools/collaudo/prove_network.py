"""Routes, listening ports and TLS. Requests carry no credential unless the check is about it."""
from contextlib import contextmanager
from functools import partial
from pathlib import Path
import http.client
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import warnings

from . import gateway
from .report import BAD, OK, UNKNOWN, WAIT
from .wire import ADMITTED, REFUSED, UNCLEAR, twin

METADATA = "/.well-known/oauth-protected-resource"
REVOKE = "/internal/analysis-batch/v1/revoke"
READY = "/actuator/health/readiness"


def absent(status):
    return REFUSED if status in (404, 405) else UNCLEAR if status in (400, 413) else ADMITTED


def present(status):
    return UNCLEAR if status in (404, 405) else ADMITTED


def external(src, report, patience):
    for role, path in (("public", METADATA), ("iam", "/realms/"+src.site["realm"]+"/.well-known/openid-configuration")):
        if role == "iam" and src.site["access"].get("iamKind") == "existing-iam":
            # discovery() verifica il provider esterno. Caddy non serve questo nome.
            continue
        with report.reading(3, "HTTPS esterno "+role):
            peer = src.ingress(role)
            conn = http.client.HTTPConnection(peer.address, 80, timeout=8)
            try:
                conn.request("GET", path, headers={"Host": peer.host})
                redirect = conn.getresponse()
                report.compare(3, "Da HTTP a HTTPS "+role, redirect.status in (301, 308) and
                               redirect.getheader("Location") == "https://"+peer.host+path,
                               "Verificare destinazione e codice del reindirizzamento")
            finally:
                conn.close()
            good = patience(peer.call, "GET", path)
            spoof = patience(peer.call, "GET", path, {"X-Forwarded-For": "192.0.2.77",
                "X-Forwarded-Host": "estraneo.invalid", "X-Forwarded-Proto": "http",
                "Forwarded": "host=estraneo.invalid"})
            report.compare(3, "HTTPS e HSTS "+role, good.status == 200 and
                           bool(re.match(r"(?i)^max-age=[1-9][0-9]*(?:;|$)", good.headers.get("strict-transport-security", ""))),
                           "Verificare catena pubblica, nome, validità e HSTS")
            report.compare(2, "Intestazioni del chiamante "+role,
                           spoof.status == good.status == 200 and spoof.body == good.body,
                           "I metadati cambiano con intestazioni fornite dal chiamante")


def reach(src, inside, host):
    """The private listener as its real clients reach it. The Gateway has a certificate for its own names only:
    the public name, whose certificate is at the ingress, travels as Host over the private one."""
    access = src.site["access"]
    if host in (None, access["privateHost"], access["exchangeHost"]):
        return inside.named(host or access["privateHost"]).call
    return partial(inside.named(access["privateHost"]).call, host=host)


def review_denials(rows, src, inside, report, patience):
    from tools.site_profile.surfaces import NEW_SCOPES
    from tools.site_profile.access import QUARANTINE_ROUTES
    indexed = {r.id:r for r in rows}
    for rid, scope in (NEW_SCOPES | QUARANTINE_ROUTES).items():
        route = indexed.get(rid)
        reminder = rid in QUARANTINE_ROUTES
        point = ("lettura Onboarding " if reminder else "comando HUMAN ")+rid
        with report.reading(2, point):
            if (not route or not route.internal or route.scopes != [scope]
                    or reminder and (route.caller != "onboarding" or route.methods != ["POST"])):
                report.add(2, point, BAD, "rotta interna o scope mancante")
                continue
            path = route.path()
            if not path:
                report.add(2, point, BAD, "selettore non verificabile")
                continue
            method, = route.methods
            headers, data = route.message(method)
            status = patience(reach(src, inside, route.host), method, path, headers, data).status
            report.compare(2, point+" senza credenziale", status in (401, 403),
                           "diniego IAM non verificato")


def routes(src, report, patience):
    """Returns the random address it asked for. The scan of the logs must find it again."""
    rows = [r for r in gateway.declared(src.document("gateway.json"), src.site)
            if r.id not in getattr(src, "disabled_routes", ())]
    public, table = src.ingress("public"), src.tls_table()
    if "caddy" in src.site.get("recovery", {}):
        external(src, report, patience)
    marker = "ouf-collaudo-"+secrets.token_hex(12)

    def ask(method, path, host=None):
        return patience(public.call, method, path, None, None, host).status
    with report.reading(2, "rotta non dichiarata"):
        twin(report, 2, "rotta non dichiarata", absent(ask("GET", "/"+marker)),
             ADMITTED if ask("GET", METADATA) == 200 else UNCLEAR,
             accepted="percorso non dichiarato servito, verificare le rotte")
    exposed = [r for r in rows if not r.internal]
    for route in exposed:
        point = "rotta "+route.id
        with report.reading(2, point):
            path = route.path()
            if path is None:
                report.add(2, point, UNKNOWN, "il percorso dichiarato non si ricostruisce dal modello")
                continue
            if route.refusal:  # Terminal object refusal, no upstream or permitted verb.
                report.compare(2, point, ask("GET", path) == 404 and ask("HEAD", path) == 404,
                               "Verificare il rifiuto uniforme degli indirizzi non validi")
                continue
            allowed = {m for r in exposed if r.covers(path) for m in r.methods}
            positive = ADMITTED if any(present(ask(route.methods[0], p)) == ADMITTED
                                       for p in route.addresses()) else UNCLEAR
            for verb in gateway.VERBS:
                if verb not in allowed:
                    twin(report, 2, f"{point} metodo {verb}", absent(ask(verb, path)), positive,
                         accepted="metodo non dichiarato servito, verificare la rotta")
    client = table["rows"]["gateway"]["verify"]
    inside = src.listener(table, "gateway", client)
    if "nativeMode" in src.site["access"].get("control", {}):
        review_denials(rows, src, inside, report, patience)
    for route in rows:
        if not route.internal:
            continue
        point = "rotta interna "+route.id
        with report.reading(2, point):
            path = route.path()
            if path is None:
                report.add(2, point, UNKNOWN, "il percorso dichiarato non si ricostruisce dal modello")
                continue
            host = route.host or src.site["access"]["privateHost"]
            for method in route.methods:
                positive = present(patience(reach(src, inside, host), method, path).status)
                status = ask(method, path, host)
                # With strict SNI, Caddy refuses a Host for the private listener before routing.
                seen = [REFUSED if status == 421 and "caddy" in src.site.get("recovery", {}) else absent(status)]
                if not any(r.covers(path) and method in r.methods for r in exposed):
                    seen.append(absent(ask(method, path)))
                result = ADMITTED if ADMITTED in seen else UNCLEAR if UNCLEAR in seen else REFUSED
                twin(report, 2, point if len(route.methods) == 1 else point+" "+method, result, positive,
                     accepted="rotta interna raggiungibile dall'ingresso pubblico")
    report.coverage.update(rotteEsposte=len(exposed), rotteInterne=len(rows)-len(exposed))
    return marker


def ports(src, report, patience):
    declared = src.declared_ports()
    with report.reading(6, "porte dell'host"):
        seen = src.listeners()
        reachable = {(kind, port) for kind, address, port in seen if not address.is_loopback}
        for name, port in sorted(declared["host"].items()):
            if ("tcp", port) in reachable:
                report.add(6, "porta dichiarata "+name, OK)
            else:
                report.add(6, "porta dichiarata "+name, UNKNOWN, WAIT)
        extra = sorted(row for row in reachable if row not in {("tcp", p) for p in declared["host"].values()})
        for kind, port in extra:
            report.add(6, f"porta host {kind} {port}", BAD if kind == "tcp" else UNKNOWN,
                       "ascolto non dichiarato fuori dall'interfaccia locale")
        if not extra:
            report.add(6, "porte dell'host non dichiarate", OK)
    if "storage" in declared["services"]:
        with report.reading(6, "rete privata deposito"):
            report.compare(6, "rete privata deposito", patience(src.isolated_storage),
                           "controllare membri, porte e raggiungibilita S3 dai servizi")
    if "etcd" in declared["services"]:
        with report.reading(6, "rete dedicata etcd"):
            report.compare(6, "rete dedicata etcd", patience(src.isolated_etcd),
                           "controllare rete interna, soli membri Gateway ed etcd e porte non pubblicate")
    for role, wanted in sorted(declared["services"].items()):
        with report.reading(6, "porte di "+role):
            sockets = src.listeners(role)
            if role == "mcp":
                local = {str(address) for kind, address, port in sockets if kind == "tcp" and port == 8081}
                report.compare(6, "sonde MCP solo locali", local == {"127.0.0.1"},
                               "ascolto di servizio MCP assente o esposto")
            seen = {port for kind, address, port in sockets if kind == "tcp" and not address.is_loopback}
            if not wanted & seen or role in ("gateway", "caddy", "mcp") and not wanted <= seen:
                raise TimeoutError
            extra = sorted(seen-wanted)
            report.add(6, "porte di "+role, UNKNOWN if extra else OK, "" if not extra else
                       "ascolti sulla rete interna senza dichiarazione nella distinta "+" ".join(map(str, extra)))


@contextmanager
def stranger(names):
    """A certificate with the right names from an authority born now and forgotten at once."""
    with tempfile.TemporaryDirectory() as folder:
        cert, key = Path(folder)/"estraneo.pem", Path(folder)/"estraneo.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", str(key),
                        "-out", str(cert), "-subj", "/CN=ouf-collaudo", "-addext", "subjectAltName="+",".join(names),
                        "-addext", "extendedKeyUsage=clientAuth,serverAuth"],
                       check=True, capture_output=True, timeout=60)
        yield cert, key


def old(context):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.set_ciphers("ALL:@SECLEVEL=0")
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
    return context


def able(pair):
    """An old handshake inside this process. Without it a refusal could be our own."""
    server, client = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), ssl.create_default_context(cafile=str(pair[0]))
    server.load_cert_chain(*map(str, pair))
    client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    sides = [old(client).wrap_bio(a, b), old(server).wrap_bio(b, a, server_side=True)]
    done = set()
    try:
        for _ in range(12):
            for side in sides:
                try:
                    side.do_handshake()
                    done.add(id(side))
                except ssl.SSLWantReadError:
                    pass
            if len(done) == 2:
                return True
    except ssl.SSLError:
        pass
    return False


def handshake(endpoint, context, preface=b""):
    """True when the session opens, False when the peer refuses it."""
    try:
        raw = socket.create_connection((endpoint.address, endpoint.port), timeout=10)
    except OSError:
        raise TimeoutError from None
    with raw:
        raw.settimeout(10)
        try:
            if preface:
                raw.sendall(preface)
                if raw.recv(1) != b"S":
                    return False
            with context.wrap_socket(raw, server_hostname=endpoint.host):
                return True
        except TimeoutError:
            raise
        except ssl.SSLCertVerificationError:
            raise
        except (ssl.SSLError, ConnectionError):
            return False


def application_certificate(src, report, patience, access, role, own):
    """Use a protected read on the module itself. Only the TLS client identity changes."""
    point = "applicazione "+role+" senza certificato"
    if access:
        target = src.site["modules"][role]
        for route in gateway.declared(src.document("gateway.json"), src.site):
            if ("GET" not in route.methods or not route.scopes or len(route.nodes) != 1
                    or any(route.nodes[0].get(k) != target[f] for k, f in (("host", "container"), ("port", "port")))):
                continue
            path = route.path()
            if not path or path.startswith("/actuator/"):
                continue
            for caller in (route.caller or ("human" if route.human else "")).split("-or-"):
                if not set(route.scopes) <= set(access.plan["scopes"].get(caller, [])):
                    continue
                if caller == "human":
                    holders = access.holders.get(route.capability)
                    if not holders:
                        continue
                    token = access.people.token(access.users[min(holders)], caller, route.scopes)
                else:
                    token = access.people.workload(caller, " ".join(route.scopes))
                if not token:
                    continue
                headers = {"Authorization": "Bearer "+token}
                def ask(endpoint):
                    return patience(endpoint.call, "GET", path, headers).status
                if not 200 <= ask(own) < 300:
                    continue
                status = ask(own._replace(pair=()))
                positive = ADMITTED if 200 <= ask(own) < 300 else UNCLEAR
                negative = REFUSED if status in (401, 403) else ADMITTED if 200 <= status < 300 else UNCLEAR
                twin(report, 3, point+" su "+route.id, negative, positive,
                     accepted="lettura protetta ammessa senza certificato client")
                return
    report.add(3, point, UNKNOWN, "nessuna lettura protetta riuscita con certificato e token validi")


def mcp_tls(endpoint, expected_alert=None, version=ssl.TLSVersion.TLSv1_3):
    try:
        context = endpoint.context()
        context.minimum_version = context.maximum_version = version
        # Go may send the TLS 1.3 client-auth alert only after the handshake.
        response = endpoint.exchange(context, "GET", "/health/ready")
    except ssl.SSLError as error:
        if expected_alert and getattr(error, "reason", None) == expected_alert:
            return REFUSED
        raise TimeoutError from None
    except (OSError, http.client.HTTPException):
        raise TimeoutError from None
    if expected_alert:
        return ADMITTED  # Even an HTTP denial proves that TLS admitted this client.
    return ADMITTED if response.status == 204 else REFUSED


def mcp_clear(endpoint):
    conn = http.client.HTTPConnection(endpoint.address, endpoint.port, timeout=10)
    try:
        conn.request("GET", "/health/ready", headers={"Host": endpoint.host, "Connection": "close"})
        reply = conn.getresponse()
        if reply.status >= 500 or reply.status in (408, 425, 429):
            raise TimeoutError
        if reply.status == 400 and reply.read(128) == b"Client sent an HTTP request to an HTTPS server.\n":
            return REFUSED
        return ADMITTED
    except (OSError, http.client.HTTPException):
        raise TimeoutError from None
    finally:
        conn.close()


def mcp_transport(src, table, report, patience):
    from .report import expect
    port = table["inventory"]["docker"]["mcp"].get("gatewayPort")
    expect(port == src.site["modules"]["mcp"]["port"] == 8080, "Porta Gateway verso MCP discordante")
    own = src.listener(table, "mcp", "gateway")._replace(port=port)
    sibling = own._replace(pair=src.pair(table, "semantic"))
    for name, check, args in (
            ("senza certificato", mcp_tls, (own._replace(pair=()), "TLSV13_ALERT_CERTIFICATE_REQUIRED")),
            ("certificato di altro modulo", mcp_tls, (sibling, "SSLV3_ALERT_BAD_CERTIFICATE")),
            ("TLS 1.2", mcp_tls, (own, "TLSV1_ALERT_PROTOCOL_VERSION", ssl.TLSVersion.TLSv1_2)),
            ("in chiaro", mcp_clear, (own,))):
        point = "Gateway verso MCP "+name
        with report.reading(3, point):
            before = patience(mcp_tls, own)
            negative = patience(check, *args)
            after = patience(mcp_tls, own)
            twin(report, 3, point, negative, after if before == ADMITTED else before,
                 accepted="MCP ammette una connessione senza mTLS 1.3 del Gateway")


def certificates(src, report, patience, access=None):
    table = src.tls_table()
    rows, services = table["rows"], table["inventory"]["docker"]
    modules = src.batch["modules"]
    legacy = {}
    if "mcp" in services:
        with report.reading(3, "Gateway verso MCP"):
            mcp_transport(src, table, report, patience)
    for role in sorted(services):
        if rows[role].get("verify") not in rows or role in ("public", "iam", "postgres"):
            continue
        client = "authorization" if role == "m8" and "authorization" in rows else rows[role]["verify"]
        path, method = (REVOKE, "POST") if role == "m8" else (READY if (role in modules or role in src.batch.get("readers", {})) and role != "mcp" else "/", "GET")
        point = "ascolto "+role
        with report.reading(3, point), stranger(["URI:"+rows[client]["uri"], "DNS:"+client]) as forged:
            own = src.listener(table, role, client)
            other = next(r for r in sorted(modules) if r not in (client, role, rows[role]["verify"]))
            optional = src.optional_certificate(role)

            def outcome(endpoint, accepted):
                status = patience(endpoint.knock, path, method)
                return (REFUSED if status is None or status in (400, 401, 403) and status != accepted
                        else ADMITTED if status == accepted else UNCLEAR)
            accepted = patience(own.knock, path, method)
            cases = (("senza certificato", own._replace(pair=()), None),
                     ("certificato di "+other, own._replace(pair=src.pair(table, other)), role != "m8" and
                      "l'ascolto verifica l'autorità comune, il chiamante è provato sulle rotte"),
                     ("certificato di un'altra autorità", own._replace(pair=forged), None))
            for name, endpoint, limit in cases:
                with report.reading(3, f"{point} {name}"):
                    if optional and name == "senza certificato":
                        application_certificate(src, report, patience, access, role, own)
                        continue
                    negative = outcome(endpoint, accepted)
                    # Asked again after the refusal, so a service that just stopped is not a refusal.
                    positive = ADMITTED if accepted is not None and patience(own.knock, path, method) == accepted \
                        else UNCLEAR
                    if negative == ADMITTED and limit:
                        report.add(3, f"{point} {name}", UNKNOWN, limit)
                    else:
                        twin(report, 3, f"{point} {name}", negative, positive,
                             accepted="connessione accettata, verificare autorità e identità del client")
            legacy[role] = own
    for role in ("public", "iam", "postgres"):
        if role in services:
            legacy[role] = src.listener(table, role, None)
    with report.reading(3, "versioni TLS"):
        legacy["deposito"] = src.store_listener(rows)
        with stranger(["DNS:ouf-collaudo"]) as pair:
            capable = able(pair)
        for role, endpoint in sorted(legacy.items()):
            point = f"TLS precedente a 1.2 su {role}"
            preface = bytes.fromhex("0000000804d2162f") if role == "postgres" else b""
            with report.reading(3, point):
                if not capable:
                    report.add(3, point, UNKNOWN, "OpenSSL locale non sa proporre versioni precedenti a 1.2")
                    continue
                negative = patience(handshake, endpoint, old(endpoint.context()), preface)
                positive = patience(handshake, endpoint, endpoint.context(), preface)
                twin(report, 3, point, ADMITTED if negative else REFUSED, ADMITTED if positive else UNCLEAR,
                     accepted="versione TLS superata accettata, verificare la configurazione dell'ascolto")
    report.limit(3, "versione TLS minima",
               "la distinta non la dichiara, il confronto usa 1.2 come soglia del collaudo")
    if "postgres" in legacy:
        with report.reading(3, "database senza TLS"):
            module = min(modules)
            receipt = src.batch["receipts"][module]
            clear = patience(plain, legacy["postgres"], receipt["role"], receipt["database"])
            secure = patience(handshake, legacy["postgres"], legacy["postgres"].context(),
                              bytes.fromhex("0000000804d2162f"))
            twin(report, 3, "database senza TLS", clear, ADMITTED if secure else UNCLEAR,
                 accepted="PostgreSQL accetta connessioni in chiaro, verificare pg_hba")
            if table["inventory"].get("iamPostgres"):
                from tools.site_profile.keycloak import DATABASE, ROLE
                clear = patience(plain, legacy["postgres"], ROLE, DATABASE)
                twin(report, 3, "banca IAM senza TLS", clear, ADMITTED if secure else UNCLEAR,
                     accepted="PostgreSQL accetta IAM in chiaro, verificare pg_hba")


def plain(endpoint, role, database):
    """A startup message without TLS. The server answers before any password."""
    body = b"\0\3\0\0"+b"".join(v.encode()+b"\0" for v in ("user", role, "database", database))+b"\0"
    try:
        with socket.create_connection((endpoint.address, endpoint.port), timeout=10) as raw:
            raw.sendall((len(body)+4).to_bytes(4, "big")+body)
            answer = raw.recv(4096)
    except OSError:
        raise TimeoutError from None
    if answer[:1] == b"E" and b"C57P03\0" in answer:
        raise TimeoutError
    return ADMITTED if answer[:1] == b"R" else REFUSED if b"C28000\0" in answer else UNCLEAR
