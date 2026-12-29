"""Routes, listening ports and TLS. Requests carry no credential unless the check is about it."""
from contextlib import contextmanager
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import warnings

from . import gateway
from .report import BAD, OK, UNKNOWN
from .wire import ADMITTED, REFUSED, UNCLEAR, twin

METADATA = "/.well-known/oauth-protected-resource"
REVOKE = "/internal/analysis-batch/v1/revoke"
READY = "/actuator/health/readiness"


def absent(status):
    return REFUSED if status in (404, 405) else UNCLEAR if status in (400, 413) else ADMITTED


def present(status):
    return UNCLEAR if status in (404, 405) else ADMITTED


def routes(src, report, patience):
    """Returns the random address it asked for. The scan of the logs must find it again."""
    rows = gateway.declared(src.document("gateway.json"), src.site)
    public, table = src.ingress("public"), src.tls_table()
    marker = "ouf-collaudo-"+secrets.token_hex(12)

    def ask(method, path, host=None):
        return patience(public.call, method, path, None, None, host).status
    with report.reading(2, "rotta non dichiarata"):
        twin(report, 2, "rotta non dichiarata", absent(ask("GET", "/"+marker)),
             ADMITTED if ask("GET", METADATA) == 200 else UNCLEAR,
             accepted="percorso non dichiarato servito, verificare le rotte")
    outside = [r for r in rows if not r.private]
    # The ingress forwards every path, so a route without a private host answers there too.
    exposed = [r for r in outside if not r.internal]
    for route in exposed:
        point = "rotta "+route.id
        with report.reading(2, point):
            path = route.path()
            if path is None:
                report.add(2, point, UNKNOWN, "il percorso dichiarato non si ricostruisce dal modello")
                continue
            allowed = {m for r in outside if r.covers(path) for m in r.methods}
            positive = ADMITTED if any(present(ask(route.methods[0], p)) == ADMITTED
                                       for p in route.addresses()) else UNCLEAR
            for verb in gateway.VERBS:
                if verb not in allowed:
                    twin(report, 2, f"{point} metodo {verb}", absent(ask(verb, path)), positive,
                         accepted="metodo non dichiarato servito, verificare la rotta")
    client = table["rows"]["gateway"]["verify"]
    inside = src.listener(table, "gateway", client)
    for route in rows:
        if not route.internal:
            continue
        point = "rotta interna "+route.id
        with report.reading(2, point):
            path, method = route.path(), route.methods[0]
            if path is None:
                report.add(2, point, UNKNOWN, "il percorso dichiarato non si ricostruisce dal modello")
                continue
            host = route.host or src.site["access"]["privateHost"]
            positive = present(patience(inside.call, method, path, None, None, host).status)
            seen = [absent(ask(method, path, host))]
            if not any(r.covers(path) for r in exposed):
                seen.append(absent(ask(method, path)))
            twin(report, 2, point, ADMITTED if ADMITTED in seen else UNCLEAR if UNCLEAR in seen else REFUSED, positive,
                 accepted="rotta interna raggiungibile dall'ingresso pubblico, la ferma solo il controllo successivo")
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
                report.add(6, "porta dichiarata "+name, UNKNOWN, "nessun ascolto, verificare il servizio")
        extra = sorted(row for row in reachable if row not in {("tcp", p) for p in declared["host"].values()})
        for kind, port in extra:
            report.add(6, f"porta host {kind} {port}", BAD if kind == "tcp" else UNKNOWN,
                       "ascolto non dichiarato fuori dall'interfaccia locale")
        if not extra:
            report.add(6, "porte dell'host non dichiarate", OK)
    if "etcd" in declared["services"]:
        report.add(6, "accesso a etcd", UNKNOWN, "la distinta non dichiara chi può raggiungerlo, lo separa solo la rete")
    for role, wanted in sorted(declared["services"].items()):
        with report.reading(6, "porte di "+role):
            seen = {port for kind, address, port in src.listeners(role) if kind == "tcp" and not address.is_loopback}
            if not wanted & seen:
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


def certificates(src, report, patience):
    table = src.tls_table()
    rows, services = table["rows"], table["inventory"]["docker"]
    modules = src.batch["modules"]
    legacy = {}
    for role in sorted(services):
        if rows[role].get("verify") not in rows or role in ("public", "iam", "postgres"):
            continue
        client = "authorization" if role == "m8" and "authorization" in rows else rows[role]["verify"]
        path, method = (REVOKE, "POST") if role == "m8" else (READY if role in modules and role != "mcp" else "/", "GET")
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
            cases = (("senza certificato", own._replace(pair=()), optional and
                      "il servizio chiede il certificato senza imporlo, il legame è provato sulle rotte"),
                     ("certificato di "+other, own._replace(pair=src.pair(table, other)), role != "m8" and
                      "l'ascolto verifica l'autorità comune, il chiamante è provato sulle rotte"),
                     ("certificato di un'altra autorità", own._replace(pair=forged), None))
            for name, endpoint, limit in cases:
                with report.reading(3, f"{point} {name}"):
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
    report.add(3, "versione TLS minima", UNKNOWN,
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
