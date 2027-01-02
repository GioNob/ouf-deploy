"""Confine HTTPS della consegna. Nessuna chiave e nessuna risoluzione DNS nel kit."""
import ipaddress
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from scripts.a5.machine import require
from tools.module_release import protections

MODEL = dict(profilo="", api="", iam="", contatto="", directory="", catena="", chiave="")
DNS = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
PIN = r"sha256:[a-f0-9]{64}"
MEMORY = 192  # MiB
# Registry index of caddy:2.11.4. OUF_CADDY_DIGEST selects another approved copy.
CADDY = "sha256:0c994536bddb66445885237f1a5dcc1916bccea922661c76b4e9fc24061f9b52"
PORTS = (80, 443)
RESERVED = (".test", ".example", ".invalid", ".localhost", ".local", ".internal")


def valid_path(value):
    path = PurePosixPath(value)
    return (re.fullmatch(r"/[a-zA-Z0-9_./-]+", value) and str(path) == value
            and ".." not in path.parts and not value.startswith("//"))


def names(p):
    t = p["tls"]
    return t["api"] or "api."+p["zone"], t["iam"] or "iam."+p["zone"]


def options(p):
    t = p["tls"]
    require(isinstance(t, dict) and t.keys() == MODEL.keys() and all(type(v) is str for v in t.values()),
            "tls — usare i campi del modello")
    hosts = names(p)
    require(hosts[0] != hosts[1] and all(len(h) <= 253 and re.fullmatch(DNS, h) for h in hosts),
            "tls — indicare due nomi DNS distinti")
    lab = p["ambiente"] == "laboratorio"
    reserved = RESERVED
    profile = t["profilo"] or ("interno" if lab and all(h.endswith(reserved) for h in hosts) else "acme")
    require(profile in ("interno", "catena-fornita", "acme") and (lab or profile != "interno"),
            "tls.profilo — interno è riservato al laboratorio")
    if profile == "acme":
        directory = t["directory"]
        # Empty in production selects Caddy's default ACME issuer. In a lab require
        # an explicit test endpoint, never silently fall through to a public CA.
        if directory or lab:
            url = urlsplit(directory)
            require(re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]{1,5})?/[a-zA-Z0-9/_.-]+", directory)
                    and re.fullmatch(DNS, url.hostname) and url.port != 0
                    and (not lab or url.hostname.endswith(reserved) or "staging" in url.hostname.split(".")[0]),
                    "tls.directory — indicare una directory HTTPS di prova nel laboratorio")
        require(not t["contatto"] or re.fullmatch(r"[a-zA-Z0-9_.+-]+@"+DNS, t["contatto"]),
                "tls.contatto — indirizzo email non valido")
    else:
        require(not t["directory"] and not t["contatto"], "Directory e contatto solo per ACME")
    if profile == "catena-fornita":
        for key in ("catena", "chiave"):
            require(valid_path(t[key]), "tls."+key+" — percorso assoluto")
        require(t["catena"] != t["chiave"], "Separare catena e chiave")
    else:
        require(not t["catena"] and not t["chiave"], "File ammessi solo con catena-fornita")
    return dict(t, profilo=profile, api=hosts[0], iam=hosts[1])


def recovery(gen, net):
    return dict(name=gen+"-caddy", network=net, port=80, memoryMiB=MEMORY)


def local_entries(raw, hosts):
    """Preserve unrelated entries. A conflicting local identity needs reconciliation."""
    missing = dict(hosts)
    for line in raw.splitlines():
        words = line.partition(b"#")[0].lower().split()
        for host, ip in hosts.items():
            if host.encode() in words[1:]:
                require(words[0] == ip.encode(), "Controllare la risoluzione interna di "+host+" in /etc/hosts")
                missing.pop(host, None)
    if not missing:
        return raw
    return raw.rstrip(b"\n")+b"\n"+"".join(f"{ip} {name}\n" for name, ip in missing.items()).encode()


def install_names(site, services):
    import os
    from pathlib import Path
    import tempfile
    from scripts.a5.machine import checked_file, seed
    path = Path("/etc/hosts")
    before = checked_file(path, mode=0o644)
    raw = path.read_bytes()
    names = ((site["domain"],"public"), (site["iamHost"],"iam"), (site["access"]["privateHost"],"gateway"))
    after = local_entries(raw, {name:services["addresses"][r] for name, r in names if services["addresses"][r]})
    if raw != after:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            out.write(after)
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        try:
            require(checked_file(path, mode=0o644) == before, "File hosts cambiato durante la preparazione")
            os.replace(out.name, path)
            seed.sync_directory(path.parent)
        finally:
            Path(out.name).unlink(missing_ok=True)


def firewall(address):
    # These are the only DNAT and forwarding rules requested from Docker.
    ip = str(ipaddress.IPv4Interface(address).ip)
    return {f"{port}/tcp": [dict(HostIp=ip, HostPort=str(port))] for port in PORTS}


def caddyfile(t, ips, realm, *, active=True):
    """Caddy 2.11. Only the two upstreams are reachable, never Gateway or etcd."""
    api, iam = t["api"], t["iam"]
    require(re.fullmatch(DNS, api) and re.fullmatch(DNS, iam) and re.fullmatch(r"[a-zA-Z0-9._-]+", realm),
            "Verificare nomi e realm")
    out = ["""{
    admin unix//config/admin.sock
    persist_config off
    auto_https disable_redirects
    servers {
        protocols h1 h2
        strict_sni_host
    }
}"""]
    if t["profilo"] == "catena-fornita" or not active:
        out[0] = out[0].replace("auto_https disable_redirects", "auto_https off")
    for role, name in (("public", api), ("iam", iam)):
        if role == "iam" and not ips["iam"]:
            continue
        out += [f"http://{name} {{", f"    redir https://{name}{{uri}} 308", "}"]
        if not active:
            continue
        lines = [f"https://{name} {{"]
        if t["profilo"] == "acme":
            lines += ["    tls {", "        issuer acme {"]
            if t["directory"]:
                lines += ["            dir "+t["directory"]]
            if t["contatto"]:
                lines += ["            email "+t["contatto"]]
            lines += ["        }", "    }"]
        else:
            require(t["profilo"] == "catena-fornita", "Profilo senza terminazione pubblica")
            lines += ["    tls /etc/ouf/attivo.pem /etc/ouf/attivo.pem"]
        lines += ['    header Strict-Transport-Security "max-age=31536000"',
                  '    request_header -Forwarded', '    request_header -X-Forwarded-*',
                  '    request_header -X-Real-IP']
        if role == "iam":
            lines += [f"    @privato not path /realms/{realm}/* /resources/* /.well-known/*",
                      "    respond @privato 404"]
        else:
            lines += """    log ouf_api_latency {
        output stdout
        format filter {
            wrap json
            fields {
                request delete
                resp_headers delete
                user_id delete
            }
        }
    }""".splitlines()
            # Solo raggiungibilità del bordo HTTPS. Nessun accesso al riepilogo privato.
            lines += ["    header /salute Cache-Control no-store", "    respond /salute 204"]
        lines += [f"    reverse_proxy https://{ipaddress.IPv4Address(ips[role])}:443 {{",
                  f"        header_up Host {name}", "        header_up X-Real-IP {remote_host}",
                  "        header_down -Strict-Transport-Security",
                  "        transport http {", f"            tls_server_name {name}",
                  "            tls_trust_pool file /etc/ouf/ca.pem", "        }", "    }", "}"]
        out += lines
    return ("\n".join(out)+"\n").encode()


def arguments(edge, config, data, image, address):
    publish = [arg for port, (row,) in firewall(address).items()
               for arg in ("--publish", f"{row['HostIp']}:{row['HostPort']}:{port}")]
    return ["--network", edge, *publish, *protections.cli("caddy", MEMORY << 20),
            "--read-only", "--tmpfs", "/config:rw,noexec,nosuid,nodev,size=8m",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8m",
            "--mount", f"type=bind,src={config},dst=/etc/ouf,readonly",
            "--mount", f"type=bind,src={data},dst=/data",
            "--env", "XDG_DATA_HOME=/data", "--env", "XDG_CONFIG_HOME=/config",
            "--entrypoint", "/usr/bin/caddy", image, "run", "--config", "/etc/ouf/Caddyfile", "--adapter", "caddyfile"]
