"""D-237. Preparazione A5 offline prima della consegna ad A2, senza review implicite."""
import base64
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("a5_guest", HERE / "installer-seed.guest.py")
seed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed)

if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parents[1]))

from tools.analysis_mandate_deploy import clock as m8clock
from tools.cert_autorenew import settings, table
from tools.module_release import frame_spec
from tools.site_profile.d213 import FIRST_SECRETS as ACCESS_SECRETS, MODULES

STATE = Path("/var/lib/ouf-a5.json")
PRIVATE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
RESTORE = Path("/var/lib/ouf-ripristino.json")
STEPS = ("pacchetti", "utenti", "docker", "reti", "autorita", "materiali")
PACKAGES = (*seed.PACKAGES, "ca-certificates", "iproute2", "iptables", "nftables", "diffutils", "busybox-static",
            "python3", "python3-yaml", "python3-requests", "python3-jsonschema", "age",
            "postgresql-client-17", "openjdk-21-jdk-headless", "openssh-server", "curl",
            "procps", "kmod", "e2fsprogs", "xz-utils", "passwd", "systemd", "systemd-sysv",
            "udev", "libpam-systemd", "systemd-timesyncd")
BINARIES = ("/usr/bin/docker", "/usr/bin/dockerd", "/usr/bin/docker-init", "/usr/bin/docker-proxy",
            "/usr/bin/runc", "/usr/local/bin/containerd", "/usr/local/bin/containerd-shim-runc-v2",
            "/usr/local/bin/ctr", "/etc/systemd/system/docker.service", "/etc/systemd/system/containerd.service")


class Stop(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Stop(message)


def model():
    def pin():
        return dict(version="", sha256="")
    return dict(generation="", previous={"absent": True}, dnsName="", address="", domain="", iamHost="",
                iamKind="", custodian="", runnerAccount="", paths=dict(root="", bundle="", custodian="", runner=""),
                python="", docker=pin(), containerd=pin(), packages={name: pin() for name in PACKAGES},
                network="", networks={})


def parse(raw):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), "Parametro ripetuto")
        return dict(pairs)
    try:
        return json.loads(raw, object_pairs_hook=unique)
    except ValueError:
        raise Stop("File JSON non valido") from None


def fields(obj, required, title, extra=False):
    require(isinstance(obj, dict), "Oggetto richiesto per " + title)
    missing = sorted(k for k in required if not obj.get(k))
    require(not missing, "Mancano in " + title + " " + ", ".join(missing))
    require(extra or obj.keys() == set(required), "Campi non ammessi in " + title)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def validate(c):
    spec = model()
    if isinstance(c, dict) and "meaningVerification" in c:
        spec["meaningVerification"] = True
        require(c["meaningVerification"] is True, "Verifica privata dei termini incoerente")
    if isinstance(c, dict) and "iamClients" in c:
        spec["iamClients"] = ""
        require(c.get("iamKind") == "existing-iam" and matches(r"/[A-Za-z0-9_./-]+", c["iamClients"])
                and ".." not in c["iamClients"].split("/"), "Controllare la directory dei client IAM")
    fields(c, spec, "parametri")
    require(c["previous"] == {"absent": True} and c["previous"]["absent"] is True,
            "Dichiarare esplicitamente l’assenza di predecessori")
    require(c["iamKind"] in ("keycloak-ouf", "existing-iam"), "Indicare IAM interno o esterno")
    require(matches("[a-z][a-z0-9-]{0,40}", c["generation"]), "Generazione non valida")
    for key in ("dnsName", "domain", "iamHost"):
        require(matches(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", c[key])
                and len(c[key]) <= (64 if key == "dnsName" else 253), "Nome DNS non valido in " + key)
    require(c["domain"] != c["iamHost"], "Dominio IAM e ingresso coincidono")
    for key in ("runnerAccount", "custodian"):
        require(matches("[a-z_][a-z0-9_-]{0,30}", c[key]) and c[key] not in ("root", "nobody"),
                "Account non valido in " + key)
    require(c["runnerAccount"] != c["custodian"], "Separare custode e runner")
    fields(c["paths"], model()["paths"], "paths")
    paths = []
    for key, raw in c["paths"].items():
        require(matches(r"/[A-Za-z0-9_./-]+", raw) and ".." not in raw.split("/")
                and str(PurePosixPath(raw)) == raw and not raw.startswith("//"), "Percorso non valido in " + key)
        p = PurePosixPath(raw)
        require(len(p.parts) >= 3 and frame_spec.disjoint(p, [*frame_spec.SYSTEM, *paths]),
                "Percorso riservato o sovrapposto in " + key)
        paths.append(p)
    require(matches(r"3\.13\.\d+", c["python"]), "Fissare Python 3.13 con versione completa")
    fields(c["packages"], PACKAGES, "packages", extra=True)
    require(not {"docker", "docker.io", "docker-ce", "docker-ce-cli", "containerd", "containerd.io", "runc"}
            .intersection(c["packages"]), "Non mescolare i pacchetti Docker con gli archivi A5")
    for name, item in [*c["packages"].items(), ("docker", c["docker"]), ("containerd", c["containerd"])]:
        require(matches(r"[a-z0-9][a-z0-9+.-]+", name), "Nome pacchetto non valido")
        fields(item, ("version", "sha256"), name)
        pattern = r"\d+\.\d+\.\d+" if name in ("docker", "containerd") else r"[0-9][0-9a-zA-Z.:+~-]*"
        require(matches(pattern, item["version"]) and matches("[0-9a-f]{64}", item["sha256"]),
                "Versione o SHA-256 mancante per " + name)
    require(isinstance(c["networks"], dict) and isinstance(c["network"], str)
            and c["network"] in c["networks"], "Indicare la rete dei moduli")
    try:
        address = ipaddress.IPv4Interface(c["address"])
        require(str(address) == c["address"] and not address.ip.is_loopback and not address.ip.is_multicast
                and not address.ip.is_unspecified, "Indirizzo host con prefisso non valido")
        nets = [address.network]
        for name, subnet in c["networks"].items():
            net = ipaddress.IPv4Network(subnet)
            require(matches("[a-z][a-z0-9_.-]{1,62}", name) and name not in ("bridge", "host", "none")
                    and any(net.subnet_of(ipaddress.IPv4Network(space))
                            for space in PRIVATE_NETWORKS)
                    and str(net) == subnet and net.prefixlen <= 24
                    and all(not n.overlaps(net) for n in nets), "Reti non valide o sovrapposte")
            nets.append(net)
    except (ValueError, TypeError):
        raise Stop("Verificare indirizzo, prefisso e sottoreti IPv4") from None


def check_uplink(c, interfaces, routes, prepared=False):
    require(sum(f"{a['local']}/{a['prefixlen']}" == c["address"] for iface in interfaces
                for a in iface["addr_info"]) == 1, "Indirizzo host assente o ambiguo")
    expected = [ipaddress.IPv4Network(s) for s in c["networks"].values()]
    for row in routes:
        if row.get("dst", "default") == "default":
            continue
        net = ipaddress.IPv4Network(row["dst"])
        if prepared and net in expected and matches(r"br-[0-9a-f]{12}", row.get("dev")):
            # The engine checks label, network ID, subnet and isolation separately.
            continue
        require(not any(net.overlaps(other) for other in expected),
                "Una sottorete richiesta si sovrappone alla rotta " + str(net))
    return next(i["ifname"] for i in interfaces for a in i["addr_info"]
                if f"{a['local']}/{a['prefixlen']}" == c["address"])


def check_apt(c, plan):
    for line in plan.splitlines():
        if line.startswith(("Inst ", "Conf ", "Remv ", "Purg ")):
            match = re.match(r"(?:Inst|Conf) ([^ :]+)(?::amd64)? (?:\[[^\]]+\] )?\(([^ )]+)", line)
            require(match and c["packages"].get(match[1], {}).get("version") == match[2],
                    "APT richiede rimozioni, versioni o dipendenze fuori distinta")


def inspect_network(net, name, subnet, owner, *, members=()):
    require(net["Name"] == name and net["Driver"] == "bridge" and net["Scope"] == "local"
            and net["Internal"] is True and net["EnableIPv6"] is False
            and net["Labels"] == {"ouf.a5": owner}
            and isinstance(net["Containers"], dict)
            and all(isinstance(peer, dict) and peer.get("Name") in members for peer in net["Containers"].values())
            and [row["Subnet"] for row in net["IPAM"]["Config"]] == [subnet]
            and matches("[a-f0-9]{64}", net["Id"]), "Rete occupata o diversa da quella richiesta")
    return net["Id"]


def plan_origin(c, current, state):
    """Il piano storico resta valido solo sulla destinazione verificata del trasferimento."""
    if state is None or not os.path.lexists(RESTORE):
        return current
    journal = seed.private_record(RESTORE)
    pin, destination, _ = journal["binding"]
    transfer = journal.get("transfer", {})
    origin = transfer.get("origin")
    require(journal["finished"] is True and destination == current and matches("[a-f0-9]{64}", pin)
            and matches("[a-f0-9]{64}", origin)
            and transfer["plan"] == state["plan"] == seed.digest(seed.canonical([origin,c])),
            "Ricostruzione incompleta o trasferimento non valido")
    return origin


def converge(c, host, apply):
    validate(c)
    plan = seed.digest(seed.canonical([host.machine, c]))
    state = host.state if host.state is not None else dict(plan=plan, done={}, pending=None)
    require(state.get("plan") == plan, "Parametri o macchina diversi dalla prima esecuzione")
    done = state["done"]
    require(set(done) == set(STEPS[:len(done)]) and
            (state["pending"] is None or STEPS[len(done):][:1] == (state["pending"],)),
            "Giornale di preparazione incoerente")
    host.preflight(state)
    for step in STEPS:
        current = host.observe(step)
        if step in done:
            require(current is not None and current == done[step], "Stato cambiato nella fase " + step)
        elif step != state["pending"] and step != "pacchetti":
            require(current is None, "Risorse preesistenti nella fase " + step)
    if apply:
        for step in STEPS[len(done):]:
            print("Fase", step, flush=True)
            state["pending"] = step
            host.save(state)
            if host.observe(step) is None:
                host.execute(step)
            result = host.observe(step)
            require(result is not None, "Fase incompleta, rilanciare " + step)
            done[step] = result
            state["pending"] = None
            host.save(state)
    return list(STEPS[len(done):])


def publish_directory(dest, build):
    require(not os.path.lexists(dest), "Directory già presente")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp)/"stage"
        stage.mkdir(mode=0o700)
        build(stage)
        for folder, _, files in os.walk(stage, topdown=False):
            for name in files:
                with (Path(folder)/name).open("rb") as stream:
                    os.fsync(stream.fileno())
            seed.sync_directory(Path(folder))
        stage.rename(dest)
        seed.sync_directory(dest.parent)


def material_groups(kind, *, meaning=False):
    from tools.site_profile.evidence import PROFILES
    roles = [*MODULES, *PROFILES, "authorization", "identity", "ths", "gateway", "human", "control", "certificates"]
    if kind == "keycloak-ouf":
        roles.append("master")
    if meaning:
        roles.append("meaning")
    groups = dict.fromkeys(ACCESS_SECRETS, 0)
    groups.update({"clients/"+role: 0 for role in roles})
    for module, names in dict(mcp=("mcp-client", "mcp-fingerprint"), onboarding=("onboarding-private-value",),
                              udp=("udp-private-value", "udp-recovery-cursor"),
                              semantic=("semantic-proposal", "csv-semantic", "client-semantic")).items():
        for name in names:
            groups[name] = MODULES[module][0]
    return groups


def materials(kind, existing=None, *, clients=None, meaning=False):
    aliases = {"gateway-oidc": "gateway", "mcp-client": "mcp", "identity": "identity",
               "onboarding-private-value": "ths"}
    groups = material_groups(kind, meaning=meaning)
    aliases.update({name: name[7:] for name in groups if name.startswith("client-")})
    items = {}
    for name, gid in groups.items():
        if name in aliases:
            continue
        if clients and name.startswith("clients/"):
            path = clients/name.split("/")[1]
            checked_file(path, mode=0o400)
            raw = path.read_bytes()
            require(re.fullmatch(rb"[0-9a-f]{64}", raw), "Verificare il formato del client IAM")
        elif existing and (existing/name).exists():
            path = existing/name
            require(not path.is_symlink() and path.is_file(), "Materiale precedente non regolare")
            raw = path.read_bytes()
        else:
            raw = secrets.token_bytes(32)
            if name in ("udp-private-value", "udp-recovery-cursor"):
                raw = base64.b64encode(raw)
            elif name not in ("fingerprint", "csv-semantic"):
                raw = raw.hex().encode()
        items[name] = raw, gid
    for name, client in aliases.items():
        items[name] = items["clients/"+client][0], groups[name]
    return items


def checked_file(path, gid=0, mode=None):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and (info.st_uid, info.st_gid) == (0, gid)
            and not info.st_mode & 0o022 and (mode is None or stat.S_IMODE(info.st_mode) == mode),
            "Controllare proprietario, permessi e collegamenti del file " + path.name)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def private_directory(path, uid=0, gid=0):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and (info.st_uid, info.st_gid) == (uid, gid), "Directory non privata " + path.name)


def run(*args):
    return seed.run(*args).decode().strip()


def clock(c):
    if run("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes":
        return
    raise TimeoutError(m8clock.WAIT)


def publish_setting(path, data, refusal):
    """Un file di configurazione dell'host. Mai sopra uno diverso già presente."""
    seed.trusted(path.parent.parent)
    if not os.path.lexists(path.parent):
        path.parent.mkdir()
        path.parent.chmod(0o755)
    seed.trusted(path.parent)
    if os.path.lexists(path):
        return False
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
        out.flush()
        Path(out.name).chmod(0o644)
        os.fsync(out.fileno())
    require(not os.path.lexists(path), refusal)
    os.replace(out.name, path)
    seed.sync_directory(path.parent)
    return True


RESOLVER = "systemd-resolved.service"
NAMES = Path("/etc/systemd/resolved.conf.d/90-ouf.conf")
NAMES_CONFIG = b"# OUF: i nomi arrivano dal DNS, nessuna risposta ai vicini di rete.\n[Resolve]\nLLMNR=no\nMulticastDNS=no\n"


def configure_names():
    """Alcune immagini Debian accendono la ricerca dei nomi fra vicini, che apre porte verso la rete."""
    if run("systemctl", "show", RESOLVER, "-p", "ActiveState", "--value") != "active":
        return
    refusal = "File dei nomi OUF diverso"
    publish_setting(NAMES, NAMES_CONFIG, refusal)
    info = NAMES.lstat()
    require(stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid) == (0, 0)
            and stat.S_IMODE(info.st_mode) == 0o644 and NAMES.read_bytes() == NAMES_CONFIG, refusal)
    # Il taglio può aver preceduto il riavvio. Lo dicono le porte, non il file.
    if run("ss", "-H", "-ltun", "( sport = :5355 or sport = :5353 )"):
        try:
            run("systemctl", "restart", RESOLVER)
        except subprocess.CalledProcessError:
            raise TimeoutError("Attesa del servizio dei nomi") from None


def configure_clock():
    if m8clock.active():
        new = publish_setting(m8clock.DROPIN, m8clock.CONFIG, "File orologio OUF diverso")
        require(m8clock.installed(), "File orologio OUF diverso")
        # Anche se il file esiste, il taglio può aver preceduto il riavvio.
        if new or m8clock.poll_seconds() > m8clock.POLL_SECONDS:
            try:
                run("systemctl", "restart", m8clock.UNIT)
            except subprocess.CalledProcessError:
                raise TimeoutError("Attesa verifica servizio orologio") from None
        seconds = m8clock.poll_seconds()
        require(seconds <= m8clock.POLL_SECONDS and m8clock.growth_us(seconds) < m8clock.MAX_ERROR_MS*1000,
                "Intervallo di sincronizzazione oltre il limite M8")
    m8clock.require_ready()


def installed():
    raw = run("dpkg-query", "-W", "-f=${Package} ${Architecture} ${db:Status-Status} ${Version}\\n")
    return {name: (status, version) for name, arch, status, version in
            (line.split() for line in raw.splitlines()) if arch in ("all", "amd64")}


def packages(c, bundle, current):
    files = []
    for name, pin in c["packages"].items():
        if name == "systemd-timesyncd" and not m8clock.active():
            # Il pacchetto è nel kit anche sui siti con un altro time-daemon.
            continue
        if current.get(name) == ("installed", pin["version"]):
            continue
        path = bundle/(name+".deb")
        require(path.is_file() and checked_file(path) == pin["sha256"],
                "Manca il pacchetto locale verificato " + name + "=" + pin["version"])
        require(run("dpkg-deb", "-f", path, "Package") == name
                and run("dpkg-deb", "-f", path, "Version") == pin["version"]
                and run("dpkg-deb", "-f", path, "Architecture") in ("amd64", "all"),
                "Pacchetto Debian diverso dalla distinta " + name)
        files.append(path)
    return files


def apt(files):
    return ["apt-get", "-o", "Dir::Etc::sourcelist=/dev/null", "-o", "Dir::Etc::sourceparts=-",
            "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
            "--no-remove", "--no-install-recommends", "install", *files]


def pending_packages(c, current, resuming):
    incomplete = {name: version for name, (status, version) in current.items()
                  if status not in ("installed", "not-installed", "config-files")}
    require(not incomplete or resuming and all(c["packages"].get(name, {}).get("version") == version
                                              for name, version in incomplete.items()),
            "Stato dpkg incompleto fuori dal piano. Verificare dpkg --audit")
    return bool(incomplete)


def install_packages(c, bundle):
    current = installed()
    if pending_packages(c, current, True):
        # APT refuses an interrupted dpkg transaction. Only finish our own pinned set.
        try:
            run("dpkg", "--configure", "--pending")
        except subprocess.CalledProcessError:
            # One dependency can still be waiting for unpack. Re-plan from the local files.
            pass
        current = installed()
    files = packages(c, bundle, current)
    if files:
        check_apt(c, run(*apt(files), "--simulate"))
        run(*apt(files), "-y")


def account_ids(c, expected, resume):
    """Controllare entrambi i nomi e tutti i numeri prima di creare il primo gruppo."""
    import pwd
    import grp
    require(set(expected) == {"runner","custodian"} and all(
        len(pair) == 2 and all(type(n) is int and 0 < n < 2**32-1 for n in pair)
        for pair in expected.values()) and all(len(set(column)) == 2 for column in zip(*expected.values())),
        "Identificativi account non validi")
    for role, name in (("runner", c["runnerAccount"]), ("custodian", c["custodian"])):
        uid, gid = expected[role]
        require(gid not in {row[0] for row in MODULES.values()}, "GID riservato")
        for lookup, key, attr, wanted in (
                (pwd.getpwnam,name,"pw_uid",uid), (pwd.getpwuid,uid,"pw_name",name),
                (grp.getgrnam,name,"gr_gid",gid), (grp.getgrgid,gid,"gr_name",name)):
            try:
                entry = lookup(key)
            except KeyError:
                continue
            require(resume and getattr(entry,attr,None) == wanted, "UID o GID occupato per "+name)


def accounts(c, started, apply=False, *, expected=None):
    import pwd
    import grp
    if expected is not None:
        account_ids(c, expected, started)
    result = {}
    for key, name, shell in (("runner", c["runnerAccount"], "/usr/sbin/nologin"),
                             ("custodian", c["custodian"], "/bin/bash")):
        home = Path(c["paths"][key])
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            require(not os.path.lexists(home), "Home occupata per " + name)
            try:
                grp.getgrnam(name)
            except KeyError:
                if apply and expected is not None:
                    run("groupadd", "--gid", str(expected[key][1]), name)
            else:
                require(expected is not None, "Gruppo già presente per " + name)
            if not apply:
                continue
            flags = ["--system"] if key == "runner" else []
            ids = ["--user-group"] if expected is None else [
                "--uid", str(expected[key][0]), "--gid", str(expected[key][1])]
            run("useradd", *flags, *ids, "--no-create-home", "--home-dir", home,
                "--shell", shell, name)
            account = pwd.getpwnam(name)
        uid, gid = account.pw_uid, account.pw_gid
        require(started and uid > 0 and gid > 0 and account.pw_shell == shell and account.pw_dir == str(home)
                and grp.getgrgid(gid).gr_name == name and os.getgrouplist(name, gid) == [gid]
                and gid not in {row[0] for row in MODULES.values()}, "Account preesistente o incoerente " + name)
        if not os.path.lexists(home):
            if not apply:
                continue
            publish_directory(home, lambda d: os.chown(d, uid, gid))
        private_directory(home, uid, gid)
        result[key] = [uid, gid]
    return result if len(result) == 2 else None


def runtime_args(c):
    args = ["/bin/bash", HERE/"install-docker.sh", "--local"]
    for name in ("docker", "containerd"):
        pin = c[name]
        path = Path(c["paths"]["bundle"])/(name+".tgz")
        require(path.is_file() and checked_file(path) == pin["sha256"],
                "Archivio mancante o SHA-256 diverso per " + name)
        args.extend([pin["version"], path, pin["sha256"]])
    return args


def runtime(c, started):
    if not started:
        for path in (*BINARIES, "/var/lib/docker", "/var/lib/containerd", "/run/docker.sock",
                     "/run/containerd", "/etc/docker", "/etc/containerd", "/usr/bin/containerd",
                     "/usr/lib/systemd/system/docker.service", "/usr/lib/systemd/system/containerd.service"):
            require(not os.path.lexists(path), "Installazione preesistente in " + path)
        return None
    existing = {p: checked_file(Path(p)) for p in BINARIES if os.path.lexists(p)}
    if len(existing) != len(BINARIES):
        return None
    for service in ("containerd.service", "docker.service"):
        if run("systemctl", "show", "-p", "ActiveState", "--value", service) != "active":
            return None
        if run("systemctl", "show", "-p", "UnitFileState", "--value", service) != "enabled":
            return None
    pins = {k: c["packages"][k]["version"] for k in seed.PACKAGES}
    seed.tools(dict(pins=dict(pins, docker=c["docker"]["version"], containerd=c["containerd"]["version"])))
    require(not run("docker", "ps", "-aq") and not run("docker", "volume", "ls", "-q"),
            "Sono presenti container o volumi, anche inattivi")
    return seed.digest(seed.canonical(existing))


def networks(c, plan, started, apply=False):
    listed = run("docker", "network", "ls", "--format", "{{.Name}}").splitlines()
    require(len(listed) == len(set(listed)) and set(listed) - {"host", "bridge", "none"}
            <= (c["networks"].keys() if started else set()), "Reti Docker preesistenti")
    bridge, = json.loads(run("docker", "network", "inspect", "bridge"))
    result = {}
    for name, subnet in c["networks"].items():
        require(all(not ipaddress.ip_network(subnet).overlaps(ipaddress.ip_network(row["Subnet"]))
                    for row in bridge["IPAM"]["Config"] if ":" not in row["Subnet"]),
                "Sottorete in conflitto con il bridge Docker")
        if name not in listed:
            if not apply:
                continue
            run("docker", "network", "create", "--internal", "--driver", "bridge",
                "--label", "ouf.a5="+plan, "--subnet", subnet, name)
        net, = json.loads(run("docker", "network", "inspect", name))
        result[name] = inspect_network(net, name, subnet, plan)
    return result if len(result) == len(c["networks"]) else None


def ca_days(c):
    row = table.authority_row(c["paths"]["root"]+"/ca.pem")
    return settings.resolve({"ca": row}, None)["ca"]["days"]


def build_authority(c, stage):
    from tools.cert_autorenew.issue import certs
    from stores import PASSWORD
    certs.create_authority(stage, "OUF "+c["generation"], ca_days(c))
    run("keytool", "-importcert", "-noprompt", "-alias", "ouf", "-file", stage/"ca.pem",
        "-storetype", "PKCS12", "-storepass", PASSWORD, "-keystore", stage/"truststore")


def verify_authority(c, home):
    from tools.cert_autorenew.issue import certs
    from stores import check_anchors
    private_directory(home)
    ca, key = home/"ca.pem", home/"issuer.key"
    result = {name: checked_file(home/name, mode=0o600) for name in ("ca.pem", "issuer.key", "truststore")}
    certs.lifetime(ca, ca_days(c))
    certs.check_key(ca, key)
    run("openssl", "verify", "-check_ss_sig", "-no-CApath", "-no-CAstore", "-CAfile", ca, ca)
    check_anchors(home/"truststore", ca.read_bytes())
    return seed.digest(seed.canonical(result))


def build_root(c, ca, stage, plan, network_id):
    for name in ("journal", "clients", "inbox"):
        (stage/name).mkdir(mode=0o700)
    clients = Path(c["iamClients"]) if "iamClients" in c else None
    if clients:
        seed.trusted(clients)
        private_directory(clients)
    for name, (value, gid) in materials(c["iamKind"], clients=clients, meaning=c.get("meaningVerification", False)).items():
        path = stage/name
        path.write_bytes(value)
        os.chown(path, 0, gid)
        path.chmod(0o440 if gid else 0o400)
    files = {}
    for name in ("ca.pem", "truststore"):
        raw = (ca/name).read_bytes()
        files[name] = seed.digest(raw)
        for directory in (stage, stage/"inbox"):
            (directory/name).write_bytes(raw)
            (directory/name).chmod(0o444 if directory == stage else 0o600)
    # Only public D-213 inputs. No proof of IAM provisioning or of service readiness.
    (stage/"machine.json").write_bytes(seed.canonical(dict(plan=plan, files=files,
        root=c["paths"]["root"], domain=c["domain"], iamHost=c["iamHost"], iamKind=c["iamKind"],
        generation=c["generation"], network=c["network"], networkId=network_id,
        subnet=c["networks"][c["network"]], previous=c["previous"], secrets=list(ACCESS_SECRETS))))


def tls_directory(generation):
    return Path("/var/lib")/("ouf-"+generation+"-tls")


def verify_trust(root, generation, pins, table_pin):
    from tools.cert_autorenew import trust
    current = {name:checked_file(root/name, mode=0o444) for name in pins}
    folder = tls_directory(generation)
    journal = folder/"giornale.json"
    if not journal.exists():
        require(current == pins, "Fiducia TLS diversa dalla CA iniziale, verificare il giornale del rinnovo")
        return
    private_directory(folder)
    checked_file(journal)
    log = parse(journal.read_bytes())
    if "caSha256" not in log and current == pins:
        return
    if table_pin is None:
        table_pin = seed.private_record(root/"journal/servizi.json")["done"]["certificati"]
    checked_file(root/"tls.json")
    try:
        trust.verify_site(root, generation, table_pin, pins["ca.pem"], log)
    except (ValueError, KeyError) as exc:
        if parse(journal.read_bytes()) != log:
            raise TimeoutError from exc
        raise Stop("Verificare inventario, passaggio di autorità e ancore TLS attive") from exc


def verify_root(c, ca, root, plan, *, table_pin=None):
    private_directory(root)
    for name in ("journal", "clients", "inbox"):
        private_directory(root/name)
    items = {"machine.json": checked_file(root/"machine.json", mode=0o600)}
    original = seed.decode((root/"machine.json").read_bytes())
    require(original["plan"] == plan, "Materiali di un altro piano")
    pins = {}
    for name in ("ca.pem", "truststore"):
        pins[name] = checked_file(ca/name)
        require(checked_file(root/"inbox"/name, mode=0o600) == original["files"][name] == pins[name],
                "Verificare le copie iniziali della fiducia TLS")
    verify_trust(root, c["generation"], pins, table_pin)
    for name, gid in material_groups(c["iamKind"], meaning=c.get("meaningVerification", False)).items():
        items[name] = checked_file(root/name, gid, 0o440 if gid else 0o400)
        require((root/name).stat().st_size == (32 if name in ("fingerprint", "csv-semantic")
                else 44 if name in ("udp-private-value", "udp-recovery-cursor") else 64), "Formato dei materiali cambiato")
    return seed.digest(seed.canonical(items))


def host_requirements(c, prepared=False):
    release = platform.freedesktop_os_release()
    require(release["ID"] == "debian" and release["VERSION_ID"] == "13"
            and run("dpkg", "--print-architecture") == "amd64", "Serve Debian 13 amd64")
    require(sys.version_info[:2] == (3, 13), "Serve Python 3.13 per il bootstrap Debian")
    os.close(os.pidfd_open(os.getpid()))
    require(os.uname().nodename == c["dnsName"], "Nome macchina diverso da dnsName")
    clock(c)
    ips = json.loads(run("ip", "-j", "-4", "addr", "show", "up", "scope", "global"))
    uplink = check_uplink(c, ips, json.loads(run("ip", "-j", "-4", "route", "show")),
                          prepared)
    seed.site_dns(c, str(ipaddress.IPv4Interface(c["address"]).ip), uplink)


class Host:
    def __init__(self, c):
        self.c = c
        self.root = Path(c["paths"]["root"])
        self.bundle = Path(c["paths"]["bundle"])
        self.ca = Path(table.issuer_path(c["generation"])).parent
        self.state = seed.private_record(STATE) if os.path.lexists(STATE) else None
        current = seed.digest(Path("/etc/machine-id").read_bytes())
        self.machine = plan_origin(c, current, self.state)

    def preflight(self, state):
        self.progress = state
        c = self.c
        print(m8clock.plan(), flush=True)
        host_requirements(c, "reti" in state["done"] or state["pending"] == "reti")
        for path in (self.root.parent, self.bundle, Path(c["paths"]["runner"]).parent,
                     Path(c["paths"]["custodian"]).parent, HERE/"install-docker.sh"):
            require(path.exists(), "Manca il percorso " + str(path))
            seed.trusted(path)
        if os.path.lexists(self.ca.parent):
            seed.trusted(self.ca.parent)
            require(all(p == self.ca for p in self.ca.parent.iterdir()), "Autorita precedente in /etc/ouf")
        for p in ("/opt/ouf-a2", "/usr/local/sbin/ouf-a2", "/etc/sudoers.d/ouf-a2",
                  "/etc/systemd/system/ouf-certificati.timer"):
            require(not os.path.lexists(p), "Sito precedente rilevato in " + p)
        runtime_args(c)
        current = installed()
        pending = pending_packages(c, current, state["pending"] == "pacchetti")
        files = packages(c, self.bundle, current)
        if files and not pending:
            try:
                check_apt(c, run(*apt(files), "--simulate"))
            except subprocess.CalledProcessError:
                raise Stop("APT non risolve le dipendenze locali. Completare il pacchetto offline") from None

    def observe(self, step):
        c, state = self.c, self.progress
        started = step in state["done"] or step == state["pending"]
        if step == "pacchetti":
            current = installed()
            if pending_packages(c, current, started) or packages(c, self.bundle, current):
                return None
            require(run("/usr/bin/python3", "-I", "-B", "-c",
                        "import requests, yaml, jsonschema, platform; print(platform.python_version())")
                    == c["python"], "Versione Python diversa dopo la transazione APT")
            run("psql", "--version")
            run("javac", "-version")
            if m8clock.active() and (not m8clock.installed() or m8clock.poll_seconds() > m8clock.POLL_SECONDS):
                return None
            m8clock.require_ready()
            return True
        if step == "utenti":
            return accounts(c, started)
        if step == "docker":
            return runtime(c, started)
        if step == "reti":
            if "docker" in state["done"]:
                return networks(c, state["plan"], started)
            return None
        dest = self.ca if step == "autorita" else self.root
        if not os.path.lexists(dest):
            return None
        require(started, "Percorso già occupato " + str(dest))
        if step == "autorita":
            return verify_authority(c, dest)
        return verify_root(c, self.ca, dest, state["plan"])

    def execute(self, step):
        c, state = self.c, self.progress
        if step == "pacchetti":
            install_packages(c, self.bundle)
            configure_clock()
            configure_names()
        elif step == "utenti":
            accounts(c, True, apply=True)
        elif step == "docker":
            result = subprocess.run(runtime_args(c), input=b"", capture_output=True, env=seed.ENV,
                                    cwd="/", timeout=1800)
            if result.returncode:
                error = Stop("Installazione del motore Docker fallita")
                for line in result.stderr.splitlines():
                    if marker := re.fullmatch(rb"OUF_DOCKER ([0-9]{1,5})", line):
                        error.refused = "install-docker.sh:"+marker[1].decode()
                        break
                raise error
        elif step == "reti":
            networks(c, state["plan"], True, apply=True)
        elif step == "autorita":
            self.ca.parent.mkdir(mode=0o700, exist_ok=True)
            seed.trusted(self.ca.parent)
            publish_directory(self.ca, lambda d: build_authority(c, d))
        elif step == "materiali":
            net = state["done"]["reti"][c["network"]]
            publish_directory(self.root, lambda d: build_root(c, self.ca, d, state["plan"], net))

    def save(self, state):
        if state["pending"] is None:
            os.sync()  # A completed phase is on disk with everything its services wrote.
        with tempfile.NamedTemporaryFile(dir=STATE.parent, delete=False) as out:
            out.write(seed.canonical(state))
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, STATE)
        seed.sync_directory(STATE.parent)


def main(argv):
    if argv in (["--help"], ["-h"]):
        print("""Debian 13 amd64, Python 3.13, systemd, ip e orologio sincronizzato.
Da una copia locale fidata eseguire come root con python3 -I -B scripts/a5/machine.py
  modello                 stampa i parametri da compilare fuori dal repository
  controlla /file.json    verifica il piano senza installare nulla
  prepara /file.json      controlla e riprende fino alla consegna per D-213
Usare un JSON root:root 0600 privo di segreti. Indicare il nome host completo,
address IPv4/prefisso, networks come oggetto nome -> CIDR privato e network
come nome della rete dei moduli. iamKind ammette keycloak-ouf o existing-iam.
In paths.bundle predisporre docker.tgz, containerd.tgz e <pacchetto>.deb per
ogni versione da installare, incluse le dipendenze aggiunte a packages.
Fissare versioni e SHA-256 nel JSON. I genitori di root e delle home devono
esistere ed essere di root. Le destinazioni e i due account devono essere nuovi.
Dopo la consegna ai servizi non ripetere la preparazione della macchina vuota.""")
        return 0
    if argv == ["modello"]:
        print(json.dumps(model(), indent=2))
        return 0
    try:
        require(len(argv) == 2 and argv[0] in ("controlla", "prepara"),
                "Uso da root con python3 -I -B scripts/a5/machine.py controlla|prepara /percorso/parametri.json")
        require(sys.platform == "linux" and sys.flags.isolated and os.geteuid() == 0,
                "Usare root e Python isolato (-I) su Debian 13")
        import fcntl
        os.umask(0o077)
        seed.ENV["DEBIAN_FRONTEND"] = "noninteractive"
        path = Path(argv[1])
        require(path.is_absolute() and path.is_file(), "Indicare il percorso assoluto dei parametri")
        seed.trusted(path)
        checked_file(path, mode=0o600)
        cfg = parse(path.read_bytes())
        validate(cfg)
        seed.trusted(STATE.parent)
        fd = os.open(STATE.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            remaining = converge(cfg, Host(cfg), argv[0] == "prepara")
        finally:
            os.close(fd)
        print("Da preparare " + ", ".join(remaining) if remaining else
              "Macchina preparata. Parametri per D-213 in " + cfg["paths"]["root"] + "/machine.json")
        return 0
    except Exception as exc:
        from scripts.a5 import diagnostics
        wait = diagnostics.transient(exc)
        print(diagnostics.stop("macchina", exc, wait=wait), file=sys.stderr)
        return 75 if wait else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
