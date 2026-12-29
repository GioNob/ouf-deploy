"""Local A5 only. Preserve the installed generation, including PostgreSQL OIDs and Engine IDs."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from capture import cold
from capture.contract import canonical, digest_file, read_json, require, sha
from platform_restart.profile import custody, private_dir, save, sync_dir
from scripts.a5 import machine as m, campione
from tools.platform_restart import recovery

UNITS = Path("/etc/systemd/system")
BOOT = "ouf-platform-start.service"
BACKUP = "ouf-salvataggio"
ENGINE = ["/var/lib/containerd", "/var/lib/docker"]
JOURNAL = Path("/var/lib/ouf-ripristino.json")
STAGE = Path("/.ouf-ripristino")
RESUME = Path("/run/ouf-riaccensione.json")


def command(*args, wait=False, timeout=600):
    env = m.seed.ENV
    if args == ("/usr/local/sbin/ouf-spegni",):
        env = dict(env, OUF_COLD_COPY="1")
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=timeout)
    if result.returncode:
        if wait or result.returncode == 75 or any(k in result.stdout for k in (
                b"OPERATION_BUSY", b"READINESS_TIMEOUT", b"LEVEL_TIMEOUT", b"DOCKER_TIMEOUT")):
            raise TimeoutError
        require(False, "A5_COMMAND_"+Path(args[0]).name.upper())
    return result.stdout.decode().strip()


def generation(value):
    require(re.fullmatch("[a-z][a-z0-9-]{0,40}", value), "A5_GENERATION")
    return Path("/srv")/value


def selected(gen, units):
    root = generation(gen)
    require(BOOT in units and all(re.fullmatch(r"ouf-[a-zA-Z0-9@_.-]+\.(service|timer|socket)", u)
                                  and not u.startswith((BACKUP, "ouf-r3-")) for u in units), "A5_UNITS")
    return [f"/opt/{gen}-media", f"/opt/{gen}-deploy", root.as_posix(), f"/etc/ouf/{gen}",
            "/opt/ouf-a2", "/opt/ouf-platform", "/var/lib/ouf-platform", m.STATE.as_posix(),
            f"/var/lib/ouf-{gen}-tls", "/usr/libexec/ouf", "/etc/sudoers.d/ouf-a2",
            *("/usr/local/sbin/ouf-"+cmd for cmd in ("a2","accendi","spegni","stato","certificati")),
            *((UNITS/u).as_posix() for u in units),
            *(["/etc/ouf/salute", "/usr/local/sbin/ouf-salute", "/var/lib/ouf-salute"]
              if "ouf-salute.service" in units else []),
            *ENGINE]


def roots(gen):
    units = sorted(p.name for p in UNITS.glob("ouf-*") if not p.is_symlink()
                   and not p.name.startswith(BACKUP) and p.suffix in (".service",".timer",".socket"))
    paths = selected(gen, units)
    for path in paths:
        require(Path(path).resolve(strict=True) == Path(path), "A5_ROOT_LINK")
    enabled = command("systemctl","list-unit-files","ouf-*","--state=enabled",
                      "--no-legend","--no-pager").splitlines()
    enabled = sorted(l.split()[0] for l in enabled if not l.startswith(BACKUP))
    require(BOOT in enabled and set(enabled) <= set(units), "A5_ENABLED")
    return dict(paths=paths, units=units, enabled=enabled)


def catalogue(root):
    """Pin running images, six databases, live publication and storage, not a kit preview."""
    from tools.module_release import instance
    from tools.site_profile import keycloak, d213
    batch = read_json(root/"servizi/live/d213.json")
    peer = batch["instanceReceipt"]
    cid = peer["postgresCid"]
    services = batch["recovery"]["services"]
    expected = read_json(Path("/opt/ouf-platform/profile.json"))["generation"]["active"]
    names = {r["name"] for r in services.values()}
    require(names == expected.keys() == set(command("docker","ps","-a","--format","{{.Names}}").splitlines())
            and command("docker","info","-f","{{.DockerRootDir}}") == ENGINE[1], "DEDICATED_ENGINE")
    images, volumes = {}, set()
    for name in sorted(names):
        fields = '[{{json .Id}},{{json .Image}},{{json .Mounts}},{{json .State.Running}},{{json .HostConfig.RestartPolicy.Name}}]'
        current, image, mounts, running, restart = json.loads(command("docker","inspect","-f",fields,name))
        require(current == expected[name] and restart == "no", "CONTAINER_DRIFT")
        if not running:
            raise TimeoutError
        images[name] = image
        for mount in mounts:
            if mount["Type"] == "volume":
                volumes.add(mount["Name"])
            elif mount["Type"] == "bind":
                source = Path(mount["Source"]).resolve(strict=True)
                require(source.is_relative_to(root) or str(source) in ("/usr/bin/busybox","/usr/bin/docker-proxy")
                        or source.is_relative_to("/opt/ouf-a2"), "EXTERNAL_BIND")
            else:
                require(mount["Type"] == "tmpfs", "EXTERNAL_MOUNT")
    site = read_json(root/"inbox/sito.json")
    require(site["postgres"]["volume"] in volumes and volumes == set(command("docker","volume","ls","-q").splitlines())
            and set(batch["receipts"]) == set(d213.MODULES)
            and instance.system_id(peer, cid) == peer["system"], "A5_DATABASES")
    keycloak.verify(site, peer)
    databases = {r["database"] for r in batch["receipts"].values()} | {keycloak.DATABASE}
    for db in databases:
        require(campione.sql(peer, db, "SELECT current_database()", db).decode() == db, "DB_MISSING")
    etcd = services["etcd"]["name"]
    data = json.loads(command("docker","exec",etcd,"etcdctl","get","/apisix/","--prefix","-w","json",wait=True))
    require(data.get("kvs") and not data.get("more") and int(data["count"]) == len(data["kvs"]),
            "GATEWAY_PARTIAL")
    versions = {name:m.checked_file(Path(name)) for name in m.BINARIES}
    require(sha(canonical(versions)) == read_json(m.STATE)["done"]["docker"], "RUNTIME_VERSION")
    return dict(images=images, databases=sorted(databases), system=peer["system"],
                gateway=sha(canonical(sorted([row["key"], row["value"]] for row in data["kvs"]))),
                public=digest_file(root/"public/apisix.yaml"))


def companions(enabled):
    return [u for u in enabled if u != BOOT and not u.startswith(BACKUP)]


def wake(enabled):
    command("systemctl","start","containerd.service","docker.service", wait=True)
    command("/usr/local/sbin/ouf-accendi", timeout=3600)
    if companions(enabled):
        command("systemctl","start",*companions(enabled),wait=True)


def resume():
    if RESUME.exists():
        custody(RESUME)
        recovery.COPY_PAUSE.unlink(missing_ok=True)
        enabled = read_json(RESUME)
        if recovery.stopping("/var/lib/ouf-platform/receipts"):
            # Non annullare una richiesta esplicita concorrente.
            if companions(enabled):
                command("systemctl", "start", *companions(enabled), wait=True)
        else:
            wake(enabled)
        RESUME.unlink()
        sync_dir(RESUME.parent)


def backup(cfg, folder):
    from tools.site_profile import ontopia
    gen = cfg["generation"]
    root = generation(gen)
    private_dir(root)
    info = roots(gen)
    info["backup"] = {k:cfg[k] for k in ("generation","sample","recipients","keep","minFreeMiB")}
    media = Path(info["paths"][0])
    machine = read_json(media/"macchina.json")
    require(read_json(media/"servizi.json")["runner"].get("mode") == "locale", "LOCAL_A5_ONLY")
    require(not Path("/etc/ouf/r3-cert-renewal").exists(), "R3_EXCLUDED")
    m.validate(machine)
    require(machine["iamKind"] == "keycloak-ouf" and machine["generation"] == gen
            and not (root/"runner.token").exists(), "A5_PROFILE")
    site = read_json(root/"inbox/sito.json")
    ontopia.snapshot(root,read_json(root/"servizi/live/d213.json")["ontopia"]["policy"])
    for name in (*m.material_groups(machine["iamKind"]), "ca.pem", "truststore",
                 "servizi/etcd-data/member/snap/db", "servizi/live/d213.json"):
        require((root/name).is_file() and not (root/name).is_symlink(), "MISSING_MATERIAL")
    store = site["access"]["storage"]
    require(Path(store["root"]).is_relative_to(root) and
            any((Path(store["root"])/store["dataDir"]).iterdir()), "MISSING_STORAGE")
    require(not RESUME.exists(), "RESUME_SITE_FIRST")
    sample = cfg["sample"]
    if sample is None:
        sample = campione.choose(read_json(root/"servizi/live/d213.json"))
    info.update(generation=gen, sample=sample, account=m.accounts(machine, True),
                catalogue=catalogue(root), witnesses=campione.measure(root, sample))
    require(info["account"], "ACCOUNTS")
    # Refuse the outage if even the allocated source blocks would consume the reserve.
    size = int(command("du","-scx","-B1","--",*info["paths"],timeout=1800).splitlines()[-1].split()[0])
    require(shutil.disk_usage(folder.parent).free > size + (cfg["minFreeMiB"] << 20), "CAPTURE_FREE_SPACE")
    pin = stopped_copy(cfg, folder, info)
    cold.verify_archives(folder, pin)
    # Reject a witness that changed while draining requests.
    verify_site(root, info)
    return pin


def stopped_copy(cfg, folder, info):
    from tools.platform_restart.identity import maintenance_lock
    enabled = info["enabled"]
    save(RESUME, enabled)
    begin = time.monotonic()
    stopped = sealed = None
    try:
        timers = [u for u in enabled if u.endswith(".timer")]
        if timers:
            command("systemctl","stop",*timers)
            for unit in timers:
                state = command("systemctl","show",unit[:-6]+".service","-p","ActiveState","--value")
                if state not in ("inactive", "failed"):
                    raise TimeoutError
        sockets = [u for u in enabled if u.endswith(".socket")]
        if sockets:
            command("systemctl","stop",*sockets)
            command("systemctl","stop",*(u[:-7]+".service" for u in sockets))
        command("/usr/local/sbin/ouf-spegni", timeout=3600)
        with maintenance_lock():
            require(not command("docker","ps","-q"), "WRITER_RUNNING")
            command("systemctl","stop",*companions(enabled),"docker.service","containerd.service")
            os.sync()
            stopped = time.monotonic()
            pin = cold.seal(folder, cfg, info, lambda sink: cold.pack(info["paths"], sink),
                            defer_verification=True)
            sealed = time.monotonic()
            return pin
    finally:
        resume()
        if sealed is not None:
            end = time.monotonic()
            print(f"Copia A5 · arresto {stopped-begin:.2f}s · archivio {sealed-stopped:.2f}s · "
                  f"riavvio {end-sealed:.2f}s · fermo complessivo {end-begin:.2f}s", file=sys.stderr)


def verify_site(root, data):
    require(catalogue(root) == data["catalogue"], "CATALOGUE_DRIFT")
    campione.compare(data["witnesses"], campione.measure(root, data["sample"]))


def prepare_machine(machine, expected, journal):
    host = m.Host(machine)
    state = dict(done={}, pending="pacchetti")
    host.preflight(state)
    def install():
        host.execute("pacchetti")
        require(host.observe("pacchetti"), "PACKAGES_INCOMPLETE")
    journal.step("packages", install)
    def accounts():
        host.execute("utenti")
        require(m.accounts(machine, True) == expected, "ACCOUNT_IDS")
    journal.step("accounts", accounts)


def storage_identity(site):
    # Rebind only device and inode numbers. Preserve the previous owner in the
    # recovery record and compare the directory set, permissions, policy and CID.
    from tools.storage import generation as g
    cfg = site["access"]["storage"]
    root = Path(cfg["root"])
    owner = read_json(root/"owner.json")
    current = g.directories(root)
    def stable(rows):
        return {name: row[2:] for name, row in rows.items()}
    require(stable(owner["directories"]) == stable(current) and
            owner["final"] == digest_file(root/cfg["configDir"]/"s3.json"), "STORAGE_DRIFT")
    if owner["directories"] != current:
        before = root.parent/"storage-before-restore.json"
        if not before.exists():
            save(before, owner)
        g.publish(root/"owner.json", g.encode(dict(owner, directories=current)))


def activate(machine, enabled):
    from scripts.a5 import tls_pubblico
    root = Path(machine["paths"]["root"])
    site = read_json(root/"inbox/sito.json")
    storage_identity(site)
    services = read_json(Path(machine["paths"]["bundle"]).parent/"servizi.json")
    if "tls" in services:
        tls_pubblico.install_names(site, services)
    alias = UNITS/"ouf-accendi.service"
    if not os.path.lexists(alias):
        alias.symlink_to(BOOT)
    require(alias.is_symlink() and os.readlink(alias) == BOOT, "BOOT_ALIAS")
    command(*m.runtime_args(machine), timeout=1800)
    command("systemctl","daemon-reload")
    command("systemctl","enable",*enabled)


def inventory(data):
    gen = data["generation"]
    require(data["paths"] == selected(gen, data["units"]) and BOOT in data["enabled"]
            and set(data["enabled"]) <= set(data["units"]), "A5_PATHS")
    require(data["backup"]["generation"] == gen and data["backup"]["sample"] in (None, data["sample"]),
            "BACKUP_GENERATION")
    databases = data["catalogue"]["databases"]
    require(len(set(databases)) == 6 and "ouf_iam" in databases and data["catalogue"]["images"],
            "A5_DATABASES")
    campione.compare(data["witnesses"], data["witnesses"])


def restore(data, tar, pin, schedule):
    inventory(data)
    gen = data["generation"]
    root = generation(gen)
    paths = list(map(Path, data["paths"]))
    for p in paths:
        require(p.parent.resolve() == p.parent, "TARGET_LINK")
    machine_id = digest_file(Path("/etc/machine-id"))
    if not os.path.lexists(JOURNAL):
        require(not list(Path("/srv").glob("*/machine.json")) and not list(UNITS.glob("ouf-*"))
                and not list(Path("/opt").glob("*-media")), "SITE_EXISTS")
        m.runtime({}, False)
    else:
        custody(JOURNAL)
    journal = cold.begin(JOURNAL, pin, [*paths, STAGE], machine_id)
    def extract():
        if os.path.lexists(STAGE):
            private_dir(STAGE)
            shutil.rmtree(STAGE)
        require(shutil.disk_usage(STAGE.parent).free > tar.stat().st_size, "RESTORE_SPACE")
        STAGE.mkdir(mode=0o700)
        cold.extract(tar, STAGE)
    journal.step("extract", extract)
    def move(p):
        p.parent.mkdir(mode=0o755, exist_ok=True)
        m.seed.trusted(p.parent)
        journal.move(STAGE/p.relative_to(p.anchor), p)
    move(paths[0])
    machine = read_json(paths[0]/"macchina.json")
    m.validate(machine)
    require(machine["generation"] == gen and machine["paths"]["root"] == str(root)
            and machine["iamKind"] == "keycloak-ouf", "A5_MACHINE")
    if "accounts" not in journal.state["done"]:
        if journal.state["pending"] != "accounts":
            m.accounts(machine, False)
        prepare_machine(machine, data["account"], journal)
    for p in paths[1:]:
        move(p)
    journal.step("services", lambda: activate(machine, data["enabled"]))
    wake(data["enabled"])
    verify_site(root, data)
    journal.step("schedule",lambda: schedule(data["backup"]))
    if STAGE.exists():
        for path in sorted(STAGE.rglob("*"),reverse=True):
            path.rmdir()
        STAGE.rmdir()
    journal.finish()
