"""Dedicated A5. Preserve the installed generation, including PostgreSQL OIDs and Engine IDs."""
import base64
from contextlib import ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import sys
import time

from capture import cold
from capture.contract import Held, canonical, digest_file, read_json, require, sha
from platform_restart.profile import custody, private_dir, save, sync_dir
from scripts.a5 import machine as m, attese, campione, ripresa
from tools.ontopia_egress import live, private_bridge as bridge
from tools.platform_restart import identity, recovery
from tools.platform_restart.identity import LOCK_WAIT

UNITS = Path("/etc/systemd/system")
BOOT = "ouf-platform-start.service"
BACKUP = "ouf-salvataggio"
ENGINE = ["/var/lib/containerd", "/var/lib/docker"]
VERIFY_WAIT = 300
JOURNAL = m.RESTORE
STAGE = Path("/.ouf-ripristino")
RESUME = ripresa.MARKER


def command(*args, wait=False, timeout=600, locks=None):
    env = m.seed.ENV
    if args == ("/usr/local/sbin/ouf-spegni",):
        env = dict(env, OUF_COLD_COPY="1")
    options = {}
    if locks:
        site, executor = locks
        options["pass_fds"] = (site, executor)
        env = dict(env, OUF_COPY_SITE_FD=str(site), OUF_COPY_EXECUTOR_FD=str(executor))
    result = subprocess.run(args, **options, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=timeout)
    if result.returncode:
        if args == ("/usr/local/sbin/ouf-accendi",):
            # Il plan scrive FERMO <codice> e apply la ricevuta JSON.
            stopped = re.match(rb"FERMO ([A-Z0-9_]{1,64})(?:\s|$)", result.stdout)
            if stopped:
                raise WakeFailure(stopped.group(1).decode())
        if b"RELEASE_TRANSACTION_OPEN" in result.stdout:
            print("Rilascio in corso, manutenzione non disponibile",file=sys.stderr)
            raise BlockingIOError
        if args == ("/usr/local/sbin/ouf-accendi",):
            try:
                report = json.loads(result.stdout)
                code = report["reason"]
                if report["status"] == "HELD" and re.fullmatch("[A-Z0-9_]{1,64}", code):
                    name = report.get("container") or ""
                    if re.fullmatch("[a-zA-Z0-9_.-]{1,80}", name):
                        code += " "+name
                    raise WakeFailure(code)
            except (TypeError, ValueError, KeyError):
                pass
        if wait or result.returncode == 75 or any(k in result.stdout for k in (
                b"OPERATION_BUSY", b"READINESS_TIMEOUT", b"LEVEL_TIMEOUT", b"DOCKER_TIMEOUT")):
            raise TimeoutError
        require(False, "A5_COMMAND_"+Path(args[0]).name.upper())
    return result.stdout.decode().strip()


def generation(value):
    require(re.fullmatch("[a-z][a-z0-9-]{0,40}", value), "A5_GENERATION")
    return Path("/srv")/value


def backup_paths(gen, *, health, units=()):
    root = generation(gen)
    return [f"/opt/{gen}-media", f"/opt/{gen}-deploy", root.as_posix(), f"/etc/ouf/{gen}",
            "/opt/ouf-a2", "/opt/ouf-platform", "/var/lib/ouf-platform", m.STATE.as_posix(),
            f"/var/lib/ouf-{gen}-tls", "/usr/libexec/ouf", "/etc/sudoers.d/ouf-a2",
            *("/usr/local/sbin/ouf-"+cmd for cmd in ("a2","accendi","spegni","stato","certificati")),
            *((UNITS/u).as_posix() for u in units),
            *(["/etc/ouf/salute", "/usr/local/sbin/ouf-salute", "/var/lib/ouf-salute"]
              if health else []),
            *([p.as_posix() for p in (live.REQUEST.parent, live.ROOT, bridge.STATE, bridge.QUOTA)]
              if live.TIMER in units else []),
            *ENGINE]


def covered(source, root, units=()):
    """Machine programs come back with the packages. Any other mounted file must be in the copy."""
    return (source.as_posix() in ("/usr/bin/busybox","/usr/bin/docker-proxy") or
            any(source.is_relative_to(path) for path in (root, *backup_paths(root.name, health=False, units=units))))


def selected(gen, units):
    require(BOOT in units and all(re.fullmatch(r"ouf-[a-zA-Z0-9@_.-]+\.(service|timer|socket)", u)
                                  and not u.startswith((BACKUP, "ouf-r3-")) for u in units), "A5_UNITS")
    return backup_paths(gen, health="ouf-salute.service" in units, units=units)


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


class WakeFailure(Exception):
    pass


class MirrorBusy(BlockingIOError):
    pass


def mirror(root, batch, services, *, verify=False):
    from tools.site_profile import ontopia_refresh
    row = ontopia_refresh.Update(root, batch, services["semanticService"],
                                 services["runner"].get("mode") == "locale").read()
    if row.get("reason") in ("SWITCH", "RETURN"):
        raise MirrorBusy
    if verify:
        active = row["active"]
        ontopia_refresh.publication(root, batch, services["semanticService"], active, active["frame"],
                                    active["baseEpoch"], current=active)
    return {key:row[key] for key in ("active","previous")}


def release_generation():
    from tools.platform_restart import profile
    platform = Path("/opt/ouf-platform")
    pin = read_json(platform/"installation.json")["profileSha256"]
    cfg = profile.load_profile((platform/"profile.json").read_bytes(), pin)
    return identity.current_generation(cfg)["generation"]


def signing_paths(policy, transitions=None):
    public, private = {}, set()
    for section in ("modules", "moduleReleases"):
        for module in policy.get(section, {}).values():
            if "receiptSigning" not in module:
                continue
            signer = module["receiptSigning"]
            key = signer["publicKey"]
            name, secret = key["path"], signer["privateKey"]
            for value in (name, secret):
                p = Path(value)
                require(p.is_absolute() and ".." not in p.parts and str(p) == value
                        and not value.startswith("//"), "SIGNATURE_PATH")
            require(public.setdefault(name,key["sha256"]) == key["sha256"], "SIGNATURE_BINDING_CHANGED")
            private.add(secret)
    if transitions:
        folder = JOURNAL.parent/"ouf-receipt-keys"
        require(transitions.keys() <= set(public.values()), "SIGNATURE_INVENTORY")
        for anchor, rows in transitions.items():
            identity.history.receipt_binding(dict(publicKey=dict(sha256=anchor)), transitions, folder)
            for row in rows:
                pin = row["public"]
                name = str(folder/(pin+".der"))
                require(public.setdefault(name,pin) == pin, "SIGNATURE_BINDING_CHANGED")
                private.add(str(identity.history.receipt_private(folder, anchor, row["restore"])))
    require(private.isdisjoint(public), "SIGNATURE_PATH")
    return public, sorted(private)


def public_der(raw, pin):
    require(len(raw) == len(identity.SPKI)+32 and raw.startswith(identity.SPKI)
            and sha(raw) == pin, "SIGNATURE_BINDING_CHANGED")
    return raw


def recipient_pin(key):
    # Il commento di una chiave SSH non partecipa alla sua identità.
    return sha(" ".join(key.split()[:2]).encode())


def iam_inventory(paths):
    require(set(paths) == {"chain", "certificate"}, "IAM_INVENTORY")
    result = {}
    for key, name in paths.items():
        path = Path(name)
        custody(path)
        result[key] = dict(path=name, sha256=digest_file(path))
    return result


def archived_iam(data):
    # cold.inspect compares these bytes while streaming the archive before extraction.
    return {entry["path"].lstrip("/"):entry["sha256"] for entry in data.get("iam", {}).values()
            if any(Path(entry["path"]).is_relative_to(root) for root in data["paths"])}


def verify_iam(data, *, restored=False):
    if data["machine"]["iamKind"] != "existing-iam":
        return
    entries = data.get("iam", {})
    require(set(entries) == {"chain", "certificate"}, "IAM_INVENTORY")
    for item in entries.values():
        path = Path(item["path"])
        require(path.is_absolute() and ".." not in path.parts and identity.HEX.fullmatch(item["sha256"]),
                "IAM_INVENTORY")
        if not restored and any(path.is_relative_to(base) for base in data["paths"]):
            continue
        if not path.exists():
            print("Materiale IAM assente. Ripristinare catena e certificato nei percorsi inventariati.", file=sys.stderr)
            raise BlockingIOError("IAM_MISSING")
        custody(path)
        require(digest_file(path) == item["sha256"], "IAM_MATERIAL_CHANGED")


def materials(info):
    iam = {}
    if "iam" in info:
        entries = info["iam"]
        require(set(entries) == {"chain", "certificate"}, "IAM_INVENTORY")
        included = archived_iam(info)
        iam["iam"] = {key:dict(row, external=row["path"].lstrip("/") not in included)
                      for key,row in entries.items()}
    return dict(version=1, revision=info["revision"], **iam,
                recipient=recipient_pin(info["backup"]["recipients"][0]),
                signatures=sorted({sha(bytes.fromhex(der)) for name, der in info["receiptKeys"].items()
                                   if name != "transitions"}),
                external=["manifest-pin", "clean-deploy-checkout", "decryption-identity", "original-network"],
                included=["host-files.age", "docker-inventory.age", "public-receipt-keys"],
                regenerate=["private-receipt-keys"],
                afterRestore=["ssh-access", "tls-renewal", "runner-registration-if-used"])


def verify_signatures(rescue, keys):
    # Le vecchie private sono escluse. Delle pubbliche controlliamo formato
    # e impronta prima di creare il giornale o muovere un solo file.
    found = set()
    for name, der in keys.items():
        if name != "transitions":
            raw = bytes.fromhex(der)
            found.add(sha(public_der(raw, sha(raw))))
    require(sorted(found) == rescue["signatures"], "SIGNATURE_INVENTORY")


def receipt_material(policy):
    """Include the DER itself in the encrypted inventory, even outside the tar roots."""
    transitions = identity.history.receipt_transitions(JOURNAL, identity.MACHINE, identity.read)
    public, excluded = signing_paths(policy, transitions)
    for name in excluded:
        # A second name for the same key would defeat a pathname exclusion.
        path = Path(name)
        if os.path.lexists(path):
            identity.custody(path)
    keys = {}
    for name, pin in public.items():
        path = Path(name)
        identity.custody(path)
        keys[name] = public_der(identity.history.read_public(path.read_bytes), pin).hex()
    if transitions:
        keys["transitions"] = transitions
    return keys, excluded


def private_key_folder():
    folder = JOURNAL.parent/"ouf-receipt-keys"
    folder.mkdir(mode=0o700, exist_ok=True)
    sync_dir(folder.parent)
    private_dir(folder)
    return folder


def restore_keys(policy, keys):
    from tools.site_profile.foundation import put
    transitions = keys.get("transitions", {})
    public, excluded = signing_paths(policy, transitions)
    require(public.keys() == keys.keys() - ({"transitions"} if transitions else set()), "SIGNATURE_INVENTORY")
    require(not any(os.path.lexists(p) for p in excluded), "SIGNATURE_PRIVATE_IMPORTED")
    if transitions:
        private_key_folder()
    for name, pin in public.items():
        raw = public_der(bytes.fromhex(keys[name]), pin)
        path = Path(name)
        if not os.path.lexists(path):
            for parent in reversed(path.parents):
                if not os.path.lexists(parent):
                    parent.mkdir(mode=0o755)
                    sync_dir(parent.parent)
                identity.custody(parent,stat.S_ISDIR)
            put(path,raw,mode=0o644)
        identity.custody(path)
        require(path.read_bytes() == raw, "SIGNATURE_BINDING_CHANGED")


def receipt_openssl(*args):
    result = subprocess.run(["/usr/bin/openssl", *args], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
                            env={"OPENSSL_CONF": os.devnull})
    if result.returncode:
        raise BlockingIOError("SIGNING_KEY_PENDING")
    return result.stdout


def rotate_receipts(journal, policy):
    """Freeze the verified source before admitting any destination release."""
    from tools.site_profile.foundation import put
    public, excluded = signing_paths(policy)
    if not public:
        return
    folder = private_key_folder()
    require(not any(os.path.lexists(p) for p in excluded), "SIGNATURE_PRIVATE_IMPORTED")
    state = journal.state
    restore = state["binding"][:2]
    transitions = state.setdefault("receiptTransitions", {})
    plans = {pin:set() for pin in public.values()}
    for section in ("modules", "moduleReleases"):
        for module, spec in policy.get(section, {}).items():
            if "receiptSigning" not in spec:
                continue
            anchor = spec["receiptSigning"]["publicKey"]["sha256"]
            root = Path(policy["modules"][module]["journal"])
            for tx in root.iterdir():
                if not identity.HEX.fullmatch(tx.name):
                    continue
                try:
                    (tx/"receipt.ed25519").lstat()
                except FileNotFoundError:
                    continue
                plan = identity.read(tx/"plan.json")
                require(identity.digest(plan) == tx.name, "MODULE_PLAN_DRIFT")
                if plan["module"] == module:
                    plans[anchor].add(tx.name)

    # Private material and any interrupted temporary writes live outside all tar roots.
    targets = {pin: identity.history.receipt_private(folder, pin, restore) for pin in plans}
    if "signingIntent" not in state:
        require(not any(os.path.lexists(p) for p in targets.values()), "SIGNATURE_PRIVATE_IMPORTED")
        state["signingIntent"] = sorted(targets)
        save(JOURNAL, state)
    require(state["signingIntent"] == sorted(targets), "SIGNATURE_BINDING_CHANGED")
    for anchor, private in targets.items():
        rows = transitions.setdefault(anchor, [])
        previous = rows[-1]["public"] if rows else anchor
        frozen = {stamp for row in rows for stamp in row["plans"]}
        require(frozen <= plans[anchor], "SIGNATURE_INVENTORY")
        if not os.path.lexists(private):
            put(private, receipt_openssl("genpkey", "-algorithm", "ED25519"))
        identity.custody(private)
        require(os.name != "posix" or not private.stat().st_mode & 0o077, "SIGNATURE_PRIVATE_MODE")
        der = receipt_openssl("pkey", "-in", str(private), "-pubout", "-outform", "DER")
        pin = sha(der)
        require(pin not in {anchor, *(r["public"] for r in rows)}, "SIGNATURE_KEY_REUSED")
        path = folder/(pin+".der")
        put(path, public_der(der, pin), mode=0o644)
        identity.custody(path)
        rows.append(dict(previous=previous, public=pin, restore=restore, plans=sorted(plans[anchor]-frozen)))


def module_mounts(policy, paths, *, destination=None):
    """Replay the installer's custody checks without requiring empty writable volumes."""
    from tools.module_release import frame_spec, install_operation, public_output
    records = {}
    for module, profile in policy["modules"].items():
        if not profile.get("install",{}).get("binds"):
            continue
        installed = identity.read(identity.EXECUTOR/"state"/("module-"+module+".installed"))
        stamp = installed["planSha256"]
        require(identity.HEX.fullmatch(stamp), "INSTALL_POINTER_DRIFT")
        plan = identity.read(Path(profile["journal"])/stamp/"plan.json")
        require(identity.digest(plan) == stamp and plan["operation"] == "module-install"
                and plan["module"] == profile["module"] == module, "INSTALL_POINTER_DRIFT")
        section = frame_spec.install_section(profile["install"])
        binds, facts = section["binds"], plan["preconditions"]["bindCustody"]
        require(len(facts) == len(binds), "INSTALL_MOUNT_DRIFT")
        current, expected = identity.installed_mounts(profile, stamp, facts, destination=destination is not None)
        uid, *groups = section["user"].split(":")
        physical = []
        with public_output.scope(profile, key_path=policy["fingerprintKeyFile"]):
            require(public_output.profile_binding(profile,plan) == plan["profileSha256"], "MODULE_PROFILE_DRIFT")
            for original, bind, old in zip(binds, current, expected, strict=True):
                path = Path(bind["source"])
                require(any(path.is_relative_to(root) for root in paths) and path.resolve(strict=True) == path,
                        "EXTERNAL_BIND")
                _, actual = frame_spec.bind_facts(bind, section["bindRoots"], profile=profile,
                    writable_uid=int(uid), writable_groups=set(map(int,groups+section["groupAdd"])))
                dev, ino = actual["dev"], actual["ino"]
                if bind != original:
                    # Check the plan's original HMAC before deriving the expectation for this rotation.
                    require(install_operation.public_pin(original, dict(old, sha256=original["sha256"])) == old,
                            "INSTALL_MOUNT_DRIFT")
                    old = install_operation.public_pin(bind, dict(old, sha256=bind["sha256"]))
                require(install_operation.public_pin(bind,actual) == (
                    dict(old,dev=dev,ino=ino) if destination else old), "INSTALL_MOUNT_DRIFT")
                physical.append([dev,ino])
        if destination:
            pin, machine, _ = destination
            records[module] = dict(source=identity.digest([pin,machine,stamp,binds,facts]),physical=physical)
    return records


def gateway_rows(name):
    """Small pages of one revision. etcdctl shares the memory limit of etcd, so one large answer can kill both."""
    rows, start, options, total = {}, "/apisix/", [], None
    while True:
        page = json.loads(command("docker","exec",name,"etcdctl","get",start,"/apisix0","--limit=16",*options,
                                  "-w","json",wait=True))
        before = len(rows)
        rows.update((row["key"],row["value"]) for row in page.get("kvs",[]))
        if total is None:
            total, options = int(page.get("count",0)), ["--rev="+str(page["header"]["revision"])]
        if not page.get("more"):
            break
        require(len(rows) > before, "GATEWAY_PARTIAL")
        # The next page repeats the last key, since an argument cannot carry the byte after it.
        start = base64.b64decode(page["kvs"][-1]["key"]).decode()
    require(rows and len(rows) == total, "GATEWAY_PARTIAL")
    return rows


def catalog_pair(site):
    """The pair belongs to its timer, outside the platform restart generation."""
    if "liveCatalog" not in site:
        return {}
    from tools.site_profile import catalogues
    config = catalogues.configuration(site)
    require(config["gateway"]["installation"] == site["access"]["installationId"]
            and live.read(live.REQUEST) == live.read(live.CURRENT) == config, "CATALOG_DRIFT")
    pair = {}
    for name in (bridge.GW, bridge.f.APP):
        cid = command("docker", "inspect", "-f", "{{.Id}}", name)
        require(identity.HEX.fullmatch(cid), "CONTAINER_DRIFT")
        if not bridge.inspect(config, name):
            raise TimeoutError
        pair[name] = cid
    return pair


def catalogue(root, *, verify=False, locked=False):
    """Pin running images, six databases, live publication and storage, not a kit preview."""
    if not locked:
        with ExitStack() as stack:
            sources = [dict(executorRoot=identity.EXECUTOR)]
            identity.reserve(lambda: stack.enter_context(identity.release_locks(sources)),
                             wait=not verify)
            return catalogue(root, verify=verify, locked=True)
    from tools.module_release import instance
    from tools.site_profile import keycloak, d213
    batch = read_json(root/"servizi/live/d213.json")
    delivery = read_json(Path("/opt")/(root.name+"-media")/"servizi.json")
    current_mirror = mirror(root, batch, delivery, verify=verify)
    peer = batch["instanceReceipt"]
    cid = peer["postgresCid"]
    services = batch["recovery"]["services"]
    generation = release_generation()
    policy = identity.read(identity.EXECUTOR/"profile.json")
    keys, _ = receipt_material(policy)
    expected, parked = generation["active"], generation["retained"]
    site = read_json(root/"inbox/sito.json")
    pair = catalog_pair(site)
    require({r["name"] for r in services.values()} == expected.keys()
            and not pair.keys() & (expected.keys() | parked.keys()), "DEDICATED_ENGINE")
    expected = expected | pair
    names = set(expected)
    require(names | parked.keys() == set(command("docker","ps","-a","--format","{{.Names}}").splitlines())
            and command("docker","info","-f","{{.DockerRootDir}}") == ENGINE[1], "DEDICATED_ENGINE")
    for name, old in parked.items():
        fmt = '[{{json .Id}},{{json .State.Status}},{{json .HostConfig.RestartPolicy.Name}},{{json .NetworkSettings.Networks}}]'
        current, status, restart, networks = json.loads(command("docker","inspect","-f",fmt,name))
        require(current == old and status == "exited" and restart == "no" and not networks, "CONTAINER_DRIFT")
    from tools.platform_restart.profile import wait_mount
    waits = attese.sources(root, services)
    images, volumes = {}, set()
    for name in sorted(names):
        fields = '[{{json .Id}},{{json .Image}},{{json .Mounts}},{{json .State.Running}},{{json .HostConfig.RestartPolicy.Name}}]'
        current, image, mounts, running, restart = json.loads(command("docker","inspect","-f",fields,name))
        require(current == expected[name] and restart == "no", "CONTAINER_DRIFT")
        if not running:
            raise TimeoutError
        if name in pair:
            role = "gateway" if name == bridge.GW else "fence"
            require(image == json.loads(site["liveCatalog"])[role]["image"], "CONTAINER_DRIFT")
        images[name] = image
        for role, source in waits.items():
            if name == services[role]["name"]:
                wait_mount(role, source, mounts)
            else:
                require(all(m.get("Source") != source for m in mounts), "SHARED_WAIT_DIRECTORY")
        for mount in mounts:
            if mount["Type"] == "volume":
                volumes.add(mount["Name"])
            elif mount["Type"] == "bind":
                source = Path(mount["Source"]).resolve(strict=True)
                require(covered(source, root, [live.TIMER] if name in pair else []), "EXTERNAL_BIND")
            else:
                require(mount["Type"] == "tmpfs", "EXTERNAL_MOUNT")
    require(site["postgres"]["volume"] in volumes and volumes == set(command("docker","volume","ls","-q").splitlines())
            and set(batch["receipts"]) == set(d213.MODULES)
            and instance.system_id(peer, cid) == peer["system"], "A5_DATABASES")
    databases = {r["database"] for r in batch["receipts"].values()}
    if site["access"]["iamKind"] == "keycloak-ouf":
        keycloak.verify(site, peer)
        databases.add(keycloak.DATABASE)
    for db in databases:
        require(campione.sql(peer, db, "SELECT current_database()", db).decode() == db, "DB_MISSING")
    gateway = gateway_rows(services["etcd"]["name"])
    versions = {name:m.checked_file(Path(name)) for name in m.BINARIES}
    require(sha(canonical(versions)) == read_json(m.STATE)["done"]["docker"], "RUNTIME_VERSION")
    require(site["access"]["installationId"] == root.name, "A5_GENERATION")
    return dict(generation=generation, policySha256=identity.digest(policy), receiptKeysSha256=identity.digest(keys),
                **({"catalogPair":pair} if pair else {}), images=images, databases=sorted(databases), system=peer["system"],
                mirror=current_mirror, waitSources=waits,
                gateway=sha(canonical(sorted(gateway.items()))),
                public=digest_file(root/"public/apisix.yaml"))


def companions(enabled):
    return [u for u in enabled if u != BOOT and not u.startswith(BACKUP)]


def wake(enabled, locks=None):
    command("systemctl","start","containerd.service","docker.service", wait=True)
    command("/usr/local/sbin/ouf-accendi", timeout=3600, locks=locks)
    auxiliaries(enabled)


class IncompleteCoverage(BlockingIOError):
    def __init__(self, units):
        self.units = units
        super().__init__("INCOMPLETE_COVERAGE")


def settled(unit):
    """A finished oneshot is inactive by design. Its last result is the proof."""
    rows = dict(line.split("=", 1) for line in command(
        "systemctl", "show", unit, "-p", "ActiveState", "-p", "Type", "-p", "Result").splitlines() if "=" in line)
    return rows.get("ActiveState") == "active" or (
        rows.get("ActiveState") == "inactive" and rows.get("Type") == "oneshot" and rows.get("Result") == "success")


def auxiliaries(enabled, *, pending=None):
    missing = []
    for unit in companions(enabled):
        try:
            if pending is None or unit in pending:
                command("systemctl", "start", unit, wait=True, timeout=90)
            if settled(unit):
                continue
        except (OSError, subprocess.SubprocessError, Held):
            pass
        missing.append(unit)
    if missing:
        raise IncompleteCoverage(missing)


def resume(locks=None):
    from tools.platform_restart.identity import maintenance_lock
    if not RESUME.exists():
        return
    marker = read_json(RESUME)
    if isinstance(marker,dict) and marker["phase"] not in ("COPY","WAKE"):
        raise BlockingIOError
    if locks is None:
        with maintenance_lock(site=True) as owned:
            return restart_until_ready(owned)
    restart_until_ready(locks)


def current_boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip() if os.name == "posix" else None


def restart_until_ready(locks):
    delay = 30
    while RESUME.exists():
        try:
            custody(RESUME)
            marker = read_json(RESUME)
            enabled = marker if isinstance(marker,list) else marker["enabled"]
            if isinstance(marker,list) or marker["phase"] == "COPY":
                try:
                    ripresa.transition(RESUME, "WAKE", since=time.time(), failure=None)
                except OSError:
                    # Anche con il disco pieno la piattaforma deve riaccendersi.
                    print("Fase di riaccensione non registrata", file=sys.stderr)
            recovery.COPY_PAUSE.unlink(missing_ok=True)
            # Il registro salute è nell'archivio. Solo a tar chiuso può tornare
            # a scrivere, anche se wake deve ancora riprovare per ore.
            retry_units = isinstance(marker, dict) and marker.get("pending") and marker["boot"] == current_boot()
            if not retry_units and "ouf-salute.timer" in enabled:
                try:
                    command("systemctl", "start", "ouf-salute.timer", wait=True, timeout=15)
                except Exception:
                    # Non subordinare la riaccensione al monitor. wake riprova
                    # anche il timer insieme agli altri servizi.
                    print("Timer salute in attesa di riavvio", file=sys.stderr)
            if retry_units:
                auxiliaries(enabled, pending=marker["pending"])
            elif recovery.stopping(identity.RECEIPTS):
                # Anche lo spegnimento esplicito ha bisogno del motore.
                command("systemctl","start","containerd.service","docker.service", wait=True)
                auxiliaries(enabled)
            else:
                wake(enabled, locks)
            ripresa.transition(RESUME, "IDLE", woken=True)
        except IncompleteCoverage as exc:
            ripresa.transition(RESUME, "WAKE", failure=str(exc), pending=exc.units, boot=current_boot())
            raise
        except Exception as exc:
            safe = isinstance(exc,WakeFailure) or (isinstance(exc, Held)
                                                  and re.fullmatch("[A-Z0-9_]{1,64}",str(exc)))
            reason = str(exc) if safe else type(exc).__name__
            try:
                ripresa.transition(RESUME, "WAKE", failure=reason)
            except Exception:
                print("Scrittura esito riaccensione non riuscita", file=sys.stderr)
            print("Riaccensione in attesa", type(exc).__name__, "nuovo tentativo fra", delay, "s",
                  file=sys.stderr, flush=True)
            time.sleep(delay)
            delay = min(900, delay*2)


def revision():
    code = Path(__file__).resolve().parents[2]
    git = ("/usr/bin/git", "--no-optional-locks", "-C", str(code))
    commit = command(*git,"rev-parse","HEAD")
    require(re.fullmatch("[a-f0-9]{40}",commit) and not command(
        *git,"status","--porcelain","--","scripts","tools","contracts"), "DEPLOY_REVISION")
    return commit


def executables(gen, machine):
    base = Path(__file__).resolve().parents[2]
    from scripts.a5.consegna import encode
    files = {f"opt/{gen}-deploy/{path}":digest_file(base/path) for path in (
        "scripts/a5/machine.py", "scripts/a5/install-docker.sh", "scripts/a5/ripristina.py",
        "scripts/a5/sito_freddo.py", "scripts/a5/attese.py", "scripts/a5/ripresa.py", "tools/capture/cold.py")}
    files[f"opt/{gen}-media/macchina.json"] = sha(encode(machine))
    # cold.inspect verifica gli archivi nel flusso decifrato, prima di
    # estrarre. runtime_args presuppone invece che i media siano sul disco.
    if "packages" in machine:
        directory = f"opt/{gen}-media/pacchetti"
        require(machine["paths"]["bundle"] == "/"+directory, "A5_MACHINE")
        for name, pin in machine["packages"].items():
            files[f"{directory}/{name}.deb"] = pin["sha256"]
        for name in ("docker", "containerd"):
            files[f"{directory}/{name}.tgz"] = machine[name]["sha256"]
    return files


def transfer(machine, origin):
    plan = m.seed.digest(m.seed.canonical([origin,machine]))
    root = Path(machine["paths"]["root"])
    require(read_json(m.STATE)["plan"] == read_json(root/"machine.json")["plan"] == plan, "MACHINE_PLAN")
    return dict(origin=origin,plan=plan)


def backup(cfg, folder):
    gen = cfg["generation"]
    root = generation(gen)
    private_dir(root)
    info = roots(gen)
    info["backup"] = {k:cfg[k] for k in ("generation","sample","recipients","keep","minFreeMiB")}
    if cfg.get("nightly") is True:
        info["backup"]["nightly"] = True
    media = Path(info["paths"][0])
    machine = read_json(media/"macchina.json")
    revision_id = revision()
    base = read_json(media/"ingressi/a2Base.json")
    if revision_id != base["commit"]:
        from tools.module_release.aggiorna import realign
        installed = identity.read(identity.EXECUTOR/"profile.json")
        require(installed == realign(installed, base, dict(base,commit=revision_id)), "DEPLOY_REVISION")
    require(not Path("/etc/ouf/r3-cert-renewal").exists(), "R3_EXCLUDED")
    m.validate(machine)
    require(machine["generation"] == gen, "A5_PROFILE")
    info.update(machine=machine, revision=revision_id, executables=executables(gen,machine),
                transfer=transfer(machine,m.Host(machine).machine))
    site = read_json(root/"inbox/sito.json")
    require(machine["iamKind"] == site["access"]["iamKind"], "A5_PROFILE")
    require(("liveCatalog" in site) == (live.TIMER in info.get("enabled", []))
            == (live.TIMER in info.get("units", [])), "A5_CATALOG_TIMER")
    for name in (*m.material_groups(machine["iamKind"], meaning=machine.get("meaningVerification", False)), "ca.pem", "truststore",
                 "servizi/etcd-data/member/snap/db", "servizi/live/d213.json"):
        require((root/name).is_file() and not (root/name).is_symlink(), "MISSING_MATERIAL")
    if machine["iamKind"] == "existing-iam":
        info["iam"] = iam_inventory(site["access"]["certificates"]["iam"])
        info["executables"].update(archived_iam(info))
    store = site["access"]["storage"]
    require(Path(store["root"]).is_relative_to(root) and
            any((Path(store["root"])/store["dataDir"]).iterdir()), "MISSING_STORAGE")
    require(not RESUME.exists(), "RESUME_SITE_FIRST")
    measured = catalogue(root)
    sample = cfg["sample"]
    if sample is None:
        sample = campione.choose(read_json(root/"servizi/live/d213.json"))
    info.update(generation=gen, sample=sample, account=m.accounts(machine, True),
                catalogue=measured, witnesses=campione.measure(root, sample))
    require(info["account"], "ACCOUNTS")
    # Refuse the outage if even the allocated source blocks would consume the reserve.
    size = int(command("du","-scx","-B1","--",*info["paths"],timeout=1800).splitlines()[-1].split()[0])
    require(shutil.disk_usage(folder.parent).free > size + (cfg["minFreeMiB"] << 20), "CAPTURE_FREE_SPACE")
    pin = stopped_copy(cfg, folder, info)
    cold.verify_archives(folder, pin)
    return pin


def settle(timers):
    """A timer job may already be running. Its timer is stopped and the site still runs, so waiting is free."""
    limit = time.monotonic()+LOCK_WAIT
    for unit in timers:
        while command("systemctl","show",unit[:-6]+".service","-p","ActiveState","--value") not in ("inactive", "failed"):
            if time.monotonic() >= limit:
                raise TimeoutError
            time.sleep(1)


def verify_awake(root, info):
    """The archive is complete and the site just restarted. A slow first answer must not discard the copy."""
    limit = time.monotonic()+VERIFY_WAIT
    while True:
        try:
            return verify_site(root, info, restoring=False)
        except (TimeoutError, ConnectionError, subprocess.TimeoutExpired) as exc:
            if time.monotonic() >= limit:
                raise
            print("Controllo dopo la riaccensione in attesa", type(exc).__name__, file=sys.stderr, flush=True)
            time.sleep(5)


def stopped_copy(cfg, folder, info):
    try:
        with ExitStack() as stack:
            locks = identity.reserve(lambda: stack.enter_context(identity.maintenance_lock(site=True)),
                                     wait=True, timeout=LOCK_WAIT)
            pin = capture_locked(cfg, folder, info, locks)
            # Il rilascio successivo può partire solo dopo la seconda misura.
            verify_awake(generation(info["generation"]), info)
            return pin
    except (MirrorBusy, IncompleteCoverage):
        raise
    except BlockingIOError:
        # Il timer potrebbe avere acquisito i blocchi fra misura e prenotazione.
        # Una transizione già registrata mantiene la stessa scadenza di rinvio.
        check_mirror(info)
        print("Manutenzione occupata, copia rinviata", file=sys.stderr)
        raise


def check_mirror(info):
    if "catalogue" in info:
        root = generation(info["generation"])
        batch = read_json(root/"servizi/live/d213.json")
        current = mirror(root, batch, read_json(Path(info["paths"][0])/"servizi.json"))
        if current != info["catalogue"]["mirror"]:
            raise MirrorBusy


def capture_locked(cfg, folder, info, locks):
    enabled = info["enabled"]
    recovery.reconcile_stops(identity.RECEIPTS)
    require(not recovery.stopping(identity.RECEIPTS), "STOP_REQUESTED")
    check_mirror(info)
    excluded = []
    if "catalogue" in info:
        measured = info["catalogue"]
        if release_generation() != measured["generation"]:
            raise BlockingIOError("GENERATION_CHANGED")
        policy = identity.read(identity.EXECUTOR/"profile.json")
        if identity.digest(policy) != measured["policySha256"]:
            raise BlockingIOError("POLICY_CHANGED")
        info["receiptKeys"], excluded = receipt_material(policy)
        require(identity.digest(info["receiptKeys"]) == measured["receiptKeysSha256"], "SIGNATURE_INVENTORY")
        if "revision" in info:
            require(policy["commit"] == info["revision"], "DEPLOY_REVISION")
            info["rescue"] = materials(info)
        module_mounts(policy,info["paths"])
        excluded = [*excluded, *measured["waitSources"].values()]
    # Anche un rilascio interrotto può avere un giornale aperto senza un processo.
    command("/usr/local/sbin/ouf-spegni","--prova",timeout=600,locks=locks)
    ripresa.transition(RESUME, "COPY", enabled=enabled, generation=info.get("generation"))
    begin = time.monotonic()
    stopped = sealed = None
    try:
        timers = [u for u in enabled if u.endswith(".timer")]
        if timers:
            command("systemctl","stop",*timers)
            settle(timers)
        if live.TIMER in enabled:
            pair = catalog_pair(read_json(generation(info["generation"])/"inbox/sito.json"))
            require(pair and pair == info["catalogue"]["catalogPair"], "CONTAINER_DRIFT")
            command("docker", "stop", pair[bridge.GW], pair[bridge.f.APP])
        sockets = [u for u in enabled if u.endswith(".socket")]
        if sockets:
            command("systemctl","stop",*sockets)
            command("systemctl","stop",*(u[:-7]+".service" for u in sockets))
        command("/usr/local/sbin/ouf-spegni", timeout=3600, locks=locks)
        require(not command("docker","ps","-q"), "WRITER_RUNNING")
        command("systemctl","stop",*companions(enabled),"docker.service","containerd.service")
        os.sync()
        stopped = time.monotonic()
        pin = cold.seal(folder, cfg, info, lambda sink: cold.pack(info["paths"], sink, exclude=excluded),
                        defer_verification=True)
        sealed = time.monotonic()
        return pin
    finally:
        resume(locks)
        if sealed is not None:
            end = time.monotonic()
            print(f"Copia A5 · arresto {stopped-begin:.2f}s · archivio {sealed-stopped:.2f}s · "
                  f"riavvio {end-sealed:.2f}s · fermo complessivo {end-begin:.2f}s", file=sys.stderr)


def verify_site(root, data, *, restoring=True):
    require(catalogue(root, verify=restoring, locked=not restoring) == data["catalogue"], "CATALOGUE_DRIFT")
    campione.compare(data["witnesses"], campione.measure(root, data["sample"]))


def verify_public(root, machine, services):
    settings = services.get("tls", {})
    if settings.get("profilo") != "catena-fornita":
        return
    from scripts.a5 import caddy
    try:
        leaf = caddy.active_leaf(root/"servizi/caddy/attivo.pem")
    except (OSError, ValueError):
        raise Held("RESTORE_TLS_PAIR") from None
    address = machine["address"].split("/")[0]
    names = [settings["api"]]
    if machine["iamKind"] == "keycloak-ouf":
        names.append(settings["iam"])
    for name in names:
        try:
            caddy.check_peer(address, name, expected=leaf)
        except ssl.SSLCertVerificationError as error:
            code = getattr(error, "verify_code", None)
            if code == 10:
                raise Held("RESTORE_TLS_EXPIRED") from None
            if code == 62:
                raise Held("RESTORE_TLS_NAME") from None
            raise Held("RESTORE_TLS_CHAIN") from None
        except ssl.SSLError:
            raise Held("RESTORE_TLS_CHAIN") from None
        except ValueError:
            raise Held("RESTORE_TLS_DIFFERENT") from None
    warning = caddy.renewal_warning(settings)
    if warning:
        print(warning, file=sys.stderr, flush=True)


def prepare_machine(machine, expected, journal):
    host = m.Host(machine)
    state = dict(done={}, pending="pacchetti")
    host.preflight(state)
    def install():
        host.execute("pacchetti")
        require(host.observe("pacchetti"), "PACKAGES_INCOMPLETE")
    journal.step("packages", install)
    def accounts():
        m.accounts(machine, True, apply=True, expected=expected)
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


def inventory(data):
    gen = data["generation"]
    require(data["paths"] == selected(gen, data["units"]) and BOOT in data["enabled"]
            and set(data["enabled"]) <= set(data["units"]), "A5_PATHS")
    require(data["backup"]["generation"] == gen and data["backup"]["sample"] in (None, data["sample"]),
            "BACKUP_GENERATION")
    databases = data["catalogue"]["databases"]
    catalogue = data["catalogue"]
    require((live.TIMER in data["units"]) == (live.TIMER in data["enabled"]) ==
            ("catalogPair" in catalogue) == data["machine"].get("meaningVerification", False), "A5_CATALOG_TIMER")
    if "catalogPair" in catalogue:
        pair = catalogue["catalogPair"]
        require(set(pair) == {bridge.GW, bridge.f.APP} and pair.keys() <= catalogue["images"].keys()
                and all(identity.HEX.fullmatch(cid) for cid in pair.values()), "CONTAINER_DRIFT")
    require(isinstance(catalogue.get("generation"),dict)
            and identity.HEX.fullmatch(catalogue.get("policySha256",""))
            and isinstance(data.get("receiptKeys"),dict)
            and identity.digest(data["receiptKeys"]) == catalogue.get("receiptKeysSha256"),
            "SIGNATURE_INVENTORY")
    if "rescue" in data:
        require(("iam" in data) == (data["machine"]["iamKind"] == "existing-iam"), "IAM_INVENTORY")
        require(data["rescue"] == materials(data), "RESCUE_INVENTORY")
        verify_signatures(data["rescue"], data["receiptKeys"])
    kind = data["machine"]["iamKind"]
    local = kind == "keycloak-ouf"
    require(kind in ("keycloak-ouf","existing-iam") and len(set(databases)) == 5 + int(local)
            and ("ouf_iam" in databases) == local and data["catalogue"]["images"],
            "A5_DATABASES")
    campione.compare(data["witnesses"], data["witnesses"])


NOTICE, ISSUE = ripresa.NOTICE, ripresa.ISSUE
RULES = Path("/var/lib/ouf-ripristino.nft")


def notice(path, pending):
    from tools.site_profile.foundation import put
    if pending:
        path.parent.mkdir(mode=0o755, exist_ok=True)
        sync_dir(path.parent.parent)
        put(path, ("OUF - ricostruzione in corso. Ripresa automatica. Se manca il supporto protetto, "
                   "ripristinare il montaggio nello stesso percorso.\n").encode(), mode=0o644)
    elif path.exists():
        path.unlink()
        sync_dir(path.parent)


def ingress(root, closed):
    """Blocca prima del DNAT anche Caddy. I controlli dal sito restano locali."""
    from tools.site_profile.foundation import put
    drop = UNITS/"docker.service.d/90-ouf-ripristino.conf"
    destroy = "destroy table inet ouf_ripristino"
    if closed:
        site = read_json(root/"inbox/sito.json")
        ports = {site["gatewayPort"]}
        if site["access"]["iamKind"] == "keycloak-ouf":
            ports.add(site["iamPort"])
        if "caddy" in site["recovery"]:
            ports.update((80,443))
        require(all(type(p) is int and 0 < p <= 65535 for p in ports), "INGRESS_PORT")
        rules = (destroy+"\ntable inet ouf_ripristino {\n"
                 " chain ingresso { type filter hook prerouting priority -310; policy accept;\n"
                 '  iifname != "lo" fib daddr type local tcp dport { '
                 + ", ".join(map(str,sorted(ports)))+" } drop\n }\n}\n")
        put(RULES,rules.encode())
        drop.parent.mkdir(mode=0o755,exist_ok=True)
        sync_dir(UNITS)
        put(drop,f"[Service]\nExecStartPre=/usr/sbin/nft -f {RULES}\n".encode(),mode=0o644)
        command("/usr/sbin/nft","-f",str(RULES))
    else:
        drop.unlink(missing_ok=True)
        sync_dir(drop.parent)
        command("systemctl","daemon-reload")
        command("/usr/sbin/nft",destroy)
        RULES.unlink(missing_ok=True)
        sync_dir(RULES.parent)


def cleanup_finished(pin):
    if not os.path.lexists(JOURNAL):
        return False
    custody(JOURNAL)
    journal = read_json(JOURNAL)
    require(journal["binding"][:2] == [pin,digest_file(Path("/etc/machine-id"))], "OTHER_OR_FINISHED_RESTORE")
    if journal["finished"] is not True:
        return False
    require(journal["pending"] is None, "RESTORE_INCOMPLETE")
    notice(ISSUE, False)
    notice(NOTICE, False)
    return True


def destination(data):
    inventory(data)
    require(data.get("revision") == revision(), "DEPLOY_REVISION")
    verify_iam(data)
    gen = data["generation"]
    root = generation(gen)
    machine = data["machine"]
    require(data.get("executables") == (archived_iam(data) | executables(gen,machine)), "DEPLOY_EXECUTABLES")
    m.validate(machine)
    require(machine["generation"] == gen and machine["paths"]["root"] == str(root), "A5_MACHINE")
    paths = list(map(Path, data["paths"]))
    for p in paths:
        require(p.parent.resolve() == p.parent, "TARGET_LINK")
    machine_id = digest_file(Path("/etc/machine-id"))
    if not os.path.lexists(JOURNAL):
        require(not list(Path("/srv").glob("*/machine.json")) and not any(p.name != ripresa.UNIT for p in UNITS.glob("ouf-*"))
                and not list(Path("/opt").glob("*-media")), "SITE_EXISTS")
        require(not any(os.path.lexists(p) for p in [*paths, STAGE]), "SITE_EXISTS")
        m.runtime({}, False)
        m.account_ids(machine, data["account"], False)
        m.accounts(machine, False)
    else:
        custody(JOURNAL)
    return gen, root, machine, paths, machine_id


def preflight(data, tar):
    require("rescue" in data, "RESCUE_INVENTORY")
    require(not os.path.lexists(JOURNAL), "RESTORE_IN_PROGRESS")
    _, _, machine, paths, _ = destination(data)
    m.host_requirements(machine)
    require(shutil.disk_usage(STAGE.parent).free > tar.size + (data["backup"]["minFreeMiB"] << 20),
            "RESTORE_SPACE")
    for path in paths:
        parent = next(p for p in path.parents if p.exists())
        require(parent.stat().st_dev == STAGE.parent.stat().st_dev and os.access(parent, os.W_OK),
                "RESTORE_FILESYSTEM")
    for tool in ("openssl", "tar", "systemctl"):
        require(shutil.which(tool), "RESTORE_TOOLS")
    require(shutil.which("nft") or "nftables" in machine["packages"], "RESTORE_TOOLS")
    require(not any(os.path.lexists(p) for p in data["receiptKeys"] if p != "transitions"),
            "SIGNATURE_PATH")


def restore(data, tar, pin, schedule, *, arm=None):
    gen, root, machine, paths, machine_id = destination(data)
    if arm:
        arm()
    journal = cold.begin(JOURNAL, pin, [*paths, STAGE], machine_id)
    notice(ISSUE, True)
    notice(NOTICE, True)
    def extract():
        if os.path.lexists(STAGE):
            private_dir(STAGE)
            shutil.rmtree(STAGE)
        require(shutil.disk_usage(STAGE.parent).free > tar.size, "RESTORE_SPACE")
        STAGE.mkdir(mode=0o700)
        cold.extract(tar, STAGE)
    journal.step("extract", extract)
    def move(p):
        p.parent.mkdir(mode=0o755, exist_ok=True)
        m.seed.trusted(p.parent)
        journal.move(STAGE/p.relative_to(p.anchor), p)
    move(paths[0])
    require(read_json(paths[0]/"macchina.json") == machine, "A5_MACHINE")
    if "accounts" not in journal.state["done"]:
        if journal.state["pending"] != "accounts":
            m.accounts(machine, False)
        prepare_machine(machine, data["account"], journal)
    for p in paths[1:]:
        move(p)
    require(transfer(machine, data["transfer"]["origin"]) == data["transfer"], "MACHINE_PLAN")
    def rebind():
        policy = identity.read(identity.EXECUTOR/"profile.json")
        require(identity.digest(policy) == data["catalogue"]["policySha256"], "MODULE_PROFILE_DRIFT")
        restore_keys(policy,data["receiptKeys"])
        journal.state["receiptTransitions"] = deepcopy(data["receiptKeys"].get("transitions", {}))
        save(JOURNAL, journal.state)
        require(release_generation() == data["catalogue"]["generation"], "GENERATION_CHANGED")
        attese.recreate(root, data["catalogue"]["waitSources"])
        journal.state["mounts"] = module_mounts(policy,paths,destination=journal.state["binding"])
    journal.step("mounts",rebind)
    # Prima di avviare il motore chiudiamo anche i port forwarding. Al reboot
    # Docker reinstalla il filtro prima di partire. Nessuna unità del sito è
    # abilitata finché il confronto non ha una ricevuta persistente.
    if "verified" not in journal.state["done"]:
        ingress(root, True)
    if machine["iamKind"] == "existing-iam":
        site = read_json(root/"inbox/sito.json")
        require(site["access"]["certificates"]["iam"] == {k:v["path"] for k,v in data["iam"].items()},
                "IAM_INVENTORY")
        verify_iam(data, restored=True)
    journal.step("services", lambda: activate(machine, data["enabled"]))
    journal.step("iam-probe", lambda: attese.shared_probe(root, data["catalogue"]["generation"], command))
    try:
        pending = journal.state.get("coverage")
        if pending and pending["boot"] == current_boot():
            auxiliaries(data["enabled"], pending=pending["units"])
        else:
            wake(data["enabled"])
    except IncompleteCoverage as exc:
        journal.state["coverage"] = dict(boot=current_boot(), units=exc.units)
        save(JOURNAL, journal.state)
        raise
    if journal.state.pop("coverage", None):
        save(JOURNAL, journal.state)
    journal.step("verified", lambda: verify_site(root, data))
    def signing():
        policy = identity.read(identity.EXECUTOR/"profile.json")
        require(identity.digest(policy) == data["catalogue"]["policySha256"], "MODULE_PROFILE_DRIFT")
        try:
            rotate_receipts(journal, policy)
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            raise
        except OSError as error:
            raise BlockingIOError("SIGNING_KEY_PENDING") from error
    journal.step("signing", signing)
    require(release_generation() == data["catalogue"]["generation"], "GENERATION_CHANGED")
    journal.step("schedule", lambda: schedule(data["backup"]))
    def publish():
        verify_public(root, machine, read_json(paths[0]/"servizi.json"))
        command("systemctl","enable",*data["enabled"])
        ingress(root, False)
        os.sync()
    journal.step("publish", publish)
    if STAGE.exists():
        for path in sorted(STAGE.rglob("*"),reverse=True):
            path.rmdir()
        STAGE.rmdir()
    journal.state["transfer"] = data["transfer"]
    journal.finish()
    cleanup_finished(pin)
