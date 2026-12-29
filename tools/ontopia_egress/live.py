"""Optional live catalogs. Run from the immutable deploy release with Gateway on PYTHONPATH."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys

from tools.cert_autorenew import adapters
from . import certificates, fence as f, gateway, private_bridge as net

ROOT = net.ROOT
CURRENT, PREVIOUS, PENDING = (ROOT/(k+".json") for k in ("current", "previous", "pending"))
UNIT = "ouf-live-catalog"
TIMER = UNIT+".timer"
MARKER = ROOT/"owner.json"


def read(path):
    def unique(pairs):
        f.require(len(dict(pairs)) == len(pairs), "duplicate key")
        return dict(pairs)
    f.require(path.stat().st_size <= 262144, "configuration too large")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def units():
    from tools import materialize_live_catalog
    deploy = Path(__file__).resolve().parents[2]
    bundle = Path(materialize_live_catalog.__file__).resolve().parents[1]
    for path in (deploy, bundle):
        f.require(re.fullmatch(r"/[A-Za-z0-9._/-]+", str(path)), "release path")
    return {f.UNITS/(UNIT+".service"): f"""[Unit]
Description=Refresh optional live catalog bridge and certificates
ConditionPathExists={MARKER}

[Service]
Type=oneshot
WorkingDirectory={deploy}
Environment=PYTHONPATH={bundle}
ExecStart=/usr/bin/python3 -B -m tools.ontopia_egress.live refresh
UMask=0077
TimeoutStartSec=90
""".encode(), f.UNITS/TIMER: b"""[Unit]
Description=Optional live catalogs

[Timer]
OnBootSec=5s
OnUnitInactiveSec=10s
AccuracySec=1s

[Install]
WantedBy=timers.target
"""}


def owner():
    if not ROOT.exists():
        return None
    f.require(ROOT.resolve() == ROOT and ROOT.stat().st_uid == 0 and not ROOT.stat().st_mode & 0o077
              and MARKER.is_file() and not MARKER.is_symlink(), "occupied installation")
    config = read(MARKER)
    gateway.plan(config)
    return config


def preflight(config, previous):
    gateway.plan(config)
    g = config["gateway"]
    if previous:
        f.require(config["bridge"] == previous["bridge"] and g == previous["gateway"]
                  and config["fence"]["tlsName"] == previous["fence"]["tlsName"],
                  "remove before changing identity")
    for path, data in units().items():
        f.require(not path.is_symlink() and (not path.exists() or previous and path.read_bytes() == data),
                  "foreign unit")
    for name in (net.GW, f.APP):
        f.require(not net.owned(name, config) or previous, "occupied name")
    f.require(not net.network(config) or previous, "occupied network")
    f.require(not f.owned_table() or previous, "occupied table")
    net.bridge_filter()
    site = json.loads(f.run("docker", "network", "inspect", g["network"]))[0]
    f.require(site["Driver"] == "bridge" and site["Internal"], "internal bridge required")
    for image in (g["image"], config["fence"]["image"]):
        f.run("docker", "image", "inspect", "--format", "{{.Id}}", image)
    gateway.project(config)
    return gateway.render(config)


def storage(config):
    for directory, uid in ((net.STATE, 10001), (net.QUOTA, config["gateway"]["uid"])):
        if not directory.exists():
            directory.mkdir(mode=0o700)
            os.chown(directory, uid, uid)
            if directory == net.QUOTA:
                adapters.atomic(directory/"window", b"0 0\n", uid)
        f.require(directory.resolve() == directory and directory.is_dir()
                  and directory.stat().st_uid == uid, "quota custody")
    adapters.guard(net.QUOTA/"window")


def ensure(config, force=None):
    try:
        net.prepare(config)
        proved = False

        def activate():
            nonlocal proved
            if proved:
                return
            net.activate(config)
            gateway.probe(config)
            proved = True

        certificates.renew(config, ROOT, activate, force)
        if not proved:
            net.activate(config)
        (ROOT/"alert").unlink(missing_ok=True)
        return proved
    except Exception:
        try:
            net.stop_port(config)
        finally:
            if not (ROOT/"alert").exists():
                print("AVVISO cataloghi dal vivo indisponibili, controllare recinto e rinnovo",
                      file=sys.stderr, flush=True)
                (ROOT/"alert").touch()
        raise


def verify(config, *, probe=True):
    for path, data in units().items():
        f.require(path.read_bytes() == data, "unit drift")
    for verb in ("is-active", "is-enabled"):
        f.run("systemctl", verb, TIMER)
    certificates.check(config, ROOT)
    certificates.confirmed(ROOT)
    f.require(not (ROOT/"alert").exists(), "catalog suspended")
    f.require((ROOT/"catalogs.json").read_text() == f.application_config(config["fence"]),
              "catalog drift")
    for path, data in gateway.project(config).items():
        f.require((gateway.SEMANTIC/path).read_bytes() == data, "semantic projection drift")
    for path, data in gateway.render(config).items():
        f.require((ROOT/path).read_bytes() == data, "gateway configuration drift")
    active = net.verify(config)
    if probe:
        gateway.probe(config)
    return dict(verified=True, destinations=active)


def deploy(config, runtime):
    storage(config)
    net.network(config, create=True)
    policy = config["settings"]
    if policy is not None:
        adapters.save(ROOT/"certificate-settings.json", policy)
    else:
        (ROOT/"certificate-settings.json").unlink(missing_ok=True)
    data = f.application_config(config["fence"])
    spec = ROOT/"catalogs.json"
    old = net.owned(f.APP, config)
    if old and (not spec.exists() or spec.read_text() != data or old["image"] != config["fence"]["image"]):
        f.run("docker", "rm", "-f", f.APP)
        old = None
    if not old:
        adapters.atomic(spec, data.encode(), 10001)
        (ROOT/"hosts").touch()
        (ROOT/"hosts").chmod(0o644)
        f.run(*net.port_command(config))
    gateway.install(config, runtime)
    for path, content in units().items():
        if not path.exists():
            adapters.atomic(path, content)
            path.chmod(0o644)
    f.run("systemctl", "daemon-reload")
    f.run("systemctl", "enable", "--now", TIMER)
    return verify(config, probe=not ensure(config))


def apply(config):
    previous = owner()
    old = read(CURRENT) if CURRENT.exists() else None
    runtime = preflight(config, previous)
    if not previous:
        ROOT.mkdir(mode=0o700)
        adapters.save(MARKER, config)
    adapters.save(PENDING, config)
    try:
        if not previous:
            certificates.initialize(config, ROOT)
        result = deploy(config, runtime)
    except Exception:
        if old and old != config:
            deploy(old, gateway.render(old))
            PENDING.unlink()
        elif not old:
            remove()
        raise
    if old and old != config:
        adapters.save(PREVIOUS, old)
    adapters.save(CURRENT, config)
    PENDING.unlink()
    return result


def remove():
    config = owner()
    if not config:
        return dict(removed=True)
    paths = units()
    for path, data in paths.items():
        f.require(not path.is_symlink() and (not path.exists() or path.read_bytes() == data), "foreign unit")
    if (f.UNITS/TIMER).exists():
        f.run("systemctl", "disable", "--now", TIMER)
    for name in (net.GW, f.APP):
        if net.owned(name, config):
            f.run("docker", "rm", "-fv", name)
    if net.network(config):
        f.run("docker", "network", "rm", f.NETWORK)
    if f.owned_table():
        f.run("nft", "delete", "table", "inet", f.TABLE)
    for path in paths:
        path.unlink(missing_ok=True)
    f.run("systemctl", "daemon-reload")
    shutil.rmtree(ROOT)
    return dict(removed=True, quotasPreserved=True)


def run(action, config=None, role=None):
    if action == "plan":
        return gateway.plan(config) if config != {} else dict(enabled=False)
    if action == "remove":
        return remove()
    if action == "apply":
        if config == {}:
            f.require(not owner(), "use remove to retire live catalogs")
            return dict(enabled=False)
        return apply(config)
    if not owner():
        f.require(action in ("refresh", "verify"), "absent")
        return dict(enabled=False)
    if action == "rollback":
        return apply(read(PREVIOUS))
    if PENDING.exists():
        if action == "refresh":
            return apply(read(CURRENT if CURRENT.exists() else PENDING))
        raise RuntimeError("interrupted apply")
    current = read(CURRENT)
    if action == "verify":
        return verify(current)
    ensure(current, role)
    return dict(active=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "verify", "rollback", "remove", "refresh", "renew"))
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    if args.action == "renew":
        if args.argument not in (certificates.SERVER, certificates.CLIENT):
            parser.error("certificate role required")
    elif (args.action in ("plan", "apply")) != bool(args.argument):
        parser.error("configuration only for plan/apply")
    if args.action == "plan":
        return run("plan", read(Path(args.argument)))
    import fcntl
    os.umask(0o077)
    f.require(os.geteuid() == 0, "root required")
    for name in ("DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        os.environ.pop(name, None)
    os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    with open("/run/"+f.UNIT+".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return run(args.action, read(Path(args.argument)) if args.action == "apply" else None,
                   args.argument if args.action == "renew" else None)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except Exception as error:
        sys.exit(f"Cataloghi dal vivo, operazione sospesa ({type(error).__name__})")
