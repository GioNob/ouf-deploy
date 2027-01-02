"""Solo sul banco QEMU ricerca-esterna. Eseguire come root con python3 -I -B."""
import argparse
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit
from uuid import UUID

GEN = Path("/srv/ouf-lab")
SITE = GEN/"inbox/sito.json"
MEDIA = Path("/opt/ouf-lab-media")
CODE = Path("/opt/ouf-lab-deploy")
ROOT = Path("/var/lib/ouf-ricerca")/GEN.name
OWNER = "seme.json"

if __name__ == "__main__":
    sys.path[:0] = [str(Path(__file__).resolve().parent), str(CODE), str(CODE/"tests/integration")]

# Load the bench's server before the rehearsal adds its own import paths.
import prova_catalogo as cat
import prova_generale as lab
import macchina_guest as guest
from scripts.a5 import consegna, machine
from tools.ontopia_egress import live
from tools.platform_restart.profile import save
from tools.row_model_profiles import load, require
from tools.site_profile import catalogues


def configuration(site, params):
    config = catalogues.configuration(site)
    port = params["liveCatalog"]
    require(params["ambiente"] == params["custode"] == "laboratorio" and params["runner"] is False
            and site["root"] == GEN.as_posix() and site["access"]["codeRoot"] == CODE.as_posix()
            and params["generation"] == site["access"]["installationId"] == GEN.name
            and all(site[k].endswith(".test") for k in ("domain", "iamHost"))
            and port == dict(lab.catalog_parameters(), bridge=port["bridge"]),
            "Serve il sito sintetico del banco ricerca-esterna")
    images = {"apisix":config["gateway"]["image"], "catalog-egress":config["fence"]["image"]}
    expected, _ = consegna.catalog(site, port, images, [], {})
    require(site["liveCatalog"] == expected, "Catalogo diverso dalla consegna")
    return config


def certificate(root, ca, host):
    # A5 later checks the parent as root:root 0700. The relay mounts the file alone.
    for directory in (ca.parent.parent, ca.parent):
        directory.mkdir(mode=0o700, exist_ok=True)
        machine.private_directory(directory)
    key, receipt = root/"catalog.key", root/"certificato.json"
    if not receipt.exists():
        require(not os.path.lexists(key) and not os.path.lexists(ca), "Certificato del banco già presente")
        cat.issue(root, ca, host)
        save(receipt, machine.checked_file(ca, mode=0o444))
    require(machine.checked_file(ca, mode=0o444) == load(receipt), "Certificato del banco cambiato")
    machine.checked_file(key, mode=0o600)
    cat.run("openssl", "x509", "-in", ca, "-noout", "-checkend", "0")


def catalog(root, owner, boot, config):
    for directory in (root.parent, root):
        directory.mkdir(mode=0o700, exist_ok=True)
        machine.private_directory(directory)
    if not (root/OWNER).exists():
        save(root/OWNER, owner, exclusive=True)
    require(load(root/OWNER) == owner, "Catalogo di un'altra macchina")
    entry, = config["catalogs"]
    certificate(root, Path("/etc/"+cat.fence.UNIT+cat.CA), urlsplit(entry["baseUrl"]).hostname)
    # Only kernel objects expire on reboot. Keep the key, traffic, terms and pilot.
    stamp = root/"boot.json"
    if not stamp.exists() or load(stamp) != boot:
        for name in ("catalog-ready", "catalog-fence.json"):
            (root/name).unlink(missing_ok=True)
        save(stamp, boot)
    cat.start(root, config, owner=OWNER, site=SITE)


def journey(root, site, config):
    import prova_percorso as path
    from tools.collaudo.readers import Installed
    installed = Installed(GEN)
    services = load(MEDIA/"servizi.json")
    # The rehearsal reads the Gateway source from lock.json and checks the installation
    # against root.name. Its read-only SQL already uses the installed D-213 receipt.
    for name, target in {"live":installed.out, "lock.json":MEDIA/"servizi.json"}.items():
        link = root/name
        if not os.path.lexists(link):
            link.symlink_to(target)
        require(link.is_symlink() and link.readlink() == target, "Percorso di un'altra installazione")
    batch = installed.batch
    require("salute" in load(GEN/"journal/servizi.json")["done"] and "liveFiles" in batch["ontopia"],
            "Installazione con cataloghi non conclusa")

    def session(folder, site):
        user = guest.probe_user(GEN, site, services, installed)
        user.root = folder
        return user

    path.Lab = session
    lab.catalog_owner = OWNER
    lab.refresh = lambda *args: None  # The installed timers renew the tokens.
    os.chdir(CODE)
    # A lost SSH session may have interrupted port_off before its finally block.
    cat.run("systemctl", "start", live.TIMER)
    lab.catalog_ready(root, config)
    proof = path.external_review(root, site, lab.refresh, lab, time.monotonic()+path.LIMIT, batch["ontopia"])
    require({"esterna", "adozione", "offerta_verificata"} <= proof, "Ricerca esterna incompleta")
    print("RIUSCITO ricerca", flush=True)


def main():
    import fcntl
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command", choices=("catalogo", "viaggio"))
    args = cli.parse_args()
    require(sys.flags.isolated and os.geteuid() == 0, "Eseguire da root con python3 -I -B")
    os.umask(0o077)
    guest.require_qemu()
    owner = UUID(Path("/sys/class/dmi/id/product_uuid").read_text().strip())
    require(owner.version == 4 and owner.hex == Path("/var/lib/cloud/data/instance-id").read_text().strip(),
            "Identità del banco cambiata")
    site = load(SITE)
    config = configuration(site, consegna.parameters(MEDIA/consegna.PARAM))
    with open("/run/banco-ricerca.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        catalog(ROOT, owner.hex, guest.BOOT.read_text().strip(), config["fence"])
        if args.command == "catalogo":
            print("Catalogo sintetico verificato", flush=True)
        else:
            journey(ROOT, site, config)


if __name__ == "__main__":
    main()
