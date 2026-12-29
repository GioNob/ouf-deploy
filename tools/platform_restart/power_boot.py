"""Read the sealed g2 boot contract and close a stranded supervisor under its lock."""
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

from .power_r3 import SYSTEMCTL, command
from .profile import HEX, Held, canonical, custody, private_dir, require, sha

SUPERVISOR = "ouf-semantic-lease-supervisor-v2.service"
RETURN = "sudo systemctl enable --now " + SUPERVISOR
RECEIPT = "r3-boot.json"
READY = "Un riavvio troverà Docker pronto a partire"


def publish(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)
    if sys.platform == "linux":
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def check_directory(directory):
    private_dir(directory)
    require(stat.S_IMODE(directory.stat().st_mode) == 0o700, "Richiesta directory privata 0700")


class Scope(NamedTuple):
    pointer: dict
    receipt: dict
    owner: dict
    conf: dict


def scope(provider, boot):
    ptr, receipt = boot.sealed_receipt(provider.cfg["pointer"])
    files = provider.pins["files"]
    prefix = "tools/semantic_lease_kernel_migration/"
    require(receipt["generation"] == 2 and ptr["observerHash"] == files[prefix + "boot_dispatcher.py"]
            and receipt["schema"] == "ouf.semantic-lease-kernel-generation.v1"
            and receipt["closure"][receipt["runner"]] == files[prefix + "boot_runner_v2.py"],
            "Guard diverso dalla consegna g2")
    root = Path(receipt["directory"])
    for name, digest in receipt["closure"].items():
        require(not Path(name).is_absolute() and ".." not in Path(name).parts, "Percorso g2 non valido")
        boot.private(root / name, digest)
    for folder in ("source", "source/tools", "source/scripts"):
        require(not os.path.lexists(root / folder / "__init__.py"), "Inizializzatore g2 estraneo")
    profile = boot.document(boot.private(receipt["bootProfile"]["path"], receipt["bootProfile"]["sha256"]))
    owner = boot.document(boot.private(profile["coordinatedConfiguration"], profile["coordinatedConfigurationHash"]))
    conf = boot.document(boot.private(profile["bootConfiguration"], profile["bootConfigurationHash"]))
    require(receipt["configurationHash"] == profile["coordinatedConfigurationHash"]
            and owner["kernel"] == conf["kernel"] and owner["commonLockFile"] == conf["lockFile"]
            and owner["nftPath"] == conf["nftPath"], "Configurazioni del guard g2 diverse")
    return Scope(ptr, receipt, owner, conf)


def read_guard(provider, boot, expected):
    require(scope(provider, boot) == expected, "Guard g2 cambiato")
    owner, conf = expected.owner, expected.conf
    raw = boot.private(owner["journalFile"])
    journal = boot.document(raw)
    require(owner["binding"] and all(journal.get(k) == v for k, v in owner["binding"].items())
            and journal["leaseAuthorized"] is False and journal["startAuthorized"] is False,
            "Lease g2 con autorizzazioni ancora presenti o legami diversi")
    require(journal["state"] in ("QUIESCED", "BLOCKED", "QUIESCING"),
            f"Lease g2 in stato {str(journal['state'])[:32]}, non fermo")
    current = boot.tables({"path": owner["nftPath"], "sha256": owner["nftSha256"]}, conf["kernel"]["tableName"])
    boot.empty(current)
    require(boot.digest(boot.stable(current)) == conf["expectedFootprint"], "Regole g2 diverse")
    require(boot.private(owner["journalFile"]) == raw and boot.sealed_receipt(provider.cfg["pointer"]) ==
            (expected.pointer, expected.receipt), "Journal o puntatore g2 cambiato durante la lettura")
    return raw, journal


@contextmanager
def locked_guard(provider):
    # Provider has already checked the delivery, including the dispatcher, before import.
    from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
    try:
        initial = scope(provider, boot)
        with ExitStack() as stack:
            for attempt in range(3):
                try:
                    stack.enter_context(boot.lock(initial.owner["commonLockFile"]))
                    break
                except BlockingIOError:
                    if attempt == 2:
                        raise Held("Lock del guard occupato") from None
                    time.sleep(1)
            yield boot, initial, *read_guard(provider, boot, initial)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        code = str(exc) if re.fullmatch("[A-Z0-9_]{1,64}", str(exc)) else type(exc).__name__
        raise Held(f"Verifica del guard g2 fallita ({code}). Controllare puntatore, lock e regole nft") from None


def stopped(provider, docker, boot, scope_files):
    from tools.semantic_provider_r3 import install_common
    wrapper = Path(provider.cfg["wrapper"])
    custody(wrapper)
    try:
        root = install_common.wrapper_code_root(Path(provider.cfg["install"]), wrapper.read_bytes())
    except RuntimeError:
        raise Held("Wrapper R3 non riconosciuto") from None
    raw = boot.private(root / "runtime-configuration.json")
    runtime = boot.document(raw)
    binding = runtime["leaseQuiesce"]["configuration"]
    coordinator = boot.document(boot.private(binding["path"], binding["sha256"]))["coordinator"]
    _, receipt, owner, _ = scope_files
    candidates = runtime["candidates"]
    require(coordinator["ownerConfiguration"]["sha256"] == receipt["configurationHash"]
            and coordinator["journalPath"] == owner["journalFile"]
            and coordinator["commonLockPath"] == owner["commonLockFile"]
            and len(candidates) == 2 and {c["role"] for c in candidates.values()} == {"adapter", "southbound"},
            "Ruoli R3 o coordinatore diversi")
    for cid in candidates:
        require(HEX.fullmatch(cid), "CID R3 non valido")
        row = docker.inspect(cid, time.monotonic() + 30)
        require(row["cid"] == cid and row["runtime"] == "ouf-semantic-admitted-v2"
                and row["status"] == "exited" and row["running"] is False and row["restarting"] is False
                and row["pid"] == 0 and row["restartPolicy"]["name"] == "no", "R3 non fermo")
    return sha(raw)


def supervisor_off():
    result = command([SYSTEMCTL, "show", SUPERVISOR, "--property=LoadState,ActiveState,UnitFileState"], 10)
    fields = dict(line.split("=", 1) for line in result.stdout.decode().splitlines())
    require(result.returncode == 0 and fields["LoadState"] == "loaded"
            and fields["UnitFileState"] in ("enabled", "disabled"), "Unità del sorvegliante non verificata")
    # The stranded supervisor exits 1 also when stopped, so systemd may leave it "failed": no process either way.
    return fields["ActiveState"] in ("inactive", "failed") and fields["UnitFileState"] == "disabled"


def secure_next_boot(provider, docker, directory, *, dry=False, poweroff=None, automatic=False):
    """Call poweroff, if requested, only inside the final verified lock."""
    path = directory / RECEIPT
    with locked_guard(provider) as (boot, initial, _, journal):
        runtime = stopped(provider, docker, boot, initial)
        off = supervisor_off()
        if automatic and off and journal["state"] != "QUIESCING":
            # Never attribute an unrelated disabled service to this tool.
            if not path.exists():
                return None
            previous = boot.document(boot.private(path))
            if previous.get("guard") != initial.pointer["receiptHash"] or previous.get("runtime") != runtime:
                return None
        if dry:
            change = "QUIESCING → BLOCKED" if journal["state"] == "QUIESCING" else "journal invariato"
            unit = "già disabilitato e inattivo" if off else "da disabilitare e fermare"
            return f"PROVA R3 {journal['state']}, {change}, sorvegliante {unit}, nessuna modifica"

    # Never wait for systemd to stop a process while holding the lock it needs.
    if not off:
        result = command([SYSTEMCTL, "disable", "--now", SUPERVISOR], 60)
        require(result.returncode == 0, "Arresto e disabilitazione del sorvegliante falliti")
    require(supervisor_off(), "Sorvegliante ancora attivo o abilitato")

    with locked_guard(provider) as (boot, current, raw, journal):
        require(current == initial and stopped(provider, docker, boot, current) == runtime
                and supervisor_off(), "R3 cambiato durante l’arresto del sorvegliante")
        directory.mkdir(mode=0o700, exist_ok=True)
        check_directory(directory)
        before = journal["state"]
        report = dict(guard=current.pointer["receiptHash"], runtime=runtime, restore=RETURN)
        if before == "QUIESCING":
            after = boot.canonical({**journal, "state": "BLOCKED"})
            backup = directory / ("r3-prima-" + sha(raw) + ".json")
            publish(backup, raw)
            boot.private(backup, sha(raw))
            # Keep the backup reference even if interrupted just after the CAS.
            report.update(backup=str(backup), journal=sha(after), verified=False)
            publish(path, canonical(report))
            boot.cas(current.owner["journalFile"], raw, after)
        else:
            after = raw
            if path.exists():
                old = boot.document(boot.private(path))
                if old.get("journal") == sha(raw) and "backup" in old:
                    report["backup"] = old["backup"]

        require(stopped(provider, docker, boot, current) == runtime, "Ruoli R3 cambiati")
        final_raw, final = read_guard(provider, boot, current)
        if poweroff is not None:
            require(not docker.inventory(set()), "Container acceso durante la sincronizzazione")
        require(final["state"] in ("BLOCKED", "QUIESCED") and final_raw == after
                and boot.private(current.owner["journalFile"]) == after and supervisor_off(),
                "R3 non pronto per il prossimo avvio")
        report.update(journal=sha(after), state=final["state"], supervisor=SUPERVISOR,
                      enabled=False, active=False, verified=True)
        if not path.exists() or boot.private(path) != canonical(report):
            publish(path, canonical(report))
        transition = "QUIESCING → BLOCKED" if before == "QUIESCING" else before + " invariato"
        provider.say(f"R3 {transition}, sorvegliante disabilitato e inattivo")
        if poweroff is not None:
            poweroff()
    return READY
