"""Adapter for the offline, hash-pinned r3-operate delivery. No lifecycle fallback."""
import json
import os
from pathlib import Path
import re
import subprocess
import time

from .profile import Held, canonical, custody, require, sha, unique

ROOT = Path(__file__).resolve().parents[2]
SYSTEMCTL = "/usr/bin/systemctl"
DOCKER = "/usr/bin/docker"
PYTHON = "/usr/bin/python3.13"
GUARD = "ouf-semantic-boot-guard.service"
ROLES = {"adapter", "southbound"}
COUNTERS = dict(dockerStartRequests=0, dockerStopRequests=0, dockerRestartRequests=0,
                dockerUpdateRequests=0, signaturesIssued=0, privateKeysRead=0, volatileEntriesRemoved=0)


class RefusedBeforeClaim(Held):
    """The native apply explicitly denied the plan before creating any claim."""


class Unclaimed(RefusedBeforeClaim):
    """Only a changed plan permits an immediate replan."""


def command(argv, timeout):
    try:
        return subprocess.run(argv, timeout=timeout, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env={"PATH": os.defpath, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        raise Held("Comando locale fallito o tempo scaduto, verificare l’esito") from None


def daemon():
    # A connection to docker.sock can itself cause activation.
    for attempt in range(3):
        states = []
        for unit in (GUARD, "docker.service"):
            result = command([SYSTEMCTL, "show", unit, "-p", "ActiveState", "-p", "Result"], 5)
            require(result.returncode == 0, "Impossibile leggere systemd")
            fields = dict(line.split("=", 1) for line in result.stdout.decode().splitlines())
            states.append((fields["ActiveState"], fields["Result"]))
        guard, docker = states
        if docker[0] == "active" and guard == ("active", "success"):
            return
        if attempt < 2:
            time.sleep(2)
    if guard != ("active", "success"):
        raise Held(f"Docker non disponibile o guard non superato ({guard[0]}, {guard[1]}). "
                   f"Verificare journalctl -b -u {GUARD} -u docker.service")
    denial = command(["/usr/bin/journalctl", "-b", "-u", "docker.service", "--no-pager",
                      "-g", "DOCKER_START_MUST_BE_DENIED=true", "-n", "1"], 5)
    if b"DOCKER_START_MUST_BE_DENIED=true" in denial.stdout:
        raise Held("Docker fermo, il guard ha negato l’avvio in questo boot. Verificare lock e journal g2")
    raise Held(f"Docker fermo ({docker[0]}, {docker[1]}), verificare docker.service e containerd")


def checked(path):
    custody(path)
    return sha(Path(path).read_bytes())


def validate(report, action, ids, head, *, digest=None, removed=0):
    plan = digest is None
    status = "SEMANTIC_PROVIDER_R3_" + ("STOPPED" if action == "stop" else "STARTED")
    require(report["schema"] == "ouf.semantic-provider-r3-operate.v1" and report["action"] == action
            and report["status"] == ("PLAN_READY" if plan else status), "R3 ha rifiutato l’operazione")
    counts = COUNTERS.copy()
    if not plan:
        counts["dockerStopRequests" if action == "stop" else "dockerStartRequests"] = 2
        counts["volatileEntriesRemoved"] = removed
        require(report["planSha256"] == digest and report["requestErrors"] == [], "Ricevuta R3 incoerente")
    require(all(type(report[k]) is int and report[k] == v for k, v in counts.items()),
            "Contatori R3 inattesi")
    obs = report["lastObservation"]
    if plan:
        payload = {k: v for k, v in report.items()
                   if k not in ("status", "lastObservation", "planSha256", "doNotRerunApply")}
        require(obs == report["observation"] and sha(canonical(payload)) == report["planSha256"],
                "Impronta del piano R3 diversa")
    auth, candidates, sup = obs["authorization"], obs["candidates"], obs["supervisor"]
    require(auth["sequence"] == head and auth["decision"] == "OPERATE"
            and set(candidates) == ROLES and len(ids) == 2
            and {v["cid"] for v in candidates.values()} == ids
            and all(v["docker"]["RestartPolicy"] == "no" for v in candidates.values()),
            "Testa o identità dei due ruoli R3 diversa")
    active = (action == "stop") == plan
    require(sup["state"] == ("ACTIVE" if active else "WAITING")
            and obs["lease"]["state"] == ("LEASE_READY" if active else "QUIESCED")
            and obs["lease"]["leaseAuthorized"] is active
            and (not active or sup["authorizationSequence"] == head),
            "Supervisore o lease R3 fuori stato")
    for item in candidates.values():
        d, epoch = item["docker"], item["epoch"]
        require(d["Running"] is active and d["Status"] == ("running" if active else "exited")
                and epoch["live"] is active and (epoch["state"] == "STARTED" if active else
                    d["Pid"] == 0 and epoch["state"] in ("DELETED", "FAILED", "ABANDONED")),
                "Processi o epoche R3 incoerenti")
    if not active:
        require(set(obs["tables"]) == ROLES and all(t[f] is False for t in obs["tables"].values()
                for f in ("inet", "bridge")), "Tabelle dei ruoli R3 ancora presenti")
    return report["planSha256"]


class Provider:
    def __init__(self, cfg, say):
        self.cfg, self.say = cfg, say
        self.pins = json.loads((ROOT / "r3-pins.json").read_bytes())
        for path, digest in self.pins["files"].items():
            require(checked(ROOT / path) == digest, "Consegna R3 modificata")

    def closed(self, *, blocked=False):
        from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
        self.say("Controllo il guard g2 in lettura, massimo 3 tentativi e 30 s per lettura nft")
        pointer = self.cfg["pointer"]
        for attempt in range(3):
            try:
                ptr, receipt = boot.sealed_receipt(pointer)
                require(receipt["generation"] == 2 and ptr["observerHash"] ==
                        self.pins["files"]["tools/semantic_lease_kernel_migration/boot_dispatcher.py"],
                        "Guard diverso dalla consegna g2")
                profile = boot.document(boot.private(receipt["bootProfile"]["path"], receipt["bootProfile"]["sha256"]))
                owner = boot.document(boot.private(profile["coordinatedConfiguration"], profile["coordinatedConfigurationHash"]))
                conf = boot.document(boot.private(profile["bootConfiguration"], profile["bootConfigurationHash"]))
                with boot.lock(owner["commonLockFile"]):
                    journal = boot.document(boot.private(owner["journalFile"]))
                    require(boot.sealed_receipt(pointer) == (ptr, receipt)
                            and owner["kernel"] == conf["kernel"] and owner["commonLockFile"] == conf["lockFile"]
                            and all(journal.get(k) == v for k, v in owner["binding"].items())
                            and journal["leaseAuthorized"] is False and journal["startAuthorized"] is False,
                            "Lease g2 con autorizzazioni ancora presenti o legami diversi")
                    # After a boot the supervisor turns BLOCKED into QUIESCING and may stay there.
                    # Both roles are stopped and denied, so the ordinary platform may start.
                    require(journal["state"] == "QUIESCED" or blocked and journal["state"] in ("BLOCKED", "QUIESCING"),
                            f"Lease g2 in stato {str(journal['state'])[:32]}, non fermo")
                    nft = {"path": owner["nftPath"], "sha256": owner["nftSha256"]}
                    current = boot.tables(nft, conf["kernel"]["tableName"])
                    boot.empty(current)
                    require(boot.digest(boot.stable(current)) == conf["expectedFootprint"], "Regole g2 diverse")
                if journal["state"] == "QUIESCED":
                    boot.observe(receipt)
                self.say(f"Lease g2 {journal['state']}, entrambe le autorizzazioni negate")
                return
            except BlockingIOError:
                if attempt < 2:
                    time.sleep(1)
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                code = str(exc) if re.fullmatch("[A-Z0-9_]{1,64}", str(exc)) else type(exc).__name__
                raise Held(f"Verifica del guard g2 fallita ({code}). Controllare puntatore, lock e regole nft") from None
        raise Held("Lock del guard occupato")

    def invoke(self, action, output, digest=None):
        cfg = self.cfg
        require(checked(PYTHON) == self.pins["P"], "Python diverso dal runbook R3")
        args = [PYTHON, "-I", "-B", str(ROOT / "scripts/operate-semantic-provider-r3.py"),
                "--action", action, "--install-root", cfg["install"], "--output-directory", str(output),
                "--docker-socket", "unix:///var/run/docker.sock"]
        for key, path, pin in (("wrapper", cfg["wrapper"], None), ("systemctl", SYSTEMCTL, None),
                               ("docker", DOCKER, "DOCKER_SHA"), ("nft", "/usr/sbin/nft", "NFT_SHA")):
            value = checked(path)
            require(not pin or self.pins[pin] == value, f"{key} diverso dal runbook R3")
            args.extend(["--" + key, path, "--" + key + "-sha256", value])
        if action == "start":
            for key in ("volatile-rootfs-result", "volatile-rootfs-result-sha256", "volatile-source"):
                args.extend(["--" + key, cfg[key]])
        args.extend(["--apply", "--plan-sha256", digest] if digest else ["--plan"])
        result = command(args, 480 if digest else 120)
        data = json.loads(result.stdout, object_pairs_hook=unique)
        if result.returncode or data["status"] == "HELD":
            reason = data.get("reason", "")
            code = reason if re.fullmatch("[A-Z0-9_]{1,96}", reason) else "HELD"
            message = f"R3 ha rifiutato {action} ({code})"
            if (digest and data.get("status") == "HELD" and data.get("doNotRerunApply") is False
                    and not data.get("outputCreated") and not os.path.lexists(output)
                    and all(type(data.get(k)) is int and data[k] == v for k, v in COUNTERS.items())):
                if code == "R3_PLAN_DIGEST_CHANGED":
                    raise Unclaimed(message)
                raise RefusedBeforeClaim(message)
            raise Held(message)
        return data

    def operate(self, action, ids, directory, state, save, dry):
        # A first dry run has no state directory yet. The native planner requires
        # an existing trusted parent but never creates the output itself.
        parent = directory if directory.exists() else Path(self.cfg["install"]).parent
        operation_id = state.get("r3-id", state["id"])
        require(re.fullmatch("[0-9a-f]{32}", operation_id), "Identificativo ciclo R3 non valido")
        output = parent / (operation_id + "-" + action)
        key = "r3-" + action
        head = self.cfg["head"]
        if not output.exists():
            require(key not in state, "R3 già richiesto senza ricevuta, riconciliare prima di procedere")
            for attempt in range(3):
                try:
                    self.submit(action, ids, output, state, key, save, dry)
                    break
                except RefusedBeforeClaim as exc:
                    del state[key]
                    save()
                    if not isinstance(exc, Unclaimed) or attempt == 2:
                        raise
                    time.sleep(1)
            if dry:
                return
        else:
            self.say("R3 operazione già richiesta, verifico la ricevuta senza ripeterla")
        require(key in state and (output / "result.json").is_file(), "R3 esito incerto, verificare il claim")
        proof = state[key]
        for name in ("operate-claim.json", "result.json"):
            custody(output / name)
        claim = json.loads((output / "operate-claim.json").read_bytes(), object_pairs_hook=unique)
        require(claim.pop("planSha256") == sha(canonical(claim)) == proof["digest"], "Claim R3 diverso")
        result = json.loads((output / "result.json").read_bytes(), object_pairs_hook=unique)
        validate(result, action, ids, head, digest=proof["digest"], removed=proof["removed"])
        require(result["lastObservation"]["authorization"] == proof["auth"], "Autorizzazione R3 cambiata")

    def submit(self, action, ids, output, state, key, save, dry):
        head = self.cfg["head"]
        if key not in state:
            self.say(f"R3 piano {action}, limite 120 s")
            for attempt in range(3):
                plan = self.invoke(action, output)
                if plan["observation"]["lease"]["state"] != "LEASE_UPDATING" or attempt == 2:
                    break
                time.sleep(1)
            digest = validate(plan, action, ids, head)
            require(plan["outputDirectory"] == str(output), "Percorso ricevuta R3 diverso")
            self.say(f"R3 testa OPERATE {head}, piano verificato {digest}, attese 2 richieste di {action}, limite 480 s")
            if dry:
                return
            removed = 0 if action == "stop" else len(plan["volatileRestore"]["roles"]["southbound"]["removals"])
            state[key] = dict(digest=digest, removed=removed, auth=plan["observation"]["authorization"])
            save()
            report = self.invoke(action, output, digest)
            validate(report, action, ids, head, digest=digest, removed=removed)
