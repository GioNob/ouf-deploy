"""SeaweedFS effects for the installation certificate manager (D-222)."""
import os
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace

import ack
import certs
import change
import common
import flow
import model as m
import probes
import rotation
import site_profile as site
import stores
from common import need, file, private_dir, sync_dir
from main import atomic_json, read_json, utc_now, metadata, trust_hashes, WINDOW_NAME


@contextmanager
def checking(tx, role, check):
    """Keep the original exception for the state machine, attach only local labels."""
    try:
        yield
    except Exception as error:
        if not hasattr(error, "storage_check"):
            if isinstance(error, ack.Invalid):
                check = error.args[0] if error.args in (("FILE",), ("MOUNT",), ("PROC",)) else "EPOCH"
            elif isinstance(error, ack.Reload):
                check = "RELOAD"
            elif isinstance(error, flow.MissingAck):
                check = "PROCESS"
                if error.args in (("storage",), ("onboarding",), ("udp",)):
                    role = error.args[0]
            elif isinstance(error, common.Held):
                check = common.storage_reason(error)
            elif isinstance(error, (FileNotFoundError, ProcessLookupError)) and check == "EPOCH":
                check = "PROCESS"
            phase = tx["phase"].replace("-", "_").upper()
            error.storage_check = f"STORAGE_{phase}_{role.upper()}_{check}"
        raise


def validity():
    leaf, ca = (file(site.TARGETS[name][0]).read_bytes() for name in ("server.pem", "ca.pem"))
    leaf_start, leaf_end = certs.dates(leaf)
    ca_start, ca_end = certs.dates(ca)
    return (certs.fingerprint(leaf), leaf_end, ca_end), leaf_start, ca_start


def observed():
    return validity()[0]


def prepare(window, authority, signing=None, days=None):
    target = site.TARGETS if signing is None else {
        name: (signing/name,) for name in ("ca.pem", "issuer.key")}
    profile = SimpleNamespace(HOST=site.HOST, CA_NAME=site.CA_NAME, TARGETS=target,
                              CA_DAYS=site.CA_DAYS, LEAF_DAYS=days or site.LEAF_DAYS)
    certs.prepare_pair(window, authority, profile=profile)
    frames = {}
    for name in ("server.pem", "server.key", "ca.pem", "issuer.key"):
        if name == "issuer.key" and not authority:
            continue
        path = file(window/name)
        uid = site.TARGETS[name][1]
        os.chown(path, uid, uid)
        path.chmod(0o600)
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
        frames[name] = rotation.frame(path, uid, 0o600)
    sync_dir(window)
    sync_dir(window.parent)
    return frames


def cycle(ctx, result, profile_hash, pending, timing):
    now = utc_now()
    epoch = now.timestamp()
    tx = read_json(pending)

    def save():
        atomic_json(pending, tx, 0o600)

    if tx is None:
        before, leaf_start, ca_start = validity()
        result["observedBefore"] = metadata(*before)
        authority = (timing["renewCA"] or ca_start > now
                     or before[2].timestamp()-epoch <= site.CA_THRESHOLD*86400)
        if (not authority and not timing["force"] and leaf_start <= now
                and before[1].timestamp()-epoch > site.LEAF_THRESHOLD*86400):
            result.update(status="OK", reason=None, served=result["observedBefore"])
            return
        window = Path(tempfile.mkdtemp(prefix="rotation-", dir=site.WORK))
        tx = dict(runId=window.name, profileSha256=profile_hash, authority=authority,
                  phase=m.CREATE if authority else m.PRODUCE, since=epoch, previous=metadata(*before),
                  until=max(epoch+timing["authority"]["overlapDays"]*86400, before[1].timestamp()+1))
        sync_dir(site.WORK)
        save()
    need(WINDOW_NAME.fullmatch(tx["runId"]) and tx["profileSha256"] == profile_hash, "STORAGE_SCOPE")
    window = site.WORK/tx["runId"]
    authority = tx["authority"]
    if epoch < tx.get("clock", tx["since"]):
        m.rebase(tx, epoch)
        tx["until"] = max(epoch+timing["authority"]["overlapDays"]*86400,
                          datetime.fromisoformat(tx["previous"]["leafNotAfter"]).timestamp()+1)
    tx["clock"] = epoch
    result["runId"] = window.name
    if tx["phase"] not in m.TERMINAL:
        private_dir(window)
    clients = {row["label"]:row for row in site.CLIENTS}

    def produce():
        # A fresh directory also handles a crash during key generation.
        directory = Path(tempfile.mkdtemp(dir=window))
        signing = window/tx["issuer"] if authority and "issuer" in tx else None
        frames = prepare(directory, authority and not signing, signing)
        if signing is None:
            tx["issuer"] = directory.name
        if "frames" in tx:
            tx.setdefault("torn", []).append(tx["frames"])
            tx["forwardOnly"] = True
        tx.update(pair=directory.name, frames=frames)
        tx["next"] = certs.fingerprint(file(directory/"server.pem").read_bytes())
        if "old" not in tx:
            tx["old"] = {name:rotation.frame(path, uid, 0o600)
                         for name,(path,uid) in site.TARGETS.items() if not name.endswith(".p12")}
            need(observed()[0] == tx["previous"]["leafSha256"], "STORAGE_DRIFT")
            backup = window/"backup"
            backup.mkdir(exist_ok=True, mode=0o700)
            for name in tx["old"]:
                if not authority and name in ("ca.pem", "issuer.key"):
                    continue
                path, uid = site.TARGETS[name]
                if not (backup/name).exists():
                    os.link(path, backup/name, follow_symlinks=False)
                need(rotation.frame(backup/name, uid, 0o600) == tx["old"][name], "BACKUP_DRIFT")
            sync_dir(backup)
        if authority:
            tx["frames"].update({name:rotation.frame(window/tx["issuer"]/name, site.TARGETS[name][1], 0o600)
                                 for name in ("issuer.key", "ca.pem")})
        sync_dir(window)

    def extra():
        return [window/name/"ca.pem" for name in tx.get("expired", [])]

    def batch(fn):
        flow.each(tx, clients, fn, save, epoch, timing["retryMinutes"])

    # Only for compensation under this invocation's lock. Never replay a
    # PKCS12 after another owner may have changed the site anchors.
    retiring = {}

    def trust(mode, *, restore=False):
        def write(role):
            with checking(tx, role, "TRUSTSTORE"):
                edit(role)
        def edit(role):
            if restore and role not in retiring:
                return
            path, uid = site.TARGETS[role+".p12"]
            current = rotation.frame(path, uid, 0o400)
            before = file(path).read_bytes()
            if restore:
                # keytool itself may have failed on the second store.
                content, candidate = retiring[role]
                need(before in (content, candidate), "STORE_DRIFT")
            else:
                content = stores.reconcile(path, window/"backup/ca.pem", window/tx["issuer"]/"ca.pem", mode, extra())
                if mode == "new":
                    retiring[role] = before, content
            if content == before:
                need(rotation.frame(path, uid, 0o400) == current, "STORE_DRIFT")
                return
            with tempfile.NamedTemporaryFile(dir=window) as out:
                out.write(content)
                out.flush()
                os.fchown(out.fileno(), uid, uid)
                os.fchmod(out.fileno(), 0o400)
                os.fsync(out.fileno())
                need(rotation.frame(path, uid, 0o400) == current, "STORE_DRIFT")
                rotation.replace(Path(out.name), path, window)
        batch(write)

    def valid():
        return (not tx.get("forwardOnly") and not tx.get("sealed") and
                all(datetime.fromisoformat(tx["previous"][k]) > utc_now()
                    for k in ("leafNotAfter", "caNotAfter")))

    def deliver(back=False, interim=None):
        source = window/"backup" if back else window/(interim or tx["pair"])
        certs.verify(source/"ca.pem" if authority or not back else site.TARGETS["ca.pem"][0], source/"server.pem")
        certs.check_key(source/"server.pem", source/"server.key")
        if not authority or interim:
            for name in ("ca.pem", "issuer.key"):
                path, uid = site.TARGETS[name]
                need(rotation.frame(path, uid, 0o600) == tx["old"][name], "ISSUER_DRIFT")
        frames = tx["interim"]["frames"] if interim else tx["frames"]
        for name in frames:
            if (not authority or interim) and name == "ca.pem":
                continue
            path, uid = site.TARGETS[name]
            origin = source if back or name.startswith("server.") else window/tx["issuer"]
            expected = (tx["old"] if back else frames)[name]
            need(rotation.frame(origin/name, uid, 0o600) == expected, "PREPARED_FILE_DRIFT")
            current = rotation.frame(path, uid, 0o600)
            need(current == tx["old"][name] or any(current == group.get(name)
                 for group in [tx["frames"], *tx.get("torn", [])]), "LIVE_FILE_DRIFT")
            rotation.replace(origin/name, path, window)
            need(rotation.frame(path, uid, 0o600) == expected, "STORE_READBACK")

    def sample(row):
        with checking(tx, "storage" if row is site.SERVER else row["label"], "EPOCH"):
            return observe(row)

    def observe(row):
        site.inspect(row)
        if row is site.SERVER:
            dest = row["destination"]+"/"+row["tlsDir"]
            files = [(site.TARGETS[k][0], dest+"/"+k) for k in ("server.pem", "server.key", "ca.pem")]
        else:
            files = [(site.TARGETS[row["label"]+".p12"][0], row["trust"])]
            if len(change.java_pids(row)) != 1:
                raise ack.Reload
        raw = common.docker("STORAGE_EPOCH", "inspect", "-f", ack.FRAME, row["cid"]).stdout
        return ack.epoch(raw, row["cid"], files)

    def verify_store(row, mode):
        store = site.TARGETS[row["label"]+".p12"][0]
        desired = stores.reconcile(store, window/"backup/ca.pem", window/tx["issuer"]/"ca.pem", mode, extra())
        need(desired == file(store).read_bytes(), "STORE_DRIFT")

    def checks(row, mode, leaf, staging=False):
        ca = site.TARGETS["ca.pem"][0]
        if row is site.SERVER:
            certs.verify(ca, site.TARGETS["server.pem"][0])
            need(observed()[0] == leaf, "LEAF_DRIFT")
            need(probes.wait_listener(ctx, ca, leaf), "TLS_LISTENER")
            if not authority or tx["phase"] == m.DUAL:
                # An ordinary renewal can use either available client.
                # A stopped client never votes in a CA retirement snapshot.
                for client in clients.values():
                    pid, _, _ = site.inspect(client, running=False)
                    if pid > 0:
                        client_checks(client, ca, leaf)
            return
        with checking(tx, row["label"], "TRUSTSTORE"):
            verify_store(row, mode)
        if not staging:
            client_checks(row, ca, leaf)

    def client_checks(row, ca, leaf):
        opaque = {tuple(info[:2]) for info in tx["old"].values()}
        opaque.update(tuple(info[:2]) for info in tx["frames"].values())
        failed = None
        def probe(fn, check):
            def run(*args, **kwargs):
                nonlocal failed
                error = fn(*args, **kwargs)
                if error:
                    failed = check
                return error
            return run
        pending = [(probe(probes.tls, "CLIENT_JSSE"), (row, ca, leaf, True)),
                   (probe(probes.get, "CLIENT_S3_GET"), (row, ca, leaf, opaque))]
        with checking(tx, row["label"], "CLIENT_PROBE"):
            need(probes.await_startup(ctx, row["label"], pending), failed or "CLIENT_PROBE_TIMEOUT")

    def confirm(row, mode, staging=False, expected=None):
        server = row is site.SERVER
        leaf = expected or (tx["previous"]["leafSha256"] if tx["phase"] in m.BACKWARD else tx["next"])
        def restart():
            site.inspect(row)
            evidence = None if server else dict(gateOpened=False, javaStarted=False, startedLogLine=None)
            need(not change.restart_container(ctx, row, evidence), "RELOAD_FAILED")
            if server:
                need(probes.wait_listener(ctx, site.TARGETS["ca.pem"][0], leaf), "TLS_LISTENER")
        role = "storage" if server else row["label"]
        with checking(tx, role, "CONFIRM"):
            ack.confirm(role, lambda:sample(row), lambda:checks(row, mode, leaf, staging), restart)

    def ordinary():
        # A stopped client cannot prevent refreshing the still-trusted server.
        # Keep the CA candidate and the interim receipt in the same journal.
        previous = tx["previous"]
        end = datetime.fromisoformat(previous["caNotAfter"]).timestamp()
        days = m.ordinary_days(tx["phase"], epoch, end, site.LEAF_DAYS,
                               switched=tx.get("switched"), sealed=tx.get("sealed"))
        if not days:
            return
        job = tx.get("interim")
        if not job or job["end"] <= epoch or job.get("done"):
            due = (job["end"] if job else datetime.fromisoformat(previous["leafNotAfter"]).timestamp())
            if due-epoch > min(site.LEAF_THRESHOLD, days//2)*86400:
                return
            directory = Path(tempfile.mkdtemp(dir=window))
            frames = prepare(directory, False, days=days)
            leaf = file(directory/"server.pem").read_bytes()
            job = tx["interim"] = dict(pair=directory.name, frames=frames,
                                       end=certs.dates(leaf)[1].timestamp(), leaf=certs.fingerprint(leaf))
            tx.setdefault("torn", []).append(frames)
            tx["until"] = max(tx["until"], job["end"]+1)
            save()
        deliver(interim=job["pair"])
        confirm(site.SERVER, "old", expected=job["leaf"])
        job["done"] = True
        save()

    def stage():
        try:
            batch(lambda k: confirm(clients[k], "dual", True))
        except Exception:
            ordinary()
            raise
        tx["switched"] = True

    def prove(mode="dual"):
        confirm(site.SERVER, mode)
        if authority:
            for row in clients.values():
                confirm(row, mode)
            if tx["phase"] == m.SINGLE:
                tx["retirement"] = dict(runId=tx["runId"], files=trust_hashes())
            if tx["phase"] == m.PROVE:
                def verify():
                    need(observed()[0] == tx["next"] and
                         file(site.TARGETS["ca.pem"][0]).read_bytes() ==
                         file(window/tx["issuer"]/"ca.pem").read_bytes(), "ISSUER_DRIFT")
                    for row in (site.SERVER, *clients.values()):
                        checks(row, "dual", tx["next"])
                cohort = {"storage": lambda:sample(site.SERVER)}
                cohort.update({k:lambda row=row:sample(row) for k,row in clients.items()})
                with checking(tx, "COHORT", "QUORUM"):
                    ack.quorum(cohort, verify)

    phase = tx["phase"]
    if phase not in (*m.TERMINAL, m.DISCARD, m.FINISH) and ("issuer" in tx or not authority):
        signer = window/tx["issuer"]/"ca.pem" if "issuer" in tx else site.TARGETS["ca.pem"][0]
        start, end = certs.dates(file(signer).read_bytes())
        if start > now or end.timestamp() <= epoch + site.LEAF_DAYS*86400:
            if authority:
                tx.setdefault("expired", []).append(tx["issuer"])
            elif "old" in tx:
                for name in ("ca.pem", "issuer.key"):
                    path, uid = site.TARGETS[name]
                    need(rotation.frame(path, uid, 0o600) == tx["old"][name], "ISSUER_DRIFT")
                    dest = window/"backup"/name
                    if not dest.exists():
                        os.link(path, dest, follow_symlinks=False)
                    need(rotation.frame(dest, uid, 0o600) == tx["old"][name], "BACKUP_DRIFT")
                sync_dir(window/"backup")
            authority = True
            tx.pop("issuer", None)
            tx.update(authority=True, forwardOnly=True, sealed=False,
                      until=epoch+timing["authority"]["overlapDays"]*86400)
            phase = m.maintenance(phase, signer_expired=True, previous_expired=True)
            flow.move(tx, phase)
            save()
    if phase in (m.RETURN, m.BACK, m.UNDO, m.OLD) and not valid():
        flow.move(tx, m.maintenance(phase, previous_expired=True))
        save()
    if "issuer" in tx and phase not in (*m.BACKWARD, *m.TERMINAL, m.FINISH, m.PRODUCE):
        start, end = certs.dates(file(window/tx["pair"]/"server.pem").read_bytes())
        force = (phase == m.HOLD and timing["force"] and not timing["renewCA"]
                 and timing.get("attempt") != tx.get("refreshAttempt"))
        if force or start > now or end.timestamp()-epoch <= site.LEAF_THRESHOLD*86400:
            if force:
                tx["refreshAttempt"] = timing["attempt"]
            if phase in (m.TRUST, m.DUAL):
                produce()
            else:
                if tx.get("switched") and m.ordinary_refresh(phase, tx.get("sealed")):
                    tx["refreshing"] = True
                flow.move(tx, m.maintenance(phase, expired=True))
            save()

    def retire(effect):
        try:
            effect("new")
        except Exception:
            # Keep the seal and the served pair. Commit repair intent before
            # editing either file, then reload and check both clients.
            flow.move(tx, m.TRUST)
            save()
            trust("dual", restore=True)
            flow.move(tx, m.DUAL)
            save()
            batch(lambda k: confirm(clients[k], "dual"))
            flow.move(tx, m.PROVE)
            save()
            raise

    effects = {
        m.CREATE: lambda: None, m.PRODUCE: produce,
        m.TRUST: lambda: trust("dual"), m.DUAL: stage,
        m.DELIVER: deliver, m.ACK: prove, m.PROVE: prove,
        m.REMOVE: lambda: retire(trust), m.SINGLE: lambda: retire(prove),
        m.RETURN: lambda: deliver(True), m.BACK: prove, m.UNDO: lambda: trust("old"),
        m.OLD: lambda: prove("old"), m.FINISH: lambda: None, m.DISCARD: lambda: None,
    }
    # A previous process may have died after either store changed. Recover
    # from live stores, never a backup that predates a site CA transition.
    if tx["phase"] == m.SINGLE:
        flow.move(tx, m.TRUST)
        save()
    elif tx["phase"] == m.PROVE and timing.get("deferRetirement"):
        flow.move(tx, m.HOLD)
        save()
    flow.drive(tx, effects, save, authority=authority, can_return=valid,
               elapsed=lambda: not timing.get("deferRetirement") and common.overlap_time(epoch) >= tx["until"])
    result.update(status="RITORNO" if tx["phase"] == m.RETURNED else "RINNOVATO",
                  served=metadata(*observed()), reason=None, caRenewed=authority and tx["phase"] == m.HOLD)
    if authority:
        result["caPhase"] = tx["phase"]
        if tx["phase"] == m.DONE and "retirement" in tx:
            result["retirement"] = tx["retirement"]
    if tx["phase"] in m.TERMINAL:
        if window.exists():
            private_dir(window)
            shutil.rmtree(window)
        sync_dir(site.WORK)
        return window
