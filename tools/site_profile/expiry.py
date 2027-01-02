"""Read public certificates and redacted owner observations. Never activate a renewal."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile

DAY = 86400
UNKNOWN = "da verificare"
R3 = Path("/var/lib/ouf-r3-cert-renewal/status.json")
IMPACT = {
    "ingestion-acquisition-reader": "il chatbot non può verificare le consegne",
    "udp-acquisition-reader": "il chatbot non può verificare la materializzazione",
    "control": "il chatbot non riceve stato e incidenti del Gateway",
    "gateway": "si interrompono le chiamate interne tra servizi",
    "public": "gli utenti non raggiungono il sito in HTTPS",
    "iam": "i servizi non ottengono nuovi token di accesso",
    "m8": "non partono nuove analisi delegate",
    "mcp": "il chatbot non raggiunge i servizi protetti",
    "authorization": "si blocca la verifica dei permessi",
    "onboarding": "si fermano caricamenti e gestione delle pratiche",
    "semantic": "si fermano analisi e verifiche dei significati",
    "udp": "si fermano consegna e lettura dei dati",
    "ingestion": "si ferma il trasferimento dei lotti CSV",
    "postgres": "i moduli non aprono nuove connessioni alla banca dati",
    "ca": "i servizi non riconoscono i certificati interni",
    "storage": "si fermano accesso ai file e lettura del lago",
    "storage-ca": "i servizi non riconoscono lo spazio dei file",
    "r3-provider": "Semantic non raggiunge il fornitore di vocabolari",
    "r3-southbound": "il fornitore non raggiunge il collegamento esterno",
    "r3-ca": "si interrompe la ricerca esterna di vocabolari",
}
R3_ROLES = {"r3-provider", "r3-southbound", "r3-ca"}


def required(rows):
    expected = set(IMPACT)
    readers = {name for name in expected if name.endswith("-acquisition-reader")}
    if readers.isdisjoint(rows):
        expected -= readers
    return expected - R3_ROLES if R3_ROLES.isdisjoint(rows) else expected


def threshold(seconds, alerts=(7, 14, 30, 60)):
    return next((d for d in (0, *alerts) if seconds <= d * DAY), None)


def instant(value):
    if not isinstance(value, str):
        raise ValueError
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError
    return dt.timestamp()


def read(path):
    path.lstat()  # Distinguish an absent first journal from invalid or incomplete data.
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576:
        raise ValueError
    return path.read_bytes()


def fresh(path, now):
    data = json.loads(read(path))
    if not isinstance(data, dict) or not 0 <= now - instant(data["completedAt"]) <= 36 * 3600:
        raise ValueError
    return data


def dates(path, pin=None, file_pin=None, seen=None):
    raw = read(path)
    if file_pin and hashlib.sha256(raw).hexdigest() != file_pin:
        raise ValueError
    pattern = rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----"
    if not raw.strip() or re.sub(pattern, b"", raw).strip():
        raise ValueError
    for pem in re.findall(pattern, raw):
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        if seen is not None and der in seen:
            continue
        if pin and hashlib.sha256(der).hexdigest() != pin:
            raise ValueError
        output = subprocess.run(["openssl", "x509", "-noout", "-enddate"], input=pem+b"\n",
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=5)
        end = ssl.cert_time_to_seconds(output.stdout.decode("ascii").split("=", 1)[1].strip())
        if seen is not None:
            seen.add(der)
        yield end


def policy(cfg, now):
    directory = Path(cfg["root"])/"journal"
    expected = cfg["policy"]
    if expected is None:
        # A5 installs the timer before D-213 has produced its database receipt.
        binding = json.loads(read(directory/"policy-source.json"))["expected"]
        if binding["generation"] != cfg["generation"]:
            raise ValueError
        expected = binding["policy"]
    data = fresh(directory/"policy"/"status.json", now)
    if not expected or not expected["target"] or data["target"] != expected["target"] or (
            data["bundle"] != expected["bundle"] or data["version"] < expected["version"]):
        raise ValueError
    return [instant(value) for value in data["temporary"]]


def observe(profile, now, outcomes):
    cfg = profile["inventory"]
    root, storage = Path(cfg["root"]), Path(cfg["storageRoot"])
    rows = {}

    def add(key, impact, owner, automatic, source, result=None):
        row = rows[key] = dict(impact=impact, owner=owner, automatic=automatic, until=None, level=UNKNOWN)
        if result:
            row["lastRenewal"] = result
        try:
            end = source()
            alerts = profile.get("thresholds", {}).get(key, [7, 14, 30, 60])
            row.update(until=datetime.fromtimestamp(end, timezone.utc).isoformat(),
                       level=threshold(end-now, alerts), alerts=alerts)
        except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError, OverflowError):
            pass

    for name, spec in profile["certificates"].items():
        owner = {"iam": "gestore IAM", "public": "gestore Gateway", "postgres": "DBA"}.get(name, "gestore OUF")
        def leaf():
            if outcomes.get(name) in ("impronta diversa", "catena non valida", UNKNOWN):
                raise ValueError
            if "adapter" in spec:
                if spec["adapter"] == "internal" and hashlib.sha256(read(Path(spec["chain"]))).hexdigest() != cfg["caSha256"]:
                    raise ValueError
                from tools.cert_autorenew.identity import validate
                path = Path(spec["certificate"])
                end, = dates(path)
                validate(spec, path, expired=end <= now)
                return end
            end, = dates(Path(spec["certificate"]), spec["sha256"])
            if name == "postgres":
                actual, = dates(root/"postgres.crt", spec["sha256"], cfg["postgresSha256"])
                if actual != end:
                    raise ValueError
            return end
        add(name, spec.get("impact") or IMPACT[name], spec.get("owner", owner),
            spec.get("adapter") == "internal", leaf, outcomes.get(name))
    seen = set()
    try:
        authorities = list(dates(root/"ca.pem", file_pin=cfg["caSha256"], seen=seen))
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        authorities = [None]
    for i, end in enumerate(authorities):
        add("ca" if not i else f"chain-0-{i}", IMPACT["ca"], "custode CA interna",
            profile.get("rows", {}).get("ca", {}).get("adapter") == "authority", lambda: end, outcomes.get("ca"))
    # A chain can contain multiple intermediates. Keep each deadline separately.
    chains = {}
    for name, spec in profile["certificates"].items():
        chains.setdefault(spec["chain"], []).append(name)
    for i, (path, names) in enumerate(sorted(chains.items()), 1):
        key = "chain-"+str(i)
        impact = "si interrompe la fiducia TLS per " + ", ".join(sorted(names))
        try:
            ends = list(dates(Path(path), seen=seen))
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            ends = [None]
        for j, end in enumerate(ends):
            add(key+"-"+str(j), impact, "gestore della catena TLS", False, lambda: end)

    sources = [(storage/"state/status.json", ("storage", "storage-ca"))]
    if not R3_ROLES.isdisjoint(profile.get("rows", {})):
        sources.append((R3, ("r3-provider", "r3-southbound")))
        add("r3-ca", IMPACT["r3-ca"], "custode CA R3", profile.get("rows", {}).get("r3-ca", {}).get("adapter") == "r3",
            lambda: min(dates(Path("/etc/ouf/r3-cert-renewal/ca.crt"))))
    for path, keys in sources:
        try:
            status = fresh(path, now)
            if status["status"] not in ("OK", "RINNOVATO", "RITORNO", "RETRY", "ERRORE", "REFUSED"):
                raise ValueError
        except (ValueError, KeyError, TypeError, OSError):
            status = {}
        for index, key in enumerate(keys):
            def observed():
                if status["status"] not in ("OK", "RINNOVATO", "RITORNO"):
                    raise ValueError
                if path == R3:
                    return instant(status["leafDates"][index])
                filename, field = (("server.pem", "leafNotAfter"), ("ca.pem", "caNotAfter"))[index]
                from tools.cert_autorenew.identity import future
                certificate = storage/cfg["storageTls"]/filename
                end, = dates(certificate)
                if future(certificate, now) or end != instant(status["served"][field]):
                    raise ValueError
                return end
            result = status.get("lastRenewal", status.get("status"))
            if result not in ("RINNOVATO", "RITORNO", "RETRY", "ERRORE", "REFUSED"):
                result = None
            add(key, IMPACT[key], "gestore R3" if path == R3 else "gestore deposito", True,
                observed, result)
            if result:
                try:
                    at = instant(status.get("renewalAt", status.get("completedAt")))
                    rows[key]["renewalAt"] = datetime.fromtimestamp(at, timezone.utc).isoformat()
                except (ValueError, TypeError, OverflowError, OSError):
                    rows[key]["level"] = UNKNOWN
    # Separate observations of the chain actually served to a browser. The
    # internal IAM and APISIX leaves keep their own renewal adapters.
    if (root/"servizi/caddy.json").exists():
        try:
            status = fresh(root/"journal/tls-pubblico.json", now)
        except (OSError, ValueError, TypeError, KeyError):
            status = {}
        for role, impact in (("api", "public"), ("iam", "iam")):
            key = "internet-"+role
            add(key, IMPACT[impact], "Caddy" if status.get("automatic") else "ente",
                status.get("automatic") is True, lambda: status["until"][role])
            if status.get("phase") != "attivo":
                rows[key]["phase"] = "in attesa"
    if "policy" in cfg:
        try:
            for index, end in enumerate(policy(cfg, now), 1):
                key = f"permesso-{index}"
                while key in rows:
                    key += "-csv"
                add(key, "scade un permesso temporaneo", "amministratore Authorization", False, lambda: end)
                rows[key]["temporaryPermission"] = True
        except (OSError, KeyError, TypeError, ValueError, OverflowError):
            # A5 reports read errors separately. They do not affect TLS.
            pass
    return rows


def monitor(profile, directory, outcomes):
    now = datetime.now(timezone.utc)
    target = directory / "scadenze.json"
    previous = {}
    try:
        previous = json.loads(read(target))["items"]
        if not isinstance(previous, dict) or not all(isinstance(v, dict) for v in previous.values()):
            raise ValueError
    except FileNotFoundError:
        pass
    except (OSError, KeyError, TypeError, ValueError):
        previous = {}
    rows = observe(profile, now.timestamp(), outcomes)
    pending = False
    for key, row in rows.items():
        old = previous.get(key, {})
        if key in profile.get("phases", {}):
            row["phase"] = profile["phases"][key]
        if key in profile.get("pending", {}):
            row["pending"] = profile["pending"][key]
        level = row["level"]
        if "lastRenewal" in row:
            row.setdefault("renewalAt", now.isoformat())
        else:
            row["lastRenewal"] = old.get("lastRenewal", "non osservato")
            row["renewalAt"] = old.get("renewalAt")
        if row.get("phase") == "in attesa" and old.get("phase") != "in attesa":
            print(f"{key} in attesa, {row['impact']} ({row['owner']}).", flush=True)
        if level == UNKNOWN:
            pending = True
        if level is not None and (level != old.get("level") or row["until"] != old.get("until")):
            when = UNKNOWN if level == UNKNOWN else ("scaduto" if not level else f"entro {level} giorni")
            if row.get("temporaryPermission"):
                print(f"Permesso temporaneo {when} ({row['until']}).", flush=True)
                continue
            print(f"{key} {when}, {row['impact']} (rinnovo a cura di {row['owner']}).", flush=True)
    report = dict(checkedAt=now.isoformat(), items=rows)
    if "settings" in profile:
        report["settings"] = profile["settings"]
    out = tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False)
    tmp = Path(out.name)
    try:
        with out:
            json.dump(report, out, indent=2, ensure_ascii=True)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    if "settings" in profile:
        from tools.cert_autorenew.adapters import atomic
        publication = profile["inventory"]["certificateSettings"]
        try:
            atomic(Path(publication["report"])/"scadenze.json", read(target), gid=publication["gid"])
        except (ValueError, OSError):
            print("Pubblicazione scadenze in attesa", flush=True)
            return 75
    return 75 if pending else 0


def refresh_public(data, root, now):
    """Update only the displayed Internet rows, keeping the general observation time."""
    items = data["items"]
    if not (root/"servizi/caddy.json").exists():
        return
    checked = instant(data["checkedAt"])
    try:
        status = fresh(root/"journal/tls-pubblico.json", now)
        if status.get("warning"):
            data["renewalWarning"] = status["warning"]
        if instant(status["completedAt"]) < checked:
            return
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        status = {}
    for role, impact in (("api", "public"), ("iam", "iam")):
        row = items.setdefault("internet-"+role, dict(impact=IMPACT[impact]))
        row.update(phase="in attesa", level=UNKNOWN, until=None)
        if status.get("phase") == "attivo":
            end = status["until"][role]
            alerts = row.get("alerts", [7, 14, 30, 60])
            row.update(phase="attivo", until=datetime.fromtimestamp(end, timezone.utc).isoformat(),
                       level=threshold(end-checked, alerts), automatic=status["automatic"],
                       owner="Caddy" if status["automatic"] else "ente")


def summary(path, now, rows=(), *, site=None):
    """Fixed status reader for an operator or a scheduled, read-only job."""
    try:
        data = json.loads(read(path))
        items = data["items"]
        if (not 0 <= now - instant(data["checkedAt"]) <= 36*3600
                or not required(rows) <= items.keys()):
            raise ValueError
        if site is not None:
            refresh_public(data, site, now)
            print(json.dumps(data, indent=2))
        pending = warning = False
        for key, row in items.items():
            if not re.fullmatch("[a-z][a-z0-9-]{0,62}", key):
                raise ValueError
            level = row["level"]
            if level == UNKNOWN or row.get("phase") == "in attesa":
                pending = True
                print(f"{key} da verificare.")
            else:
                end = instant(row["until"])
                alerts = row.get("alerts", [7, 14, 30, 60])
                if not alerts or max(alerts) < 7 or level != threshold(end-instant(data["checkedAt"]), alerts):
                    raise ValueError
                if threshold(end-now, alerts) is not None:
                    warning = True
                    print(f"{key} scadenza {datetime.fromtimestamp(end, timezone.utc).date()}.")
        return 75 if pending else 1 if warning else 0
    except (OSError, KeyError, ValueError, TypeError, AttributeError, OverflowError):
        print("Scadenze da verificare.")
        return 75


if __name__ == "__main__":
    import sys
    sys.exit(summary(Path(sys.argv[1]), datetime.now(timezone.utc).timestamp()))
