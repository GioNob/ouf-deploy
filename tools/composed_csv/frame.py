"""D-141 del banco. Le transizioni e la prova di quiete appartengono a V33."""
import json
import re
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from config import QUI


def digest(banco, compose):
    """Adattamento di semantic_discovery_drain.calculate (1be56977) per Docker Desktop."""
    def docker(*args):
        return subprocess.run(["docker", *args], check=True, capture_output=True, timeout=900).stdout

    def istanza():
        cid = compose(banco, "ps", "-q", "--status", "running", "semantic", capture_output=True, check=True).stdout.strip()
        if not re.fullmatch("[0-9a-f]{12,64}", cid):
            raise SystemExit("attesa una sola istanza semantic in esercizio")
        return cid

    cid = istanza()
    doc, = json.loads(docker("inspect", cid))
    config = doc["Config"]
    env = [v for v in config["Env"] if re.sub("[^A-Z0-9]", "", v.partition("=")[0].upper()).startswith(
        ("OUFDISCOVERY", "OUFSEMDISCOVERY", "OUFSCHEMAGOV", "OUFONTOPIA", "OUFSEMANTICDISCOVERY",
         "OUFSEMANTICPROVIDERS", "SPRINGJACKSON", "SPRINGCONFIG", "SPRINGPROFILES", "JDKJAVAOPTIONS", "JAVATOOLOPTIONS"))]
    if any("\n" in v or "\r" in v or "${" in v for v in env):
        raise SystemExit("ambiente discovery non riproducibile")
    isolated = ("run", "--rm", "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        docker("cp", cid + ":/app/application.jar", str(path / "application.jar"))
        # Il runtime contiene solo la JRE. Compiliamo contro le classi esatte del servizio.
        docker(*isolated, "-v", tmp + ":/work", "-v", str(QUI / "DiscoveryDigest.java") + ":/DiscoveryDigest.java:ro",
               "-w", "/work", "maven:3.9.11-eclipse-temurin-21", "sh", "-ec",
               "jar xf application.jar BOOT-INF && javac -proc:none -parameters -cp 'BOOT-INF/classes:BOOT-INF/lib/*' "
               "-d out /DiscoveryDigest.java && jar cf digest.jar -C out .")
        (path / "env").write_text("\n".join(env) + "\n", encoding="utf-8")
        raw = docker(*isolated, "--pull=never", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev",
                     "--user", "10001:10001", "--group-add", "10990", "--volumes-from", cid + ":ro",
                     "--env-file", str(path / "env"), "-v", str(path / "digest.jar") + ":/digest.jar:ro",
                     "-w", config["WorkingDir"], "--entrypoint", "java", doc["Image"], "-Dloader.path=/digest.jar",
                     "-Dloader.main=it.comune.trieste.ouf.semantic.adapters.discovery.DiscoveryDigest",
                     "-cp", "/app/application.jar", "org.springframework.boot.loader.launch.PropertiesLauncher")
    lines = [line for line in raw.splitlines() if line.startswith(b"D144=")]
    if len(lines) != 1 or not re.fullmatch(rb"D144=[0-9a-f]{64}", lines[0]) or istanza() != cid:
        raise SystemExit("digest D144 non valido o istanza cambiata")
    return lines[0][5:].decode("ascii")


def cambia(banco, compose, timeout, riavvia=None):
    if not 0 < timeout <= 2147483647:
        raise SystemExit("--timeout-drain deve essere un intero positivo entro 2147483647")
    decisione = f"banco-{'sostituisci' if riavvia else 'frame-ripara'}-{uuid.uuid4()}"

    def sql(query):
        result = compose(banco, "exec", "-T", "pg-semantic", "sh", "-c",
                         'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -qAt',
                         input=query, capture_output=True, timeout=timeout + 10)
        if result.returncode:
            raise SystemExit("SQL discovery fallito: " + result.stderr.strip()[-500:])
        return result.stdout.strip()

    fase = "inizio drain"
    try:
        # Ripresa: un tentativo precedente ha già portato il frame a DRAINED su base quieta.
        gia = "" if riavvia else sql("SELECT generation FROM ouf_sem.discovery_frame WHERE state='DRAINED' AND NOT urgent;")
        if gia:
            if not re.fullmatch("[0-9]+", gia):
                raise SystemExit("generazione DRAINED non valida")
            return _attiva(banco, compose, sql, gia, decisione)
        # Come confirm_if_quiet (5d4fc6a9), nuova snapshot dopo il lock esclusivo.
        controllo = "" if riavvia else """
          IF ouf_sem.discovery_quiescent() IS NOT TRUE THEN
            RAISE EXCEPTION 'base non quieta, riparazione rifiutata: completare i lavori discovery';
          END IF;"""
        obbligo = "" if riavvia else "IF NOT FOUND THEN RAISE EXCEPTION 'quiete o termine persi'; END IF;"
        g = sql(f"""
        BEGIN ISOLATION LEVEL READ COMMITTED;
        DO $$ DECLARE g bigint;
        BEGIN
          SELECT generation INTO g FROM ouf_sem.discovery_frame WHERE state='ACTIVE' AND NOT urgent FOR UPDATE;
          IF NOT FOUND THEN RAISE EXCEPTION 'frame ACTIVE assente'; END IF;
          {controllo}
          IF ouf_sem.begin_discovery_drain(g,{timeout},'{decisione}') IS NOT TRUE THEN
            RAISE EXCEPTION 'BEGIN rifiutato';
          END IF;
          UPDATE ouf_sem.discovery_frame SET state='DRAINED'
          WHERE generation=g AND state='DRAINING' AND NOT urgent
            AND CASE WHEN ouf_sem.discovery_quiescent() THEN deadline>clock_timestamp() ELSE false END;
          {obbligo}
        END $$;
        SELECT generation FROM ouf_sem.discovery_frame_event WHERE action='BEGIN' AND decision_ref='{decisione}';
        COMMIT;""")
        if not re.fullmatch("[0-9]+", g):
            raise SystemExit("generazione BEGIN assente o ambigua")
        fase = f"drain generazione {g}"
        limite = time.monotonic() + timeout
        while True:
            stato, _, istante = sql(f"""SELECT state, clock_timestamp() FROM ouf_sem.discovery_drain_status
                WHERE generation={g} AND NOT urgent;""").partition("|")
            if stato == "DRAINED" and istante:
                break
            if stato != "DRAINING" or time.monotonic() >= limite:
                raise SystemExit(f"svuotamento non confermato ({stato}), verificare discovery_drain_status")
            time.sleep(1)
        print(f"DRAINED generazione {g} alle {istante} ({decisione})", flush=True)
        if riavvia:
            fase = f"riavvio Semantic dopo DRAINED {g}"
            riavvia()
        fase = f"attivazione dopo DRAINED {g}"
        _attiva(banco, compose, sql, g, decisione)
    except SystemExit as exc:
        raise SystemExit(f"{fase}: {exc}") from None
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
        raise SystemExit(f"{fase} fallito ({type(exc).__name__}), verificare Docker e discovery_drain_status") from None


def _attiva(banco, compose, sql, g, decisione):
    target = digest(banco, compose)
    if sql(f"SELECT ouf_sem.activate_discovery_frame({g},'{target}','{decisione}');") != "t":
        raise SystemExit("attivazione rifiutata, verificare quiete e generazione")
    if sql(f"""SELECT state, generation, configuration_digest FROM ouf_sem.discovery_frame
               WHERE NOT urgent AND deadline IS NULL;""") != f"ACTIVE|{int(g)+1}|{target}":
        raise SystemExit("stato ACTIVE, generazione o digest inattesi")
    print(f"ACTIVE generazione {int(g)+1} digest {target}", flush=True)
