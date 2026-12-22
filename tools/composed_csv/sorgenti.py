"""Copia dei sorgenti dei moduli e costruzione delle immagini.

Le immagini nascono sempre da una copia: i worktree di partenza restano in sola
lettura. L'impronta della copia diventa l'etichetta dell'immagine, quindi un
modulo invariato non viene ricostruito.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

from config import Banco, esegui

IMMAGINI = {
    "mcp": "Dockerfile",
    "onboarding": "Dockerfile",
    "semantic": "Dockerfile",
    "ingestion": "Dockerfile",
    "udp": "Dockerfile",
    "gateway": "deploy/authority/Dockerfile",  # listener M8; APISIX usa l'immagine ufficiale
}


def _git(origine: Path, *argomenti: str) -> bytes:
    return subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(origine), *argomenti], check=True,
                          capture_output=True).stdout


def copia(banco: Banco, modulo: str, cartella: str = "sorgenti") -> str:
    """Copia il modulo in <dati>/<cartella>/<modulo> e ne restituisce l'impronta."""
    origine = banco.moduli[modulo]["sorgente"]
    rif = banco.moduli[modulo]["rif"]
    destinazione = banco.dati / cartella / modulo
    if destinazione.exists():
        shutil.rmtree(destinazione)
    destinazione.mkdir(parents=True)
    impronta = hashlib.sha256()
    if rif in ("lavoro", "copia"):
        if rif == "lavoro":  # albero di lavoro: file tracciati e nuovi, esclusi gli ignorati
            nomi = _git(origine, "ls-files", "-coz", "--exclude-standard").decode().split("\0")
        else:  # cartella senza Git
            nomi = [p.relative_to(origine).as_posix() for p in origine.rglob("*") if "__pycache__" not in p.parts]
        for nome in sorted({n for n in nomi if n}):
            sorgente = origine / nome
            if not sorgente.is_file():
                continue  # eliminato nell'albero di lavoro
            contenuto = sorgente.read_bytes()
            # I checkout Windows possono avere CRLF; le immagini Linux vogliono i byte del blob.
            if b"\0" not in contenuto[:8000]:
                contenuto = contenuto.replace(b"\r\n", b"\n")
            impronta.update(nome.encode() + b"\0" + hashlib.sha256(contenuto).digest())
            (destinazione / nome).parent.mkdir(parents=True, exist_ok=True)
            (destinazione / nome).write_bytes(contenuto)
    else:
        archivio = _git(origine, "archive", "--format=tar", rif)
        impronta.update(archivio)
        with tarfile.open(fileobj=io.BytesIO(archivio)) as tar:
            tar.extractall(destinazione, filter="data")
    if patch := banco.moduli[modulo].get("applica"):
        from contratti.gateway166 import componi
        registro = componi(_git, origine, destinazione, rif, patch)
        impronta.update(registro)
        (destinazione.parent / "gateway.d166.json").write_bytes(registro)
    # Le correzioni valgono per la versione di banco.json: una versione scelta con --rif si prova com'è.
    correzioni = [] if banco.moduli[modulo].get("intatto") else sorted((banco.dati / "correzioni" / modulo).glob("*.patch"))
    for correzione in correzioni:
        # Dichiarate in difetti-banco.md: superano un difetto nella sola copia, in attesa della correzione nel modulo.
        esito = subprocess.run(["git", "apply", "--verbose", str(correzione)], cwd=destinazione, capture_output=True, text=True)
        if esito.returncode or "Skipped" in esito.stderr:
            raise SystemExit(f"{modulo}: {correzione.name} non si applica più: {esito.stderr[-400:]}")
        impronta.update(correzione.read_bytes())
        print(f"{modulo}: corretto nella copia con {correzione.name}", flush=True)
    base = impronta.hexdigest()[:40] if rif == "copia" else _git(origine, "rev-parse", "HEAD" if rif == "lavoro" else rif).decode().strip()
    (destinazione.parent / f"{modulo}.base").write_text(base)
    if banco.parametri.get("riprese"):
        (destinazione.parent / f"{modulo}.sha256").write_text(impronta.hexdigest())
    return impronta.hexdigest()[:16]


# Stadio e percorso letti dal COPY dell'immagine finale nei due banchi.
JAR = {
    "onboarding": ("onboarding-jar", "source-onboarding-*.jar", "application.jar"),
    "semantic": ("packaged-app", "semantic-registry-*.jar", "application.jar"),
    "ingestion": ("application-package", "ingestion-runtime-*.jar", "ingestion-runtime-*.jar"),
    "udp": ("build", "udp-object-resolution-*.jar", "build/target/udp-object-resolution-*.jar"),
}


def _trasferimento(output: bytes) -> bool:
    errori = b"\n".join(r.lower() for r in output.splitlines() if b"[WARNING]" not in r and b"[INFO]" not in r)
    if re.search(rb"compilation (error|failure)|there are test failures|pkix|status code: (400|401|403|404)", errori):
        return False
    return bool(re.search(rb"could not transfer artifact|failed to transfer|transfer failed for|bad_record_mac", errori))


def _maven(opzioni, cartella, goal, uscita):
    ambiente = os.environ.copy()
    if jdk := opzioni.get("jdk"):
        ambiente["JAVA_HOME"] = jdk
        ambiente["PATH"] = str(Path(jdk) / "bin") + os.pathsep + ambiente.get("PATH", "")
    mvn = opzioni.get("mvn", "mvn")
    comando = [shutil.which(mvn) or mvn, "-B", "-ntp"]
    tentativi = opzioni.get("tentativi", 20)
    if type(tentativi) is not int or tentativi < 1:
        raise SystemExit("maven.tentativi deve essere un intero positivo")
    for indice in range(tentativi):
        # -U forza la ripresa anche per i trasferimenti falliti memorizzati da Maven.
        args = comando + (["-U"] if indice else []) + goal
        uscita.write(f"\n{cartella.name} Maven {indice + 1}/{tentativi} {' '.join(goal)}\n".encode())
        uscita.flush()
        try:
            esito = subprocess.run(args, cwd=cartella, env=ambiente, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
        except OSError as errore:
            raise SystemExit(f"Avvio Maven fallito ({mvn}): {errore}") from errore
        uscita.write(esito.stdout)
        uscita.flush()
        if not esito.returncode:
            return
        if indice + 1 == tentativi or not _trasferimento(esito.stdout):
            raise SystemExit(f"Maven fallito in {cartella.name}, vedi {uscita.name}")
        print(f"{cartella.name}: trasferimento fallito, nuovo tentativo {indice + 2}/{tentativi}", flush=True)
        time.sleep(min(2 * (indice + 1), 30))


@contextlib.contextmanager
def _maven_esclusivo():
    """Una costruzione Java alla volta: ~/.m2 è condivisa e i moduli vi installano SDK diversi con la stessa versione.

    Il blocco è del sistema operativo: sparisce con il processo, anche se viene interrotto.
    """
    with (Path(tempfile.gettempdir()) / "ouf-banco-maven.lock").open("a+b") as blocco:
        while True:
            try:
                blocco.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(blocco.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(blocco, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                time.sleep(1)
        yield


def _contesto_jar(banco, modulo, sorgente, contesto, uscita):
    if modulo not in JAR:
        return []
    stadio, modello, percorso = JAR[modulo]
    dockerfile = (sorgente / IMMAGINI[modulo]).read_text(encoding="utf-8")
    if f"COPY --from={stadio} /{percorso} " not in dockerfile:
        return []
    opzioni = banco.parametri.get("maven", {})
    sdk = sorgente / ("authorization-sdk" if modulo == "onboarding" else "vendor/authorization-sdk")
    # Conserva la verifica sha256sum del Dockerfile prima di installare l'SDK.
    for riga in (sdk / "SOURCE_SHA256SUMS").read_text(encoding="utf-8").splitlines():
        attesa, nome = riga.split(maxsplit=1)
        if hashlib.sha256((sdk / nome).read_bytes()).hexdigest() != attesa:
            raise SystemExit(f"{modulo}: impronta SDK diversa per {nome}")
    with _maven_esclusivo():
        _maven(opzioni, sdk, ["clean", "install"], uscita)
        if modulo == "udp":
            _maven(opzioni, sorgente, ["-Dtest=UdpIamSecurityConfigurationTest", "test"], uscita)
        _maven(opzioni, sorgente, ["-DskipTests", "package"], uscita)
    jars = list((sorgente / "target").glob(modello))
    if len(jars) != 1:
        raise SystemExit(f"{modulo}: atteso un solo target/{modello}, trovati {len(jars)}")
    destinazione = contesto / percorso
    if "*" in percorso:
        destinazione = destinazione.with_name(jars[0].name)
    destinazione.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(jars[0], destinazione)
    return ["--build-context", f"{stadio}={contesto}"]


def costruisci(banco: Banco, moduli: list[str]) -> None:
    for modulo in moduli:
        impronta = copia(banco, modulo)
        immagine = f"{banco.progetto}/{modulo}:{impronta}"
        presente = subprocess.run(["docker", "image", "inspect", immagine],
                                  capture_output=True).returncode == 0
        if presente:
            print(f"{modulo}: invariato, {immagine}")
        else:
            print(f"{modulo}: costruzione di {immagine}", flush=True)
            registro = banco.dati / "log" / f"build-{modulo}.log"
            registro.parent.mkdir(parents=True, exist_ok=True)
            sorgente = banco.dati / "sorgenti" / modulo
            with registro.open("wb") as uscita, tempfile.TemporaryDirectory(dir=banco.dati) as contesto:
                extra = _contesto_jar(banco, modulo, sorgente, Path(contesto), uscita)
                esito = subprocess.run(
                    ["docker", "build", "--progress=plain", *extra, "-t", immagine,
                     "-f", str(sorgente / IMMAGINI[modulo]),
                     "--build-arg", "REVISION=" + (sorgente.parent / f"{modulo}.base").read_text(),
                     str(sorgente)], stdout=uscita, stderr=subprocess.STDOUT)
            if esito.returncode:
                print("\n".join(registro.read_text(errors="replace").splitlines()[-40:]))
                raise SystemExit(f"costruzione di {modulo} fallita, vedi {registro}")
        banco.segna_immagine(modulo, immagine)


def minio(banco: Banco) -> None:
    """Immagine dell'archivio oggetti dal binario pubblicato su GitHub, con impronta verificata."""
    origine = banco.parametri["minio"]
    immagine = f"{banco.progetto}/minio:{origine['sha256'][:16]}"
    if subprocess.run(["docker", "image", "inspect", immagine], capture_output=True).returncode:
        cartella = banco.dati / "minio"
        cartella.mkdir(exist_ok=True)
        locale = cartella / "minio"
        contenuto = locale.read_bytes() if locale.is_file() else b""
        if hashlib.sha256(contenuto).hexdigest() == origine["sha256"]:
            print("minio: binario già presente e verificato", flush=True)
        else:
            print("minio: scaricamento e verifica", flush=True)
            tentativi = int(origine.get("tentativi", 8))
            for tentativo in range(tentativi):
                try:
                    with urllib.request.urlopen(origine["url"], timeout=300) as risposta:
                        contenuto = risposta.read()
                    if hashlib.sha256(contenuto).hexdigest() == origine["sha256"]:
                        break
                    print("minio: impronta diversa, riprovo da zero", flush=True)
                except ssl.SSLError as errore:
                    if errore.reason != "DECRYPTION_FAILED_OR_BAD_RECORD_MAC":
                        raise SystemExit(f"minio: download TLS fallito: {errore}") from errore
                    print("minio: errore TLS durante la lettura, riprovo da zero", flush=True)
                if tentativo + 1 == tentativi:
                    raise SystemExit("minio: download fallito dopo tutti i tentativi")
                time.sleep(min(60, 5 * (tentativo + 1)))
        if hashlib.sha256(contenuto).hexdigest() != origine["sha256"]:
            raise SystemExit("minio: impronta del binario diversa da quella attesa")
        (cartella / "minio").write_bytes(contenuto)
        (cartella / "Dockerfile").write_text(
            "FROM scratch\nCOPY --chmod=0755 minio /minio\nENTRYPOINT [\"/minio\"]\n", newline="\n")
        esegui("docker", "build", "-q", "-t", immagine, cartella)
    banco.segna_immagine("minio", immagine)
