"""Copia dei sorgenti dei moduli e costruzione delle immagini.

Le immagini nascono sempre da una copia: i worktree di partenza restano in sola
lettura. L'impronta della copia diventa l'etichetta dell'immagine, quindi un
modulo invariato non viene ricostruito.
"""
from __future__ import annotations

import hashlib
import io
import shutil
import ssl
import subprocess
import tarfile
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
            with registro.open("wb") as uscita:
                esito = subprocess.run(
                    ["docker", "build", "--progress=plain", "-t", immagine,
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
        print("minio: scaricamento e verifica", flush=True)
        for tentativo in range(2):
            try:
                with urllib.request.urlopen(origine["url"], timeout=300) as risposta:
                    contenuto = risposta.read()
                break
            except ssl.SSLError as errore:
                if tentativo or errore.reason != "DECRYPTION_FAILED_OR_BAD_RECORD_MAC":
                    raise SystemExit(f"minio: download TLS fallito: {errore}") from errore
                print("minio: errore TLS durante la lettura, riprovo da zero", flush=True)
        if hashlib.sha256(contenuto).hexdigest() != origine["sha256"]:
            raise SystemExit("minio: impronta del binario diversa da quella attesa")
        (cartella / "minio").write_bytes(contenuto)
        (cartella / "Dockerfile").write_text(
            "FROM scratch\nCOPY --chmod=0755 minio /minio\nENTRYPOINT [\"/minio\"]\n", newline="\n")
        esegui("docker", "build", "-q", "-t", immagine, cartella)
    banco.segna_immagine("minio", immagine)
