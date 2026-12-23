"""Parametri del banco: un solo file JSON, tutto il resto si deriva da qui."""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

QUI = Path(__file__).resolve().parent
MODULI = ("mcp", "gateway", "onboarding", "semantic", "ingestion", "udp")


def esegui(*argomenti: str, **opzioni) -> str:
    esito = subprocess.run([str(a) for a in argomenti], text=True, encoding="utf-8",
                           capture_output=True, **opzioni)
    if esito.returncode:
        raise SystemExit(f"comando fallito: {' '.join(map(str, argomenti[:6]))}\n"
                         f"{esito.stdout[-3000:]}{esito.stderr[-3000:]}")
    return esito.stdout


@dataclass
class Banco:
    parametri: dict
    dati: Path

    @classmethod
    def carica(cls, percorso: Path) -> "Banco":
        parametri = json.loads(percorso.read_text(encoding="utf-8"))
        dati = (percorso.parent / parametri["dati"]).resolve()
        if parametri.get("vocabolari") is not True:
            dati.mkdir(parents=True, exist_ok=True)
        for modulo in parametri["moduli"].values():
            modulo["sorgente"] = (percorso.parent / modulo["sorgente"]).resolve()
        for nome in ("ontopia", "driver"):
            parametri[nome] = (percorso.parent / parametri[nome]).resolve()
        if parametri.get("vocabolari") is True and (
                parametri["progetto"] != "ouf-banco-vocabolari"
                or dati.name != "banco-vocabolari" or parametri["ontopia"] != dati / "ontopia"
                or not {18443, 18446, 28443, 28446}.isdisjoint(parametri["porte"].values())):
            raise ValueError("Il banco vocabolari richiede progetto, directory e porte separati")
        return cls(parametri, dati)

    @property
    def progetto(self) -> str:
        return self.parametri["progetto"]

    @property
    def moduli(self) -> dict:
        return self.parametri["moduli"]

    @property
    def vocabolari(self) -> bool:
        return self.parametri.get("vocabolari") is True

    @property
    def opzioni_csv(self) -> bool:
        """Chiave tecnica e accesso per colonna, spenti per difetto nei moduli. Si accendono insieme in tutti e sei."""
        return bool(self.parametri["opzioniCsv"])

    @property
    def dati_pubblicati(self) -> bool:
        """Pagina THS con i dati appena pubblicati; la chat riceve solo il link."""
        return bool(self.parametri.get("datiPubblicati", False))

    @property
    def catalogo_vivo(self) -> bool:
        """Semantic segue l'ultimo insieme pubblicato invece del solo rilascio su file. Nei moduli è spento per difetto."""
        return bool(self.parametri["catalogoVivo"])

    @property
    def termini_mancanti(self) -> bool:
        """Nuova ricerca della classe e proposta dei termini che mancano. In MCP è spento per difetto e vuole il catalogo vivo."""
        return bool(self.parametri["terminiMancanti"])

    @property
    def porte(self) -> dict:
        return self.parametri["porte"]

    def nome(self, servizio: str) -> str:
        """Nome DNS di un servizio, uguale dentro e fuori dalla rete del banco."""
        return f"{servizio}.{self.parametri['dominio']}"

    @property
    def emittente(self) -> str:
        return f"https://{self.nome('iam')}:{self.porte['iam']}/realms/{self.parametri['realm']}"

    @property
    def pubblica(self) -> str:
        return f"https://{self.nome('api')}:{self.porte['pubblica']}"

    @property
    def materiale(self) -> Path:
        return self.dati / "materiale"

    @property
    def generati(self) -> Path:
        return self.dati / "generati"

    def sorgente(self, modulo: str) -> Path:
        """Copia dei sorgenti da cui è nata l'immagine in uso."""
        return self.dati / "sorgenti" / modulo

    def immagini(self) -> dict:
        return {f.stem: f.read_text().strip() for f in (self.dati / "immagini").glob("*.txt")}

    def segna_immagine(self, modulo: str, immagine: str) -> None:
        # Un file per modulo: le costruzioni possono girare in parallelo.
        cartella = self.dati / "immagini"
        cartella.mkdir(exist_ok=True)
        (cartella / f"{modulo}.txt").write_text(immagine)
