import subprocess
from types import SimpleNamespace

import pytest

import sorgenti


def test_immagine_di_un_altro_commit_rifiutata(tmp_path):
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.org", *a],
                                    check=True, capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "uno")
    primo = git("rev-parse", "HEAD")
    git("commit", "-q", "--allow-empty", "-m", "due")
    modulo = {"sorgente": tmp_path, "rif": git("rev-parse", "HEAD")}
    prova = SimpleNamespace(moduli={"mcp": modulo}, dati=tmp_path / "dati")
    with pytest.raises(SystemExit, match="costruisci mcp"):  # mai costruita
        sorgenti.attuali(prova, ["mcp"])
    base = prova.dati / "sorgenti/mcp.base"
    base.parent.mkdir(parents=True)
    base.write_text(primo)
    with pytest.raises(SystemExit, match="costruisci mcp"):  # costruita dal commit precedente
        sorgenti.attuali(prova, ["mcp"])
    base.write_text(modulo["rif"])
    sorgenti.attuali(prova, ["mcp"])
    modulo["rif"] = "lavoro"
    sorgenti.attuali(prova, ["mcp"])
