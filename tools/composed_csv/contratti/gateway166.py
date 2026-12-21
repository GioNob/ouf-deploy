"""Composizione a tre vie dei soli blob cambiati, senza indice Git."""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


def componi(git, origine, copia, base, commit):
    if (base, commit) != ("901550d", ["da2e3b0", "fb7e776"]):
        raise ValueError("sequenza Gateway diversa dal profilo D-166")
    registro = []
    with tempfile.TemporaryDirectory() as tmp:
        prima, dopo = Path(tmp)/"prima", Path(tmp)/"dopo"
        for rif in commit:
            sha = git(origine, "rev-parse", rif).decode().strip()
            blob = {}
            for nome in git(origine, "diff", "--name-only", sha+"^", sha).decode().splitlines():
                file = copia / nome
                prima.write_bytes(git(origine, "show", sha+"^:"+nome))
                nuovo = git(origine, "show", sha+":"+nome)
                dopo.write_bytes(nuovo)
                esito = subprocess.run(["git", "merge-file", "-p", "-L", "locale", "-L", "base",
                                        "-L", "entrante", file, prima, dopo], capture_output=True)
                risultato = esito.stdout
                if esito.returncode:
                    if esito.returncode != 1 or rif != "fb7e776" or nome not in (
                            "tools/csv_lua.py", "tools/release_family_row_model.py"):
                        raise ValueError(f"conflitto inatteso {rif} {nome}")
                    testa, resto = risultato.split(b"<<<<<<< locale\n")
                    conflitto, coda = resto.split(b">>>>>>> entrante\n")
                    locale, entrante = conflitto.split(b"=======\n")
                    if b"csv_local_key=False" not in locale or b"exchange=False" not in entrante:
                        raise ValueError("firme Gateway inattese")
                    unito = locale.replace(b"csv_local_key=False", b"csv_local_key=False, exchange=False")
                    if nome == "tools/csv_lua.py":
                        guardia, = [r for r in entrante.splitlines(True) if b"'EXCHANGE'" in r]
                        unito += guardia
                    else:
                        unito = unito.replace(b"csv_local_key=csv_local_key)", b"csv_local_key=csv_local_key, exchange=exchange)")
                    risultato = testa + unito + coda
                if nome.endswith(".py"):
                    compile(risultato, nome, "exec")
                file.write_bytes(risultato)
                blob[nome] = hashlib.sha256(risultato).hexdigest()
            registro.append(dict(commit=sha, sha256=blob))
    return json.dumps(registro, sort_keys=True, indent=2).encode()
