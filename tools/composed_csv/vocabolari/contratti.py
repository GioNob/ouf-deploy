"""Verifica offline degli scambi congelati, senza compilatori o container."""
import json
from dataclasses import replace
from pathlib import Path
import subprocess
import tempfile

from . import PACCHETTO, sha, proposta

MODULI = dict(O="onboarding", M="mcp", S="semantic", I="ingestion", U="udp")
PIN = "6b2302dc9cc1ef5ccedd639c58f63e7e60f8f0af956b43ef01be9f6cd5e07cad"


def verifica_gateway(banco, temp, rotte):
    import configura
    import sorgenti
    from .impianto import completa
    modulo = banco.moduli["gateway"]
    prova = replace(banco, dati=temp)
    if modulo["rif"] == "lavoro":
        root = modulo["sorgente"]
        revisione = subprocess.check_output(
            ["git", "-c", "safe.directory=" + root.as_posix(), "-C", str(root), "rev-parse", "HEAD"],
            text=True).strip()
        documento = configura.bundle(prova, origine=root, revisione=revisione)
    else:
        sorgenti.copia(prova, "gateway")
        documento = configura.bundle(prova)
    # Il pacchetto in temp e' quello appena verificato, indipendente da eventuali modifiche concorrenti.
    prova.sorgente = lambda nome: temp / nome
    completa(prova, documento)
    corpi = [r["body"] for r in documento["resources"] if r["id"].startswith("codelist-")]
    attese = {(r["method"], r["path"]) for r in rotte.values()}
    if len(corpi) != len(attese) or {(r["methods"][0], r["uri"]) for r in corpi} != attese:
        raise SystemExit("Gateway: matrice D-158 discordante")
    for body in corpi:
        if body["host"] != {"$installation": "gateway.rowModel.exchangeHost"}:
            raise SystemExit("Gateway: host D-158 discordante")
    configura.credenziali(prova, documento["resources"])
    tokens = json.loads((prova.generati / "credenziali.json").read_bytes())["voci"]
    for nome, r in rotte.items():
        if r["from"] not in ("O", "I", "U") or r["method"] == "HEAD":
            continue
        client = "ouf-" + MODULI[r["from"]]
        if not any(t["client"] == client and t["scope"] == r["scope"] for t in tokens):
            raise SystemExit(f"{nome}: manca il token di {client}")
    print(f"Gateway reale: {len(corpi)} rotte, scope dei token da file verificati")


def prova(banco):
    vettori = {}
    with tempfile.TemporaryDirectory() as temp:
        for nome, modulo in banco.moduli.items():
            root = modulo["sorgente"]
            def leggi(file):
                path = "contracts/" + PACCHETTO + "/" + file
                if modulo["rif"] == "lavoro":
                    return (root / path).read_bytes()
                return subprocess.check_output(["git", "-C", str(root), "show", modulo["rif"] + ":" + path])

            copia = Path(temp) / nome / "contracts" / PACCHETTO
            copia.mkdir(parents=True)
            manifest = leggi("manifest.json")
            if sha(manifest) != PIN:
                raise SystemExit(f"{nome}: manifesto D-158 discordante")
            (copia / "manifest.json").write_bytes(manifest)
            for file, digest in json.loads(manifest)["files"].items():
                raw = leggi(file)
                if "sha256:" + sha(raw) != digest:
                    raise SystemExit(f"{nome}: {file} discordante")
                (copia / file).write_bytes(raw)
            subprocess.run(["node", str(copia / "verify.mjs")], check=True)
            vettori[nome] = json.loads((copia / "vectors.json").read_bytes())
        # Verificare anche la proposta reale del driver con lo schema del destinatario.
        from jsonschema import Draft202012Validator
        schema = json.loads((Path(temp) / "onboarding/contracts" / PACCHETTO / "exchange.schema.json").read_bytes())
        validator = Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/proposal"})
        validator.validate(proposta())
        rotte = json.loads((Path(temp) / "gateway/contracts" / PACCHETTO / "routes.json").read_bytes())["routes"]
        verifica_gateway(banco, Path(temp), rotte)
        for nome, rotta in rotte.items():
            a = MODULI[rotta["from"]]
            b = MODULI.get(rotta["to"], "gateway")
            for verso in ("request", "response"):
                if not vettori[a][nome].get(verso) == vettori["gateway"][nome].get(verso) == vettori[b][nome].get(verso):
                    raise SystemExit(f"{a} / Gateway / {b}: {nome} {verso}")
    print(f"D-158: {len(rotte)} scambi congelati, sei moduli. Adattatore SOURCE escluso.")
    return 0
