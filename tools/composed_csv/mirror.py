"""Genera un mirror OntoPiA con il builder Semantic estratto da Git."""
import hashlib
import io
import json
import os
import re
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from config import QUI, Banco, esegui
from sorgenti import _git

QUAL = QUI.parents[2] / "wt-101/target/qual101"
ARCHI = Path("C:/Program Files/Archi")
JAVA = ARCHI / "jre/bin/java.exe"
ECJ = ARCHI / "plugins/org.eclipse.jdt.core.compiler.batch_3.38.0.v20240524-2033.jar"
BUILDER = "it.comune.trieste.ouf.semantic.adapters.discovery.OntopiaSnapshotBuilder"


def opzioni(comando):
    comando.add_argument("--semantic", type=Path, help="worktree Semantic (default da banco.json)")
    comando.add_argument("--rif", help="commit Semantic (default da banco.json)")
    comando.add_argument("--checkout", type=Path, default=QUAL / "ontopia")
    comando.add_argument("--profilo", choices=("default", "exact"), default="default",
                         help="exact limita i byte alla dimensione del Turtle tracciato più grande")
    comando.add_argument("--usa", action="store_true", help="aggiorna ontopia nella configurazione")


def _commit(repo, rif):
    return esegui("git", "-C", repo, "rev-parse", "--verify", "--end-of-options", rif + "^{commit}").strip()


def _compila(repo, commit, lavoro):
    dati = _git(repo, "archive", "--format=tar", commit, "src/main/java")
    with tarfile.open(fileobj=io.BytesIO(dati)) as tar:
        tar.extractall(lavoro, filter="data")
    sorgenti = lavoro / "src/main/java"
    classi = lavoro / "classi"
    librerie = sorted((QUAL / "lib").glob("*.jar"))
    if not librerie:
        raise SystemExit(f"Librerie Semantic assenti in {QUAL / 'lib'}")
    cp = os.pathsep.join(map(str, librerie))
    esegui(JAVA, "-jar", ECJ, "-21", "-parameters", "-proc:none", "-encoding", "UTF-8",
           "-warn:none", "-classpath", cp, "-sourcepath", sorgenti, "-d", classi,
           sorgenti / (BUILDER.replace(".", "/") + ".java"))
    return str(classi) + os.pathsep + cp


def genera(banco: Banco, args) -> Path:
    modulo = banco.moduli["semantic"]
    repo = args.semantic or modulo["sorgente"]
    rif = _commit(repo, args.rif or modulo["rif"])
    checkout = args.checkout.resolve()
    commit = _commit(checkout, "HEAD")
    out = banco.dati / "ontopia" / f"{commit[:7]}-{rif[:7]}-{args.profilo}"
    if out.exists() or out.is_symlink():
        raise SystemExit(f"Mirror già esistente: {out}")
    extra = []
    if args.profilo == "exact":
        nomi = _git(checkout, "ls-tree", "-r", "-z", "--name-only", commit, "--",
                    "Ontologie", "VocabolariControllati").decode().split("\0")
        limite = max(((checkout / n).stat().st_size for n in nomi if n.endswith(".ttl")), default=0)
        if not limite:
            raise SystemExit("Nessun Turtle tracciato nel checkout")
        extra.append(f"--max-turtle-bytes={limite}")
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as lavoro:
        cp = _compila(repo, rif, Path(lavoro))
        log = esegui(JAVA, "-Xmx4g", "-cp", cp, BUILDER, checkout, out, *extra)
    manifesto = out / "manifest.json"
    if not manifesto.is_file() or re.findall(r"^manifestSha256=(.*)$", log, re.M) != [
            hashlib.sha256(manifesto.read_bytes()).hexdigest()]:
        raise SystemExit(f"manifestSha256 non verificato: {manifesto}")
    if _commit(checkout, "HEAD") != commit:
        raise SystemExit("Il checkout OntoPiA è cambiato durante la generazione")
    if args.usa:
        config = args.config.resolve()
        parametri = json.loads(config.read_bytes())
        parametri["ontopia"] = Path(os.path.relpath(out, config.parent)).as_posix()
        with TemporaryDirectory(dir=config.parent) as tmp:
            copia = Path(tmp) / config.name
            copia.write_text(json.dumps(parametri, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            copia.replace(config)
    return out
