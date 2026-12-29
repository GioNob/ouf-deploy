"""Audit D-238 locale. Nessun materiale di questo job è esportabile."""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.release_kit import safety


def examine(item):
    path, name = item
    # Deliberately omit paths, values, exception messages and matching bytes.
    category = name.split("/")[0]
    source = category in {"sorgenti", "pacchetti", "codice.bundle", "inbox", "ontopia", "immagini"}
    try:
        if path.is_symlink() or not path.is_file():
            return "non regolare"
        safety.check_file(path, name)
    except ValueError:
        return "segnalazione sulle fonti" if source else "parametri o materiale generato riservati"
    except Exception:
        return "ispezione incompleta"
    return "senza segnalazioni"


def audit(root):
    items = [(p, p.relative_to(root).as_posix()) for p in root.rglob("*") if p.is_symlink() or not p.is_dir()]
    if not items:
        return 2
    with ProcessPoolExecutor(max_workers=3) as pool:
        counts = Counter(pool.map(examine, sorted(items, key=lambda x: -x[0].lstat().st_size), chunksize=1))
    print("Controllo safety della consegna", dict(counts))
    # Includes the Git history and opaque package formats. A clean signature
    # scan is insufficient evidence of their public nature, even in a lab.
    print("Consegna non qualificata per esportazione. Resta sul solo runner effimero.")
    return 2 if counts.keys() - {"senza segnalazioni", "segnalazione sulle fonti"} else 0


if __name__ == "__main__":
    sys.exit(audit(Path(sys.argv[1])))
