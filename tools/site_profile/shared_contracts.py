"""Confronto delle copie nei checkout della distinta, prima dei laboratori."""
import hashlib
import json
import re
import stat
from pathlib import Path


class ContractError(ValueError):
    """Diagnosi pubblicabile senza contenuti dei file."""


def _field(a, b, path=""):
    if type(a) is not type(b):
        return path or "$"
    if isinstance(a, dict):
        for key in dict.fromkeys((*a, *b)):
            child = f"{path}.{key}" if path else key
            if key not in a or key not in b:
                return child
            different = _field(a[key], b[key], child)
            if different is not None:
                return different
    elif isinstance(a, list):
        for i, (left, right) in enumerate(zip(a, b)):
            different = _field(left, right, f"{path}[{i}]")
            if different is not None:
                return different
        if len(a) != len(b):
            return f"{path}[{min(len(a), len(b))}]"
    elif a != b:
        return path or "$"
    return None


def _files(folder, *, top=False):
    # glob/rglob possono ignorare errori di lettura.
    for path in sorted(folder.iterdir()):
        if top and not re.search(r"\.v[0-9]+$", path.name):
            continue
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            yield from _files(path)
        elif not stat.S_ISREG(mode):
            raise OSError
        elif not top:
            yield path


def _read(path):
    return path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def check(sources, roles=None):
    seen = {}
    errors = []
    for role in sorted(sources if roles is None else roles):
        try:
            root = Path(sources[role])/"contracts"
            for path in _files(root, top=True):
                relative = path.relative_to(root)
                data = _read(path)
                digest = hashlib.sha256(data).digest()
                first, previous, fingerprint = seen.setdefault(relative, (role, path, digest))
                if fingerprint == digest:
                    continue
                name, *parts = relative.parts
                message = f"Contratto {name}, file {'/'.join(parts)}, moduli {first} e {role}"
                if path.suffix.lower() == ".json":
                    try:
                        field = _field(json.loads(_read(previous)), json.loads(data))
                    except (ValueError, RecursionError):
                        field = "$ (JSON non valido)"
                    message += ", campo " + (field or "$ (rappresentazione diversa)")
                errors.append(message)
        except (KeyError, TypeError, OSError):
            raise ContractError(f"Modulo illeggibile nella distinta: {role}") from None
    if errors:
        raise ContractError("\n".join(errors))
