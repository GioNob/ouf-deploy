"""Render the offline JSON Schema counterpart of schema.check_credential_keys."""

import json

from tools.module_release import contract


def _alternatives(values):
    return "(?:" + "|".join(sorted(values)) + ")"


def _terms(*, segment):
    """Translate credential_name's two camel-case splits for ASCII map keys."""
    scan, separators = ("[^:]*", "_.-") if segment else (".*", "_.:-")
    sep = f"[{separators}]"
    # A lowercase word must start at a separator. Title case starts even
    # after an acronym. All caps can follow lowercase or a digit, but not caps.
    lower = f"(?:{scan}{sep})?"
    caps = f"(?:{scan}[a-z0-9{separators}])?"
    after = "(?=[A-Z_.:-]|$)"
    after_caps = "(?=[A-Z][a-z]|[_.:-]|$)"

    def starts(words):
        return _alternatives((lower + words.lower(), scan + words.title(), caps + words))

    words = _alternatives(contract._credential_parts)
    terms = [lower + words.lower() + after, scan + words.title() + after, caps + words + after_caps]
    for second in sorted({b for a, b in contract._credential_pairs}):
        first = _alternatives(a for a, b in contract._credential_pairs if b == second)
        # A pair may be separated (API_KEY) or adjacent (apiKey, APIKey, apiKEY).
        # APIKEY itself is a single word in the contract.
        terms.append(starts(first) + _alternatives((
            sep + "+" + second.lower() + after,
            sep + "*" + second.title() + after,
            sep + "+" + second + after_caps,
        )))
        terms.append(_alternatives((lower + first.lower(), scan + first.title())) + second + after_caps)

    # A final FILE token exempts only the name currently being checked.
    file_suffix = starts("FILE") + ("(?=:|$)" if segment else "$")
    return "(?!" + file_suffix + ")" + _alternatives(terms)


def credential_patterns():
    """Use separate allOf constraints so the normal value schema still applies."""
    def client(name, separator):
        return "".join(separator if c == "_" else f"[{c}{c.lower()}]" for c in name)

    clients = contract._client_credentials
    whole = _terms(segment=False)
    return {
        "(?:^|:)" + _alternatives(client(c, "_") for c in clients) + "(?=:|$)": False,
        "^" + _alternatives(client(c, "[_:]") for c in clients if "_" in c) + "$": False,
        r"(?:^key|[_.:-]key|Key|^KEY|[a-z0-9_.:-]KEY)(?=:|$)": False,
        "^(?![^:]*Env$)" + whole: False,
        "^(?=.*:)(?:[^:]*:)*" + _terms(segment=True): False,
        "^(?=[^:]*Env$)" + whole: {"type": "string", "pattern": r"^[A-Z_][A-Z0-9_]*(?![\s\S])"},
    }


if __name__ == "__main__":
    print(json.dumps(credential_patterns(), indent=2))
