"""Validate the optional live sources in the approved discovery policy. No I/O."""
import json
import re

from tools.module_release import contract, frame_spec
from tools.row_model_profiles import fields, require

IDENTIFIER = r"[a-z][a-z0-9_-]{0,62}"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def configuration(site):
    # The D-213 envelope is integer-only. Carry the exact JSON as text to preserve
    # the fractional HLazy thresholds without relaxing that envelope's reader.
    raw = site["liveCatalog"]
    value = json.loads(raw)
    require(json.dumps(value, sort_keys=True, allow_nan=False) == raw, "LIVE_CATALOG_CONFIGURATION_INVALID")
    return value


def validate(policy, site=None):
    if site is not None and "liveCatalog" in site:
        from tools.ontopia_egress import gateway
        from .access import origins
        try:
            config = configuration(site)
            require(config.keys() == {"gateway", "bridge", "settings", "semantic", "fence"},
                    "Configurazione porta incompleta")
            gateway.validate(config)
            entries = config["fence"]["catalogs"]
            g = config["gateway"]
            a = site["access"]
            require(policy["liveCatalogues"] == entries and entries[0]["order"] == min(
                    row["order"] for row in entries), "Ordine dei cataloghi")
            require(g["workload"] == a["clients"]["semantic"] and g["issuer"] == origins(site)["issuer"]
                    and g["tenants"] == [site["tenant"]] and g["audience"] == site["audience"]
                    and g["network"] == site["postgres"]["network"]
                    and g["installation"] == a["installationId"] and g["semanticUid"] == 10001
                    and g["semanticSecret"] == site["root"]+"/client-semantic"
                    and contract.matches(r"[A-Za-z0-9._:-]{1,128}", g["scope"]),
                    "Identità della porta discordante")
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ValueError("LIVE_CATALOG_CONFIGURATION_INVALID") from None
        return
    # Historical inactive policy. Never derive an authority from a numeric weight.
    entries = policy.get("liveCatalogues", [])
    require(isinstance(entries, list), "liveCatalogues richiede un elenco")
    ids, order = set(), set()
    for entry in entries:
        require(isinstance(entry, dict), "Voce di catalogo non valida")
        fields(entry, "id displayName baseUrl queryPath requestProfile namespaces caFile limits quota authority order"
               + (" credentialFile" if "credentialFile" in entry else ""))
        name = entry["displayName"]
        # Future protocol handlers dispatch on requestProfile, independently of id and baseUrl.
        require(contract.matches(IDENTIFIER, entry["id"]) and entry["id"] not in ids
                and contract.matches(IDENTIFIER, entry["requestProfile"])
                and isinstance(name, str) and name.isprintable() and name.strip() == name and 0 < len(name) <= 128,
                "Identità o profilo di catalogo non valido")
        require(all(type(entry[k]) is int and entry[k] >= 0 for k in ("order", "authority"))
                and entry["order"] not in order, "Ordine o autorevolezza del catalogo non validi")
        ids.add(entry["id"])
        order.add(entry["order"])

        base = entry["baseUrl"]
        origin = re.fullmatch(rf"https://((?:{LABEL}\.)+[a-z]{{2,63}})(?::([1-9][0-9]{{0,4}}))?", base) \
            if isinstance(base, str) else None
        require(origin and len(origin[1]) <= 253 and int(origin[2] or 443) <= 65535,
                "Origine HTTPS del catalogo non valida")
        try:
            frame_spec.path(entry["queryPath"])
            frame_spec.path(entry["caFile"])
            if "credentialFile" in entry:
                frame_spec.path(entry["credentialFile"])
                require(entry["caFile"] != entry["credentialFile"], "Riferimenti del catalogo sovrapposti")
        except contract.Held:
            raise ValueError("Percorso di interrogazione o riferimento a file non valido") from None
        namespaces = entry["namespaces"]
        require(isinstance(namespaces, list) and namespaces
                and all(contract.matches(r"(?:https?://|urn:)[^\s,?@\\]+", ns) for ns in namespaces)
                and len(namespaces) == len(set(namespaces)), "Spazi dei nomi del catalogo non validi")
        for key, names in (("limits", "timeoutMs maxBytes maxResults"), ("quota", "requests windowSeconds")):
            fields(entry[key], names)
            require(all(type(n) is int and n > 0 for n in entry[key].values()), "Limiti o quota non validi")
