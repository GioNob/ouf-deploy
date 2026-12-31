"""Validate the optional live sources in the approved discovery policy. No I/O."""
import json
import re

from tools.module_release import contract, frame_spec
from tools.row_model_profiles import fields, require

IDENTIFIER = r"[a-z][a-z0-9_-]{0,62}"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


DISCOVERY_MIGRATIONS = {"V141__csv_discovery_eligibility.sql", "V142__csv_discovery_offers.sql",
                        "V143__csv_discovery_publication.sql"}


def check_mcp(root):
    from . import first_features as f
    for name, markers in (
        ("manifest/csv.go", (f.DISCOVERY_ENV["mcp"], "func ExternalDiscoveryEnabled()", "LiveCatalogsEnabled() &&")),
        ("analysis/meaning_metadata.go", ("manifest.ExternalDiscoveryEnabled()", "MEANING_METADATA_V2")),
        ("analysis/csv_live_delivery.go", ("ouf.csv.discovery-update.v1",)),
    ):
        source = root/"internal"/name
        require(source.is_file() and all(m in source.read_text(encoding="utf-8") for m in markers),
                "MCP senza CSV_EXTERNAL_DISCOVERY_V2, aggiornare la distinta ("+name+")")


def check_jar(role, jar):
    from . import first_features as f
    root = "BOOT-INF/classes/"
    names = [name for name in jar.namelist() if name.startswith(root)]
    error = role+" senza CSV_EXTERNAL_DISCOVERY_V2, aggiornare la distinta"
    def component(name):
        found = [n for n in names if n.endswith("/"+name)]
        require(len(found)==1, error+" ("+name+")")
        return jar.read(found[0])
    config = component("classes/application.yml")
    require(("${"+f.DISCOVERY_ENV[role]+":false}").encode() in config, error)
    if role == "onboarding":
        require(("${"+f.PROOF_ENV+":}").encode() in config, error)
        for script in sorted(DISCOVERY_MIGRATIONS):
            require(root+"db/migration/"+script in names, error+" ("+script+")")
        for cls in ("CsvDiscoveryOffers","CsvDiscoveryEligibility","CsvDiscoveryThsApi","CsvDiscoveryMeaningThsApi"):
            component(cls+".class")
        require(b"ouf.csv.discovery-decision.v1" in component("discovery-offers.js")
                and b"CsvDiscovery.mount" in component("workflow-review.js"), error+" (pagina THS)")
    else:
        component("GatewayMeaningAuthority.class")
        require(f.PROOF_PATH.encode() in component("CsvDiscoveryProofApi.class"), error)


def check_gateway(routes, enabled, site):
    from tools.privileged_executor.gateway_policy import discovery_routes, INTERNAL
    from . import first_features as f
    extra = discovery_routes(f)
    message = "Gateway e liveCatalog discordanti, verificare CSV_EXTERNAL_DISCOVERY_V2"
    request = routes.get("mcp-semantic-discovery-request", {})
    marker = request.get("labels", {}).get("ouf-discovery-v2")
    require(routes.keys() & extra.keys() == (extra.keys() if enabled else set())
            and marker == ("CSV_EXTERNAL_DISCOVERY_V2" if enabled else None), message)
    def hooks(name):
        plugins = routes.get(name,{}).get("plugins",{})
        return " ".join(function for phase in ("serverless-pre-function","serverless-post-function")
                        for function in plugins.get(phase,{}).get("functions",[]))
    for name, tokens in (("row-model-read", ("MEANING_METADATA_V2",)),
                         ("mcp-semantic-discovery-request", ("MeaningEvidenceV2",)),
                         ("row-model-propose", ("discoveryUpdate","RECORDED","UNKNOWN")),
                         ("row-model-reconcile", ("discoveryUpdate","RECORDED","UNKNOWN"))):
        code = hooks(name)
        require(all(token in code for token in tokens) if enabled else tokens[0] not in code, message+" "+name)
    if not enabled:
        return
    private = site["access"]["privateHost"] if site else {"$installation":INTERNAL}
    ths = site["access"]["clients"]["ths"] if site else {"$installation":"iam.thsClientId"}
    for name, caller, scope, contract_name in (
        ("row-model-meaning-current","semantic","ouf.onboarding.row-model.evidence.read","MeaningAuthorityV1"),
        ("row-model-discovery-proof","onboarding","ouf.semantic.row-model.read","CsvDiscoveryProofV1"),
        ("semantic-human-proposal-adopt",None,"ouf.semantic.discovery","ouf.semantic.discovery.adopt")):
        body = routes[name]
        labels = body.get("labels",{})
        require(body.get("methods")==["POST"] and body.get("uri")==extra[name].paths[0]
                and body.get("host")== (private if caller else None) and body.get("status",1)==1
                and labels.get("ouf-exposure")=="internal" and labels.get("ouf-caller")==caller
                and body.get("plugins",{}).get("openid-connect",{}).get("required_scopes")==[scope]
                and (not caller or labels.get("ouf-owner-response-limit")==("1024" if caller=="semantic" else "65536"))
                and (contract_name in hooks(name) if caller else
                     all(marker in hooks(name) for marker in ("assessRef","HUMAN","adopt")))
                and (caller or labels.get("ouf-ths-client-id")==ths and labels.get("ouf-capability")==contract_name),
                message+" "+name)
    from . import human, surfaces
    surfaces.discovery_page(routes.get(human.REVIEW,{}))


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
