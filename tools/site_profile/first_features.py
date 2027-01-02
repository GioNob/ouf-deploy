"""Decisioni della prima installazione A5. L'abilitazione non pubblica dati."""
import re

# The isolated A2 executor also loads this file for the Gateway selectors.
FILE_MEDIA_TYPES = "text/csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,application/vnd.ms-excel"

# Stato, decisione e motivo. Ogni gruppo ha la stessa decisione per tutte le voci.
FEATURES = {
    "openData": (True, "D-204", "Preparare i cinque servizi. La pubblicazione richiede la decisione HUMAN.",
                 "semantic udp gateway mcp onboarding"),
    "references": (True, "D-245", "Ricerca delle chiavi UDP, proposte e conferma dei collegamenti fra elenchi.",
                   "ouf.udp.references.enabled"),
    "csvVersion": (True, "D-245", "Prima acquisizione o aggiornamento su scelta della persona.",
                   "onboarding.row-model.csv-version-enabled udp.csv-version.enabled "
                   "ingestion.mapping-bundle.csv-version-enabled"),
    "periodic": (False, "A5", "La prima esecuzione CSV è esplicita, senza pianificazione.",
                 "authorization.row-control.periodic-enabled onboarding.row-control.periodic-enabled "
                 "udp.deferred-visibility.periodic-enabled ingestion.mapping-bundle.periodic-enabled"),
    "external": (True, "D-245", "Termini nazionali verificati alla fonte tramite la porta privata.",
                 "liveCatalog OUF_ANALYSIS_LIVE_CATALOGS_ENABLED ouf.onboarding.row-model.meaning-metadata-enabled"),
    "discoveryV2": (True, "D-235", "Proposta dei cataloghi esterni nella scheda HUMAN con liveCatalog.",
                    "CSV_EXTERNAL_DISCOVERY_V2"),
    "mirror": (True, "D-233", "Ricerca su snapshot locale verificato.", "OntoPiA MIRROR_ONLY"),
    "csvPublicLinks": (True, "D-245", "Indirizzi pubblici stabili per le sole righe approvate.",
                       "OUF_ANALYSIS_CSV_PUBLIC_LINKS_ENABLED"),
    "sourceApi": (False, "A5", "Nessuna acquisizione da gestionali nel percorso file.",
                  "onboarding.source-api.conversation-enabled onboarding.source-api.provenance-publication-enabled "
                  "onboarding.source-api.schema-change-v4-enabled onboarding.source-api.time-zero-publication-enabled "
                  "onboarding.provenance-row-enabled ingestion.provenance.row.enabled ingestion.vertical.enabled "
                  "ingestion.vertical.copy.enabled ingestion.vertical.schema-change-enabled "
                  "udp.schema-change.enabled udp.property-provenance.enabled"),
    "optional": (False, "A5", "Una sorgente per file, selettore HTTPS e lotti ordinari senza drenaggio.",
                 "managed-file-picker.internal-network udp.deferred-visibility.draining ingestion.acquisition-reader "
                 "onboarding.units.multiple-sources-per-asset onboarding.row-model.csv-staging-cleanup-enabled "
                 "udp.lot-bulk.ahead.enabled"),
    "analysis": (True, "D-103", "Analisi per lotto e collegamenti interni al CSV.",
                 "FILE_UNIT_BATCH ROW_MODEL ROW_MODEL_V2 CSV_LOCAL_KEY CSV_MISSING_TERMS CSV_LOCAL_LINKS CSV_ROW_NUMBER"),
    "mcp": (True, "D-219", "Vocabolari, significati e prove di lettura per la revisione.",
            "CODELIST_V1 CODELIST_V2 CODELIST_V3 CODELIST_DOUBTS COLUMN_MEANING CSV_MEANING_REVIEW "
            "CSV_READER_PROOFS_V1 CSV_READER_PROOFS_V2 CSV_READER_PROOFS_V3"),
    "csv": (True, "D-227", "Caricamento da selettore, controllo e visibilità dei lotti.",
            "authorization.ths.enabled authorization.analysis-mandate.enabled onboarding.row-control.enabled "
            "onboarding.row-model.enabled onboarding.row-model.v2-enabled onboarding.row-model.csv-column-access-v1 "
            "onboarding.row-model.csv-local-key-enabled onboarding.row-model.csv-row-number-enabled "
            "onboarding.row-model.csv-lot-bulk-enabled onboarding.row-model.csv-reader-proofs-v1 "
            "onboarding.row-model.visibility-enabled onboarding.row-model.links-choice "
            "onboarding.csv-meaning-review-enabled onboarding.published-data.enabled"),
    "ingest": (True, "D-196", "Eseguire e controllare sia i lotti ordinari sia i massivi.",
               "ingestion.activation.enabled ingestion.execution.enabled ingestion.lot-bulk.enabled "
               "ingestion.gateway-read.enabled ingestion.mapping-bundle.enabled ingestion.mapping-bundle.controls-enabled "
               "ingestion.mapping-bundle.csv-local-key-enabled ingestion.mapping-bundle.links-choice summary.enabled"),
    "udp": (True, "D-202", "Materializzare, collegare e recuperare le righe nel grafo.",
            "udp.lake.required udp.lake.s3.path-style udp.execution.enabled udp.visibility.enabled "
            "udp.deferred-visibility.enabled udp.deferred-visibility.csv-local-key-enabled udp.links-choice "
            "udp.lot-bulk.enabled udp.published-data.enabled udp.materialization-recovery.enabled "
            "udp.csv-row-number.enabled"),
    "semantic": (True, "D-219", "Proposte e verifica sul catalogo locale.",
                 "row-model.enabled row-model.v2-enabled row-model.remote-enabled row-model.live-catalog "
                 "row-model.families-enabled row-model.csv-reader-proofs-v1 row-model.csv-local-key-enabled "
                 "row-model.codelist-v1-enabled row-model.codelist-v2-enabled row-model.codelist-v3-enabled "
                 "column-meaning-enabled review-batch.enabled published-batch.enabled ontopia-publication.enabled "
                 "discovery-worker.enabled"),
    "picker": (True, "D-089", "Caricamento gestito dal selettore.", "MCP_MANAGED_UPLOAD_ENABLED=picker"),
    "tableReview": (False, "D-223", "Percorso superato da D-223. Ogni foglio Excel segue la linea CSV.",
                    "OUF_MCP_TABLE_REVIEW_ENABLED"),
    "certificates": (True, "1041", "Lettura dei tempi e modifica da parte dell’amministratore.",
                     "certificateSettings"),
    "readers": (True, "1011", "Verifica dell'acquisizione senza scritture.", "Ingestion UDP"),
    "vocabularies": (True, "D-158", "Prima acquisizione, verifica e recupero dei vocabolari.",
                     "onboarding.row-model.codelist-v1-enabled onboarding.row-model.codelist-v2-enabled "
                     "onboarding.row-model.codelist-v3-enabled onboarding.codelist-doubts.enabled "
                     "udp.codelist-v1-enabled udp.codelist-v2-enabled udp.codelist-v3-enabled "
                     "udp.codelist-recovery-enabled udp.codelist-doubts.enabled "
                     "ingestion.codelist-v1-enabled ingestion.codelist-v2-enabled ingestion.codelist-v3-enabled "
                     "ingestion.codelist-semantic-enabled ingestion.codelist-first-lot-enabled "
                     "ingestion.codelist-recovery-enabled"),
    "territory": (True, "976", "Identificatori e metadati degli open data.", "stableRowIds includeTerritorial"),
    "publication": (False, "HUMAN", "Un servizio pronto non autorizza la pubblicazione.", "pubblicazione-automatica"),
    "reprocessing": (False, "A5", "Serve un permesso separato, assente nel pacchetto.", "MCP"),
    "run": (False, "A5", "Avvio autonomo non previsto nel profilo iniziale.", "OUF_ANALYSIS_RUN_ENABLED"),
}


def lines(site=None):
    for group, (state, decision, reason, members) in FEATURES.items():
        if group == "mirror" and live_catalog(site):
            members = "OntoPiA MIRROR_THEN_LIVE"
        if group in ("external", "discoveryV2") and not live_catalog(site):
            state = False
            reason = ("Parametro liveCatalog assente, ricerca solo locale." if not site or "liveCatalog" not in site
                      else "Verifica esterna disabilitata.")
        status = "ON" if state else "OFF"
        yield f"{status:3} {group} [{decision}] {members} — {reason}"


def live_catalog(site):
    if site is None or "liveCatalog" not in site:
        return False
    value = site["liveCatalog"]
    if not (isinstance(value, dict) and value or isinstance(value, str) and value.strip()):
        raise ValueError("liveCatalog incompleto, fornire i parametri della porta o omettere il campo")
    return enabled("external")


def enabled(name):
    return FEATURES[name][0]


def switches(name, site=None):
    state, _, _, members = FEATURES[name]
    if name == "external":
        state = live_catalog(site)
    if name == "discoveryV2":
        state = discovery_v2(live_catalog(site))
    return dict.fromkeys(members.split(), state)


REFERENCE_PRODUCER = "ouf.onboarding.row-model.references-enabled"
REFERENCE_INPUT = "ouf.udp.references.onboarding-enabled"
REFERENCE_DEFINITIONS = "ouf.semantic.reference-definitions.enabled"


MEANING_METADATA = "ouf.onboarding.row-model.meaning-metadata-enabled"
MEANING_SCOPE = "ouf.onboarding.meaning-metadata.verify"
MEANING_PATH = "/api/internal/v2/onboarding/row-model/meaning-metadata/verify"
MEANING_TOKEN = "/tokens/meaning/verify"
MEANING_ENV = "OUF_ANALYSIS_LIVE_CATALOGS_ENABLED"


DISCOVERY_ENV = {"mcp":"OUF_CSV_EXTERNAL_DISCOVERY_V2_ENABLED",
                 "onboarding":"OUF_ONB_ROW_MODEL_DISCOVERY_V2_ENABLED",
                 "semantic":"OUF_SEM_CSV_EXTERNAL_DISCOVERY_V2_ENABLED"}
PROOF_ENV = "OUF_ONB_ROW_MODEL_DISCOVERY_PROOF_URL"
PROOF_PATH = "/api/internal/v2/semantic/csv-discovery/proof"
CURRENT_PATH = "/api/internal/v2/onboarding/row-model/meaning-metadata/current"
ADOPT_PATH = "/api/semantic/v1/proposal-commands/adopt"


def discovery_v2(live):
    return live and enabled("external") and enabled("discoveryV2")


def discovery_environment(site, role, private):
    if role not in DISCOVERY_ENV or not discovery_v2(live_catalog(site)):
        return {}
    values = {DISCOVERY_ENV[role]:"true"}
    if role == "onboarding":
        values[PROOF_ENV] = private + PROOF_PATH
    return values


def check_discovery_environment(site, role, env, private):
    expected = discovery_environment(site, role, private)
    keys = {*DISCOVERY_ENV.values(), PROOF_ENV}
    if {k:v for k,v in env.items() if k in keys} != expected:
        raise ValueError("CSV_EXTERNAL_DISCOVERY_V2: configurazione discordante "+role)


def mcp_switches(site=None):
    refs = {"OUF_ANALYSIS_REFERENCES_ENABLED": True} if enabled("references") else {}
    live = live_catalog(site)
    if live:
        refs[MEANING_ENV] = True
    if discovery_v2(live):
        refs[DISCOVERY_ENV["mcp"]] = True
    return {**refs, **switches("run"), **switches("tableReview"), **switches("csvPublicLinks"),
            "OUF_ANALYSIS_CSV_VERSION_ENABLED": enabled("csvVersion")}


def review_actions():
    return ("read", "patch", "submit", "confirm") if enabled("tableReview") else ()


def review_paths():
    paths = ["/trusted-human/onboarding/*"]
    if enabled("tableReview"):
        paths.append("/trusted-human/table-review/*")
    return paths


def gateway_options(options=(), *, live=False):
    if enabled("csvPublicLinks") and not enabled("openData"):
        raise ValueError("Gli indirizzi pubblici richiedono open data")
    flags = {"--certificate-settings": "certificates", "--csv-version": "csvVersion",
             "--open-data-object-url": "csvPublicLinks", "--references": "references",
             "--verified-meaning-terms": "external", "--table-review": "tableReview"}
    selected = [arg for arg, key in flags.items() if enabled(key) and (key != "external" or live)]
    option = "--csv-external-discovery-v2"
    if discovery_v2(live):
        selected.append(option)
    return selected + [arg for arg in options if arg not in flags and arg != option]


def open_data(template):
    from tools.row_model_profiles import require
    values = switches("openData")
    require(template.keys() == values.keys(), "Interruttore open data senza decisione")
    return values


def csv_decisions(site=None):
    from tools.row_model_profiles import require
    values = {}
    for group in ("csv", "ingest", "udp", "csvVersion", "periodic", "vocabularies", "sourceApi", "optional"):
        for name, state in switches(group).items():
            require("ouf."+name not in values, "Decisione CSV duplicata")
            values["ouf."+name] = state
    if live_catalog(site):
        values[MEANING_METADATA] = True
    values.update(switches("references"))
    if enabled("references"):
        values.update({REFERENCE_PRODUCER: True, REFERENCE_INPUT: True})
    values["ouf.udp.open-data.catalog-territorial"] = enabled("territory")
    for role in ("udp", "onboarding"):
        if enabled("csvPublicLinks"):
            values["ouf."+role+".open-data.object-url-enabled"] = True
        values["ouf."+role+".open-data.enabled"] = switches("openData")[role]
    return values


def check_reference_condition(annotations, guarded=False):
    from tools.row_model_profiles import require
    key, = switches("references")
    spring = "Lorg/springframework/boot/autoconfigure/condition/ConditionalOn"
    expression = annotations.get(spring+"Expression;", {}).get("value", "")
    prop = annotations.get(spring+"Property;", {})
    prefix = prop.get("prefix", "").rstrip(".")
    names = {prefix+"."+name if prefix else name for name in prop.get("name", prop.get("value", []))}
    # Only a positive conjunct gates the feed. A negation or an OR would
    # permit it to run even when the property has been explicitly disabled.
    conjuncts = re.split(r"\s*(?:&&|\band\b)\s*", expression.strip(), flags=re.I)
    positive = r"\$\{([a-z0-9.-]+)(?::true|:false)?\}"
    tests = [re.fullmatch(positive, term) for term in conjuncts]
    required = {key, "ouf.udp.deferred-visibility.enabled"}
    matches = all(tests) and required <= {test[1] for test in tests}
    require(guarded or matches or required <= names and prop.get("havingValue") == "true",
            "Distinta UDP: verificare la condizione LotReferenceFeed e "+key)
