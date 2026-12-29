"""Public failure vocabulary shared by the two installer rehearsals."""
import re
import subprocess

from tools.module_release.messages import CATALOG


CODES = set(CATALOG) | set("""
DATABASE_ROLE_NOT_ADMITTED INVALID_DATABASE_ROLES INVALID_EVIDENCE_ROLES
POSTGRES_CONNECTION_BUDGET POSTGRES_MEMORY_BUDGET POSTGRES_CONNECTION_LIMIT_DRIFT
POSTGRES_SETTINGS_DRIFT ADMIN_PREPARATION_UNPROVEN BOOTSTRAP_NAME_OCCUPIED
POSTGRES_PAUSED DATABASE_FILES_REQUIRED DATABASE_FILE_CUSTODY APPLICATION_CA_AMBIGUOUS
JAVA_INVENTORY_CHANGED POSTGRES_PROOF_TIMEOUT POSTGRES_PROOF_UNAVAILABLE
TLS_INITIAL_PENDING TLS_BLOCKED MCP_SCHEMA_PROOF_MISSING
MAVEN_BUILD_FAILED MAVEN_DEPENDENCY_UNAVAILABLE LOCAL_TOOL_FAILED
GATEWAY_ROUTE_MISSING GATEWAY_DRIFT WINDOW_GATEWAY_DRIFT
CODE_UNKNOWN READY RETRY HELD CREATED PLANNED
""".split())

# Only exact, value-free checks. A suffix such as a file name must not pass.
MESSAGES = {
    "Attesa della doppia fiducia", "Attesa del prossimo ciclo", "Attesa del ritiro",
    "Configurazione diversa dalla distinta", "Verifiche discordanti", "Catalogo cambiato",
    "Rete del deposito cambiata", "Rete cambiata", "Origine non vuota", "Archivio con predecessore",
    "Immagine locale", "SeaweedFS ID", "File TLS diverso dalla distinta", "Verifica iniziale",
    "Servono cinque moduli", "Memoria", "Dimensione Gateway", "Commit Gateway", "Checkout modificato",
    "Serve un bundle Gateway pubblicato per il runner GitHub", "Provenienza Gateway",
    "Installare il JDK 21", "Artefatto controllo Gateway", "Immagine controllo Gateway",
    "Profilo PostgreSQL non valido", "Prova PostgreSQL fallita senza diagnostica valida",
    "PostgreSQL: memoria insufficiente o shared_buffers fuori quota",
    "PostgreSQL: connessioni dei servizi, riserva o memoria incompatibili",
    "PostgreSQL: memoria inferiore al minimo del profilo",
    "Autorità delegata invariata", "Autorità non sostituita", "Banca osservatore", "CID",
    "Comando certificati", "Comando timer", "Controllo TLS iniziale", "Delegati TLS inattesi",
    "Destinazione lettore", "Directory CI esterna", "Directory non privata", "Directory sonde",
    "Esposizione open data", "Etichetta", "Fase con CA iniziale", "Firma TLS", "Foglia TLS inattesa",
    "Gateway sostituito", "Generazione TLS inattesa", "Identita lettori non distinte",
    "Il percorso separato richiede la CA iniziale", "Impronta Gateway", "Ingresso fuori laboratorio",
    "Inventario rinnovo lettori e IAM PostgreSQL incompleto", "Nessun ingresso pubblico",
    "Nome laboratorio non valido", "PG identity", "PG receipt", "Passaggio CA non verificato",
    "Piano Authorization", "PostgreSQL", "Predecessore PostgreSQL cambiato", "Pubblicazione laboratorio",
    "R3 del laboratorio richiesto", "Radice laboratorio", "Rete estranea", "Rete etcd separata",
    "Ricevuta sessione diversa", "Ritiro delegato non verificato", "Rotte Gateway discordanti",
    "SeaweedFS", "Sovrapposizione TLS", "Tabelle osservatore", "Unità già installata",
    "Verificare il percorso umano", "Docker store", "Gateway - manca ouf-exposure public/internal sulle rotte",
    "GitHub digest", "HEAD", "Manca gateway.managedUploadMediaTypes", "OntoPiA",
    "Revisione del produttore Gateway", "ZIP", "artifact changed", "digest", "evidence", "expiry",
    "publisher", "registry digest",
}


def code(value):
    if not isinstance(value, str):
        return ""
    # A2 diagnostics sometimes append an internal source location.
    name = value.partition("/")[0]
    if name in CODES and re.fullmatch(r"[A-Z][A-Z0-9_]{1,59}", name):
        return name
    if re.fullmatch(r"(?:BEFORE|AFTER)_EXIT_[0-9]{1,3}", value):
        return value
    return ""


def reason(exc):
    # Never stringify a command, OS exception, KeyError or arbitrary payload.
    from tools.module_release import contract, generation
    if isinstance(exc, (ValueError, TimeoutError, contract.Held, generation.Retry)) and len(exc.args) == 1:
        detail = exc.args[0]
        if isinstance(detail, str) and detail in MESSAGES:
            return detail
        known = code(detail)
        if known:
            return known
    for kind, message in (
        (FileNotFoundError, "Dipendenza locale assente"),
        (PermissionError, "Permessi insufficienti"),
        ((TimeoutError, subprocess.TimeoutExpired), "Tempo di attesa esaurito"),
        (ConnectionError, "Connessione non disponibile"),
        (OSError, "Errore di accesso alle risorse locali"),
        (subprocess.SubprocessError, "Operazione locale fallita"),
        (KeyError, "Campo richiesto assente"),
        (AssertionError, "Verifica non superata"),
        (ValueError, "Verifica dei dati fallita - dettaglio omesso"),
    ):
        if isinstance(exc, kind):
            return message
    return "Verifica della fase fallita"
