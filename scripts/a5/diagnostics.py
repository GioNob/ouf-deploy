"""Public failure vocabulary shared by the two installer rehearsals."""
from pathlib import Path
import re
import subprocess

from scripts.a5.machine import Stop
from tools.module_release.messages import CATALOG


class DeliveryError(Stop):
    def __init__(self, code, file, action):
        self.code, self.file, self.action = code, file, action
        super().__init__(action)


CODES = set(CATALOG) | set("""
DATABASE_ROLE_NOT_ADMITTED INVALID_DATABASE_ROLES INVALID_EVIDENCE_ROLES
POSTGRES_CONNECTION_BUDGET POSTGRES_MEMORY_BUDGET POSTGRES_CONNECTION_LIMIT_DRIFT
POSTGRES_SETTINGS_DRIFT ADMIN_PREPARATION_UNPROVEN BOOTSTRAP_NAME_OCCUPIED
POSTGRES_PAUSED DATABASE_FILES_REQUIRED DATABASE_FILE_CUSTODY APPLICATION_CA_AMBIGUOUS
MANIFEST_PIN RESCUE_INVENTORY DEPLOY_REVISION TRANSFER_MISMATCH OPENING_REQUIRED
JAVA_INVENTORY_CHANGED POSTGRES_PROOF_TIMEOUT POSTGRES_PROOF_UNAVAILABLE
TLS_INITIAL_PENDING TLS_BLOCKED MCP_SCHEMA_PROOF_MISSING
MAVEN_BUILD_FAILED MAVEN_DEPENDENCY_UNAVAILABLE LOCAL_TOOL_FAILED
GATEWAY_ROUTE_MISSING GATEWAY_DRIFT WINDOW_GATEWAY_DRIFT
RESUME_CUSTODY CODE_UNKNOWN READY RETRY HELD CREATED PLANNED
""".split())

# Only exact, value-free checks. A suffix such as a file name must not pass.
TOOL_FAILURES = {"Strumenti ACTIVE incompleti", "ACTIVE incompleti"}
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
    "publisher", "registry digest", "Profilo TLS non valido", "Terminare prima la preparazione A5",
    "Verificare codice.bundle", "Piano PostgreSQL diverso dalla consegna",
    "Immagine JDK diversa dal modulo", "Riprendere con la stessa consegna",
    "Verificare la consegna preparata", "Distinta cambiata", "Verificare il pin D-213",
    "Configurazione salute diversa", "Verificare la chiave pubblica backupRecipient",
    "Serve Debian 13 amd64", "Serve Python 3.13 per il bootstrap Debian",
    "Nome macchina diverso da dnsName", "Verificare le impronte del mirror",
    "Verificare il profilo TLS e il guardiano", "Istanza salute diversa",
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
        (ValueError, "Dati non validi in "+control(exc)),
    ):
        if isinstance(exc, kind):
            return message
    return "Verifica della fase fallita"


def control(exc):
    # Solo nomi definiti nel codice distribuito. Mai righe sorgente, valori
    # degli argomenti o nomi dei file aperti dal chiamante.
    root = Path(__file__).resolve().parents[2]
    frame = exc.__traceback__
    name = "formato dei dati"
    while frame:
        obj = frame.tb_frame.f_code
        source = Path(obj.co_filename)
        if (source.is_relative_to(root) and obj.co_name not in ("require", "expect", "check")
                and re.fullmatch(r"[a-zA-Z0-9_]+", obj.co_name)):
            name = f"{source.name} · {source.stem}.{obj.co_name} (riga {frame.tb_lineno})"
        frame = frame.tb_next
    return name


def notice(code, phase, file, action):
    return f"{code} · Fase {phase} · file {file} · azione {action}"


def transient(exc):
    return (isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, BlockingIOError, ConnectionError))
            or isinstance(exc, subprocess.CalledProcessError) and exc.returncode == 75)


class ServiceChecks(Stop):
    """Solo componenti e azioni del programma, mai testo delle eccezioni."""
    def __init__(self, checks):
        self.checks = checks
        super().__init__("\n".join(checks))


class ServiceWait(ServiceChecks, TimeoutError):
    pass


def service_check(component, action, exc, wait):
    value = exc.args[0] if len(exc.args) == 1 else None
    known = code(value) or (value if isinstance(value, str) and value in MESSAGES else "")
    if wait:
        action += ", attendere la dipendenza e riprendere con gli stessi input"
    status = "A5_WAIT" if wait else "A5_CHECK"
    detail = " · " + known if known else ""
    return f"{status}{detail} · componente {component} · azione {action}"


def stop(phase, exc, *, wait=False, check=None):
    if isinstance(exc, ServiceChecks):
        return "\n".join(f"Fase {phase} · {row}" for row in exc.checks)
    action = ("attendere la dipendenza e riprendere con gli stessi input" if wait else
              "verificare input e permessi del controllo indicato, poi riprendere la stessa fase")
    detail = check or reason(exc)
    if not check and len(exc.args) == 1 and isinstance(exc.args[0], str):
        safe = exc.args[0]
        if safe in MESSAGES or code(safe):
            detail = code(safe) or safe
    if detail == "RESUME_CUSTODY":
        from scripts.a5.ripresa import CUSTODY_ACTION
        action = CUSTODY_ACTION
    elif not wait:
        action = {
            "DEPLOY_REVISION": "usare il clone pulito alla revisione della distinta di soccorso",
            "SITE_EXISTS": "scegliere una destinazione vuota, conservare i dati esistenti",
            "RESTORE_SPACE": "predisporre spazio sulla radice per estrazione e riserva",
            "RESTORE_FILESYSTEM": "verificare scrittura e filesystem comune con la radice",
            "RESTORE_IN_PROGRESS": "riprendere ripristina con gli stessi percorsi e impronta",
            "RESCUE_INVENTORY": "verificare versione del clone e distinta della copia",
            "PRIVATE_IDENTITY": "controllare custodia e permessi della chiave esterna",
            "MANIFEST_PIN": "confrontare la copia con il pin custodito separatamente",
            "PC_TOOLS": "verificare la disponibilità di age e ssh nella sessione del custode",
            "PC_TIMER_CONFLICT": "verificare le unità della generazione senza sovrascriverle",
            "DESTINATION_SPACE": "verificare lo spazio disponibile sulla postazione",
        }.get(detail, action)
    if isinstance(exc, ValueError) and detail.startswith("Dati non validi in "):
        detail = "dati non validi"
    identifier = "A5_WAIT" if wait else code(detail) or "A5_CHECK"
    return f"{identifier} · Fase {phase} · file {control(exc)} · controllo {detail} · azione {action}."
