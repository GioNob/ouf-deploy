"""Public failure vocabulary shared by the two installer rehearsals."""
import json
from pathlib import Path
import re
import subprocess
import traceback

from scripts.a5.machine import Stop
from tools.cert_autorenew import flow
from tools.module_release.messages import CATALOG, GATEWAY_CODES


class DeliveryError(Stop):
    def __init__(self, code, file, action):
        self.code, self.file, self.action = code, file, action
        super().__init__(action)


CODES = set(CATALOG) | GATEWAY_CODES | set("""
JAVA_INVENTORY_CHANGED TLS_INITIAL_PENDING TLS_BLOCKED GATEWAY_ROUTE_MISSING GATEWAY_DRIFT
A2_REFUSED CODE_UNKNOWN READY RETRY HELD CREATED PLANNED INSTALL_RETRY INSTALL_INPUT_OR_IO_UNPROVEN
ARGUMENTS_REQUIRED_OR_INVALID APPROVED_PLAN_SHA256_REQUIRED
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
    "Attesa verifica servizio orologio", "File orologio OUF diverso",
    "Intervallo di sincronizzazione oltre il limite M8",
    "Attesa sincronizzazione orologio", "Indirizzo host assente o ambiguo",
    "APT non risolve le dipendenze locali. Completare il pacchetto offline",
    "APT richiede rimozioni, versioni o dipendenze fuori distinta",
    "Versione Python diversa dopo la transazione APT", "Giornale di preparazione incoerente",
    "Stato dpkg incompleto fuori dal piano. Verificare dpkg --audit",
    "Parametri o macchina diversi dalla prima esecuzione", "Reti Docker preesistenti",
    "Rete occupata o diversa da quella richiesta", "Sottorete in conflitto con il bridge Docker",
    "Sottorete in conflitto con una rotta", "Pacchetto Debian assente o diverso dalla distinta",
    "Permessi o proprietà del file non validi", "Percorso richiesto assente",
    "Verificare le copie iniziali della fiducia TLS", "Controllare la preparazione macchina",
    "Dipendenza locale assente", "Permessi insufficienti", "Tempo di attesa esaurito",
    "Connessione non disponibile", "Errore di accesso alle risorse locali", "Operazione locale fallita",
    "Campo richiesto assente", "Verifica non superata", "Verifica della fase fallita", "dati non validi",
    "Attesa osservazione APISIX", "Attesa osservazione ETCD",
    # Fixed names of what the live catalogue is still waiting for (ontopia_check.wait_for).
    "Attesa ricevuta Semantic CREATED", "Frame", "Pubblicazione D-180", "Passaggio del catalogo alla nuova copia",
    "Cambio frame Semantic", "Attesa frame Semantic", "Attesa pratica", "Attesa promozione UDP",
    "ACK Onboarding", "ACK pubblicazione conservata", "Avvio indici", "Costruzione indici", "Ricostruzione indice",
    "Catalogo in aggiornamento", "Attesa file UDP", "Attesa regole Ingestion", "INSTALL UDP non ancora presente",
    "Catalogo cambiato, ripetere la lettura", "Consegna cambiata, ripetere la lettura",
    "Attesa distinta con catalogo vivo", "LIVE_CATALOG_UNAVAILABLE",
    "Usare root e Python isolato (-I) su Debian 13", "Indicare il percorso assoluto dei parametri",
    "Custodia del giornale non valida", "Installazione del motore Docker fallita",
    "Installazione A2 non riuscita", "Stato systemd non disponibile",
    "Installazione già in corso", "Immagine del contenitore assente nel motore Docker",
    "Immagine del contenitore per un'altra piattaforma", "Nome del contenitore già occupato",
    "Opzione del contenitore rifiutata da Docker", "Creazione del contenitore rifiutata da Docker",
}

# What Docker answers when it refuses a container. Only the last name of a missing path may leave, never its place.
MISSING = (r"(?:Percorso da montare assente [a-z0-9][a-z0-9._-]{0,60}|"
           r"Creazione del contenitore rifiutata da Docker: [A-Za-z,:;. ]{1,120})")
REFUSALS = (
    (r"no such image", "Immagine del contenitore assente nel motore Docker"),
    (r"does not (?:match|provide) the specified platform|no match(?:ing manifest)? for platform",
     "Immagine del contenitore per un'altra piattaforma"),
    (r"is already in use by container", "Nome del contenitore già occupato"),
    (r"unknown (?:flag|shorthand)|invalid (?:argument|reference|mount|ip|container name)|conflicting options",
     "Opzione del contenitore rifiutata da Docker"),
)


def wording(text):
    """Docker's own words for a refusal nobody has met yet. Anything that could be a name or a value becomes a dot."""
    line = next((s for s in text.splitlines() if s.strip()), "")
    line = re.sub(r"""(["'`]).*?\1""", " . ", line.rpartition("Error response from daemon:")[2])
    words = [w if re.fullmatch(r"[A-Za-z]{1,20}[,:;.]?", w) else "." for w in line.split()]
    return re.sub(r"(?: \.)+(?= |$)", " .", " "+" ".join(words))[1:].strip()[:120]


def container_refused(stderr):
    """A refusal that waiting cannot cure stops with its reason. Everything else is retried, but says what it is."""
    text = (stderr or b"").decode(errors="replace").strip()
    missing = re.search(r"bind source path does not exist: \S*/([a-z0-9][a-z0-9._-]{0,60})\s*(?:$|\n)", text)
    if missing:
        raise Stop("Percorso da montare assente "+missing[1])
    for pattern, message in REFUSALS:
        if re.search(pattern, text, re.I):
            raise Stop(message)
    said = wording(text)
    raise TimeoutError("Creazione del contenitore rifiutata da Docker"+(": "+said if said.strip(". ") else ""))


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


# La stessa lista positiva vale per figli, guest e CI.
POINT = r"(?:[A-Za-z]{1,40} )?(?:[a-z0-9_.-]{1,64}\.py|install-docker\.sh)(?::[0-9]{1,5})?(?: [a-z0-9_.-]{1,64}\.py:[0-9]{1,5}){0,5}"
STOP_LINE = (r"([A-Z][A-Z0-9_]{1,59}) · Fase ([a-z0-9-]+) · file .{1,200}? · punto ("+
             POINT+r"|-) · controllo (.{1,512}?) · azione .*")
UNIT_NAME = r"(?:docker|containerd|ouf-[a-z0-9-]{1,100}(?:@[a-z0-9-]{1,100})?)\.(?:service|timer|socket|path)"
STATES = "activating active failed inactive deactivating reloading maintenance".split()
SUBSTATES = ("auto-restart auto-restart-queued start start-pre start-post running waiting listening elapsed "
             "dead failed exited stop stop-post stop-sigterm condition reload cleaning").split()
RESULTS = ("success exit-code signal core-dump timeout watchdog resources protocol start-limit-hit "
           "oom-kill exec-condition dependency trigger-limit-hit").split()
UNIT = (rf"Unità {UNIT_NAME} (?:sta partendo|fallisce a ripetizione|fallita|non attiva|non abilitata) "
        rf"ActiveState=(?:{'|'.join(STATES)}|-) SubState=(?:{'|'.join(SUBSTATES)}|-) "
        rf"Result=(?:{'|'.join(RESULTS)}|-) ExecMainStatus=(?:[0-9]{{1,3}}|-) NRestarts=(?:[0-9]{{1,10}}|-)")
# One pattern for every reader of the reasons, the guest and the CI included.
UNIT = f"(?:{UNIT}|{MISSING})"


MODULE_CODE = r"[A-Z][A-Z0-9_]{2,59}"
MODULE_HTTP = rf"HTTP [45][0-9]{{2}}(?: {MODULE_CODE})?"


def module_http(exc):
    if isinstance(exc, (ValueError, TimeoutError)) and len(exc.args) == 1:
        text = exc.args[0]
        if isinstance(text, str) and re.fullmatch(MODULE_HTTP, text):
            return text
    return ""


def public(detail):
    return isinstance(detail, str) and bool(detail in MESSAGES or code(detail) or re.fullmatch(UNIT, detail)
                                            or re.fullmatch(MODULE_HTTP, detail))


class ChildStop(Stop):
    pass


class ChildWait(ChildStop, TimeoutError):
    pass


def check_child(result, *, a2=False, pending=False):
    """Solo motivi pubblici e coordinate, mai la riga di comando o lo stderr."""
    if not result.returncode:
        return
    lines = (result.stderr or b"").decode(errors="replace").splitlines()
    error = ChildWait if result.returncode == 75 else ChildStop
    for line in lines:
        match = re.fullmatch(STOP_LINE, line)
        if match:
            detail = match[4].partition(" · ")[0]
            if public(detail):
                exc = error(code(detail) or detail)
                if match[3] != "-":
                    exc.refused = match[3]
                raise exc
    if pending and result.returncode == 75:
        # Un ciclo TLS può avere altre righe in attesa. Fa fede la singola ricevuta.
        return
    if a2:
        # L'installatore A2 autonomo conserva il suo protocollo JSON su stdout.
        try:
            row = json.loads(result.stdout.splitlines()[-1])
        except (IndexError, ValueError):
            row = {}
        cause = code(row.get("reason")) if isinstance(row, dict) else ""
        exc = error(cause or "Installazione A2 non riuscita")
        for line in lines:
            if re.fullmatch("Punto "+POINT, line):
                exc.refused = line[6:]
        raise exc
    raise error("Tempo di attesa esaurito" if result.returncode == 75 else "Operazione locale fallita")


def reason(exc):
    # Mai il testo libero delle eccezioni, dei comandi o dei dati.
    if isinstance(exc, flow.Pending) and exc.args == ("m8", "CLOCK"):
        return flow.reason("m8", exc)
    known = code(getattr(exc, "code", None))
    if known:
        return known
    if len(exc.args) == 1 and public(exc.args[0]):
        return code(exc.args[0]) or exc.args[0]
    if len(exc.args) == 1 and isinstance(exc.args[0], str):
        for prefix, message in (
            ("Manca il pacchetto locale verificato ", "Pacchetto Debian assente o diverso dalla distinta"),
            ("Pacchetto Debian diverso dalla distinta ", "Pacchetto Debian assente o diverso dalla distinta"),
            ("Controllare proprietario, permessi e collegamenti del file ", "Permessi o proprietà del file non validi"),
            ("Directory non privata ", "Directory non privata"),
            ("Una sottorete richiesta si sovrappone alla rotta ", "Sottorete in conflitto con una rotta"),
            ("Manca il percorso ", "Percorso richiesto assente"),
        ):
            if exc.args[0].startswith(prefix):
                return message
    for kind, message in (
        (BlockingIOError, "Installazione già in corso"),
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


ROOT = Path(__file__).resolve().parents[2]


def position(exc):
    """Where our own code refused, innermost last. File names and lines only, never values."""
    while exc.__cause__ is not None:
        exc = exc.__cause__
    rows = [(Path(f.filename), f.lineno) for f in traceback.extract_tb(exc.__traceback__)]
    return " ".join(f"{path.name}:{line}" for path, line in rows[-6:] if path.is_relative_to(ROOT)) or "-"


def transient(exc):
    return (isinstance(exc, flow.Pending) and exc.args == ("m8", "CLOCK")
            or isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, BlockingIOError, ConnectionError))
            or isinstance(exc, subprocess.CalledProcessError) and exc.returncode == 75)


class ServiceChecks(Stop):
    """Solo componenti e azioni del programma, mai testo delle eccezioni."""
    def __init__(self, checks):
        self.checks = checks
        super().__init__("\n".join(checks))


class ServiceWait(ServiceChecks, TimeoutError):
    pass


def service_check(component, action, exc, wait):
    known = reason(exc)
    if not public(known):
        known = "dati non validi"
    if wait:
        action += ", attendere la dipendenza e riprendere con gli stessi input"
    status = "A5_WAIT" if wait else "A5_CHECK"
    point = getattr(exc, "refused", None) or position(exc)
    return f"{status} · file {control(exc)} · punto {point} · controllo {known} · azione {component} · {action}"


def stop(phase, exc, *, wait=False, check=None):
    if isinstance(exc, ServiceChecks):
        return "\n".join(row.replace(" · file ", f" · Fase {phase} · file ", 1)
                         if " · file " in row else f"Fase {phase} · {row}" for row in exc.checks)
    action = ("attendere la dipendenza e riprendere con gli stessi input" if wait else
              "verificare input e permessi del controllo indicato, poi riprendere la stessa fase")
    detail = check or reason(exc)
    identifier = "A5_WAIT" if wait else code(detail) or "A5_CHECK"
    if detail == "RESUME_CUSTODY":
        from scripts.a5.ripresa import CUSTODY_ACTION
        action = CUSTODY_ACTION
    elif detail in CATALOG:
        subject, reason_text, remedy = CATALOG[detail]
        if not wait:
            action = remedy
        detail = f"{detail} · {subject} · {reason_text}"
    if isinstance(exc, ValueError) and detail.startswith("Dati non validi in "):
        detail = "dati non validi"
    # A check of the kit already knows the innermost point. Names and lines only.
    point = getattr(exc, "refused", None) or position(exc)
    return f"{identifier} · Fase {phase} · file {control(exc)} · punto {point} · controllo {detail} · azione {action}."
