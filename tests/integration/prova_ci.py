"""Inputs for the disposable GitHub runner. Never forward subprocess output."""
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import prova_generale as lab
from scripts.a5 import artifacts
from scripts.a5.artifacts import CI, http_exit, pin, request


def download(*args):
    return artifacts.download(*args, directory=CI, fetch=request)


def collect():
    # The published server kit carries every chosen feature, like the functional rehearsal.
    functional = bool({"--funzionale", "--server"} & set(sys.argv))
    artifacts.fetch_publishers(lab.template(functional=functional), os.environ.pop("GH_TOKEN", ""), hosted="--server" in sys.argv)


EVENT = re.compile(r"\b(?:ERROR|FATAL|WARN|PANIC|OutOfMemoryError|Permission denied|Connection refused|timeout|"
                   r"SSLHandshakeException|UnknownHostException|PSQLException|BeanCreationException|"
                   r"FlywayException|AccessDeniedException|NoSuchFileException|PKIX|BindException)\b")


# Code identifiers only: never the message, which may quote a setting.
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\S+ ")
CAUSE = re.compile(r"^[ \t]*Caused by: ([\w.$]+)(?:: ([^\r\n]*))?\r?$", re.M)
BEAN = re.compile(r"creating bean with name '([A-Za-z0-9_$.]{1,120})'")
FUNCTION = re.compile(r"CONFIGURATION_INVALID function=(AGENT_REQUESTS|PREVIEW_PAGES|FILE_STORAGE|ROW_CHANNEL|CURRENT_RIGHTS)\b")
SAFE_BEANS = set("""
    dataSource flyway flywayInitializer entityManagerFactory jwtDecoder memoryGuard
    codelistStorageWorker mappingInstallation gatewayReadReceiptVerifier ingestionJwtDecoder
    codelistStorage codelistIndexCache mappingServiceIdentity executionGatewayClient publicationGatewayClient
    managedFileContentInspector managedFileService managedFilePickerPage rowSemantic installationConfigurationService
    iamSecurityConfiguration semanticIamSecurityConfiguration semanticProposalReceiptVerifier rowModelOutbox
    rowModelRemoteConfiguration rowModelGatewayClient codelistV2Identities semanticJwtDecoder
    publishedRuntimeConfiguration udpIamSecurityConfiguration udpJwtDecoder csvIdentities
""".split())
SAFE_CLASSES = set("""
    java.lang.IllegalArgumentException java.lang.IllegalStateException java.io.IOException
    java.nio.file.NoSuchFileException java.nio.file.AccessDeniedException java.net.UnknownHostException
    java.net.ConnectException javax.net.ssl.SSLHandshakeException org.postgresql.util.PSQLException
    org.flywaydb.core.api.FlywayException org.flywaydb.core.api.exception.FlywayValidateException
    org.springframework.beans.factory.BeanCreationException org.springframework.beans.factory.UnsatisfiedDependencyException
    org.springframework.boot.context.properties.bind.BindException
""".split())
SAFE_CODES = set("""
    ING_MAPPING_BUNDLE_INVALID ING_MAPPING_TOKEN_DIRECTORY_MISSING ING_MAPPING_TOKEN_DIRECTORY_DENIED
    INGESTION_IAM_BINDING_REQUIRED INGESTION_READ_OWNER_KEY_REQUIRED INGESTION_READ_OWNER_KEY_UNAVAILABLE
    INGESTION_READ_INSTALLATION_BINDINGS_REQUIRED ING_CODELIST_MEMORY_INVALID ING_CODELIST_PAGE_READS_INVALID
    ING_ACTIVATION_GATEWAY_INVALID ING_EXECUTION_GATEWAY_INVALID
    ONB_CONFIGURATION_INVALID INSTALLATION_CONFIGURATION_INVALID CSV_INSTALL_CONFIGURATION CSV_READER_BINDING_MISMATCH
    ROW_MODEL_REMOTE_CONFIGURATION ROW_MODEL_CALLBACK_CONFIGURATION CSV_KEY_FILE CSV_KEY_SIZE
    CODELIST_V2_CONFIGURATION CODELIST_IDENTITY_CONFIGURATION ONTOPIA_NOT_VERIFIED ONTOPIA_PIN_CHANGED
    DISCOVERY_CAPACITY_CONFIG_INVALID INVALID_OPEN_DATA_RULE SERVICE_IDENTITY INDEX_CACHE_LIMIT
""".split())
# Go's slog emits a fixed message plus a separate (potentially private) error.
MCP_STARTUP = {
    "database connection failed": ("database", "MCP_DATABASE_CONNECTION_FAILED"),
    "database migration failed": ("database", "MCP_DATABASE_MIGRATION_FAILED"),
    "manifest load failed": ("manifest", "MCP_MANIFEST_LOAD_FAILED"),
    "workload identity initialization failed": ("workloadIdentity", "MCP_WORKLOAD_IDENTITY_FAILED"),
    "authorization policy bundle client initialization failed": ("policyBundle", "MCP_POLICY_CLIENT_FAILED"),
    "Gateway client initialization failed": ("gatewayClient", "MCP_GATEWAY_CLIENT_FAILED"),
    "fingerprint key initialization failed": ("fingerprintKey", "MCP_FINGERPRINT_KEY_FAILED"),
    "batch mandate installation failed": ("batchMandate", "MCP_BATCH_MANDATE_INSTALLATION_FAILED"),
    "kernel initialization failed": ("kernel", "MCP_KERNEL_INITIALIZATION_FAILED"),
}


# Fixed server sentences only: names of roles, databases and addresses never leave.
REFUSALS = (("too many connections for role", "ROLE_LIMIT"), ("remaining connection slots", "SERVER_LIMIT"),
            ("too many clients", "SERVER_LIMIT"), ("password authentication failed", "PASSWORD"),
            ("no pg_hba.conf entry", "HBA"), ("pg_hba.conf rejects", "HBA"), ("not permitted to log in", "NOLOGIN"),
            ("not currently accepting connections", "DATABASE_CLOSED"), ("permission denied for database", "DATABASE_DENIED"),
            ("terminating connection due to administrator", "ADMIN_STOP"), ("terminating connection due to", "TIMEOUT"),
            ("is starting up", "STARTING"), ("is shutting down", "STOPPING"), ("does not exist", "MISSING"))
CHECK = re.compile(r"STARTUP_CHECK name=([A-Z]{1,20}) state=(WAITING|READY|INVALID)(?: cause=([A-Za-z]{1,60}))?")
# Semantic's three background retries. Only these fixed sentences, only a code-shaped cause.
RETRIES = re.compile(r"(row-model catalog not ready|OntoPiA publication not ready|row-model notification (?:waiting|HELD))"
                     r"(?: event=\S{1,256})? cause=([A-Z][A-Z0-9_]{2,60})(?![A-Za-z0-9_.])")

# MCP warnings. Fixed sentences and a code-shaped cause, so that a wait names what it waits for.
WARNINGS = re.compile(r'"?(CSV_PUBLISHED_LINK_LOST|CSV_PROPOSAL_WAITING|csv worker entry ended)"? *,? *"?(?:cause|reason)"?[=:]'
                      r'"?([A-Z][A-Z0-9_]{2,80}|authorization denied)(?![A-Za-z0-9_.])')

# Onboarding's background publication: closed names and a status, so that a stop says which service answered what.
STEPS = re.compile(r"(?<![A-Z_])(CSV_(?:RUN_RESPONSE|RUN_HELD|RUN_REQUEST_REFUSED|REFUSAL)"
                   r"(?: (?:phase|stage|service|recipient|operation|status|code|reason)=[A-Za-z0-9_/]{1,60}(?![^\s\"]))+)")

# A Go panic closes the connection and the caller sees only a 502. Keep its kind and our own source lines.
PANICS = re.compile(r"panic serving \S+ (runtime error: [a-z ]{3,60})|/(internal/[a-z_/]{1,60}\.go:\d{1,5})")
# The access log of the gateway: route words only, never a value, with the refusals and the faults.
ACCESS = re.compile(r'"(?:GET|POST|PUT|PATCH|DELETE) (/[^ "?]*)[^"]*" (40[13]|5\d\d) ')


def accesses(lines):
    found = Counter()
    for path, status in ACCESS.findall(lines):
        words = [w if re.fullmatch(r"[a-z]{2,20}(-[a-z]{2,20}){0,4}|v\d|", w) else "*" for w in path.split("/")]
        found["/".join(words)+" "+status] += 1
    return dict(found.most_common(20))


def refusals(lines):
    found = Counter()
    for line in lines.splitlines():
        _, fatal, text = line.partition("FATAL:")
        if fatal:
            found[next((code for sentence, code in REFUSALS if sentence in text), "OTHER")] += 1
    return dict(found)


def startup_failure(trace, beans, causes):
    names = [name for name in BEAN.findall(trace) if name in SAFE_BEANS]
    chain = CAUSE.findall(trace)
    beans.update(names)
    causes.update(cls for cls, _ in chain if cls in SAFE_CLASSES)
    if names and chain:
        cls = chain[-1][0]
        code = next((msg for _, msg in reversed(chain) if msg in SAFE_CODES), "UNKNOWN")
        return dict(bean=names[-1], rootClass=cls if cls in SAFE_CLASSES else "UNKNOWN", code=code)


def startup_events(lines):
    # Docker prefixes each physical line, including frames of plain Spring traces.
    plain = []
    for line in lines.splitlines():
        raw = STAMP.sub("", line)
        if raw.lstrip().startswith("{"):
            if plain:
                yield dict(stack_trace="\n".join(plain))
                plain = []
            try:
                event = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if isinstance(event, dict):
                yield event
        else:
            if plain and not raw.startswith((" ", "\t", "Caused by:", "...")):
                yield dict(stack_trace="\n".join(plain))
                plain = []
            plain.append(raw)
    if plain:
        yield dict(stack_trace="\n".join(plain))


def safe_logs(lines, role=None):
    events = []
    trust = failure = None
    beans, causes = set(), set()
    for event in startup_events(lines):
        trace = event.get("stack_trace")
        if isinstance(trace, str):
            failure = startup_failure(trace, beans, causes) or failure
        if role == "mcp" and event.get("level") == "ERROR" and isinstance(event.get("msg"), str):
            match = MCP_STARTUP.get(event["msg"])
            if match:
                failure = dict(bean=match[0], rootClass="UNKNOWN", code=match[1])
    for line in lines.splitlines():
        if "NOTE: Picked up JDK_JAVA_OPTIONS:" in line or "Picked up _JAVA_OPTIONS:" in line:
            # Only the last launcher/VM notice. Never publish option values.
            options = line.split()
            store = "/storage/truststore.p12" if role in lab.sea.g.ROLES else "/trust/cacerts"
            trust = dict(path=f"-Djavax.net.ssl.trustStore={store}" in options,
                         pkcs12="-Djavax.net.ssl.trustStoreType=PKCS12" in options,
                         password=any(o.startswith("-Djavax.net.ssl.trustStorePassword=")
                                      and o.partition("=")[2] for o in options))
        codes = EVENT.findall(line)
        if codes:
            stamp = re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", line)
            events.append(dict(time=stamp[0] if stamp else None, codes=codes[:8]))
    return dict(counts=dict(Counter(EVENT.findall(lines))), events=events[-40:], labTruststore=trust,
                causes=sorted(causes)[:20], beans=sorted(beans)[:20], startupFailure=failure,
                functions=sorted(set(FUNCTION.findall(lines))), refusals=refusals(lines),
                checks=[" ".join(filter(None, row)) for row in CHECK.findall(lines)][-10:],
                warnings=dict(Counter(" ".join(row) for row in WARNINGS.findall(lines))),
                steps=dict(Counter(STEPS.findall(lines))),
                panics=dict(Counter(a or b for a, b in PANICS.findall(lines)).most_common(12)) if "panic serving" in lines else {},
                access=accesses(lines),
                retries=dict(Counter(" ".join(row) for row in RETRIES.findall(lines))))


def container_logs(cid, *, since=None):
    # Diagnostics are a tail. A privacy check needs both streams since before upload.
    scope = ["--tail", "500"] if since is None else ["--since", str(since)]
    return subprocess.run(["/usr/bin/docker", "--host", "unix://"+lab.SOCKET,
                           "logs", "--timestamps", *scope, cid], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=15)


def diagnostics():
    # Allowlist only. Even exception messages and container names may contain credentials.
    rows = []
    for cid in lab.docker("ps", "-aq").splitlines():
        try:
            name, state, restarts = json.loads(lab.docker("inspect", "-f",
                                                          "[{{json .Name}},{{json .State}},{{.RestartCount}}]", cid))
            role = name.removeprefix("/ouf-lab-csv732-").removeprefix("old-")
            if role not in (*lab.MODULES, *lab.READERS, "etcd", "pg", "gateway", "public", "iam", "m8", "control"):
                role = "seaweedfs" if name == "/ouf-lab-csv732" else "other"
            logs = container_logs(cid)
            rows.append(dict(cid=cid[:12], role=role, running=bool(state["Running"]), exit=int(state["ExitCode"]),
                             oom=bool(state["OOMKilled"]), restarts=int(restarts), logAvailable=not logs.returncode,
                             logs=safe_logs(logs.stdout.decode(errors="replace"), role)))
            failure = rows[-1]["logs"]["startupFailure"]
            if failure:
                print("startupFailure", role, json.dumps(failure, sort_keys=True))
        except (OSError, subprocess.TimeoutExpired):
            rows.append(dict(cid=cid[:12], unavailable=True))
    try:
        root = lab.lab_root("csv732")
        rows.append(dict(readiness=lab.readiness(root, root/"created")))
    except Exception as exc:
        rows.append(dict(readiness=type(exc).__name__))
    Path("/lab/status.json").write_text(json.dumps(rows, indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        {"collect": collect, "logs": diagnostics}[sys.argv[1]]()
    except (TimeoutError, subprocess.TimeoutExpired, ConnectionError) as exc:
        lab.position(exc)
        sys.exit(75)
    except Exception as exc:
        lab.position(exc)
        sys.exit(2)
