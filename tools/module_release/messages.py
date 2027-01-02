"""Operator-facing allowlist. Never interpolate exception text or journal values."""
CATALOG = {}

# Exact public denials from public_routes, also recognized in older journals.
ROUTE_DENIALS = {
    "Gateway ouf-exposure required",
    "Gateway host selector",
    "Gateway public host",
    "Gateway route status",
    "Gateway route selector",
    "Gateway open data selector",
    "Unsupported public route selector",
    "Gateway public and internal routes overlap",
}

GATEWAY_CODES = set("""
GATEWAY_COMPENSATION_DRIFT GATEWAY_COMPENSATION_READBACK GATEWAY_PENDING_LIVE_DRIFT
GATEWAY_WINDOW_DRIFT_SEPARATE_REVIEW_REQUIRED GATEWAY_WRITE_READBACK
""".split())


def group(subject, reason, action, codes):
    for code in codes.split():
        CATALOG[code] = (subject, reason, action)


group("MCP", "lavori o prenotazioni ancora aperti",
      "il rilascio riprende automaticamente quando la coda si svuota", """
MCP_RESERVATIONS_PENDING MCP_WORK_PENDING
""")
group("MCP", "controllo delle scritture temporaneamente indisponibile",
      "il rilascio riprova prima di arrestare il servizio", "MCP_ADMISSION_UNAVAILABLE")
group("MCP", "esito del controllo delle scritture inatteso",
      "verificare la versione dello schema installato", "MCP_ADMISSION_UNPROVEN")
group("Semantic", "cambio dello specchio OntoPiA in corso",
      "il rilascio riprende automaticamente al termine", "ONTOPIA_TRANSITION_PENDING")

group("A2", "fase già autorizzata",
      "verificare la run originale senza ripetere l’approvazione", """
PHASE_ALREADY_AUTHORIZED
""")

group("Servizio", "la sonda non conferma che il servizio sia pronto",
      "verificare dipendenze, indirizzo e risposta della sonda prima di riprendere", """
INVALID_READINESS INVALID_READINESS_BUDGET INVALID_READINESS_TLS MCP_READINESS_DEADLINE
PREDECESSOR_NOT_READY PREDECESSOR_READINESS_NOT_UP READINESS_NOT_UP READINESS_PATH_INVALID
READINESS_TIMEOUT SEAWEEDFS_TLS_NOT_READY SEMANTIC_APPLICATION_READINESS_TIMEOUT
SEMANTIC_DEPENDENCY_NOT_READY_ TERMINAL_READINESS_CHANGED
""")

group("Pacchetto CI", "origine o contenuto del pacchetto non verificato",
      "confrontare run, revisione e impronta del pacchetto con il piano approvato", """
ARCHIVED_DEFAULTS_CHANGED ARTIFACT_ATTEMPT_CHANGED ARTIFACT_CHANGED ARTIFACT_CHANGED_DURING_READ
ARTIFACT_DATABASE_ENV_REQUIRED ARTIFACT_DIGEST_CHANGED ARTIFACT_LAYOUT CI_ARTIFACT_CHANGED
CI_PINS_REQUIRED CI_PROVENANCE_CHANGED GATEWAY_PUBLISHER_PINS_REQUIRED IMAGE_ARCHIVE_DIGEST_CHANGED
IMAGE_MANIFEST_DIGEST_CHANGED INVALID_OCI_DESCRIPTOR INVALID_PROVENANCE_LABELS
JAVA_PUBLISHER_PINS_REQUIRED MCP_OCI_MANIFEST_REQUIRED MCP_PUBLISHER_PINS_REQUIRED OCI_BLOB_CHANGED
PUBLISHER_CHECKSUMS_CHANGED REGULAR_ARTIFACT_REQUIRED SOURCE_TREE_CHANGED
SUCCESSFUL_APPROVED_PR_RUN_REQUIRED TESTED_RUN_CHANGED TESTED_TREE_CHANGED TRANSPORT_MCP_PUBLISHER
TRANSPORT_PROVENANCE_CHANGED UNKNOWN_PUBLISHER_FORMAT VERTICAL_MOCK_MANIFEST_CONTRACT
VERTICAL_MOCK_MANIFEST_FIELDS VERTICAL_MOCK_PUBLISHER_PINS_REQUIRED
""")

group("Cancello di avvio", "stato del processo o consegna del segnale non confermati",
      "verificare PID e ricevuta di avvio prima di ogni altro segnale", """
GATE_CHANGED GATE_NOT_PROVEN GATE_NOT_RUNNING GATE_OBSERVATION_FAILED GATE_REQUIRES_ACTUATOR
GATE_START_NOT_OWNED GATE_VERIFICATION_TIMEOUT GENERATION_GATE HANDLER_NOT_ARMED INVALID_GATE
INVALID_GATE_COMMAND INVALID_GATE_ENTRYPOINT KNOWN_GATE_REQUIRED SEMANTIC_GATE_CHANGED_BEFORE_SIGNAL
SEMANTIC_GATE_OR_APPLICATION_NOT_PROVEN SEMANTIC_RETAINED_GATE_CONFIGURATION_CHANGED
SEMANTIC_SIGNAL_ALREADY_CLAIMED_READBACK_REQUIRED SIGNAL_GENERATION_CHANGED SIGNAL_UNCONFIRMED
SUPERVISED_STOP_SIGNAL UNEXPECTED_GATE_RELEASE
""")

group("Firma della ricevuta", "firma o chiave pubblica non verificata",
      "controllare la firma del READY e il riferimento alla chiave pubblica in A2", """
MODULE_RECEIPT_PUBLIC_KEY MODULE_RECEIPT_SIGNATURE_INVALID MODULE_RECEIPT_SIGNATURE_REQUIRED
MODULE_RECEIPT_SIGNER_PROFILE MODULE_RECEIPT_SIGNER_REQUIRED SIGNATURE_BINDING_CHANGED
""")

group("Approvazione", "la prova di approvazione non corrisponde alla richiesta",
      "verificare piano, fase e run approvata con A2", """
FLYWAY_REVIEW_CHANGED MIGRATION_REVIEW_REQUIRED MIGRATION_REVIEW_UNPROVEN MODULE_APPROVAL_DRIFT
REPEATABLE_OR_CUSTOM_MIGRATION_REQUIRES_REVIEW REVIEWED_RETURN_REQUIRED
""")

group("Operazione A2", "operazione in corso o titolarità del blocco non confermata",
      "attendere la conclusione o riconciliare il tentativo con A2 senza rimuovere i blocchi", """
BOOTSTRAP_LOCK_UNPROVEN INSTALLATION_LOCK_UNAVAILABLE LOCK_CLEANUP_CHANGED LOCK_OWNER_UNPROVEN
MIGRATION_ROLLBACK_BLOCKED OPERATION_IN_PROGRESS_OR_INTERRUPTED PREDECESSOR_BUSY
RELEASE_LOCK_UNAVAILABLE
""")

group("Ritorno", "ripristino o isolamento del candidato non confermato",
      "verificare l’ultima ricevuta di ritorno e il servizio ripristinato con A2", """
INSTALL_PARKED_OR_RETURNING INVALID_READY_RETURN INVALID_RETURN_PLAN MCP_BATCH_RETURN_PLAN_CHANGED
MODULE_RETURN_DRIFT MODULE_RETURN_ORDER_UNPROVEN NO_INSTALL_TO_RETURN PARK_GENERATION_CHANGED
PARK_IDENTITY_CHANGED PARK_UNCONFIRMED PREDECESSOR_NOT_ISOLATED RESTORE_FAILED
RESTORE_GENERATION_CHANGED RESTORE_GENERATION_UNCONFIRMED RESTORE_IDENTITY_CHANGED
RESTORE_NETWORK_SET_CHANGED RESTORE_SUCCESSOR_CHANGED RETURN_ALREADY_CONSUMED_OR_UNAVAILABLE
RETURN_BASELINE_CHANGED RETURN_INTENT_CHANGED RETURN_PLAN_CHANGED RETURN_RECEIPT_CHANGED
""")

group("Salvataggio prima della migrazione", "copia di sicurezza non verificata",
      "controllare la ricevuta e l’impronta del salvataggio prima della migrazione", """
MIGRATION_BACKUP_DRIFT MIGRATION_BACKUP_FAILED MIGRATION_BACKUP_INVALID MIGRATION_BACKUP_REQUIRED
""")

group("Migrazione", "stato dello schema o della migrazione non confermato",
      "confrontare lo storico del database con il piano approvato prima di riprendere con A2", """
APPROVED_MIGRATION_DRIFT BOUNDED_PACKAGED_MIGRATIONS_REQUIRED DUPLICATE_MIGRATION_VERSION_DENIED
FLYWAY_BASELINE_CHANGED FLYWAY_BINDING_UNPROVEN FLYWAY_DATASOURCE_UNPROVEN FLYWAY_HISTORY_UNPROVEN
FLYWAY_INVENTORY_CHANGED FLYWAY_JAR_SHADOWED FLYWAY_JAR_UNPROVEN FLYWAY_OUTCOME_UNCONFIRMED
FLYWAY_OUTCOME_UNCONFIRMED/ FLYWAY_POSTGRES_CHANGED FLYWAY_READ_FAILED INVALID_FLYWAY_BINDING
INVALID_GENERATION_MIGRATION INVALID_MIGRATION INVALID_MIGRATION_COMMAND INVALID_MIGRATION_LIST
MCP_BATCH_MIGRATION_UNPROVEN MCP_MIGRATION_UNVERIFIED MCP_SQL_DIRECTORY_REQUIRED
MIGRATION_COMMAND_NOT_ALLOWED MIGRATION_DIGEST_REQUIRED MIGRATION_FAILED MIGRATION_GENERATION_CHANGED
MIGRATION_HISTORY_PENDING MIGRATION_IDENTITY_CHANGED MIGRATION_INTENT_CHANGED
MIGRATION_INVENTORY_CHANGED MIGRATION_INVENTORY_REQUIRED MIGRATION_MODE_MISMATCH MIGRATION_NOT_STARTED
MIGRATION_OUTCOME_UNCONFIRMED MIGRATION_PLAN_CHANGED MIGRATION_TIMEOUT VERTICAL_MOCK_MIGRATION_PROFILE
""")

group("Servizi di scrittura", "arresto o isolamento degli altri servizi non provato",
      "verificare processi attivi, coda e criteri di riavvio prima di procedere", """
GOVERNED_CONTAINER_CHANGED GOVERNED_CONTAINER_RUNNING MCP_BATCH_ADMISSIONS_OPEN
MCP_BATCH_QUEUE_NOT_DRAINED MCP_BATCH_WRITER_FENCE_MISSING MCP_BATCH_WRITER_UNPROVEN
RETAINED_WRITER_ENABLED
""")

group("Conservazione dei dati", "operazione di conservazione non verificata",
      "controllare piano, ricevuta ed esito del processo di conservazione", """
ADMIN_PREPARATION_CHANGED ADMIN_PREPARATION_UNPROVEN GENERATION_ADMIN_STEP_SEPARATE INVALID_ADMIN_032
INVALID_RETENTION_PROFILE RETENTION_BINDING_DRIFT RETENTION_CANDIDATE_DRIFT RETENTION_CATALOG_DRIFT
RETENTION_COMMAND_FAILED RETENTION_CONFIG_INCOMPLETE RETENTION_DATABASE_BINDING
RETENTION_OUTCOME_UNCONFIRMED RETENTION_OUTPUT_DRIFT RETENTION_OUTPUT_UNCONFIRMED RETENTION_PLAN_DRIFT
RETENTION_PROFILE_REQUIRED RETENTION_RECEIPT_DRIFT RETENTION_WORKER_DRIFT RETENTION_WORKER_UNPROVEN
UNSUPPORTED_RETENTION_POLICY
""")

group("Database", "istanza o stato iniziale non conforme al piano",
      "verificare identità, disponibilità e ricevuta di preparazione del database", """
BOOTSTRAP_ACL_CHANGED BOOTSTRAP_IDENTITY_CHANGED BOOTSTRAP_NAME_OCCUPIED BOOTSTRAP_RECEIPT_MISMATCH
BOOTSTRAP_RECEIPT_REQUIRED COMPETING_DATABASE_CONFIG DATABASE_BASELINE_CHANGED
DATABASE_BASELINE_MISSING DATABASE_BASELINE_UNPUBLISHED DATABASE_BINDING_CHANGED
DATABASE_BINDING_REQUIRED DATABASE_CHANGED DATABASE_CONNECTION_UNAVAILABLE DATABASE_HOST_CHANGED
DATABASE_IDENTITY_REQUIRED DATABASE_IN_USE DATABASE_NOT_EMPTY DATABASE_READ_FAILED INSTANCE_ABANDONING
INSTANCE_ALREADY_ADMITTED INSTANCE_CREATION_UNPROVEN INSTANCE_NAME_OCCUPIED INSTANCE_RECEIPT_MISMATCH
INVALID_BOOTSTRAP_PROFILE INVALID_DATABASE_PROFILE INVALID_INSTANCE_PROFILE OLD_DATABASE_CREDENTIALS
POSTGRES_17_IDENTITY_REQUIRED POSTGRES_CHANGED POSTGRES_EXITED_REAPPLY_OR_ABANDON
POSTGRES_START_UNPROVEN PREDECESSOR_DATABASE REAPPLY_INSTANCE_FIRST SAME_POSTGRES_INSTANCE
""")

group("Permessi e accessi", "autorizzazione o protezione dei file non verificata",
      "controllare utente, proprietario e permessi senza stampare i contenuti", """
BIND_CUSTODY_UNPROVEN BIND_PARENT_CUSTODY BIND_SOURCE_CUSTODY CUSTODY_NAME_OCCUPIED
EXACT_PRIVATE_NETWORK_REQUIRED FINGERPRINT_CONTEXT_REQUIRED FINGERPRINT_KEY_CUSTODY
FINGERPRINT_KEY_INVALID FINGERPRINT_KEY_UNAVAILABLE GENERATION_FILE_CUSTODY NONROOT_USER_REQUIRED
PASSWORD_CUSTODY PASSWORD_INCOMPLETE PASSWORD_WITHOUT_INTENT PLATFORM_RESTART_CUSTODY_OR_IO_FAILED
PRIVATE_DIRECTORY_REQUIRED REMOVE_PRIVATE_LOG_EXPORT RESTART_CUSTODY ROOT_AND_EXACT_MODE_REQUIRED
ROOT_CUSTODY_REQUIRED ROOT_ENTRYPOINT_ONLY ROOT_REQUIRED SECRET_ENV_DENIED SOCKET_CUSTODY_REQUIRED
TOKEN_REFRESH_FAILED TOKEN_TIMERS_ENABLE_FAILED TRANSPORT_TOKEN_REQUIRED UNIT_CUSTODY
""")

group("Avvio o arresto", "tempo di attesa esaurito",
      "controllare lo stato effettivo del servizio prima di riprovare", """
DOCKER_TIMEOUT LEVEL_TIMEOUT START_DEADLINE_
""")

group("Inventario Docker", "lettura o comando del motore non confermato",
      "verificare disponibilità del motore e stato del container prima di riprovare", """
DOCKER_ DOCKER_COMMAND_FAILED DOCKER_HASH_CHANGED DOCKER_READ_FAILED ENGINE_REQUEST_FAILED
INSPECT_INVALID INVENTORY_CHANGED INVENTORY_INVALID MCP_INVENTORY_CHANGED ORIGINAL_INSPECT_MISMATCH
WRITABLE_INVENTORY_REQUIRED
""")

group("Memoria", "risorse disponibili o limiti incompatibili con il piano",
      "controllare memoria libera, riserva e limiti del servizio", """
HOST_MEMORY_INSUFFICIENT INVALID_MEMORY_LIMITS
""")

group("Rete", "indirizzo o collegamento di rete non conforme al piano",
      "verificare rete, IP e alias richiesti per il modulo", """
ALIAS_UNAVAILABLE DELTA_ALIAS_EXISTS ENDPOINT_DELTA INSTALL_NETWORK_DRIFT INVALID_DELTA_ALIAS
INVALID_NETWORK_ALIASES INVALID_NETWORK_BINDING INVALID_TLS_ADDRESS IPV4_OUTSIDE_NETWORK
IPV4_UNAVAILABLE LOOPBACK_REQUIRED NETWORKS_REQUIRED NETWORK_BINDING_CHANGED NETWORK_CHANGED
NETWORK_CONFIGURATION_DELTA NETWORK_DRIFT NETWORK_SET_CHANGED NETWORK_UNAVAILABLE
SEAWEEDFS_NETWORK_OR_STATE SEMANTIC_BACKEND_ADDRESS_MISSING UNEXPECTED_NETWORK
_STORAGE_NETWORKS_CHANGED
""")

group("Archiviazione", "percorso o montaggio non conforme al piano",
      "controllare sorgente, destinazione e accessi ai volumi del modulo", """
ABSOLUTE_PATH_REQUIRED BIND_DIGEST_CHANGED BIND_HASH_REQUIRES_FILE BIND_POLICY_REQUIRED
BIND_SHARED_RO_DIRECTORY_REQUIRED BIND_SOURCE_DENIED DELTA_RO_BIND_REQUIRED
DISTINCT_DIRECTORIES_REQUIRED EXPLICIT_BIND_MOUNTS_REQUIRED FILE_ENV_REQUIRES_RO_BIND
GENERATION_WRITABLE_NOT_EMPTY GENERATION_WRITABLE_OWNER_OR_MODE IMAGE_VOLUME_UNCOVERED
INSTALLED_FILE_CHANGED INSTALL_DIRECTORY_IN_USE INSTALL_HOST_MOUNTS_CHANGED INSTALL_MOUNTS_CHANGED
INSTALL_MOUNT_DRIFT INVALID_ABSOLUTE_PATH INVALID_BIND INVALID_BIND_DIGEST INVALID_BIND_MODE
INVALID_PATH INVALID_TMPFS JOURNAL_BINDING_CHANGED MODULE_PROFILE_DRIFT MODULE_PROFILE_MISMATCH
MOUNT_TARGET_OVERLAP PERSISTENT_BIND_RW_REQUIRED PERSISTENT_MOUNTS_REQUIRED
PERSISTENT_PATH_ENV_REQUIRED PERSISTENT_PATH_INVALID PERSISTENT_PATH_NOT_BIND_ROOT
PERSISTENT_PATH_PROFILE_REQUIRED PERSISTENT_PATH_UNCOVERED PROFILE_HASH_CHANGED PROFILE_VERSION
RECOVERY_PROFILE_CHANGED RUNTIME_DATA_DIRECTORY_REQUIRED SEMANTIC_PROFILE_DRIFT
SEPARATE_RUNTIME_DIRECTORY_REQUIRED STAGED_DATA_OR_BINDINGS_MISSING STAGED_DIRECTORY_CHANGED
TLS_DIRECTORY TRANSPORT_API_PATH TRANSPORT_PROFILE_CHANGED VOLUME_CREATION_UNPROVEN
_STORAGE_BINDING_NOT_PROVEN _STORAGE_RECEIPT_PATH_INVALID _STORAGE_SWITCH_INCOMPLETE
""")

group("Immagine", "identità o contenuto dell’immagine non verificato",
      "confrontare immagine e impronta con il pacchetto CI approvato", """
CLOSURE_IMAGE_DRIFT EXACT_IMAGE_MISSING IMAGE_CONFIG_DIGEST_CHANGED IMAGE_CONFIG_REQUIRED
IMAGE_ID_CHANGED IMAGE_LABELS_CHANGED IMAGE_LOAD_FAILED IMAGE_MISMATCH IMAGE_RESERVED_ENV
IMAGE_TAG_CHANGED INVALID_IMAGE_ID INVALID_IMAGE_MEMBERS INVALID_IMAGE_METADATA LOADED_IMAGE_CHANGED LOADED_IMAGE_INCOMPLETE
PREDECESSOR_IMAGE_REQUIRED RELEASE_IMAGE_MISMATCH
""")

group("Installazione", "destinazione già occupata",
      "controllare chi possiede il servizio esistente prima di pianificare una nuova installazione", """
ALREADY_INSTALLED GENERATION_ROLE_COLLISION NAME_COLLISION SERVICE_EXISTS
""")

group("Creazione", "identità o esito della creazione non confermati",
      "verificare intento e identificativo del candidato prima di una nuova richiesta", """
CLOSURE_CREATE_DRIFT CREATED_CONTAINER_ID CREATED_IDENTITY_CHANGED CREATE_ID_UNCONFIRMED
CREATE_OWNERSHIP_UNCONFIRMED CREATE_OWNER_CHANGED CREATE_REQUEST_CHANGED CREATE_UNCERTAIN
DISPATCH_WITHOUT_INTENT INSTALL_CREATION_PENDING INVALID_CREATE_IDENTITY MODULE_CREATE_DRIFT
RECOVERY_CREATE_CHANGED
""")

group("Piano", "piano già utilizzato",
      "leggere l’esito in ouf-rilasci e preparare un nuovo piano solo se necessario", """
PLAN_ALREADY_CONSUMED
""")

group("Registro A2", "ricevuta assente, incompleta o incoerente con il piano",
      "confrontare puntatore, piano e ricevute della run e riconciliare con A2", """
A2_EVIDENCE_UNPROVEN BOOT_RECEIPT_CHANGED CLOSURE_POINTER_DRIFT CLOSURE_RESULT_DRIFT DOSSIER_RECEIPT
INSTALL_POINTER_DRIFT INSTALL_RECEIPT_DRIFT JOURNAL_HISTORY_CHANGED MCP_EVIDENCE_AMBIGUOUS
MCP_EVIDENCE_CHANGED MODULE_RECEIPT_DRIFT MODULE_RELEASE_HEAD_DRIFT MODULE_RELEASE_HISTORY_UNPROVEN
PREDECESSOR_HISTORY RECOVERY_BASELINE_CHANGED RECOVERY_BASELINE_UNPUBLISHED RECOVERY_PLAN_CHANGED
RECOVERY_PLAN_UNPUBLISHED RECOVERY_RECEIPT_CHANGED RELEASE_JOURNAL_INVALID RELEASE_JOURNAL_UNVERIFIED
RELEASE_TRANSACTION_OPEN START_RECEIPT_REQUIRED TERMINAL_HELD_REQUIRES_OWNER
""")

group("Generazione del modulo", "identità o stato del servizio non confermato",
      "confrontare il servizio con l’ultima ricevuta in ouf-rilasci e la fotografia di avvio", """
AMBIGUOUS_CANDIDATE_ENV APPLICATION_COMMAND_REQUIRED APPLICATION_CONNECTION_UNPROVEN APPLICATION_EXITED
CANDIDATE_VALIDATE_ONLY CONTAINER_ID_CHANGED CONTAINER_MISMATCH GENERATION_CHANGED GENERATION_CID_DRIFT
GENERATION_IDENTITY GENERATION_ORDER GENERATION_PROBE_DRIFT GENERATION_SCOPE
IMMEDIATE_SUCCESSOR_CHANGED INSTALLED_SERVICE_MISSING INSTALL_ARGUMENT_REQUIRED INSTALL_COMMIT_CHANGED
INSTALL_FIELDS INSTALL_HOST_CONFIG_CHANGED INSTALL_IDENTITY_CHANGED INSTALL_INTENT_CHANGED
INSTALL_IO_FAILED INSTALL_ORIGIN_MUST_BE_ABSENT INSTALL_OWNER_CHANGED INSTALL_PLAN_CHANGED
INSTALL_REQUEST_CHANGED INSTALL_RESUME_UNAVAILABLE INSTALL_TARGET_CHANGED INVALID_CANDIDATE_PROFILE
INVALID_CID INVALID_GENERATION INVALID_GENERATION_ENV INVALID_IDENTITY INVALID_INSTALL_CONFIG
INVALID_INSTALL_PROFILE MCP_123_PREDECESSOR_REQUIRED MISSING_CONTAINER OLD_SERVICE_CHANGED
OUTPUT_OVERLAPS_INSTALLATION PID1_COMMAND_MISMATCH PID1_UNVERIFIED PREDECESSOR_CHANGED
PREDECESSOR_NOT_RETAINED PREDECESSOR_NOT_RUNNING PREDECESSOR_START_UNPROVEN
PROCESS_UNAVAILABLE RELEASE_CID_MISMATCH RELEASE_COMMAND_MISMATCH
RELEASE_ENTRYPOINT_MISMATCH RELEASE_IO_OR_INPUT_ERROR RELEASE_NAME_MISMATCH
RETAINED_CONFIGURATION_CHANGED RETAINED_IDENTITY_MISMATCH RETAINED_ID_INVALID RETAINED_NAME
RETAINED_PLAN_MISMATCH RUNNING_GENERATION_UNVERIFIED SEMANTIC_GENERATION_CHANGED
SEMANTIC_PROCESS_ARGUMENTS_INVALID SEMANTIC_PROCESS_CHANGED_DURING_READ
SEMANTIC_PROCESS_GENERATION_CHANGED SEMANTIC_PROCESS_IDENTITY_CHANGED SEMANTIC_PROCESS_NOT_RUNNING
SEMANTIC_PROCESS_READ_LIMIT SEMANTIC_RETAINED_CONFIGURATION_CHANGED SERVICE_IDENTITY_CHANGED
STAGED_FRAME_CHANGED START_GENERATION_CHANGED START_GENERATION_INVALID START_GENERATION_UNCONFIRMED
TARGET_CHANGED TERMINAL_GENERATION_CHANGED UNEXPECTED_RUNNING_CONTAINER UNKNOWN_SERVICE_OWNER
UNSAFE_RESTART_TARGET WORKER_PROOF_DRIFT
""")

group("Trasferimento", "consegna del pacchetto non verificata",
      "verificare la run CI e la disponibilità del pacchetto autorizzato", """
EXISTING_TRANSPORT_CHANGED TRANSPORT_DOWNLOAD TRANSPORT_GITHUB_API TRANSPORT_INBOX_REQUIRED
TRANSPORT_IO_OR_INPUT_ERROR TRANSPORT_MODULES TRANSPORT_PIN_CHANGED TRANSPORT_SITE_INPUTS
""")

group("Avvio e arresto", "stato richiesto non confermato",
      "verificare lo stato delle unità e l’ultima operazione prima di riprovare", """
BOOT_ALREADY_ATTEMPTED BOOT_ID_INVALID BOOT_START_ONLY DISABLE_UNCONFIRMED ENABLE_UNCONFIRMED
FIRST_START_REQUIRES_UPGRADE_OWNER FOREIGN_UNIT_PRESERVED LOADED_UNIT_CHANGED
MCP_DEPENDENCIES_NOT_RUNNING MCP_EXITED_DURING_START NEVER_STARTED_UNPROVEN PRE_STOP_DRIFT
SEMANTIC_EXITED_DURING_START START_UNPROVEN STOPPED_ STOP_CLAIM_CHANGED STOP_REQUESTED STOP_UNCONFIRMED
SYSTEMCTL_CHANGED UNIT_ALREADY_ENABLED UNIT_NAME_IN_USE UNIT_NOT_DISABLED UNIT_STATE_UNAVAILABLE
""")

group("File locali", "lettura o scrittura non riuscita",
      "verificare formato, spazio e permessi dei file prima di riprendere", """
OBSERVATION_OR_IO_FAILED
""")

group("Configurazione", "richiesta incompatibile con il profilo o il piano approvato",
      "controllare i campi del profilo e rigenerare il piano prima dell’approvazione", """
ACTION_INVALID AMBIGUOUS_ENV APPROVED_PLAN_DRIFT COMMAND_DENIED CONFIGURATION_DELTA DELTA_POLICY_MODULE
DELTA_PRECONDITION_FAILED DOSSIER_EXPIRED DOSSIER_INVALID_UTF8 DOSSIER_MODULE DOSSIER_REQUIRED
DOSSIER_VALUE DOSSIER_YAML_INVALID DUPLICATE_FIELD DUPLICATE_NAME DUPLICATE_OR_EXCLUDED_NAME
EMPTY_DELTA EMPTY_LEVEL EMPTY_LEVELS ENV_NAME_DENIED EXACT_SEAWEEDFS_RUNTIME_REQUIRED
FUNCTIONS_DECLARATION_REQUIRED INVALID_BACKOFF INVALID_DELTA INVALID_ENV INVALID_ENV_ALLOWLIST
INVALID_EXCLUSIONS INVALID_EXECUTABLE INVALID_FIELDS INVALID_GROUP_ADD INVALID_HASH
INVALID_HTTP_STATUS_CODES INVALID_INTEGER INVALID_JSON INVALID_JSON_STATUS INVALID_NAME INVALID_PROBE
INVALID_RESILIENCE INVALID_SCHEMA INVALID_STABILITY_WINDOW LAUNCH_CONFIG_MISMATCH MODE_INVALID
OPERATION_REQUIRED ORIGINAL_IDS_MISMATCH ORIGINAL_PLAN_MISMATCH ORIGINAL_ROSTER_MISMATCH PLAN_CHANGED
PLAN_DIGEST_REQUIRED PYTHON_313_REQUIRED REQUEST_FIELDS REQUEST_LIMIT RETRY_PLAN_DENIED
UNSUPPORTED_STATE
""")

group("Operazione A2", "esito o configurazione non verificati",
      "controllare i documenti della run e i prerequisiti del piano", """
DESTINATION_CHANGED JAVA_OPTIONS_CONFLICT MODULE_BASELINE_DRIFT MODULE_PARENT_DRIFT
OBSOLETE_R3_BATCH_REGENERATE ORIGIN_CHANGED SEMANTIC_LOG_READ_LIMIT _CONFIRMED_EFFECT_MISSING _FAILED
_UNCONFIRMED _WITHOUT_INTENT
""")


group("Percorsi di scrittura", "isolamento dei dati tra le generazioni non dimostrato",
      "verificare l’inventario dei volumi e la ricevuta della nuova istanza", "SEPARATE_WRITABLE_PATHS")

group("Ritorno", "il candidato non risulta pronto per il ritorno",
      "verificare il rilascio in corso e completare la migrazione con A2", "RETURN_READY_REQUIRED")

group("Ritorno", "la generazione da ripristinare non corrisponde al piano",
      "riconciliare il predecessore con la sua ricevuta prima del ritorno", "RETURN_BASELINE_CHANGED")


group("PostgreSQL", "istanza non disponibile o preparazione non conclusa",
      "verificare la disponibilità del database e la ricevuta di creazione", """
POSTGRES_UNAVAILABLE POSTGRES_NOT_HEALTHY RECONCILE_BOOTSTRAP BOOTSTRAP_CONNECTION_LOST BOOTSTRAP_BUSY
""")

group("Rete", "indirizzo non valido o già assegnato",
      "verificare gli indirizzi della rete e le assegnazioni del modulo", "IPV4_CONFLICT INVALID_IPV4")

group("Avvio", "stato del servizio non confermato",
      "verificare processo e ricevuta di avvio prima di riprovare", """
START_UNCONFIRMED PLATFORM_BOOT_START_FAILED GATE_HELD GATE_WAITING READ_INCOMPLETE WORKER_PENDING
""")

group("Configurazione", "profilo o inventario non coerente con il piano",
      "verificare i parametri del modulo e le risorse assegnate", """
AMBIGUOUS_NAME MEMORY_LIMIT_DRIFT R3_PLAN_DIGEST_CHANGED INSTALL_CONFIG_CHANGED CONFIG_DELTA_INLINE_SECRET
RETENTION_FUNCTION_OR_ACL_DRIFT
""")

group("Rilascio", "tentativo interrotto con ripristino del predecessore",
      "verificare il ritorno registrato da A2", "INTERRUPTED_RELEASE_RESTORED")

group("Richiesta A2", "dimensione della richiesta fuori dai limiti",
      "verificare che il documento di ingresso contenga da 1 a 8192 byte", "REQUEST_LIMIT")

group("Richiesta A2", "campi della richiesta mancanti o inattesi",
      "verificare lo schema di ingresso dell’esecutore", "REQUEST_FIELDS")

group("Docker", "il motore non ha confermato il comando",
      "controllare lo stato del container prima di un nuovo tentativo", "DOCKER_COMMAND_FAILED")

group("Avvio", "il processo non è stato avviato da questa operazione",
      "verificare la ricevuta di avvio senza inviare altri segnali", "GATE_START_NOT_OWNED")

group("Segnale di avvio", "consegna di USR1 non confermata",
      "controllare il processo e la ricevuta senza ripetere il segnale", "SIGNAL_UNCONFIRMED")

group("Guardiano", "avvio della piattaforma ancora da confermare",
      "seguire i tentativi automatici di ouf-platform-start.service", "BOOT_UNCONFIRMED")
group("Guardiano", "ultimo stato di sorveglianza illeggibile",
      "verificare la ricostruzione automatica dopo la conferma di avvio", "GUARDIAN_STATE_INVALID")
group("Guardiano", "uscita anomala del contenitore ancora da confermare",
      "verificare gli eventi di arresto e il prossimo controllo automatico", "CRASH_NOT_CONFIRMED")

group("Archivio ACME", "percorso o montaggio non conforme",
      "verificare la directory dei dati montata da Caddy",
      "ACME_MOUNT ACME_PATH")
group("Archivio ACME", "directory superiore non protetta",
      "verificare il percorso senza collegamenti, proprietario root e permessi 0700", "ACME_DIRECTORY")
group("Archivio ACME", "utente o generazione di destinazione non validi",
      "verificare il nome della generazione e l’esecuzione come root", "ACME_TARGET")
group("Archivio ACME", "archivio assente o incompleto",
      "verificare la copia dei dati di Caddy",
      "ACME_INCOMPLETE ACME_STORE_MISSING")
group("Archivio ACME", "Caddy già presente",
      "controllare il sito esistente prima del ripristino",
      "CADDY_ALREADY_PRESENT")

group("Aggiornamento del distributore", "la versione proposta cambia anche la configurazione di base",
      "limitare la modifica alla revisione autorizzata",
      "DISTRIBUTOR_BASE_CHANGED")
group("Aggiornamento del distributore", "copia locale o revisione Git diversa da quella prevista",
      "controllare percorso e commit della copia usata",
      "DISTRIBUTOR_CHECKOUT CHECKOUT_COMMIT_DRIFT CHECKOUT_PATH_DRIFT")
group("Aggiornamento del distributore", "consegna del kit non riuscita",
      "verificare la ricevuta e i file del kit",
      "DISTRIBUTOR_DELIVERY")
group("Aggiornamento del distributore", "installazione incompleta",
      "controllare le fasi concluse e i moduli nel profilo A2",
      "DISTRIBUTOR_INSTALLATION")
group("Aggiornamento del distributore", "impronta del pacchetto diversa da quella attesa",
      "confrontare archivio e distinta con la consegna approvata",
      "DISTRIBUTOR_PIN")
group("Archivio ZIP", "impronta diversa da quella attesa",
      "confrontare il pacchetto con la distinta della consegna", "ZIP")
group("Aggiornamento del distributore", "rotte diverse da quelle del sito",
      "confrontare la distinta delle rotte con gli ingressi installati",
      "DISTRIBUTOR_ROUTES")
group("Aggiornamento del distributore", "configurazione del sito cambiata",
      "confrontare il profilo attivo con la base del kit",
      "DISTRIBUTOR_SITE_CHANGED")

group("Firma", "la chiave privata finirebbe nelle copie di sicurezza",
      "scegliere una directory protetta fuori dalle radici di backup",
      "SIGNATURE_BACKUP_ROOT")
group("Firma", "all'accensione il server non potrebbe leggere la chiave pubblica",
      "scegliere una directory stabile fuori da /root, /home, /run e /tmp",
      "SIGNATURE_BOOT_HIDDEN")

group("APISIX", "risposta amministrativa diversa da quella prevista",
      "verificare le risorse pubblicate e la generazione attiva",
      "APISIX_ADMIN_DRIFT")
group("APISIX", "attivazione o custodia del predecessore non provata",
      "controllare le ricevute e i container presenti prima di procedere",
      "APISIX_APPLY_UNPROVEN APISIX_CUSTODY_UNPROVEN")
group("APISIX", "identità o configurazione del container diversa dal piano",
      "confrontare identificativo e configurazione con la ricevuta di creazione",
      "APISIX_CANDIDATE_DRIFT APISIX_CANDIDATE_ID APISIX_FRAME_DELTA APISIX_GENERATION_CHANGED")
group("APISIX", "file di configurazione cambiato o montato diversamente",
      "verificare origine e destinazione del montaggio e impronta del file",
      "APISIX_CONFIG_BIND_REQUIRED APISIX_CONFIG_DRIFT")
group("APISIX", "struttura della configurazione non supportata",
      "controllare sezioni e campi del documento YAML",
      "APISIX_CONFIG_MAPPING APISIX_CONFIG_UNSUPPORTED")
group("APISIX", "collegamenti di rete diversi dal piano",
      "verificare reti, indirizzi e alias del container",
      "APISIX_CREATED_NETWORK_DELTA APISIX_NETWORK_DELTA")
group("APISIX", "nome riservato al predecessore già occupato",
      "identificare il container esistente prima di intervenire",
      "APISIX_CUSTODY_NAME_OCCUPIED")
group("APISIX", "il container da scollegare è ancora attivo",
      "verificare il suo arresto prima di scollegarlo",
      "APISIX_DETACH_REQUIRES_STOP")
group("APISIX", "variabili di ambiente ambigue o cambiate",
      "confrontare i nomi delle variabili con il piano ed eliminare i duplicati",
      "APISIX_ENV_AMBIGUOUS APISIX_ENV_DELTA")
group("APISIX", "chiave ancora presente o richiamata tramite ambiente",
      "verificare la configurazione prevista per la chiave su file",
      "APISIX_KEY_ENV_IN_USE APISIX_KEY_ENV_PRESENT")
group("APISIX", "file della chiave cambiato o non conforme",
      "verificare permessi, formato e impronta senza mostrare la chiave",
      "APISIX_KEY_FILE_DRIFT APISIX_KEY_FILE_FORMAT APISIX_KEY_FILE_MODE")
group("APISIX", "la nuova chiave coincide con quella precedente",
      "predisporre una chiave distinta",
      "APISIX_KEY_NOT_DISTINCT")
group("APISIX", "piano di rotazione cambiato",
      "confrontare il piano corrente con quello autorizzato",
      "APISIX_PLAN_DRIFT")
group("APISIX", "socket di verifica non privato",
      "controllare percorso e permessi del socket",
      "APISIX_PROOF_SOCKET_NOT_PRIVATE")
group("APISIX", "lettore YAML assente",
      "installare PyYAML per l’interprete usato",
      "APISIX_PYYAML_REQUIRED")
group("APISIX", "servizio non pronto",
      "controllare lo stato del container e la sonda locale",
      "APISIX_READINESS_UNPROVEN APISIX_UNHEALTHY")
group("APISIX", "profilo di conservazione non supportato",
      "verificare la configurazione prevista per il predecessore",
      "APISIX_RETENTION_PROFILE_UNSUPPORTED")
group("APISIX", "ritorno non coerente con il piano",
      "verificare identità del predecessore e ricevuta di ritorno",
      "APISIX_RETURN_DRIFT APISIX_RETURN_SCOPE")

group("Acquisizione", "sorgente o verifica approvata cambiata",
      "confrontare le impronte del piano con i dati correnti",
      "APPROVED_REPORT_CHANGED CHECKPOINT_CHANGED SOURCE_CHANGED")
group("Acquisizione", "volume totale oltre il limite",
      "verificare dimensioni e limite autorizzato",
      "CAPTURE_TOTAL_CAP")
group("Acquisizione", "possibile chiave privata nei dati",
      "isolare il componente e verificarne la classificazione prima della copia",
      "D072_OPAQUE_PRIVATE_KEY")
group("Acquisizione", "cifratura non riuscita",
      "verificare programma di cifratura e destinatario pubblico",
      "ENCRYPTION_FAILED")
group("Acquisizione", "distinta incompleta",
      "confrontare gli archivi con l’inventario",
      "INCOMPLETE_MANIFEST")
group("Acquisizione", "area di lavoro non valida o già occupata",
      "verificare i file presenti e usare una destinazione dedicata",
      "INVALID_WORK_DIR OUTPUT_NOT_EMPTY UNKNOWN_WORK_FILE")
group("Acquisizione", "copia SQL diversa dalla ricevuta",
      "confrontare tabelle e conteggi con il registro di esportazione",
      "RECEIPT_SQL_MISMATCH")

group("Preparazione", "revisione Git inattesa",
      "controllare il commit della copia locale",
      "HEAD")
group("Preparazione", "comando locale non riuscito",
      "verificare le dipendenze della fase indicata",
      "LOCAL_TOOL_FAILED")
group("Preparazione", "compilazione Maven non riuscita",
      "controllare progetto e dipendenze della compilazione",
      "MAVEN_BUILD_FAILED")
group("Preparazione", "manca la verifica dello schema MCP",
      "controllare l’esito della prova delle migrazioni",
      "MCP_SCHEMA_PROOF_MISSING")
group("Preparazione", "prova PostgreSQL non disponibile o scaduta",
      "verificare il banco PostgreSQL e la durata della prova",
      "POSTGRES_PROOF_TIMEOUT POSTGRES_PROOF_UNAVAILABLE")
group("Preparazione", "base dati della sonda non conforme",
      "verificare quale database usa la sonda",
      "PROBE_DATABASE")
group("Preparazione", "area di attesa non vuota dopo il ripristino",
      "riconciliare gli elementi rimasti prima di riaprire",
      "RESTORED_WAIT_NOT_EMPTY")
group("Preparazione", "origini delle attese non valide",
      "controllare le directory previste per ciascun servizio",
      "WAIT_SOURCES")
group("Preparazione", "un processo può ancora scrivere",
      "verificare l’arresto dei servizi che scrivono",
      "WRITER_RUNNING")

group("PostgreSQL", "ruolo o indirizzo del modulo non ammesso",
      "confrontare ruolo e indirizzo con il profilo dei client",
      "DATABASE_ROLE_NOT_ADMITTED")
group("PostgreSQL", "limite di connessioni del ruolo diverso dal previsto",
      "confrontare la quota del modulo con il limite registrato",
      "POSTGRES_CONNECTION_LIMIT_DRIFT")

group("Prima installazione", "directory mancanti, non valide o sovrapposte",
      "controllare i percorsi e le directory superiori del profilo",
      "INITIAL_DIRECTORY INITIAL_PATH_OVERLAP INITIAL_PATHS INSTALL_PARENT_REQUIRED")
group("Prima installazione", "campi del profilo errati o duplicati",
      "verificare lo schema e usare una sola voce per campo",
      "INITIAL_DUPLICATE_KEY INITIAL_PROFILE_FIELDS")
group("Prima installazione", "file di ingresso non conforme",
      "verificare tipo, proprietario e permessi dei file privati",
      "INITIAL_ENTRY INITIAL_PRIVATE_FILE PRIVATE_PROFILE_REQUIRED")
group("Prima installazione", "macchina o condizioni iniziali diverse dal piano",
      "verificare il profilo della macchina e le condizioni di partenza",
      "INITIAL_HOST_BINDING INITIAL_HOST_DRIFT INITIAL_PRECONDITIONS_DRIFT")
group("Prima installazione", "installazione già presente o parziale",
      "riconciliare i file esistenti con la ricevuta di installazione",
      "INITIAL_INSTALL_DRIFT INITIAL_PARTIAL_INSTALL INITIAL_ROOT_OCCUPIED")
group("Prima installazione", "origine o impronte iniziali incoerenti",
      "confrontare sorgenti e regole con la distinta approvata",
      "INITIAL_PINS INITIAL_POLICY_DRIFT INITIAL_SOURCE")
group("Prima installazione", "stato iniziale diverso da quello richiesto",
      "verificare il pacchetto iniziale e l’eventuale predecessore",
      "INITIAL_PREDECESSOR INITIAL_SEED_REQUIRED")
group("Prima installazione", "richiesta incompleta o non ammessa",
      "verificare argomenti e operazioni consentite dal profilo",
      "INITIAL_REQUEST INITIAL_REQUEST_DENIED INSTALL_ARGUMENTS_REQUIRED")
group("Prima installazione", "esecutore iniziale non conforme",
      "verificare identità e configurazione del runner",
      "INITIAL_RUNNER")
group("Prima installazione", "piano di installazione cambiato",
      "confrontare l’impronta con quella approvata",
      "INSTALL_PLAN_DRIFT")
group("Prima installazione", "albero dei file non sotto il controllo di root",
      "controllare proprietario e permessi della copia e dei percorsi superiori",
      "ROOT_OWNED_CLONE_REQUIRED ROOT_TREE_REQUIRED")

group("Campione", "regole di accesso vuote",
      "verificare la pubblicazione delle regole",
      "EMPTY_POLICY")
group("Campione", "profilo IAM non valido o accesso rifiutato",
      "controllare il profilo e le autorizzazioni della prova",
      "IAM_PROFILE IAM_REFUSED")
group("Campione", "dati aperti mancanti o non conformi",
      "controllare nome e contenuto del campione pubblicato",
      "OPEN_DATA OPEN_DATA_EMPTY OPEN_DATA_NAME")
group("Campione", "originale non reperibile al riferimento indicato",
      "verificare percorso e riferimento al file di origine",
      "ORIGINAL_MISSING ORIGINAL_PATH ORIGINAL_REFERENCE")
group("Campione", "pratica o oggetto UDP mancante o non conforme",
      "confrontare la pratica con l’oggetto registrato in UDP",
      "PRACTICE_EMPTY PRACTICE_UDP UDP_OBJECT")
group("Campione", "identità o dati del campione incoerenti",
      "confrontare identificativi e risultato SQL con la prova originale",
      "SAMPLE_DRIFT SAMPLE_ID SAMPLE_SQL")

group("Ripristino a freddo", "archivio non riconosciuto o estrazione incompleta",
      "verificare formato ed elenco dei file nella distinta",
      "COLD_ARCHIVE COLD_EXTRACT COLD_MEMBER COLD_TAR UNKNOWN_ARCHIVE")
group("Ripristino a freddo", "dispositivo o collegamento non ammesso",
      "verificare il tipo dei file prima di estrarre",
      "COLD_DEVICE COLD_HARDLINK COLD_LINK")
group("Ripristino a freddo", "programma di ripristino non conforme",
      "verificare percorso e permessi dell’eseguibile",
      "COLD_EXECUTABLE")
group("Ripristino a freddo", "inventario incompleto o diverso dalla distinta",
      "confrontare i componenti disponibili con quelli previsti",
      "COLD_INVENTORY COLD_MANIFEST COLD_MISSING")
group("Ripristino a freddo", "directory o tipo della destinazione non valido",
      "controllare la radice e l’area temporanea del ripristino",
      "COLD_ROOT COLD_STAGE RESTORE_TYPE")
group("Ripristino a freddo", "decifratura fallita",
      "verificare l’identità autorizzata e l’integrità della copia",
      "DECRYPT_FAILED")
group("Ripristino a freddo", "manca una copia esterna",
      "verificare la consegna fuori dalla macchina di origine",
      "OFF_HOST_REQUIRED")
group("Ripristino a freddo", "contenuto decifrato diverso dalla distinta",
      "controllare dimensione e impronta della copia",
      "PLAIN_MISMATCH PLAIN_SIZE_MISMATCH")
group("Ripristino a freddo", "sostituzione sicura della destinazione non garantita",
      "verificare i file già presenti e il supporto alla creazione esclusiva",
      "RESTORE_CONFLICT RESTORE_NOREPLACE")
group("Ripristino a freddo", "ordine delle fasi incoerente con il registro",
      "riprendere dall’ultima fase confermata",
      "RESTORE_JOURNAL RESTORE_ORDER")

group("Profilo di acquisizione", "selezione ambigua o voce duplicata",
      "usare un solo identificativo per elemento",
      "AMBIGUOUS_SELECTOR DUPLICATE_ID DUPLICATE_ITEM")
group("Profilo di acquisizione", "destinazione non valida o sovrapposta alle sorgenti",
      "scegliere una directory separata per questa esecuzione",
      "CAPTURE_RUN_DIRECTORY INVALID_DESTINATION OUTPUT_OVERLAP")
group("Profilo di acquisizione", "dati di confronto non validi",
      "verificare i due inventari da confrontare",
      "COMPARISON_INPUTS")
group("Profilo di acquisizione", "valore vuoto o di tipo non ammesso",
      "verificare i valori rispetto allo schema",
      "EMPTY_STRING INVALID_CONSTANT INVALID_STRING INVALID_TYPE")
group("Profilo di acquisizione", "accesso o associazione IAM incompleti",
      "verificare l’autorizzazione e il database associato a IAM",
      "IAM_AUTH_REQUIRED IAM_BINDING IAM_DATABASE_REQUIRED")
group("Profilo di acquisizione", "assenza, omissione o classificazione non valida",
      "documentare come trattare ogni componente",
      "INVALID_ABSENCE INVALID_CLASSIFICATION INVALID_OMISSION")
group("Profilo di acquisizione", "campi o sorgenti non conformi",
      "verificare opzioni e sorgenti obbligatorie del profilo",
      "INVALID_CHOICE INVALID_PROFILE_FIELDS MISSING_ITEMS SOURCES_REQUIRED")
group("Profilo di acquisizione", "associazione o filtro del database non valido",
      "controllare database e filtri dichiarati",
      "INVALID_DATABASE_BINDING INVALID_FILTER_DATABASE")
group("Profilo di acquisizione", "limite non valido",
      "verificare i limiti numerici del profilo",
      "INVALID_LIMIT")
group("Profilo di acquisizione", "collegamento al registro non valido",
      "verificare i riferimenti tra registro e sorgenti",
      "INVALID_LINK INVALID_REGISTER_BINDING")
group("Profilo di acquisizione", "rilevazione non conforme",
      "controllare i campi della rilevazione",
      "INVALID_SURVEY INVALID_SURVEY_FIELDS")
group("Profilo di acquisizione", "decisioni sulla proposta ancora aperte",
      "completare la revisione delle voci in sospeso",
      "PROPOSAL_DECISIONS_PENDING")
group("Profilo di acquisizione", "esclusioni R3 mancanti",
      "verificare gli elementi R3 da escludere",
      "R3_EXCLUSIONS_REQUIRED")
group("Profilo di acquisizione", "custodia delle credenziali non documentata",
      "verificare il riferimento alla custodia protetta",
      "SECRET_CUSTODY_MISSING")

group("Rielaborazione MCP", "approvazione incompleta",
      "verificare installazione, tenant, riferimento alla decisione e impronte dei tre file",
      "REPROCESSING_APPROVAL")

group("Finestra D213", "identità o gruppo del database cambiato",
      "confrontare gruppo e identificativo PostgreSQL con il piano",
      "DATABASE_GROUP_DRIFT DATABASE_OID_DRIFT WINDOW_DATABASE_DRIFT")
group("Finestra D213", "operazione sul database diversa dalla fase autorizzata",
      "confrontare piano, operazione principale e ricevuta",
      "DATABASE_PARENT_DRIFT DATABASE_PLAN_DRIFT DATABASE_RECEIPT_DRIFT DATABASE_SCOPE")
group("Finestra D213", "database non disponibile",
      "verificare il servizio PostgreSQL",
      "DATABASE_UNAVAILABLE")
group("Finestra D213", "distacco del predecessore non confermato",
      "verificare collegamenti e ricevuta di distacco",
      "DETACH_RECEIPT_DRIFT PREDECESSOR_NOT_DETACHED")
group("Finestra D213", "manca la revisione umana della proposta esatta",
      "far verificare la proposta e la sua impronta",
      "EXACT_HUMAN_REVIEW_REQUIRED")
group("Finestra D213", "finestra già usata o chiusa",
      "consultare l’esito registrato prima di richiedere una nuova finestra",
      "WINDOW_ALREADY_USED WINDOW_CLOSED WINDOW_RETURNED")
group("Finestra D213", "pacchetto, trasporto o destinazione diversi dal piano",
      "verificare la consegna autorizzata",
      "WINDOW_ARTIFACT_DRIFT WINDOW_DESTINATION_DRIFT WINDOW_TRANSPORT_DRIFT")
group("Finestra D213", "catalogo cambiato",
      "confrontare la versione attiva con quella approvata",
      "WINDOW_CATALOGUE_DRIFT")
group("Finestra D213", "scadenza non valida",
      "controllare la data di chiusura autorizzata",
      "WINDOW_DEADLINE_INVALID")
group("Finestra D213", "Gateway diverso da quello autorizzato",
      "verificare risorse e perimetro del Gateway",
      "WINDOW_GATEWAY_DRIFT WINDOW_GATEWAY_SCOPE")
group("Finestra D213", "fase fuori ordine o finestra ancora aperta",
      "controllare la conclusione della fase precedente",
      "WINDOW_ORDER WINDOW_STILL_OPEN")
group("Finestra D213", "esecuzione o profilo diverso dal piano",
      "confrontare finestra e operazione principale con il registro",
      "WINDOW_PARENT_DRIFT WINDOW_PLAN_DRIFT WINDOW_PROFILE_DRIFT WINDOW_RUN_DRIFT")

group("Sonda MCP", "directory della sonda non scrivibile o non protetta",
      "verificare il montaggio in scrittura, utente e gruppo 10005 e permessi 0700",
      "MCP_PROBE_BIND")

group("Gateway", "risorsa amministrativa non valida o assente",
      "controllare identificativo e percorso della richiesta",
      "GATEWAY_ADMIN_ID GATEWAY_ADMIN_NOT_FOUND GATEWAY_ADMIN_RESOURCE GATEWAY_RESOURCE_PATH GATEWAY_ADMIN_REQUEST")
group("Gateway", "chiave amministrativa non valida",
      "verificare la credenziale configurata senza mostrarla",
      "GATEWAY_ADMIN_KEY")
group("Gateway", "accesso amministrativo locale non verificato",
      "controllare interfaccia locale e spazio di rete del processo",
      "GATEWAY_ADMIN_LOOPBACK GATEWAY_NETWORK_NAMESPACE")
group("Gateway", "servizio non attivo o risposta amministrativa inattesa",
      "controllare processo e risposta della sonda locale",
      "GATEWAY_ADMIN_RESPONSE GATEWAY_NOT_RUNNING GATEWAY_UNAVAILABLE")
group("Gateway", "generazione cambiata",
      "verificare quale container è attivo",
      "GATEWAY_GENERATION_CHANGED")
group("Gateway", "distinta o formato del pacchetto non conforme",
      "verificare schema, dichiarazione e formato JSON",
      "GATEWAY_BUNDLE_SCHEMA GATEWAY_CANONICAL_JSON GATEWAY_DECLARATION GATEWAY_INVALID_ARTIFACT GATEWAY_MANIFEST")
group("Gateway", "origine o impronta del pacchetto non confermata",
      "confrontare archivio e somme di controllo con la pubblicazione CI",
      "GATEWAY_CHECKSUMS GATEWAY_CI_PROVENANCE GATEWAY_ZIP_DIGEST")
group("Gateway", "scaricamento fallito",
      "verificare la disponibilità del pacchetto autorizzato",
      "GATEWAY_DOWNLOAD")
group("Gateway", "parametri di installazione incoerenti",
      "controllare indirizzi e corrispondenza tra segnaposto e valori",
      "GATEWAY_INSTALLATION_URL GATEWAY_INSTALLATION_VALUE GATEWAY_PLACEHOLDER GATEWAY_UNUSED_PLACEHOLDER")
group("Gateway", "elenco delle risorse non conforme",
      "verificare schema, ordine e risorse ritirate",
      "GATEWAY_RESOURCE_ORDER GATEWAY_RESOURCE_SCHEMA GATEWAY_RESOURCES GATEWAY_RETIRED")
group("Gateway", "struttura o dimensione dello ZIP non valida",
      "verificare dimensioni ed elenco dei file nel pacchetto originale",
      "GATEWAY_ZIP_LAYOUT GATEWAY_ZIP_SIZE")
group("Gateway", "risorse o fase incompatibili con la finestra D213",
      "confrontare pacchetto e operazioni con la finestra approvata",
      "D213_GATEWAY_REQUIRED GATEWAY_D213_ARTIFACT_DRIFT GATEWAY_D213_SCOPE GATEWAY_WINDOW_FOREIGN_RESOURCE GATEWAY_WINDOW_OPENING")
group("Gateway", "fase di avvio o apertura incompleta",
      "controllare la fase registrata e completare i passaggi precedenti",
      "GATEWAY_AVVIO_REQUIRED GATEWAY_BOOTSTRAP_INCOMPLETE GATEWAY_OPENING_INCOMPLETE GATEWAY_STAGE")
group("Gateway", "conflitto tra rotte o domini",
      "verificare quali risorse usano lo stesso indirizzo",
      "GATEWAY_DOMAIN_COLLISION GATEWAY_ROUTE_CONFLICT")
group("Gateway", "rotte della versione CSV diverse dalle funzioni scelte",
      "rigenerare il pacchetto Gateway con le stesse opzioni dell’installazione",
      "GATEWAY_CSV_VERSION")
group("Gateway", "configurazione di ingresso non conforme",
      "verificare file, percorso e porta di ascolto",
      "GATEWAY_INGRESS_FILE GATEWAY_INGRESS_LISTENER GATEWAY_INGRESS_PATH")
group("Gateway", "operazione precedente ancora aperta",
      "riconciliare il registro e riprendere la stessa esecuzione",
      "GATEWAY_PENDING_JOURNAL GATEWAY_RECONCILIATION_REQUIRED GATEWAY_RESUME_PENDING_RUN")
group("Gateway", "pacchetto o destinazione diversi dal piano in corso",
      "confrontare la richiesta con il piano registrato",
      "GATEWAY_PENDING_PACKAGE_DRIFT GATEWAY_PENDING_TARGET_DRIFT GATEWAY_PLAN_DRIFT GATEWAY_RETRY_DRIFT")
group("Gateway", "ritorno non confermato",
      "verificare ricevuta e risorse ripristinate",
      "GATEWAY_RETURN_DRIFT GATEWAY_RETURN_RECEIPT")
group("Gateway", "servizio di destinazione diverso dal previsto",
      "confrontare la destinazione della rotta con il profilo",
      "GATEWAY_UPSTREAM_MISMATCH")

group("MCP", "catalogo o profilo cambiato",
      "confrontare i dati attivi con la versione approvata",
      "MCP_CATALOGUE_DRIFT MCP_PROFILE_DRIFT")
group("MCP", "manca la prova del processo di manutenzione",
      "attendere la ricevuta e verificare il processo",
      "MCP_WORKER_PROOF_PENDING")

group("Mandato", "operazione principale cambiata",
      "confrontare il mandato con la richiesta iniziale",
      "PARENT_MANDATE_DRIFT")

group("Semantic", "servizio non attivo nella configurazione prevista",
      "verificare la generazione e i collegamenti della ricerca semantica",
      "SEMANTIC_DISCOVERY_FRAME_DRIFT SEMANTIC_NOT_ACTIVE")

group("PostgreSQL", "contenuto o permessi del file di accesso non conformi",
      "controllare proprietario, gruppo, modalità 0440 e corrispondenza con la credenziale prevista",
      "DATABASE_FILE_CUSTODY")
group("PostgreSQL", "file di accesso non montati come previsto",
      "verificare origine comune e montaggi in sola lettura",
      "DATABASE_FILES_REQUIRED")

group("Macchina di origine", "lettura da Docker interrotta",
      "controllare motore e completezza del flusso",
      "DOCKER_STREAM_FAILED")
group("Macchina di origine", "programma diverso da quello approvato",
      "confrontare l’impronta dell’eseguibile con il profilo",
      "EXECUTABLE_PIN_CHANGED")
group("Macchina di origine", "stato di etcd non valido",
      "controllare la risposta del servizio",
      "INVALID_ETCD_STATUS")
group("Macchina di origine", "immagine o dimensione dello strato non valida",
      "controllare identificativo e dimensioni nell’inventario Docker",
      "INVALID_IMAGE LAYER_SIZE_REQUIRED")
group("Macchina di origine", "identità della macchina mancante",
      "verificare l’identificativo della macchina di origine",
      "MACHINE_ID_REQUIRED")

group("Esecutore A2", "il blocco ereditato non corrisponde al file corrente",
      "controllare il processo A2 e il file di blocco senza sostituirlo",
      "EXECUTOR_LOCK_CHANGED")

group("Ingresso", "profilo o container cambiato",
      "confrontare la generazione con il profilo installato",
      "EPOCH_CID_DRIFT INSTALLED_PROFILE_DRIFT")
group("Ingresso", "ingresso chiuso o porta non conforme",
      "verificare porte e regole nftables previste",
      "INGRESS_CLOSED INGRESS_PORT_DRIFT NFT_BINDING")
group("Ingresso", "verifica di ingresso assente o scaduta",
      "controllare la ricevuta e la durata della verifica",
      "INGRESS_VERIFICATION_REQUIRED VERIFICATION_TIMEOUT")
group("Ingresso", "autorizzazione temporanea scaduta o senza membri",
      "verificare durata e servizi autorizzati",
      "LEASE_EXPIRED LEASE_MEMBERS_EMPTY")

group("Preparazione della macchina", "macchina diversa da quella pianificata",
      "confrontare istanza e identità con il piano iniziale",
      "SEED_BINDING SEED_DRIFT SEED_HOST SEED_INSTANCE")
group("Preparazione della macchina", "archivio o directory del runner non conforme",
      "verificare pacchetto e percorso di installazione del runner",
      "RUNNER_ARCHIVE RUNNER_HOME")
group("Preparazione della macchina", "utente o autorità non conforme",
      "verificare account, proprietario e privilegi richiesti",
      "SEED_ACCOUNT SEED_OWNER")
group("Preparazione della macchina", "autorizzazione di rete o protezione assente",
      "verificare entrambe le condizioni nel piano approvato", "SEED_AUTHORITY")
group("Preparazione della macchina", "percorso o contesto di esecuzione non valido",
      "verificare directory iniziale, utente root e modalità isolata di Python", "SEED_ROOT")
group("Preparazione della macchina", "sorgenti iniziali non conformi",
      "confrontare copia Git, pacchetti e script con la distinta",
      "SEED_CLONE SEED_PACKAGE SEED_SCRIPT")
group("Preparazione della macchina", "inizializzazione della macchina non confermata",
      "controllare l’avvio del sistema e i servizi richiesti",
      "SEED_CLOUD")
group("Preparazione della macchina", "versione di Docker o containerd diversa dal piano",
      "confrontare le versioni di client, motore e containerd con la distinta", "SEED_RUNTIME")
group("Preparazione della macchina", "preparazione già avviata o esito incerto",
      "riconciliare il registro prima di ogni nuova richiesta",
      "SEED_CONSUMED SEED_JOURNAL SEED_OCCUPIED SEED_UNCERTAIN")
group("Preparazione della macchina", "rete o risoluzione dei nomi non disponibile",
      "controllare interfacce e servizio DNS",
      "SEED_DNS SEED_DNS_UNAVAILABLE SEED_NETWORK")
group("Preparazione della macchina", "formato o modalità del profilo non ammessi",
      "verificare codifica e opzioni del profilo iniziale",
      "SEED_ENCODING SEED_PROFILE")
group("Preparazione della macchina", "modalità di avvio o permessi non validi",
      "verificare il comando e i permessi 0600 dei file privati", "SEED_MODE")
group("Preparazione della macchina", "piano iniziale non confermato",
      "verificare piano e ricevuta della revisione",
      "SEED_NOT_PLANNED SEED_PLAN SEED_REVIEW")
group("Preparazione della macchina", "interprete Python non conforme",
      "controllare percorso e versione di Python",
      "SEED_PYTHON")
group("Preparazione della macchina", "accesso SSH non conforme",
      "verificare la configurazione SSH pianificata",
      "SEED_SSH")
group("Preparazione della macchina", "orario non conforme",
      "controllare la sincronizzazione dell’orologio",
      "SEED_TIME")

group("PostgreSQL", "ruoli o indirizzi dei client incoerenti",
      "verificare che ogni modulo abbia ruoli e indirizzo distinti",
      "INVALID_DATABASE_ROLES")
group("PostgreSQL", "ruoli di lettura delle prove non validi",
      "verificare il nome evidence_ seguito dal modulo e il limite di 63 caratteri",
      "INVALID_EVIDENCE_ROLES")
group("PostgreSQL", "container in pausa",
      "verificare la causa della pausa prima di riprendere",
      "POSTGRES_PAUSED")
group("PostgreSQL", "parametri attivi diversi dal profilo",
      "confrontare le impostazioni del server con il piano di capacità",
      "POSTGRES_SETTINGS_DRIFT")

group("Banco di ripristino", "ripristino del database incompleto",
      "verificare schemi e tabelle ripristinati",
      "DATABASE_RESTORE_PARTIAL SCHEMA_RESTORE_PARTIAL")
group("Banco di ripristino", "destinazione IAM già popolata",
      "usare un’area dati vuota dedicata alla prova",
      "EMPTY_IAM_DATA_REQUIRED")
group("Banco di ripristino", "risorse Gateway diverse dalla copia",
      "confrontare identificativi e risorse ripristinate",
      "GATEWAY_RESTORE_CHANGED RESOURCE_ID")
group("Banco di ripristino", "ripristino IAM non verificato",
      "confrontare esportazione, tabelle e conteggi IAM",
      "IAM_EXPORT_REQUIRED IAM_RESTORE_CHANGED IAM_ROWS_CHANGED IAM_TABLE")
group("Banco di ripristino", "servizio di prova non pronto o non identificato",
      "controllare immagine locale, container e percorso di Keycloak",
      "LAB_CID LAB_KC_PATH LAB_NOT_READY LOCAL_IMAGE_ID_REQUIRED")
group("Banco di ripristino", "dati di un’altra esecuzione",
      "verificare il riferimento alla prova originale",
      "OTHER_RUN")

group("Acquisizione IAM", "elenco di domini, client o utenti cambiato o incompleto",
      "verificare la stabilità dei dati e la lettura di tutte le pagine",
      "CLIENTS_CHANGED REALM_CHANGED REALMS_CHANGED USERS_CHANGED USERS_TRUNCATED")
group("Acquisizione IAM", "materiale privato o componente non classificato nella copia",
      "verificare classificazione ed esclusioni prima di esportare",
      "D072_DUMP_PRIVATE_KEY D072_UNCLASSIFIED_COMPONENT")
group("Acquisizione IAM", "utente o gruppo duplicato",
      "controllare identificativi e paginazione",
      "GROUP_DUPLICATE USER_DUPLICATE")
group("Acquisizione IAM", "connessione priva di HTTPS",
      "usare il servizio HTTPS autorizzato",
      "HTTPS_REQUIRED")
group("Acquisizione IAM", "esportazione IAM modificata o incompleta",
      "verificare contenuto e impronta della copia",
      "IAM_DUMP_CHANGED_OR_INCOMPLETE")
group("Acquisizione IAM", "lettura non confermata",
      "verificare disponibilità del servizio e permessi del token",
      "READ_FAILED TOKEN_PERMISSIONS")

group("Esportazione SQL", "nome del database non valido",
      "controllare il nome previsto dal profilo",
      "DATABASE_NAME")
group("Esportazione SQL", "dati di tabella mancanti o ripetuti",
      "verificare le sezioni COPY e la completezza dell’esportazione",
      "DUPLICATE_COPY MISSING_TABLE_DATA PARTIAL_SQL")

group("Inventario Gateway", "risorsa duplicata",
      "verificare identificativi Gateway e chiavi etcd",
      "DUPLICATE_GATEWAY_ID ETCD_DUPLICATE")
group("Inventario Gateway", "lettura etcd incompleta o inattesa",
      "controllare prefisso e percorsi delle risorse",
      "ETCD_PARTIAL ETCD_PATH ETCD_PREFIX ETCD_UNKNOWN")

group("Mandato A2", "accesso alle API non confermato",
      "verificare autorizzazione di lettura e disponibilità di GitHub",
      "API_CREDENTIAL GITHUB_READ_UNPROVEN")
group("Mandato A2", "rotazione APISIX fuori mandato",
      "verificare il perimetro autorizzato della chiave",
      "APISIX_KEY_REQUEST_SCOPE")
group("Mandato A2", "rinnovo fuori mandato",
      "verificare i certificati autorizzati",
      "CERT_RENEWAL_REQUEST_SCOPE")
group("Mandato A2", "chatbot ancora aperto",
      "verificare la chiusura del chatbot prima del ritorno",
      "CLOSE_CHATBOT_BEFORE_RETURN")
group("Mandato A2", "intervento sul database diverso dalla revisione",
      "confrontare richiesta D213 e decisione approvata",
      "D213_DATABASE_SCOPE DATABASE_REVIEW_DRIFT")
group("Mandato A2", "esecuzione o riferimento non autorizzato",
      "verificare ramo, ambiente protetto ed esecuzione approvata",
      "ENVIRONMENT_UNPROTECTED PROTECTED_REF_DRIFT RUN_NOT_AUTHORIZED")
group("Mandato A2", "richiesta Gateway fuori mandato",
      "controllare risorse e fase autorizzate",
      "GATEWAY_REQUEST_SCOPE")
group("Mandato A2", "richiesta diversa dall’intento approvato",
      "confrontare mandato e piano originale",
      "MANDATE_SCOPE PLAN_INTENT_DRIFT")
group("Mandato A2", "installazione o modulo fuori mandato",
      "verificare macchina, modulo e revisione autorizzati",
      "MODULE_INSTALL_HOST_DRIFT MODULE_INSTALL_REQUEST_SCOPE MODULE_INSTALL_REVIEW_DRIFT MODULE_REQUEST_SCOPE")
group("Mandato A2", "tentativo diverso da quello registrato",
      "confrontare richiesta e ricevuta precedente",
      "MODULE_RETRY_DRIFT PLAN_RETRY_DRIFT SEMANTIC_RETRY_DRIFT")
group("Mandato A2", "richiesta R3 non applicabile",
      "verificare versione del contratto e modulo Semantic",
      "OBSOLETE_R3_REQUEST SEMANTIC_R3_REQUIRED")
group("Mandato A2", "arresto parziale fuori mandato",
      "verificare i servizi inclusi nell’arresto",
      "PARTIAL_STOP_REQUEST_SCOPE")
group("Mandato A2", "nuova sonda fuori mandato",
      "verificare quale prova è autorizzata",
      "PROBE_RETRY_REQUEST_SCOPE")
group("Mandato A2", "finestra R3 chiusa o non confermata",
      "verificare scadenza e ricevuta della finestra",
      "R3_WINDOW_CLOSED R3_WINDOW_DRIFT R3_WINDOW_UNPROVEN")
group("Mandato A2", "conferma del ritorno non conforme",
      "controllare il campo di conferma della richiesta",
      "RETURN_CONFIRMATION_FIELD")
group("Mandato A2", "finestra mancante o fuori mandato",
      "verificare la finestra richiesta per la fase",
      "WINDOW_REQUEST_SCOPE WINDOW_REQUIRED")

group("Installazione del modulo", "catalogo ancora in preparazione",
      "attendere l’aggiornamento nella stessa esecuzione",
      "CATALOGUE_PENDING")
group("Installazione del modulo", "riferimento all’installazione non ancora pubblicato",
      "attendere la ripresa della stessa esecuzione",
      "INSTALL_POINTER_PENDING")
group("Installazione del modulo", "ritorno al predecessore non provato",
      "confrontare la ricevuta del predecessore con il registro",
      "INSTALL_RETURN_DRIFT MODULE_PREDECESSOR_RECEIPT_REQUIRED")
group("Installazione del modulo", "ritorno già iniziato o concluso",
      "verificare lo stato del ritorno senza ripetere l’operazione",
      "MODULE_RECEIPT_RETURNED MODULE_RETURN_STARTED WORKER_RETURNING")
group("Installazione del modulo", "manutenzione ancora in corso",
      "attendere la conclusione del processo di conservazione",
      "RETENTION_WORKER_IN_FLIGHT")
group("Installazione del modulo", "processo di manutenzione diverso dal previsto",
      "verificare comando, configurazione e operazioni consentite",
      "WORKER_CONFIGURATION WORKER_EXEC_DRIFT WORKER_EXEC_INVALID WORKER_FRAME_DRIFT WORKER_SCOPE")

group("Firma della ricevuta", "la chiave privata non corrisponde alla chiave pubblica",
      "verificare la coppia di firma senza esporre la chiave privata",
      "MODULE_RECEIPT_KEY_MISMATCH")
group("Firma della ricevuta", "firma non riuscita",
      "controllare il programma di firma e l’accesso alla chiave",
      "MODULE_RECEIPT_SIGN_FAILED")

group("Esecutore A2", "un’altra operazione detiene il blocco",
      "attendere che termini prima di riprovare",
      "A2_LOCK_BUSY")

group("PostgreSQL", "connessioni insufficienti per i client e la riserva",
      "verificare le quote dei moduli e le otto connessioni di riserva",
      "POSTGRES_CONNECTION_BUDGET")
group("PostgreSQL", "memoria, buffer e connessioni non compatibili",
      "ricalcolare i limiti in base alla memoria assegnata",
      "POSTGRES_MEMORY_BUDGET")

group("Rilascio", "avanzamento non attivo o pubblicazione incompleta",
      "verificare la versione attiva e le ricevute di pubblicazione",
      "ACTIVE_FORWARD_REQUIRED ACTIVE_RELEASE_MISMATCH COMPLETED_FORWARD_REQUIRED FORWARD_COMPLETION_UNPROVEN FORWARD_REQUIRES_ACTIVE INCOMPLETE_FORWARD_PUBLICATION")
group("Rilascio", "adozione della versione esterna assente o incoerente",
      "confrontare origine e argomenti con la decisione di adozione",
      "ADOPTION_EXTERNAL_HEAD_REQUIRED APPROVED_ADOPTION_DRIFT EXTERNAL_HEAD_ADOPTION_DRIFT EXTERNAL_HEAD_ADOPTION_REQUIRED ROOT_ADOPTION_ARGUMENTS")
group("Rilascio", "operazione già in corso o superata",
      "identificare la transazione corrente nel registro",
      "ADOPTION_RELEASE_SEQUENCE_OCCUPIED ADOPTION_TRANSACTION_ACTIVE TRANSACTION_SUPERSEDED")
group("Rilascio", "emissione parziale o diversa da quella autorizzata",
      "riconciliare gli elementi emessi con la decisione originale",
      "APPROVED_ISSUANCE_DRIFT ISSUANCE_SCOPE_DRIFT PARTIAL_ISSUANCE_REQUIRES_RECONCILIATION")
group("Rilascio", "identificativo del container assente o cambiato",
      "confrontare il container osservato con la ricevuta",
      "ARCHIVED_CID_DRIFT CREATE_CID_REQUIRED OBSERVED_CID_DRIFT RETAINED_CID_DRIFT")
group("Rilascio", "fornitore della fase C-P2 non disponibile",
      "controllare lo stato del servizio prima di proseguire",
      "C_P2_PROVIDER_UNAVAILABLE")
group("Rilascio", "piano o fase diversi da quelli registrati",
      "confrontare fase corrente e impronta del piano approvato",
      "CLOSURE_PLAN_DRIFT COMMITTED_STAGE_DRIFT PLAN_DRIFT PRE_CREATE_PLAN_DRIFT SUCCESSOR_PLAN_DRIFT")
group("Rilascio", "servizi ancora attivi",
      "verificare la sospensione delle attività e lo stato di ogni servizio",
      "COHORT_NOT_STOPPED QUIESCENCE_REQUIRED")
group("Rilascio", "esito della creazione non confermato",
      "confrontare registro e container presenti senza ripetere la creazione",
      "CREATE_CLAIM_DRIFT CREATE_OUTCOME_REQUIRES_RECONCILIATION CREATED_RESUME_UNPROVEN")
group("Rilascio", "nome del container occupato o cambiato",
      "identificare il titolare del nome e verificare la ricevuta",
      "CREATE_NAME_IN_USE RETAINED_NAME_IN_USE RETENTION_NAME_DRIFT RETURN_NAME_IN_USE")
group("Rilascio", "configurazione di creazione diversa dal piano",
      "verificare profilo, reti e ricevuta di creazione",
      "CREATED_NETWORK_DRIFT CREATED_PLAN_DRIFT CREATED_PROFILE_DRIFT CREATED_RECEIPT_DRIFT PRE_CREATE_FRAME_DRIFT")
group("Rilascio", "registrazione del distacco cambiata",
      "verificare la ricevuta e i collegamenti residui",
      "DETACH_CLAIM_DRIFT")
group("Rilascio", "versione di riferimento non confermata",
      "riconciliare la versione corrente con la cronologia dei rilasci",
      "EXPECTED_SOURCE_HEAD FINAL_HEAD_DRIFT HEAD_RECONCILIATION_REQUIRED NEXT_RELEASE_BASELINE_DRIFT RELEASE_HEAD_DRIFT")

group("Avvio interrotto", "registrazione dell’avvio incoerente",
      "riconciliare la transazione con la ricevuta di avvio",
      "FAILED_START_CLAIM_DRIFT FAILED_START_RECONCILIATION_DRIFT FAILED_START_RECONCILIATION_REQUIRED FAILED_START_TRANSACTION_DRIFT")
group("Avvio interrotto", "generazione o spazio di rete cambiato",
      "verificare identificativi dei processi e reti della generazione",
      "FAILED_START_GENERATION_DRIFT FAILED_START_NAMESPACE_DRIFT")
group("Avvio interrotto", "effetti residui dell’avvio incerti",
      "controllare processi e risorse rimasti prima del recupero",
      "FAILED_START_OUTCOME_UNPROVEN FAILED_START_RESIDUE_UNPROVEN FAILED_START_ZERO_EFFECT_DRIFT")
group("Avvio interrotto", "recupero già richiesto",
      "leggere l’esito originale senza ripetere la richiesta",
      "FAILED_START_RECOVERY_ALREADY_CLAIMED")
group("Avvio interrotto", "recupero diverso dal piano",
      "confrontare il tentativo e lo stato osservato con il piano approvato",
      "FAILED_START_RECOVERY_PLAN_DRIFT FAILED_START_RECOVERY_READBACK_DRIFT FAILED_START_RETRY_DRIFT")
group("Avvio interrotto", "ritorno al predecessore non confermato",
      "verificare il piano di ritorno e lo stato del predecessore",
      "FAILED_START_ROLLBACK_DRIFT FAILED_START_ROLLBACK_REQUIRED")
group("Avvio interrotto", "blocco o arresto fuori dal perimetro previsto",
      "controllare i processi interessati e il blocco del runtime",
      "FAILED_START_RUNTIME_LOCK_SCOPE FAILURE_STOP_SCOPE_DRIFT")

group("Avvio controllato", "ripresa del cancello di avvio non confermata",
      "verificare generazione, piano e ricevuta prima di inviare segnali",
      "GATED_EPOCH_DRIFT GATED_PLAN_DRIFT GATED_RESUME_UNPROVEN START_GATE_CLAIM_DRIFT")
group("Avvio controllato", "riferimento all’immagine non conforme",
      "confrontare immagine e profilo del successore",
      "IMAGE_REFERENCE_DRIFT SUCCESSOR_IMAGE_PROFILE")
group("Avvio controllato", "installazione non corrispondente",
      "verificare il riferimento all’installazione approvata",
      "INSTALLATION_BINDING")
group("Avvio controllato", "manca la ricevuta di interruzione",
      "recuperare la ricevuta dell’esecuzione interrotta",
      "INTERRUPTED_RECEIPT_REQUIRED")
group("Avvio controllato", "Java non è il processo principale",
      "verificare il comando di avvio e il processo con PID 1",
      "JAVA_PID_ONE_REQUIRED")
group("Avvio controllato", "generazione R3 diversa dal piano",
      "confrontare installazione e immagine attive con la distinta",
      "LIVE_R3_GENERATION_DRIFT LIVE_R3_IMAGE_DRIFT R3_INSTALLATION_DRIFT")
group("Avvio controllato", "stato delle migrazioni non confermato",
      "confrontare inventario e cronologia del database con il piano",
      "MIGRATION_EFFECT_UNPROVEN MIGRATION_RECOVERY_HISTORY_DRIFT MIGRATION_STAGE_DRIFT PREDECESSOR_MIGRATIONS_CHANGED SEMANTIC_MIGRATION_INVENTORY_DRIFT SEMANTIC_MIGRATION_PLAN_DRIFT")
group("Avvio controllato", "container già avviato",
      "verificare la cronologia di avvio del candidato",
      "NEVER_STARTED_REQUIRED")
group("Avvio controllato", "pubblicazione diversa da quella registrata",
      "controllare la ricevuta del responsabile della pubblicazione",
      "OWNER_PUBLICATION_DRIFT")

group("Arresto parziale", "registrazione dell’arresto o della compensazione cambiata",
      "verificare la transazione originale senza ripetere i comandi",
      "PARTIAL_STOP_CLAIM_DRIFT PARTIAL_STOP_COMPENSATION_CLAIM_DRIFT PARTIAL_STOP_TRANSACTION_DRIFT")
group("Arresto parziale", "servizi o autorizzazione diversi dalla proposta",
      "confrontare gruppo, generazione e durata autorizzata",
      "PARTIAL_STOP_COHORT_DRIFT PARTIAL_STOP_EPOCH_DRIFT PARTIAL_STOP_LEASE_DRIFT PARTIAL_STOP_PROPOSAL_DRIFT PARTIAL_STOP_R3_SCOPE_DRIFT")
group("Arresto parziale", "effetto dell’arresto incerto",
      "riconciliare lo stato di ogni servizio con le ricevute",
      "PARTIAL_STOP_EFFECT_DRIFT PARTIAL_STOP_NOOP_DRIFT PARTIAL_STOP_OUTCOME_REQUIRES_RECONCILIATION PARTIAL_STOP_READBACK_DRIFT PARTIAL_STOP_RECONCILIATION_DRIFT PARTIAL_STOP_RECONCILIATION_REQUIRED")
group("Arresto parziale", "supervisore non attivo",
      "verificare lo stato del supervisore prima del recupero",
      "PARTIAL_STOP_SUPERVISOR_NOT_RUNNING")

group("Sonda", "destinazione o generazione della prova cambiata",
      "verificare versione, container e autorizzazione temporanea",
      "PROBE_CID_DRIFT PROBE_RETRY_COHORT_DRIFT PROBE_RETRY_EPOCH_DRIFT PROBE_RETRY_HEAD_DRIFT PROBE_RETRY_LEASE_DRIFT PROBE_RETRY_SEMANTIC_DRIFT PROBE_SOURCE_HEAD_DRIFT READINESS_EPOCH_DRIFT")
group("Sonda", "prova diversa da quella autorizzata",
      "confrontare la richiesta con il piano di verifica",
      "PROBE_PREFLIGHT_SCOPE PROBE_RETRY_CLAIM_DRIFT PROBE_RETRY_PLAN_DRIFT")
group("Sonda", "esito della nuova prova non confermato",
      "riconciliare il risultato con il registro della procedura",
      "PROBE_RETRY_BOOK_DRIFT PROBE_RETRY_BOOK_OUTCOME_UNPROVEN PROBE_RETRY_OUTCOME_REQUIRES_RECONCILIATION PROBE_RETRY_RESULT_DRIFT")
group("Sonda", "manca la prova del primo errore",
      "recuperare la ricevuta della sonda iniziale",
      "PROBE_RETRY_ORIGINAL_FAILURE_UNPROVEN")
group("Sonda", "avvio o arresto della sonda non confermato",
      "verificare lo stato del processo prima di un altro tentativo",
      "PROBE_RETRY_START_UNPROVEN PROBE_RETRY_STOP_OUTCOME_UNPROVEN PROBE_RETRY_STOP_RECONCILIATION_DRIFT")
group("Sonda", "servizio non pronto",
      "controllare la risposta della sonda e le dipendenze",
      "READINESS_HELD")

group("Coda", "approvazione diversa dallo stato della coda",
      "confrontare la decisione con l’inventario corrente",
      "QUEUE_APPROVAL_DRIFT")
group("Coda", "lavori ancora presenti",
      "attendere lo svuotamento della coda",
      "QUEUE_NOT_EMPTY")

group("Servizio R3", "ricevuta dello spazio di rete cambiata",
      "confrontare la rete osservata con la ricevuta originale",
      "R3_NETNS_RECEIPT_DRIFT")
group("Servizio R3", "quota da verificare con l’operatore",
      "controllare il consumo e la quota autorizzata",
      "R3_QUOTA_OPERATOR_REQUIRED")
group("Servizio R3", "rinnovo rifiutato",
      "verificare il rifiuto e l’eventuale ritorno automatico", "R3_RENEWAL_REFUSED")
group("Servizio R3", "rinnovo non concluso",
      "verificare il registro prima del prossimo tentativo", "R3_RENEWAL_RETRY")
group("Rinnovo", "tempo di attesa esaurito",
      "controllare se il rinnovo è terminato prima di riprendere", "RENEWAL_TIMEOUT")
group("Servizio R3", "rimozione del processo o del runtime non confermata",
      "verificare quali risorse restano senza ripetere la rimozione",
      "R3_RUNTIME_DELETE_NO_EFFECT R3_RUNTIME_DELETE_OUTCOME_UNPROVEN R3_TASK_DELETE_OUTCOME_UNPROVEN R3_TASK_DELETE_PENDING")
group("Servizio R3", "pulizia già registrata o cambiata",
      "riconciliare il registro di pulizia con il runtime",
      "R3_TASK_RUNTIME_CLEANUP_DRIFT R3_TASK_RUNTIME_CLEANUP_EXISTS")

group("Recupero", "presa in carico mancante o cambiata",
      "verificare la registrazione originale del recupero",
      "RECOVERY_CLAIM_DRIFT RECOVERY_CLAIM_REQUIRED")
group("Recupero", "recupero diverso dalla revisione autorizzata",
      "confrontare versione e responsabile con il piano approvato",
      "RECOVERY_HEAD_DRIFT RECOVERY_OWNER_DRIFT RECOVERY_REVIEW_DRIFT RECOVERY_UPGRADE_DRIFT")

group("Ritorno alla versione precedente", "fase di ritorno non confermata",
      "riconciliare il registro del ritorno e le ricevute di recupero",
      "RETURN_COMPLETION_UNPROVEN RETURN_RECOVERY_DRIFT RETURN_STAGE_DRIFT RETURN_UPGRADE_DRIFT")
group("Ritorno alla versione precedente", "versione di origine o predecessore cambiati",
      "verificare la cronologia delle versioni",
      "RETURN_HEAD_DRIFT RETURN_PREDECESSOR_DRIFT RETURN_SOURCE_DRIFT")
group("Ritorno alla versione precedente", "manca la revisione del ritorno",
      "far verificare il piano di ritorno",
      "RETURN_REVIEW_REQUIRED")

group("Migrazione", "tabelle del ruolo già presenti",
      "verificare lo schema esistente prima di inizializzarlo",
      "ROLE_TABLES_PRESENT")

group("Procedura operativa", "risultato della procedura non confermato",
      "riconciliare stato e ricevuta senza ripetere i passaggi",
      "RUNBOOK_OUTCOME_REQUIRES_RECONCILIATION RUNBOOK_RESULT_DRIFT")

group("Semantic", "inventario DNS cambiato",
      "controllare i nomi e le reti dei servizi",
      "SEMANTIC_DNS_CENSUS_DRIFT")
group("Semantic", "generazione non disponibile o profilo non valido",
      "controllare la generazione selezionata e il suo profilo",
      "SEMANTIC_GENERATION_PROFILE SEMANTIC_GENERATION_UNAVAILABLE")
group("Semantic", "schema incompatibile con il modello delle righe",
      "verificare migrazioni SQL pendenti e versioni V32 e V33",
      "SEMANTIC_ROW_MODEL_PENDING_SQL SEMANTIC_ROW_MODEL_V32_REQUIRED SEMANTIC_ROW_MODEL_V33_REQUIRED")
group("Semantic", "ambiente T2 diverso dalla base autorizzata",
      "verificare sito, gruppo D042 e autorizzazione iniziale",
      "SEMANTIC_T2_BASE_AUTHORITY_DRIFT SEMANTIC_T2_D042_COHORT_DRIFT SEMANTIC_T2_RELEASE_SITE_DRIFT")
group("Semantic", "archivio di ritorno T2 cambiato o ritirato",
      "controllare la disponibilità della versione precedente",
      "SEMANTIC_T2_RETURN_ARCHIVE_DRIFT SEMANTIC_T2_RETURN_RETIRED")
group("Semantic", "passaggio T2 non confermato",
      "confrontare la versione attiva con la ricevuta del passaggio",
      "SEMANTIC_T2_SWITCH_HEAD_DRIFT SEMANTIC_T2_SWITCH_RECEIPT_DRIFT")

group("Firma e avvio", "processo o generazione cambiati",
      "verificare l’identità del processo prima della firma o del segnale",
      "SIGNAL_GENERATION_DRIFT SIGNED_EPOCH_DRIFT SIGNED_PROCESS_DRIFT SIGNING_EPOCH_DRIFT SOURCE_EPOCH_DRIFT")
group("Firma e avvio", "contenuto firmato diverso dalla fase prevista",
      "confrontare documento, piano e fase con la ricevuta firmata",
      "SIGNED_PAYLOAD_DRIFT SIGNED_PLAN_DRIFT SIGNED_STAGE_DRIFT")
group("Firma e avvio", "versione o profilo di avvio cambiato",
      "verificare la versione selezionata e il piano di avvio",
      "START_HEAD_DRIFT START_PROFILE_DRIFT")
group("Firma e avvio", "arresto non confermato",
      "confrontare lo stato del processo con la ricevuta di arresto",
      "STOP_CLAIM_DRIFT STOP_NO_EFFECT_UNPROVEN STOP_RECEIPT_REQUIRED")
group("Firma e avvio", "aggiornamento fuori dal perimetro approvato",
      "verificare la revisione della finestra e il profilo Semantic",
      "UPGRADE_SCOPE_DRIFT WINDOW_REVIEW_REQUIRED WINDOW_SEMANTIC_DRIFT")

group("Volumi", "origine del volume ambigua o non corrispondente",
      "confrontare il punto di montaggio con il volume dichiarato",
      "AMBIGUOUS_VOLUME_SOURCE LOGICAL_VOLUME_SOURCE_MISMATCH VOLUME_MOUNTPOINT_REQUIRED")
group("Volumi", "inventario dei database non valido",
      "verificare database e volumi associati",
      "INVALID_DB_INVENTORY")
group("Volumi", "collegamento non ammesso nella sorgente",
      "verificare i percorsi superiori e i collegamenti fisici",
      "SOURCE_ANCESTOR_LINK SOURCE_HARDLINK")

group("Certificato applicativo", "più autorità di certificazione per PostgreSQL",
      "verificare quale certificato radice è montato dal client",
      "APPLICATION_CA_AMBIGUOUS")

group("Riavvio", "riferimento allo specchio non valido",
      "controllare percorso e impronta del lotto OntoPiA",
      "INVALID_MIRROR_BINDING")
group("Riavvio", "directory delle attese mancanti o condivise",
      "assegnare una sorgente distinta a ogni area di attesa",
      "INVALID_WAIT_SOURCES")
group("Riavvio", "montaggio delle attese diverso dal profilo",
      "verificare origine, destinazione e accesso in scrittura",
      "WAIT_BIND_DRIFT")
group("Riavvio", "directory delle attese non protetta",
      "verificare proprietario, gruppo e permessi 0700",
      "WAIT_DIRECTORY_DRIFT")

group("Container", "ruolo non previsto o limite di memoria assente o ripetuto",
      "verificare il ruolo e indicare un solo limite positivo",
      "CONTAINER_POLICY_REQUIRED")
group("Container", "protezioni diverse da quelle previste",
      "confrontare privilegi e limiti del container con le regole del ruolo",
      "CONTAINER_PROTECTION_DRIFT")

group("Coda di lavoro", "operazione già in corso",
      "attendere l’esito registrato",
      "CLAIM_IN_FLIGHT")
group("Coda di lavoro", "finestra di ingresso scaduta",
      "verificare la scadenza prima di richiedere una nuova finestra",
      "INGRESS_WINDOW_EXPIRED")
group("Coda di lavoro", "inventario della coda non coerente",
      "confrontare profilo e perimetro con i lavori osservati",
      "QUEUE_PROFILE QUEUE_PROJECTION_DRIFT QUEUE_SCOPE_UNPROVEN")

group("Autoverifica", "richiesta o traccia di verifica non confermata",
      "verificare la richiesta registrata e il relativo esito",
      "SELFCHECK_AUDIT_MISSING SELFCHECK_REQUEST_DRIFT SELFCHECK_REQUEST_FAILED")
group("Autoverifica", "dati RDF o processo di verifica non validi",
      "controllare dati di prova e configurazione del processo",
      "SELFCHECK_RDF_INVALID SELFCHECK_WORKER_INVALID")

group("Spazio di rete R3", "risorse ancora attive o residue",
      "controllare adattatore e servizi collegati prima della pulizia",
      "R3_NETNS_ADAPTER_RESIDUE R3_NETNS_CLEANUP_PRECONDITION R3_NETNS_COHORT_NOT_CLOSED R3_NETNS_GENERATION_LIVE R3_NETNS_PEER_RESIDUE")
group("Spazio di rete R3", "decisione di accesso diversa dal previsto",
      "confrontare la decisione con le regole di ammissione",
      "R3_NETNS_ADMISSION_DRIFT R3_NETNS_DENIAL_DRIFT")
group("Spazio di rete R3", "container o generazione di rete cambiati",
      "confrontare identificativi e sequenza degli avvii con l’inventario",
      "R3_NETNS_CID_BOOT_EPOCH_DRIFT R3_NETNS_CID_DRIFT R3_NETNS_EPOCH_DRIFT R3_NETNS_EPOCH_INVENTORY_DRIFT R3_NETNS_GENERATION_DRIFT R3_NETNS_HEAD_DRIFT R3_NETNS_RETRY_EPOCH_DRIFT")
group("Spazio di rete R3", "limite di tentativi raggiunto",
      "verificare il numero di tentativi e la finestra consentita",
      "R3_NETNS_EPOCH_NUMBER_EXHAUSTED R3_NETNS_EPOCH_RATE_EXCEEDED")
group("Spazio di rete R3", "blocco occupato o file non protetto",
      "verificare processo titolare, proprietario e permessi dei file",
      "R3_NETNS_FILE_CUSTODY R3_NETNS_LOCK_BUSY R3_NETNS_LOCK_DRIFT")
group("Spazio di rete R3", "montaggio di rete diverso dal previsto",
      "confrontare i montaggi attivi con il registro",
      "R3_NETNS_MOUNT_DRIFT R3_NETNS_MOUNTINFO_DRIFT")
group("Spazio di rete R3", "registrazione del recupero incoerente",
      "verificare le ricevute della generazione e del ritorno",
      "R3_NETNS_RECORD_DRIFT R3_NETNS_ROLLBACK_DRIFT")
group("Spazio di rete R3", "stato del runtime o smontaggio non confermato",
      "verificare supervisore, processi e montaggi residui",
      "R3_NETNS_RUNTIME_ABSENCE_UNPROVEN R3_NETNS_RUNTIME_DRIFT R3_NETNS_SUPERVISOR_DRIFT R3_NETNS_UNMOUNT_UNPROVEN")

group("Processo R3", "identità o uscita del processo non provata",
      "verificare demone, processo ausiliario e socket",
      "R3_TASK_DAEMON_DRIFT R3_TASK_PROCESS_UNPROVEN R3_TASK_SHIM_DRIFT R3_TASK_SHIM_EXIT_UNPROVEN R3_TASK_SOCKET_DRIFT")
group("Processo R3", "arresto o rimozione non confermati",
      "controllare l’elenco dei processi e lo stato del processo atteso",
      "R3_TASK_DELETE_UNPROVEN R3_TASK_LIST_UNPROVEN R3_TASK_NOT_EXPECTED_STOPPED")
group("Processo R3", "processo non associato alla generazione prevista",
      "confrontare montaggi e ricevuta del runtime con il registro",
      "R3_TASK_EPOCH_FILE_DRIFT R3_TASK_RUNTIME_BINDING_DRIFT R3_TASK_RUNTIME_OVERLAY_DRIFT R3_TASK_RUNTIME_RECEIPT_DRIFT R3_TASK_SCOPE_DRIFT")

group("Rielaborazione MCP", "ambiente o montaggi diversi dall’approvazione",
      "verificare i tre file in sola lettura e le rispettive variabili",
      "REPROCESSING_BINDING")
group("Rielaborazione MCP", "parametri presenti a rielaborazione disabilitata",
      "verificare che non restino opzioni, variabili o montaggi dedicati",
      "REPROCESSING_DISABLED")
group("Rielaborazione MCP", "file non regolare, troppo grande o modificato",
      "controllare tipo, limite di un MiB e impronta di ogni file",
      "REPROCESSING_FILE")
group("Rielaborazione MCP", "opzione di attivazione non valida",
      "indicare un valore booleano per enabled",
      "REPROCESSING_OPTION")
group("Rielaborazione MCP", "permesso non valido per la richiesta",
      "verificare validità e limite di una sola proposta Semantic",
      "REPROCESSING_SCOPE")

group("Ripresa", "nome della generazione non valido",
      "controllare il nome della generazione installata",
      "GENERATION")
group("Ripresa", "macchina, kit o revisione cambiati",
      "confrontare i riferimenti con quelli del primo avvio",
      "RESUME_BINDING_CHANGED RESUME_KIT RESUME_MACHINE RESUME_REVISION")
group("Ripresa", "fase incompatibile con lo stato registrato",
      "verificare il marcatore e l’ultima fase conclusa",
      "RESUME_CONFLICT RESUME_MARKER RESUME_PHASE")
group("Ripresa", "custodia della ripresa non valida",
      "verificare proprietà e permessi della cartella originale",
      "RESUME_CUSTODY")
group("Ripresa", "ripresa automatica non abilitata",
      "verificare che l’unità di ripresa sia abilitata all’avvio",
      "RESUME_DISABLED BOOT_CLEANUP")
group("Ripresa", "riaccensione non confermata",
      "controllare lo stato del sito prima di chiudere la copia",
      "WAKE_REQUIRED")

group("Copie di sicurezza", "profilo privato mancante o cambiato",
      "controllare profilo A5, impronta e permessi",
      "A5_PROFILE A5_CATALOG_TIMER CATALOG_DRIFT PRIVATE_PROFILE PROFILE_CHANGED")
group("Copie di sicurezza", "ricevuta diversa dalla copia pubblicata",
      "confrontare riferimenti e impronte del trasferimento",
      "ACK_MISMATCH PUBLICATION_BINDING TRANSFER_MISMATCH")
group("Copie di sicurezza", "spazio insufficiente per la copia",
      "verificare lo spazio disponibile sulla macchina e sulla postazione",
      "CAPTURE_FREE_SPACE DESTINATION_SPACE")
group("Copie di sicurezza", "impronta della copia non confermata",
      "confrontare la copia con il pin custodito separatamente",
      "CIPHER_MISMATCH MANIFEST_PIN")
group("Copie di sicurezza", "destinazione non idonea",
      "scegliere una directory dedicata alla copia",
      "DEDICATED_DESTINATION DESTINATION")
group("Copie di sicurezza", "configurazione o esecuzione già presente",
      "verificare il registro senza sovrascrivere la copia",
      "EXISTING_BACKUP_CONFIG RUN_COLLISION")
group("Copie di sicurezza", "inventario di soccorso non conforme",
      "verificare versione del clone e distinta della copia",
      "INVENTORY_SIZE RESCUE_INVENTORY")
group("Copie di sicurezza", "nessuna copia disponibile",
      "controllare l’esito dell’ultima acquisizione",
      "NO_BACKUP")
group("Copie di sicurezza", "copia esterna non aggiornata",
      "verificare la data dell’ultima acquisizione e della consegna",
      "OFFHOST_OVERDUE")
group("Copie di sicurezza", "riapertura del sito non confermata",
      "completare prima la ripresa del sito",
      "OPENING_REQUIRED RESUME_SITE_FIRST")
group("Copie di sicurezza", "copia o ripristino non riconosciuto",
      "identificare la sessione originale e conservare i file parziali",
      "OTHER_RESTORE UNKNOWN_COPY UNKNOWN_PARTIAL")
group("Copie di sicurezza", "comando o percorso dello script non valido",
      "usare lo script installato con gli argomenti previsti",
      "PC_ARGUMENT SCRIPT_PATH USE_INSTALLED_CODE")
group("Copie di sicurezza", "pianificazione della postazione non conforme",
      "verificare utente e unità della generazione senza sovrascriverle",
      "PC_SCHEDULER PC_TIMER_CONFLICT PC_USER")
group("Copie di sicurezza", "strumenti di trasferimento non disponibili",
      "verificare la disponibilità di age e ssh nella sessione del custode",
      "PC_TOOLS")
group("Copie di sicurezza", "identità privata non protetta",
      "controllare custodia e permessi della chiave esterna",
      "PRIVATE_IDENTITY")
group("Copie di sicurezza", "destinatario della cifratura non confermato",
      "confrontare la chiave pubblica con quella autorizzata",
      "PUBLIC_RECIPIENT RECIPIENT_MISMATCH")
group("Copie di sicurezza", "copia remota non verificata",
      "controllare la ricevuta sulla postazione esterna",
      "REMOTE_COPY")
group("Copie di sicurezza", "conservazione delle copie non definita",
      "verificare le regole e le copie da conservare",
      "RETENTION RETENTION_UNKNOWN")

group("Procedura R3", "manca la procedura di adozione verificata",
      "controllare la procedura associata al rilascio",
      "ADOPTION_BOOK_UNPROVEN ADOPTION_RELEASE_BOOK_REQUIRED")
group("Procedura R3", "ingressi o emissione non confermati",
      "richiedere una nuova revisione prima di procedere",
      "C_R3_INPUTS_UNPROVEN C_R3_ISSUANCE_UNPROVEN ISSUANCE_REQUIRES_NEW_REVIEW")
group("Procedura R3", "rinnovo dell’autorizzazione in sospeso",
      "verificare il profilo di attesa e il registro del rinnovo",
      "LEASE_RENEWAL R3_RENEWAL_WAIT_PROFILE")
group("Procedura R3", "versione osservata diversa da quella prevista",
      "controllare la versione attiva e il profilo di osservazione",
      "R3_HEAD_DRIFT R3_OBSERVATION_PROFILE")
group("Procedura R3", "riavvio fuori dal perimetro consentito",
      "verificare ruolo e servizi autorizzati",
      "R3_RESTART_ROLE R3_RESTART_SCOPE")
group("Procedura R3", "procedura non associata alla revisione prevista",
      "verificare commit e impronta della procedura",
      "RUNBOOK_BINDING_REQUIRED RUNBOOK_COMMIT_DRIFT RUNBOOK_DIGEST")
group("Procedura R3", "esito della procedura non verificato",
      "controllare la fase interrotta e le osservazioni autorizzate",
      "RUNBOOK_HELD RUNBOOK_OBSERVATION_SCOPE RUNBOOK_WINDOW_OUTCOME_UNPROVEN STOP_OBSERVATION_SCOPE")
group("Procedura R3", "procedura di rilascio T2 già occupata",
      "verificare l’esecuzione esistente",
      "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED")
group("Procedura R3", "firma non confermata alla rilettura",
      "verificare la ricevuta firmata",
      "SIGNATURE_READBACK")
group("Procedura R3", "arresto non ripetibile con la revisione corrente",
      "far riesaminare i tentativi già registrati",
      "STOP_REQUIRES_NEW_REVIEW STOP_RETRY_LIMIT")
group("Procedura R3", "operazione sconosciuta",
      "controllare il nome della procedura richiesta",
      "UNKNOWN_OPERATION")

group("Container Semantic", "configurazione del container diversa dalla base",
      "confrontare identità e configurazione con il modello approvato",
      "BASELINE_DRIFT CREATE_TARGET_DRIFT SEMANTIC_FRAME_DRIFT STOPPED_GATE_FRAME_DRIFT STOPPED_HOST_FRAME_DRIFT TEMPLATE_CID_DRIFT WORKER_BASELINE")
group("Container Semantic", "operazione Docker non confermata",
      "verificare lo stato del container e la ricevuta prima di procedere",
      "CREATE_RECEIPT_UNPROVEN ENGINE_OPERATION_HELD")
group("Container Semantic", "distacco non confermato",
      "verificare le reti ancora collegate",
      "DETACH_FRAME DETACH_UNPROVEN")
group("Container Semantic", "risposta del motore non conforme",
      "verificare versione API e configurazione restituita",
      "ENGINE_API_FRAME")
group("Container Semantic", "montaggi non dichiarati esplicitamente",
      "specificare origini e destinazioni nel profilo",
      "EXPLICIT_BINDINGS_REQUIRED EXPLICIT_MOUNT_REQUIRED")
group("Container Semantic", "processo di avvio diverso da quello atteso",
      "verificare generazione e supervisore prima di inviare segnali",
      "GATE_GENERATION_DRIFT GATED_BASELINE SUPERVISED_PROCESS_DRIFT")
group("Container Semantic", "processo principale non identificato",
      "controllare tipo e PID 1 nello spazio del container",
      "NAMESPACE_PID_ONE_REQUIRED PROCESS_KIND_UNPROVEN")
group("Container Semantic", "rimozione non confermata per il container previsto",
      "verificare l’identificativo e i container rimasti",
      "REMOVE_CID_DRIFT REMOVE_UNPROVEN")
group("Container Semantic", "nome o identità del container di ritorno non confermati",
      "confrontare nomi e identificativi con la ricevuta",
      "RENAME_UNPROVEN RETURN_CID_UNPROVEN")
group("Container Semantic", "alias DNS mancanti o in conflitto",
      "controllare alias richiesti e possibili duplicati",
      "SEMANTIC_DNS_ALIASES_REQUIRED SEMANTIC_DNS_COLLISION SEMANTIC_DNS_COMPATIBILITY_INCOMPLETE")
group("Container Semantic", "rete o indirizzo non conformi",
      "verificare rete e indirizzo statico del servizio dietro APISIX",
      "SEMANTIC_DNS_APISIX_SCOPE SEMANTIC_DNS_BACKEND_IP SEMANTIC_DNS_BACKEND_NETWORK STATIC_ADDRESS_REQUIRED")
group("Container Semantic", "responsabile della configurazione DNS non identificato",
      "controllare motore ed etichette della rete",
      "SEMANTIC_DNS_OWNER_DRIFT SEMANTIC_DNS_ENGINE_DRIFT SEMANTIC_DNS_LABEL_REQUIRED")
group("Container Semantic", "lotto di revisione non valido",
      "verificare il profilo del lotto Semantic",
      "SEMANTIC_REVIEW_BATCH_PROFILE")
group("Container Semantic", "arresto non confermato",
      "controllare lo stato del container prima di continuare",
      "STOP_UNPROVEN")

group("Migrazioni Semantic", "nome del file Flyway troppo lungo",
      "verificare la lunghezza ammessa per il nome della migrazione",
      "FLYWAY_FILENAME_TOO_LONG")
group("Migrazioni Semantic", "cronologia Flyway diversa da quella prevista",
      "confrontare in ordine le migrazioni applicate e le relative ricevute",
      "FLYWAY_HISTORY_NOT_EXACT_PREFIX MIGRATION_RECEIPT_HISTORY_DRIFT")
group("Migrazioni Semantic", "esecuzione in transazione non garantita",
      "verificare la modalità Flyway e le istruzioni SQL",
      "FLYWAY_MODE_UNPROVEN NONTRANSACTIONAL_MIGRATION_DENIED")
group("Migrazioni Semantic", "tentativo privo di autorizzazione corrispondente",
      "far riesaminare la migrazione prima di riprenderla",
      "MIGRATION_ATTEMPT_REQUIRES_FRESH_REVIEW MIGRATION_CLAIM_DRIFT UNCLAIMED_MIGRATION")
group("Migrazioni Semantic", "migrazione incompleta o esito incerto",
      "riconciliare la ricevuta con lo schema e la cronologia Flyway",
      "MIGRATION_RECEIPT_DRIFT SEMANTIC_DATABASE_MIGRATION_HELD SEMANTIC_DATABASE_OUTCOME_UNPROVEN SEMANTIC_MIGRATION_INCOMPLETE")
group("Migrazioni Semantic", "database non leggibile con il profilo previsto",
      "verificare profilo e accesso in lettura",
      "SEMANTIC_DATABASE_PROFILE_REQUIRED SEMANTIC_DATABASE_READ_FAILED")
group("Migrazioni Semantic", "commento SQL non chiuso",
      "verificare la chiusura dei commenti nel file di migrazione",
      "UNTERMINATED_MIGRATION_COMMENT")

group("Ricerca semantica", "scadenza non confermata o finestra terminata",
      "controllare durata autorizzata ed esito delle attività",
      "DISCOVERY_TIMEOUT_UNCONFIRMED DISCOVERY_WINDOW_EXPIRED")
group("Ricerca semantica", "vecchio servizio ancora attivo",
      "verificare la conclusione delle attività precedenti",
      "SEMANTIC_DISCOVERY_LEGACY_NOT_QUIESCENT")

group("Procedura T2", "profilo non valido o campo duplicato",
      "confrontare i campi con lo schema della fase richiesta",
      "DUPLICATE_PROFILE_KEY SEMANTIC_T2_PROFILE SEMANTIC_T2_RELEASE_PROFILE SEMANTIC_T2_RETIREMENT_PROFILE")
group("Procedura T2", "ritiro già in corso",
      "attendere la conclusione dell’esecuzione registrata",
      "SEMANTIC_T2_RETIREMENT_RUN_ACTIVE")
group("Procedura T2", "origine non stabile",
      "verificare che le sorgenti restino disponibili durante la procedura",
      "SEMANTIC_T2_VOLATILE_SOURCE")

group("Ripristino del sito", "database previsti mancanti o incoerenti",
      "confrontare i database con l’inventario A5",
      "A5_DATABASES DB_MISSING")
group("Ripristino del sito", "unità di avvio mancanti o inattese",
      "controllare unità abilitate e collegamento al servizio di avvio",
      "A5_ENABLED A5_UNITS BOOT_ALIAS")
group("Ripristino del sito", "macchina o generazione diversa dal piano",
      "confrontare la distinta della copia con il piano della macchina",
      "A5_GENERATION A5_MACHINE BACKUP_GENERATION MACHINE_PLAN")
group("Ripristino del sito", "percorso non valido o collegamento inatteso",
      "controllare radice e destinazione senza seguire collegamenti",
      "A5_PATHS A5_ROOT_LINK TARGET_LINK")
group("Ripristino del sito", "account di sistema non conformi",
      "confrontare utenti e identificativi con l’inventario",
      "ACCOUNT_IDS ACCOUNTS")
group("Ripristino del sito", "catalogo o configurazione cambiati",
      "confrontare moduli e container con la distinta del sito",
      "CATALOGUE_DRIFT CONTAINER_DRIFT MODULE_PLAN_DRIFT")
group("Ripristino del sito", "coppia TLS pubblica assente o non valida",
      "controllare la coppia attiva nella copia", "RESTORE_TLS_PAIR")
group("Ripristino del sito", "certificato pubblico scaduto sulla 443",
      "controllare l’orologio e rinnovare la catena dell’ente", "RESTORE_TLS_EXPIRED")
group("Ripristino del sito", "nome DNS pubblico non coperto dal certificato sulla 443",
      "verificare i nomi API e IAM nella catena dell’ente", "RESTORE_TLS_NAME")
group("Ripristino del sito", "verifica TLS fallita sulla 443",
      "controllare la catena servita e le autorità attendibili sulla destinazione", "RESTORE_TLS_CHAIN")
group("Ripristino del sito", "Caddy serve sulla 443 un certificato diverso dalla copia",
      "controllare la configurazione di Caddy e la coppia attiva", "RESTORE_TLS_DIFFERENT")
group("Ripristino del sito", "motore Docker non dedicato",
      "verificare che il motore sia riservato al sito da ripristinare",
      "DEDICATED_ENGINE")
group("Ripristino del sito", "codice di distribuzione diverso dalla copia",
      "usare il clone pulito alla revisione della distinta di soccorso",
      "DEPLOY_EXECUTABLES DEPLOY_REVISION")
group("Ripristino del sito", "montaggio esterno non previsto",
      "verificare le origini dei montaggi rispetto alla radice del sito",
      "EXTERNAL_BIND EXTERNAL_MOUNT")
group("Ripristino del sito", "Gateway ripristinato solo in parte",
      "controllare risorse e ricevute del Gateway",
      "GATEWAY_PARTIAL")
group("Ripristino del sito", "materiale IAM diverso dall’inventario",
      "verificare gli elementi IAM e le loro impronte",
      "IAM_INVENTORY IAM_MATERIAL_CHANGED")
group("Ripristino del sito", "porta di ingresso non valida",
      "controllare le porte definite per il sito",
      "INGRESS_PORT")
group("Ripristino del sito", "materiali di ripristino incompleti",
      "verificare pacchetti e dati di archiviazione della copia",
      "MISSING_MATERIAL MISSING_STORAGE PACKAGES_INCOMPLETE")
group("Ripristino del sito", "ripristino già registrato o incompleto",
      "verificare la fase registrata e riprendere solo la sessione ancora aperta",
      "OTHER_OR_FINISHED_RESTORE RESTORE_IN_PROGRESS RESTORE_INCOMPLETE")
group("Ripristino del sito", "rinnovo dei certificati R3 presente ma escluso dalla copia",
      "verificare il perimetro del sito prima di acquisirlo",
      "R3_EXCLUDED")
group("Ripristino del sito", "file system non idoneo",
      "verificare scrittura e file system comune con la radice",
      "RESTORE_FILESYSTEM")
group("Ripristino del sito", "spazio insufficiente per il ripristino",
      "predisporre spazio sulla radice per estrazione e riserva",
      "RESTORE_SPACE")
group("Ripristino del sito", "strumenti o versione del runtime non conformi",
      "controllare programmi e versioni richiesti dal ripristino",
      "RESTORE_TOOLS RUNTIME_VERSION")
group("Ripristino del sito", "directory di attesa condivisa",
      "verificare che ogni servizio abbia la propria directory",
      "SHARED_WAIT_DIRECTORY")
group("Ripristino del sito", "inventario o percorso delle firme non valido",
      "verificare i percorsi delle chiavi rispetto alla distinta",
      "SIGNATURE_INVENTORY SIGNATURE_PATH")
group("Ripristino del sito", "chiave privata importata o riutilizzata",
      "predisporre una nuova coppia di firma locale",
      "SIGNATURE_KEY_REUSED SIGNATURE_PRIVATE_IMPORTED")
group("Ripristino del sito", "chiave di firma accessibile ad altri utenti",
      "riservare l’accesso al solo proprietario",
      "SIGNATURE_PRIVATE_MODE")
group("Ripristino del sito", "sito già presente",
      "scegliere una destinazione vuota, conservare i dati esistenti",
      "SITE_EXISTS")
group("Ripristino del sito", "archivio diverso da quello previsto",
      "confrontare la configurazione di archiviazione con la copia",
      "STORAGE_DRIFT")

group("Esportazione IAM", "materiale privato escluso dalla copia",
      "verificare le esclusioni e rigenerare le chiavi nella sede di destinazione",
      "D072_IAM_EXPORT D072 D072_SQLITE")
group("Esportazione IAM", "origine dei dati IAM non identificata",
      "verificare il percorso e il montaggio dei dati",
      "IAM_DATA_BIND_REQUIRED IAM_DATA_PATH IAM_DATA_UNCLASSIFIED")
group("Esportazione IAM", "esportazione assente, incompleta o cambiata",
      "confrontare i dati IAM con l’inventario di origine",
      "IAM_DATA_CHANGED IAM_EXPORT_EMPTY IAM_EXPORT_INCOMPLETE IAM_DATA_CHECK_FAILED IAM_EXPORT_MISSING")
group("Esportazione IAM", "file H2 assente o non conforme",
      "verificare il database H2 previsto per IAM",
      "IAM_H2_FILE IAM_H2_REQUIRED")
group("Esportazione IAM", "immagine IAM non identificata",
      "controllare l’identificativo dell’immagine installata",
      "IAM_IMAGE_ID")
group("Esportazione IAM", "IAM ancora in esecuzione",
      "confermare l’arresto prima della copia",
      "IAM_STOP_REQUIRED")

group("Acquisizione dei dati", "strato modificato o file non ammesso",
      "controllare percorsi e tipi dei file nello strato",
      "LAYER_CHANGED LAYER_PATH LAYER_SPECIAL_FILE")
group("Acquisizione dei dati", "dimensione della sorgente oltre il limite",
      "verificare dimensioni e limiti del profilo",
      "LAYER_LIMIT SQLITE_LIMIT")
group("Acquisizione dei dati", "database SQLite fuori dal montaggio previsto",
      "verificare il volume dei dati SQLite",
      "MOUNT_SQLITE_REQUIRED")
group("Acquisizione dei dati", "copia SQLite occupata o non integra",
      "verificare gli accessi in corso e l’integrità del database",
      "SQLITE_BACKUP_BUSY SQLITE_BACKUP_FAILED SQLITE_INTEGRITY")

group("Registro A2", "registro delle approvazioni assente o non valido",
      "verificare il registro originale e la decisione associata",
      "APPROVAL_JOURNAL_INVALID APPROVAL_JOURNAL_MISSING")
group("Registro A2", "file cambiato o percorso non protetto",
      "controllare impronta, proprietario e permessi del percorso",
      "BOUND_FILE_DRIFT FILE_CUSTODY_REQUIRED ROOT_PATH_REQUIRED")
group("Registro A2", "installazione del rinnovo non confermata",
      "verificare unità e ricevuta del rinnovo dei certificati",
      "CERT_RENEWAL_INSTALL_UNPROVEN")
group("Registro A2", "installazione incompleta",
      "verificare le fasi mancanti nel registro",
      "COMPLETE_INSTALLATION_REQUIRED")
group("Registro A2", "effetto non confermato dal piano e dalla ricevuta",
      "riconciliare lo stato corrente senza ripetere l’operazione",
      "EFFECT_OUTCOME_REQUIRES_RECONCILIATION EFFECT_OUTCOME_UNPROVEN RECEIPT_PLAN_DRIFT")

group("Immagine Semantic", "migrazioni duplicate o incoerenti con il modello",
      "confrontare elenco e versioni con la distinta dello schema",
      "DUPLICATE_MIGRATION SEMANTIC_MIGRATION_MANIFEST_FIELD SEMANTIC_ROW_MODEL_DRIFT")
group("Immagine Semantic", "origine dell’immagine non confermata",
      "verificare distinta attiva e riferimenti alla pubblicazione CI",
      "LIVE_SEMANTIC_MANIFEST_REQUIRED SEMANTIC_CI_PINS_CHANGED SEMANTIC_CI_PROFILE_REQUIRED")
group("Immagine Semantic", "manca la revisione della generazione",
      "far verificare la generazione candidata",
      "SEMANTIC_GENERATION_REVIEW_REQUIRED")

group("Inventario della copia", "file o profilo ACME non valido",
      "verificare il profilo e i file dei certificati",
      "ACME_FILE ACME_PROFILE_REQUIRED")
group("Inventario della copia", "piano non approvato o impronta non conforme",
      "confrontare il piano con la decisione originale",
      "APPROVED_PLAN_REQUIRED PLAN_DIGEST")
group("Inventario della copia", "inventario incompleto o bloccato",
      "classificare le sorgenti e risolvere le voci in sospeso",
      "CAPTURE_UNCLASSIFIED COMPLETE_SCOPE_REQUIRED HELD_INVENTORY")
group("Inventario della copia", "conteggi diversi dal censimento",
      "confrontare container, esportazioni e file con l’inventario",
      "CENSUS_MISMATCH CONTAINER_CENSUS DUMP_COUNT_CHANGED FILE_COUNT_CHANGED")
group("Inventario della copia", "copia etcd non conforme",
      "verificare modalità, indice ed esclusioni di etcd",
      "ETCD_INDEX_CHANGED ETCD_MODE_CHANGED MISSING_ETCD_EXCLUSION INVALID_ETCD_HEADER")
group("Inventario della copia", "file assenti o diversi dall’indice",
      "verificare archivi, impronte e indici della copia",
      "FILE_HASH_CHANGED LAYER_INDEX_CHANGED MISSING_ARCHIVE MISSING_FILE SQL_INDEX_CHANGED INVALID_FILE_INDEX")
group("Inventario della copia", "parametri o risultato cambiati",
      "confrontare il rilievo con la versione approvata",
      "PARAMETERS_CHANGED REPORT_CHANGED")

group("Trasferimento", "destinazione occupata o stato remoto inatteso",
      "verificare le copie presenti e la directory di destinazione",
      "DESTINATION_MISMATCH REMOTE_COLLISION REMOTE_STATE UNSAFE_DESTINATION")
group("Trasferimento", "identità di decifratura assente",
      "verificare la disponibilità della chiave in custodia",
      "IDENTITY_REQUIRED")
group("Trasferimento", "copia non riutilizzabile",
      "pianificare una nuova acquisizione",
      "NEW_CAPTURE_REQUIRED")
group("Trasferimento", "profilo o percorso remoto non valido",
      "verificare macchina SSH e percorso dell’esecuzione",
      "PULL_PROFILE RUN_PATH SSH_HOST SSH_PATH")
group("Trasferimento", "trasferimento SCP diverso dalla distinta",
      "confrontare file e impronte alle due estremità",
      "SCP_MANIFEST SCP_MISMATCH")

group("Verifica della copia", "archivio o inventario non conforme",
      "verificare formato e perimetro della distinta",
      "ARCHIVE_CONTRACT INVALID_HOST_ARCHIVE INVALID_INVENTORY MANIFEST_CONTRACT MANIFEST_SCOPE")
group("Verifica della copia", "famiglie di dati mancanti o non riconosciute",
      "confrontare archivi e immagini con le famiglie del registro",
      "FAMILY_BINDING MISSING_FAMILY MISSING_IMAGE_FAMILY REGISTER_COVERAGE UNKNOWN_FAMILY")
group("Verifica della copia", "esclusioni non valide",
      "confrontare le esclusioni con quelle approvate",
      "INVALID_EXCLUSION MANIFEST_EXCLUSIONS")
group("Verifica della copia", "struttura o impronta dell’immagine non valida",
      "verificare indice, configurazione e strati dell’immagine",
      "INVALID_IMAGE_CONFIG INVALID_IMAGE_LAYER INVALID_IMAGE_MANIFEST INVALID_OCI_DIGEST INVALID_OCI_INDEX INVALID_OCI_LAYOUT INVALID_OCI_MANIFEST")
group("Verifica della copia", "esportazione PostgreSQL non valida",
      "verificare formato e leggibilità della copia",
      "INVALID_POSTGRES_DUMP")

group("Amministrazione del simulatore", "documento JSON non valido",
      "controllare campi duplicati, numeri e formato dei dati",
      "DUPLICATE_JSON_FIELD INVALID_JSON_NUMBER INVALID_PAYLOAD")
group("Amministrazione del simulatore", "comando o modulo fuori dal perimetro autorizzato",
      "verificare il simulatore di destinazione e la richiesta approvata",
      "INVALID_COMMAND INVALID_MODULE MOCK_ADMIN_DESTINATION MOCK_ADMIN_INTENT_INVALID MOCK_ADMIN_MODULE_REQUIRED MOCK_ADMIN_REQUEST_SCOPE")
group("Amministrazione del simulatore", "comando già registrato",
      "consultare l’esito originale senza ripeterlo",
      "MOCK_ADMIN_ALREADY_RECORDED")


group("Maven", "dipendenza non disponibile",
      "verificare la disponibilità delle dipendenze della compilazione", "MAVEN_DEPENDENCY_UNAVAILABLE")


group("Runner GitHub", "macchina non in linea",
      "verificare la macchina prima di riconciliare la registrazione", "RUNNER_OFFLINE")
group("Runner GitHub", "lavoro già in corso",
      "attendere la fine del lavoro", "RUNNER_BUSY")


group("Acquisizione", "la destinazione si sovrappone alle sorgenti",
      "scegliere una directory separata", "CAPTURE_OUTPUT_OVERLAP")
group("Acquisizione", "file speciale non ammesso",
      "controllare i tipi di file presenti nelle sorgenti", "CAPTURE_SPECIAL_FILE")
group("Acquisizione", "il profilo non è incluso nella copia",
      "verificare le regole di inclusione del profilo", "CAPTURE_PROFILE_EXCLUDED")
group("Acquisizione", "volume previsto assente",
      "confrontare i volumi disponibili con quelli del piano", "CAPTURE_VOLUME_MISSING")
group("Acquisizione", "database non accessibile",
      "verificare la disponibilità e i permessi di connessione", "CAPTURE_DATABASE_INACCESSIBLE")
group("Acquisizione", "elenco dei database cambiato",
      "confrontare il censimento corrente con il piano", "CAPTURE_DATABASE_DRIFT")
group("Acquisizione", "elemento presente ma dichiarato assente",
      "riconciliare la dichiarazione di assenza con l’inventario", "CAPTURE_ABSENCE_CONFLICT")
group("Finestra D213", "rinnovo assente o finestra scaduta",
      "verificare la ricevuta di rinnovo e la scadenza", "WINDOW_EXPIRED")
group("Arresto parziale", "non è escluso che il comando abbia avuto effetto",
      "verificare lo stato dei servizi prima di riprovare", "PARTIAL_STOP_ZERO_EFFECT_UNPROVEN")
group("Gateway", "indirizzo IP al posto del nome di servizio",
      "usare il nome di servizio previsto dal piano", "GATEWAY_UPSTREAM_LITERAL_IP")
group("Gateway", "nome della destinazione non valido",
      "controllare il formato dei nodi della rotta", "GATEWAY_UPSTREAM_INVALID_NAME")
group("Gateway", "più container corrispondono alla destinazione",
      "controllare gli alias sulla rete del Gateway", "GATEWAY_UPSTREAM_AMBIGUOUS")
group("Gateway", "nessun container raggiungibile con il nome previsto",
      "verificare nome e collegamento del servizio alla rete", "GATEWAY_UPSTREAM_UNRESOLVED")
group("Gateway", "risorsa da ritirare diversa dal piano",
      "confrontare la risorsa corrente con quella autorizzata", "GATEWAY_RETIRE_MISMATCH")
group("Gateway", "il selettore della rotta da ritirare è già in uso",
      "confrontarlo con i selettori delle rotte gestite", "GATEWAY_RETIRE_SUPERSEDED")
group("Gateway", "rotta sconosciuta",
      "verificare l’identificativo nell’elenco delle rotte", "GATEWAY_UNKNOWN_ROUTE")
group("Gateway", "risorsa attiva cambiata prima della scrittura",
      "confrontare lo stato corrente con il piano", "GATEWAY_LIVE_DRIFT")
group("Gateway", "scrittura fallita e stato precedente ripristinato",
      "controllare la ricevuta di ripristino", "GATEWAY_WRITE_FAILED_RESTORED")
group("Gateway", "esito della fase non verificabile",
      "riconciliare il registro con le risorse attive", "GATEWAY_EVIDENCE_UNPROVEN")
group("Modulo", "pianificazione interrotta",
      "verificare il profilo e la ricevuta del piano", "MODULE_INSTALL_PLAN_HELD MODULE_PLAN_HELD")
group("Modulo", "ritorno interrotto",
      "verificare lo stato del predecessore e la ricevuta di ritorno", "MODULE_RETURN_HELD")
group("Modulo", "rilascio interrotto",
      "controllare l’ultima fase confermata nel registro", "MODULE_RELEASE_HELD")
group("Simulatore", "credenziale temporanea non disponibile",
      "verificare il servizio di autorizzazione", "MOCK_ADMIN_TOKEN_UNAVAILABLE")
group("Simulatore", "registrazione del comando non confermata",
      "controllare il registro prima di un altro comando", "MOCK_ADMIN_JOURNAL")
group("Simulatore", "richiesta HTTP rifiutata",
      "verificare il comando e lo stato HTTP nella ricevuta", "MOCK_ADMIN_HTTP_REJECTED")
group("Preparazione della macchina", "errore del server DNS",
      "verificare il servizio di risoluzione dei nomi", "SEED_DNS_SERVFAIL")
group("Preparazione della macchina", "dati iniziali non verificati",
      "controllare la configurazione iniziale e il piano", "SEED_INPUT SEED_HELD")
group("Ripristino IAM", "materiale TLS assente",
      "verificare catena e certificato nei percorsi inventariati", "IAM_MISSING")
group("Firma", "chiave di firma non ancora disponibile",
      "verificare la preparazione e la custodia della chiave", "SIGNING_KEY_PENDING")
group("Copia del sito", "regole cambiate durante la copia",
      "confrontare la versione attiva con quella rilevata all’inizio", "POLICY_CHANGED")


group("Rete R3", "vista dei montaggi non confermata",
      "verificare che i servizi del runtime vedano gli stessi montaggi della macchina",
      "R3_NETNS_MOUNT_NAMESPACE_UNPROVEN")
group("Copia del sito", "specchio OntoPiA occupato",
      "attendere la fine dell’aggiornamento dello specchio", "ONTOPIA")
group("Copia del sito", "manutenzione o transazione ancora aperta",
      "verificare la conclusione dell’operazione in corso", "MAINTENANCE")
group("Copia del sito", "servizio richiesto non disponibile",
      "controllare la causa del rinvio registrata per la copia", "SERVICE")


group("Rilascio locale", "installazione locale o custode non confermati",
      "verificare modalità del runner, consegna e giornale A5", "LOCAL_RELEASE_SITE")
group("Rilascio locale", "materiali o firma del custode discordanti",
      "confrontare candidato, profilo installato e richiesta firmata", "LOCAL_RELEASE_MATERIAL")
group("Rilascio locale", "decisione o giornale discordante",
      "verificare piano, impronte del custode e ricevute A2", "LOCAL_RELEASE_REVIEW")


def explain(value):
    code = value.partition("/")[0].partition(" ")[0] if isinstance(value, str) else ""
    subject, reason, action = CATALOG.get(code, (
        "Operazione OUF", "la ricevuta non consente di stabilire la causa",
        "verificare la fase interrotta e l’ultima ricevuta con il responsabile del modulo"))
    return dict(soggetto=subject, motivo=reason, azione=action)


def describe(value):
    item = explain(value)
    return "{soggetto} — {motivo}. Occorre {azione}.".format(**item)
