#!/usr/bin/env python3
"""PostgreSQL tuning CLI: plan, apply, restart, verify, rollback, close. No questions are ever asked."""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from capture.contract import validate
from platform_restart import identity
from platform_restart.profile import Held, custody, private_dir, require, sha, unique
from postgres_tuning import sizing
from postgres_tuning.host import Host
from postgres_tuning.operation import Tuning, lock, run

EXPLAIN = {
    "ALTER_SYSTEM_DISABLED": "PostgreSQL ha allow_alter_system spento: le impostazioni arrivano da un file gestito "
                             "altrove, cambiarle li'.",
    "AUTO_CONF_NOT_REGULAR": "postgresql.auto.conf non e' un file normale: caso non gestito.",
    "BATCH_CHECK_FAILED": "un controllo di batchChecks non risponde con un numero, o la sua tabella non c'e' piu': "
                          "correggere il profilo e rifare plan.",
    "BATCH_CHECK_NOT_APPLICABLE": "la tabella di questo controllo non esiste in questa installazione: quei lotti non "
                                  "vengono guardati. Se il modulo e' installato, correggere il profilo.",
    "CONFIGURATION_CHANGED": "le impostazioni sono state cambiate da altri: niente e' stato sovrascritto. Se c'e' "
                             "un'operazione aperta chiuderla con close, poi rifare plan.",
    "DISK_INSUFFICIENT": "il disco del WAL non ha il doppio di max_wal_size oltre alla riserva del profilo.",
    "DOCKER_COMMAND_FAILED": "Docker ha rifiutato il comando.",
    "DOCKER_TIMEOUT": "Docker non ha risposto in tempo.",
    "FILE_DIFFERS_FROM_ACTIVE": "nei file di PostgreSQL c'e' un valore scritto ma non attivo. Chi l'ha scritto lo "
                                "attivi, lo tolga o riscriva quello attivo, poi rifare plan: un riavvio lo attiverebbe senza che sia stato "
                                "approvato.",
    "FILE_VALUES_UNREADABLE": "i valori scritti nei file di PostgreSQL non si leggono.",
    "HIDDEN_BY_ROLE_OR_DATABASE": "il ruolo o il database del profilo ha un valore proprio, che nasconde quello "
                                  "del server: usare un altro ruolo amministratore o togliere quel valore.",
    "HOST_PROBE_FAILED": "la lettura di memoria e disco dentro il contenitore non e' riuscita.",
    "MEMORY_INSUFFICIENT": "la memoria libera adesso non basta per i valori proposti e la riserva del profilo.",
    "MIN_WAL_SIZE_INVALID": "min_wal_size deve stare fra due segmenti di WAL e max_wal_size.",
    "NOT_COMPARABLE": "il valore nel file non si puo' confrontare con quello attivo: controllarlo a mano.",
    "NOT_EFFECTIVE": "dopo la modifica i valori attivi non sono quelli attesi.",
    "NOTHING_TO_CLOSE": "questo piano non ha operazioni aperte.",
    "NOTHING_TO_ROLL_BACK": "l'ultima modifica registrata non appartiene a questo piano.",
    "OPERATION_IN_PROGRESS": "un'altra esecuzione e' in corso.",
    "OPERATION_ON_REPLACED_CONTAINER": "l'operazione aperta riguarda un contenitore che non c'e' piu': chiuderla con "
                                       "close di quel piano, poi rifare plan.",
    "OPERATION_TO_SETTLE": "c'e' un'operazione aperta: rilanciare apply, restart o rollback di quel piano.",
    "PLAN_CHANGED": "il file del piano non corrisponde al suo digest.",
    "PLAN_NOT_FOUND": "nessun piano con questo digest nella cartella delle ricevute.",
    "PLAN_HAS_PROBLEMS": "il piano e' HELD: risolvere i problemi elencati e rifare plan.",
    "POSTGRES_CONTAINER_CHANGED": "il contenitore non e' piu' quello del piano: rifare plan.",
    "POSTGRES_CONTAINER_NOT_FOUND": "nessun contenitore Docker con il nome del profilo. Questo strumento gestisce solo "
                                    "PostgreSQL in un contenitore: per un'altra installazione usare la sua procedura.",
    "POSTGRES_IN_RECOVERY": "la base dati e' una replica o sta ancora recuperando.",
    "POSTGRES_PAUSED": "il contenitore e' in pausa e le sue transazioni sono vive: non e' stato toccato. "
                       "Rilanciare lo stesso comando quando chi lo ha messo in pausa lo riattiva.",
    "POSTGRES_NOT_ANSWERING": "il contenitore e' in esecuzione ma PostgreSQL non risponde. Nessun riavvio approvato "
                              "e' avvenuto, quindi non viene fermato: rilanciare quando risponde.",
    "POSTGRES_NOT_HEALTHY": "dopo il riavvio PostgreSQL non ha risposto nel tempo del profilo.",
    "POSTGRES_NOT_RUNNING": "il contenitore non e' in esecuzione. Se era in corso o applicato un piano, rollback di quel "
                            "piano rimette le impostazioni precedenti e lo avvia, senza --restart.",
    "POSTGRES_QUERY_FAILED": "PostgreSQL non risponde sul socket locale con utente e database del profilo.",
    "POSTGRES_SUPERUSER_REQUIRED": "il ruolo del profilo non e' amministratore.",
    "POSTGRES_VERSION_UNSUPPORTED": "serve PostgreSQL 15 o successivo.",
    "PROFILE_CHANGED": "il profilo e' diverso da quello del piano: rifare plan.",
    "REHEARSAL_DIFFERS": "un PostgreSQL temporaneo avviato con gli stessi file ha valori diversi da quelli attesi: "
                         "niente e' stato cambiato.",
    "REHEARSAL_FAILED": "un PostgreSQL temporaneo non parte con i file di configurazione che si userebbero: niente "
                        "e' stato cambiato.",
    "RESTART_APPROVAL_REQUIRED": "per tornare ai valori precedenti serve un riavvio: aggiungere --restart.",
    "RETURN_FAILED": "le impostazioni precedenti sono di nuovo nel file ma PostgreSQL non risponde ancora: rilanciare "
                     "lo stesso comando, controlla e fa un solo altro tentativo. Se non basta la causa e' fuori da "
                     "queste impostazioni: guardare i log del contenitore.",
    "RETURN_NEEDS_RESTART": "PostgreSQL e' in servizio e il file e' quello precedente, ma questi valori tornano solo "
                            "con un riavvio: quando si puo', lanciare rollback di quel piano con --restart.",
    "RETURNED_TO_PREVIOUS": "la modifica non e' riuscita; le impostazioni precedenti sono di nuovo attive e verificate.",
    "SETTING_FIXED_AT_CONTAINER_START": "il valore e' nel comando di avvio del contenitore e vince su ogni file: "
                                        "va cambiato dove il contenitore viene creato.",
    "SETTINGS_WRITE_FAILED": "il file delle impostazioni non si e' potuto scrivere.",
    "SETTING_NOT_REPRESENTABLE": "PostgreSQL arrotonderebbe il valore fissato: scriverlo come multiplo dell'unita' "
                                 "dell'impostazione (8kB, 1MB, 1s; sei cifre per i numeri con la virgola).",
    "SETTING_OUT_OF_RANGE": "il valore fissato e' fuori dai limiti di PostgreSQL.",
    "SHARED_BUFFERS_TOO_LARGE": "shared_buffers supera i due quinti della memoria.",
    "SOURCE_CHANGED": "lo strumento e' stato aggiornato dopo il piano: rifare plan.",
    "TRANSITION_INVALID": "passaggio di stato non previsto: niente e' stato registrato.",
    "WAL_COMPRESSION_UNAVAILABLE": "il metodo di compressione fissato non e' compreso in questo PostgreSQL.",
    "WORK_IN_PROGRESS": "ci sono lotti o transazioni in corso: aspettare la fine e rilanciare.",
    "ADDRESS_NOT_STATIC": "l'indirizzo non e' fisso: dopo il riavvio potrebbe cambiare, viene riferito.",
    "NO_RESTART_POLICY": "il contenitore non riparte da solo dopo un riavvio della macchina.",
    "OVERRIDDEN_FOR_ROLE_OR_DATABASE": "un ruolo o un database ha un valore proprio, che resta in vigore per lui.",
    "WORK_MEM_ABOVE_SHM": "work_mem fissato oltre /dev/shm del contenitore: una query parallela puo' fallire.",
}


def explained(reason):
    parts = reason.split(":")
    known = [EXPLAIN[part] for part in parts if part in EXPLAIN]
    return reason + (" - " + " ".join(known) if known else "")


def load_profile(raw):
    cfg = json.loads(raw, object_pairs_hook=unique)
    schema = json.loads((ROOT / "config/postgres-tuning/profile.schema.json").read_text(encoding="utf-8"))
    validate(cfg, schema)
    for name, value in cfg["settings"].items():
        try:
            sizing.parse(name, value)
        except ValueError:
            raise Held("INVALID_SETTING:" + name) from None
    require(10 <= cfg.get("memorySharePercent", 10) <= 100, "INVALID_MEMORY_SHARE")
    names = [item["name"] for item in cfg["batchChecks"]]
    require(len(set(names)) == len(names), "DUPLICATE_ITEM")
    return cfg


def table(rows, columns):
    widths = [max(len(title), *(len(str(row[key])) for row in rows)) for key, title in columns]
    for cells in [[title for _, title in columns], *([str(row[key]) for key, _ in columns] for row in rows)]:
        print("  ".join(cell.ljust(width) for cell, width in zip(cells, widths)).rstrip())


def report_differences(result):
    if result["differences"]:
        print("Valori scritti nei file ma non attivi:")
        table(result["differences"], [("name", "IMPOSTAZIONE"), ("active", "ATTIVO"), ("file", "NEL FILE")])


def report(mode, result):
    if mode == "plan":
        facts = result["facts"]
        print(f"Contenitore {result['container']['name']} {result['container']['cid'][:12]}, "
              f"PostgreSQL {result['version'] // 10000}.{result['version'] % 10000}")
        print(f"Macchina: memoria {facts['memoryTotal'] // sizing.MIB} MiB, libera "
              f"{facts['memoryAvailable'] // sizing.MIB} MiB, CPU {facts['cpus']}, disco del WAL libero "
              f"{facts['walDiskFree'] // sizing.GIB} GiB, tipo di disco {facts['storage']}, "
              f"lz4 {'disponibile' if 'lz4' in facts['walCompressionMethods'] else 'assente'}")
        rows = [dict(row, effect="riavvio" if row["restart"] else "subito" if row["changed"] else "-")
                for row in result["settings"]]
        table(rows, [("name", "IMPOSTAZIONE"), ("current", "ATTUALE"), ("proposed", "PROPOSTO"),
                     ("effect", "EFFETTO"), ("reason", "MOTIVO")])
        print("In corso adesso: " + (", ".join(result["activity"]) or "niente"))
        report_differences(result)
        for title, key in (("PROBLEMA", "problems"), ("AVVISO", "warnings")):
            for reason in result[key]:
                print(f"{title} {explained(reason)}")
        result = {key: result[key] for key in ("status", "planSha256", "problems", "warnings")}
    elif mode == "verify":
        table(result["settings"], [("name", "IMPOSTAZIONE"), ("expected", "ATTESO"),
                                   ("effective", "EFFETTIVO"), ("matches", "UGUALE")])
        report_differences(result)
        result = {key: result[key] for key in ("status", "configurationUnchanged")}
    elif mode == "close":
        report_differences(result)
    for name in result.get("checksNotApplicable", []):
        print("AVVISO " + explained("BATCH_CHECK_NOT_APPLICABLE:" + name))
    print(json.dumps(result, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("plan")
    for mode in ("apply", "restart", "verify", "rollback", "close"):
        command = sub.add_parser(mode)
        command.add_argument("--plan-sha256", required=True)
        if mode == "rollback":
            command.add_argument("--restart", action="store_true", help="approve the restart, when one is needed")
    args = parser.parse_args(argv)
    try:
        require(sys.platform == "linux" and os.geteuid() == 0 and sys.flags.isolated, "ROOT_ISOLATED_REQUIRED")
        os.umask(0o077)
        commit = os.environ.get("OUF_POSTGRES_TUNING_COMMIT", "")
        require(re.fullmatch(r"[0-9a-f]{40}", commit), "INVALID_COMMIT")
        digest = getattr(args, "plan_sha256", None)
        require(digest is None or re.fullmatch(r"[0-9a-f]{64}", digest), "INVALID_PLAN_DIGEST")
        custody(args.profile)
        require(not stat.S_IMODE(args.profile.stat().st_mode) & 0o077, "PRIVATE_PROFILE_REQUIRED")
        raw = args.profile.read_bytes()
        cfg = load_profile(raw)
        private_dir(cfg["receipts"])
        held = lock(cfg["receipts"])
        releases = nullcontext()
        if "executorRoot" in cfg and args.mode not in ("plan", "verify"):
            # A module release in progress and a database restart exclude each other.
            releases = identity.release_locks([dict(executorRoot=cfg["executorRoot"])])
        with releases:
            result = run(Tuning(cfg, sha(raw), commit, Host(cfg)), args.mode, digest,
                         getattr(args, "restart", False))
        os.close(held)
        report(args.mode, result)
        return int(result["status"] in ("HELD", "DIFFERENT"))
    except Held as error:
        print(explained(str(error)), file=sys.stderr)
        told = {key: value for key, value in vars(error).items() if key.startswith("restarted")}
        if any(told.values()):
            print("Durante questo comando PostgreSQL e' stato riavviato" +
                  (" da altri." if told["restartedByOthers"] else "."), file=sys.stderr)
        print(json.dumps(dict(status="HELD", reason=str(error), **told)))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"profilo, percorso o risposta in un formato inatteso ({type(error).__name__})", file=sys.stderr)
        print(json.dumps(dict(status="HELD", reason="INPUT_OR_FORMAT")))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
