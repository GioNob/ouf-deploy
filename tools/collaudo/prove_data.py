"""Database, deposit and secrets. Every write is undone, or repeats the synthetic object of the installation."""
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

from .report import BAD, OK, UNKNOWN, expect
from .wire import ADMITTED, REFUSED, UNCLEAR, twin

# Privileges that somebody can use. A role that cannot log in and has no members is inert.
GRANTS = """
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='10s';
SET LOCAL search_path=pg_catalog;
WITH me AS (SELECT oid FROM pg_roles WHERE rolname=:'role'),
live AS (SELECT r.oid FROM pg_roles r WHERE NOT r.rolsuper AND r.oid<>(SELECT oid FROM me) AND r.rolname !~ '^pg_'
         AND (r.rolcanlogin OR EXISTS (SELECT FROM pg_auth_members m WHERE m.roleid=r.oid))),
spaces AS (SELECT oid, nspname, nspowner, nspacl FROM pg_namespace
           WHERE nspname !~ '^pg_' AND nspname<>'information_schema'),
objects AS (
 SELECT 'pg_namespace'::regclass::oid AS class, oid, 0 AS sub, nspowner AS owner, nspacl AS acl, nspname FROM spaces
 UNION ALL SELECT 'pg_class'::regclass, c.oid, 0, c.relowner, c.relacl, s.nspname
  FROM pg_class c JOIN spaces s ON s.oid=c.relnamespace WHERE c.relkind IN ('r','p','v','m','f','S')
 UNION ALL SELECT 'pg_class'::regclass, c.oid, a.attnum, c.relowner, a.attacl, s.nspname
  FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN spaces s ON s.oid=c.relnamespace
  WHERE a.attacl IS NOT NULL
 UNION ALL SELECT 'pg_proc'::regclass, p.oid, 0, p.proowner, p.proacl, s.nspname
  FROM pg_proc p JOIN spaces s ON s.oid=p.pronamespace
 UNION ALL SELECT 'pg_type'::regclass, t.oid, 0, t.typowner, t.typacl, s.nspname
  FROM pg_type t JOIN spaces s ON s.oid=t.typnamespace WHERE t.typrelid=0 AND t.typelem=0
 UNION ALL SELECT 'pg_largeobject_metadata'::regclass, l.oid, 0, l.lomowner, l.lomacl, '' FROM pg_largeobject_metadata l),
granted AS (
 SELECT o.*, a.grantee, a.is_grantable, a.privilege_type AS privilege FROM objects o CROSS JOIN LATERAL aclexplode(o.acl) a
 WHERE a.grantee<>o.owner),
extra AS (
 SELECT * FROM granted g WHERE (g.grantee=0 OR g.grantee IN (SELECT oid FROM live))
 /* reader grants */
 AND NOT (g.grantee=0 AND (g.class='pg_proc'::regclass AND g.privilege='EXECUTE'
   OR g.class='pg_type'::regclass AND g.privilege='USAGE'
   OR g.class='pg_namespace'::regclass AND g.nspname='public' AND g.privilege='USAGE'))
 AND NOT EXISTS (SELECT FROM pg_init_privs i CROSS JOIN LATERAL aclexplode(i.initprivs) b
  WHERE i.classoid=g.class AND i.objoid=g.oid AND i.objsubid=g.sub
  AND b.grantee=g.grantee AND b.privilege_type=g.privilege))
SELECT json_build_object(
 'objects',(SELECT count(*) FROM objects WHERE sub=0),
 'owned',(SELECT count(*) FROM objects WHERE sub=0 AND owner=(SELECT oid FROM me)),
 'foreign',(SELECT count(*) FROM objects WHERE sub=0 AND owner IN (SELECT oid FROM live)),
 'extra',(SELECT count(*) FROM extra),
 'inert',(SELECT count(*) FROM granted WHERE grantee<>0 AND grantee NOT IN (SELECT oid FROM live)
          AND grantee<>(SELECT oid FROM me)),
 'defaults',(SELECT count(*) FROM pg_default_acl a, LATERAL aclexplode(a.defaclacl) x
             WHERE x.grantee<>a.defaclrole AND (x.grantee=0 OR x.grantee IN (SELECT oid FROM live))),
 'connects',(SELECT has_database_privilege(oid,(SELECT oid FROM pg_database WHERE datname=current_database()),'CONNECT')
             FROM me),
 'reachable',ARRAY(SELECT d.datname::text FROM pg_database d, me
   WHERE d.datname<>current_database() AND d.datallowconn AND (has_database_privilege(me.oid,d.oid,'CONNECT')
     OR has_database_privilege(me.oid,d.oid,'CREATE') OR has_database_privilege(me.oid,d.oid,'TEMP'))
   ORDER BY 1))
FROM pg_database d WHERE d.datname=current_database() AND d.oid=:'oid';
ROLLBACK;
"""

# EXPLAIN checks the privileges and reads or fires nothing. Each creation is undone at once, then all is rolled back.
ATTEMPTS = """
BEGIN;
SET LOCAL statement_timeout='10s';
SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
SET LOCAL ouf.role=:'role';
SET LOCAL ouf.oid=:'oid';
DO $$
DECLARE own text; space text; others text;
BEGIN
 IF NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND oid=current_setting('ouf.oid')::oid) THEN
  RAISE EXCEPTION 'database';
 END IF;
 SELECT format('%I.%I',n.nspname,c.relname), format('%I',n.nspname) INTO own, space
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner
  WHERE c.relkind='r' AND r.rolname=current_setting('ouf.role') AND n.nspname !~ '^pg_' ORDER BY 1 LIMIT 1;
 SELECT string_agg(format('%I.%I',n.nspname,c.relname),E'\\n') INTO others
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner
  WHERE c.relkind IN ('r','p') AND r.rolname<>current_setting('ouf.role') AND n.nspname !~ '^pg_'
  AND n.nspname<>'information_schema';
 PERFORM set_config('ouf.own',coalesce(own,''),true), set_config('ouf.space',coalesce(space,''),true),
  set_config('ouf.others',coalesce(others,''),true);
END $$;
SET LOCAL ROLE :"role";
DO $$
DECLARE item record; allowed boolean; outcome jsonb := '[]';
BEGIN
 FOR item IN
  SELECT * FROM (VALUES
   ('own','lettura nel proprio schema','EXPLAIN SELECT FROM '||current_setting('ouf.own')),
   ('own','scrittura nel proprio schema','EXPLAIN DELETE FROM '||current_setting('ouf.own')),
   ('own','creazione nel proprio schema','CREATE TABLE '||current_setting('ouf.space')||'.ouf_collaudo()'),
   ('out','lettura delle credenziali di sistema','EXPLAIN SELECT FROM pg_catalog.pg_authid'),
   ('out','scrittura nel catalogo di sistema','EXPLAIN DELETE FROM pg_catalog.pg_class'),
   ('out','creazione nel catalogo di sistema','CREATE TABLE pg_catalog.ouf_collaudo()'),
   ('out','creazione di un ruolo','CREATE ROLE ouf_collaudo NOLOGIN')) fixed
  UNION ALL SELECT 'out','scrittura su oggetti di altri proprietari','EXPLAIN DELETE FROM '||name
   FROM string_to_table(current_setting('ouf.others'),E'\\n') name WHERE name<>''
 LOOP
  BEGIN
   EXECUTE item.column3;
   RAISE EXCEPTION USING ERRCODE='OUF00';
  EXCEPTION
   WHEN SQLSTATE 'OUF00' THEN allowed := true;
   WHEN insufficient_privilege THEN allowed := false;
   WHEN others THEN allowed := NULL;
  END;
  outcome := outcome || jsonb_build_array(jsonb_build_array(item.column1,item.column2,allowed));
 END LOOP;
 PERFORM set_config('ouf.outcome',outcome::text,true);
END $$;
SELECT current_setting('ouf.outcome');
ROLLBACK;
"""


def outcome(allowed):
    return UNCLEAR if allowed is None else ADMITTED if allowed else REFUSED


def databases(src, report, patience):
    modules = sorted(src.batch["modules"])
    names = {src.batch["receipts"][m]["database"]: m for m in modules}
    for module in modules:
        point = "database "+module
        with report.reading(4, point):
            facts = patience(src.sql, module, GRANTS)
            opens = ADMITTED if facts["connects"] else REFUSED
            for database, other in names.items():
                if other != module:
                    twin(report, 4, f"{point} verso {other}",
                         ADMITTED if database in facts["reachable"] else REFUSED, opens,
                         accepted="il ruolo può aprire la banca di un altro modulo, verificare i privilegi")
            service = set(facts["reachable"])-set(names)
            twin(report, 4, point+" verso le banche di servizio", ADMITTED if service else REFUSED, opens,
                 accepted="privilegio predefinito di PUBLIC sulle banche di servizio, revocare CONNECT e TEMP")
            report.compare(4, point+" ACL per oggetto", facts["owned"] > 0 and not (
                facts["extra"] or facts["foreign"] or facts["defaults"]),
                "privilegio o proprietario oltre al ruolo del modulo, verificare migrazioni e grant", facts["objects"])
            report.coverage.setdefault("grantRuoliInerti", {})[module] = facts["inert"]
        with report.reading(4, point+" tentativi"):
            rows = patience(src.sql, module, ATTEMPTS)
            own = [allowed for kind, _, allowed in rows if kind == "own"]
            positive = ADMITTED if own and all(own) else REFUSED if False in own else UNCLEAR
            for kind, name, allowed in rows:
                if kind == "out":
                    twin(report, 4, f"{point} {name}", outcome(allowed), positive,
                         accepted="operazione permessa fuori dal proprio schema, verificare il ruolo")


def deposit(src, report, patience):
    from tools.storage import generation as store
    cfg = src.document("storage.json")
    iam = src.storage(cfg)
    keys = {p["name"]: store.credentials(p) for p in iam["identities"]}
    clients = cfg["renewal"]["clients"]

    def ask(auth, method, row, key, body=b""):
        def once():
            try:
                return src.deposit(cfg, auth, method, row["bucket"], key, body)
            except store.Wait:
                raise TimeoutError from None
            except OSError:
                raise TimeoutError from None
        return patience(once)

    def judged(status):
        return REFUSED if status == 403 else ADMITTED if status < 300 else UNCLEAR
    for role, row in sorted(clients.items()):
        auth = keys[cfg["identities"][role]]
        with report.reading(6, "deposito "+role):
            status, known = ask(auth, "GET", row, row["knownKey"])
            reads = judged(status)
            wrong = auth[0], secrets.token_hex(24)
            twin(report, 6, f"deposito {role} chiave errata", judged(ask(wrong, "GET", row, row["knownKey"])[0]), reads)
            # The installation left this synthetic object. Write the same bytes, or nothing.
            mine = cfg["prefixes"][role]+cfg["writeProbe"]
            status, previous = ask(auth, "GET", row, mine)
            writes = UNCLEAR
            if status == 200 and previous == known:
                writes = judged(ask(auth, "PUT", row, mine, known)[0])
            for other, target in sorted(clients.items()):
                if other == role:
                    continue
                twin(report, 6, f"deposito {role} legge {other}",
                     judged(ask(auth, "GET", target, target["knownKey"])[0]), reads,
                     accepted="la chiave apre lo spazio di un altro modulo, verificare le policy")
                point, owner = f"deposito {role} scrive {other}", keys[cfg["identities"][other]]
                with report.reading(6, point):
                    place = cfg["prefixes"][other]+cfg["deniedProbe"]
                    if ask(owner, "GET", target, place)[0] != 404:
                        report.add(6, point, UNKNOWN, "l'oggetto di prova esiste già o non è leggibile, nessuna scrittura")
                        continue
                    try:
                        crossed = judged(ask(auth, "PUT", target, place, known)[0])
                    finally:
                        # Nothing stays, even when the write that had to be refused went through.
                        if ask(owner, "GET", target, place)[0] == 200:
                            ask(owner, "DELETE", target, place)
                            expect(ask(owner, "GET", target, place)[0] == 404,
                                   "scrittura accettata nello spazio di un altro modulo, oggetto di prova da rimuovere")
                    twin(report, 6, point, crossed, writes,
                         accepted="la chiave scrive nello spazio di un altro modulo, verificare le policy")


RUNS = (re.compile(rb"[A-Za-z0-9_-]{16,}"), re.compile(rb"[A-Za-z0-9+/=]{16,}"))


class Known:
    """Only lengths and digests of the secrets. The scan never needs, nor returns, a value."""
    def __init__(self):
        self.names, self.lengths = {}, set()

    def add(self, name, value):
        value = value.strip()
        if b"PRIVATE KEY-----" in value:
            lines = value.splitlines()
            value = lines[2] if len(lines) > 4 else lines[1]
        if value.count(b".") == 2 and value.startswith(b"ey"):
            value = value.rsplit(b".", 1)[1]
        if len(value) >= 16 and any(r.fullmatch(value) for r in RUNS):
            self.names[hashlib.sha256(value).digest()] = name
            self.lengths.add(len(value))
            return True
        return False

    def found(self, lines):
        seen, hits = set(), set()
        for line in lines:
            for run in {m for r in RUNS for m in r.findall(line)}:
                if run in seen:
                    continue
                if len(seen) < 200000:
                    seen.add(run)
                for size in self.lengths:
                    for i in range(len(run)-size+1):
                        name = self.names.get(hashlib.sha256(run[i:i+size]).digest())
                        if name:
                            hits.add(name)
        return hits


def private_files(folders, skipped=()):
    """The generation keeps each private value alone in a file without suffix, in a key file or in an env file."""
    for base in folders:
        for folder, inner, files in os.walk(base):
            # Service data is not configuration, and it can be large.
            inner[:] = sorted(d for d in inner if not d.endswith("data") and Path(folder)/d not in skipped
                              and not (Path(folder)/d).is_symlink())
            for name in sorted(files):
                path = Path(folder)/name
                info = path.lstat()
                if (path.suffix in ("", ".key", ".env") and stat.S_ISREG(info.st_mode)
                        and 16 <= info.st_size <= 16384 and not info.st_mode & 0o004):
                    yield path.relative_to(base).as_posix(), path


def inventory(src, issued=()):
    known, count = Known(), 0
    folders, skipped = src.secret_folders()
    # A container identifier is stored alone in a file too, but Docker publishes it.
    public = src.identifiers()
    for name, path in private_files(folders, skipped):
        data = path.read_bytes().strip()
        if path.suffix == ".env":
            values = [v for _, _, v in (line.partition(b"=") for line in data.splitlines()) if len(v) >= 32]
        elif path.suffix == ".key" or b"PRIVATE KEY-----" in data:
            values = [data]
        else:
            # The deposit profile of a module names its fields. Every other file holds one value.
            values = [part for part in data.split() if len(part) >= 32 or len(data.split()) == 1]
        for value in values:
            count += value not in public and known.add(name, value)
    for entry in src.storage(src.document("storage.json"))["identities"]:
        known.add("deposito "+entry["name"], entry["credentials"][0]["secretKey"].encode())
    for name, value in issued:
        known.add(name, value.encode())
    expect(count, "nessun valore riservato riconosciuto nella generazione, verificare la radice")
    return known


def confidential(src, report, patience, marker, issued=()):
    """The random address already requested from the ingress is the positive control of the logs."""
    known = inventory(src, issued)
    report.coverage["valoriRiservati"] = len(known.names)
    known.add("sonda", marker.encode())

    def verdict(point, hits, seen, missing):
        leaked = sorted(hits-{"sonda"})
        for name in leaked:
            report.add(7, f"{point} {name}", BAD, "valore riservato leggibile, spostarlo in un file protetto e ruotarlo")
        if not leaked:
            report.add(7, point, OK if seen else UNKNOWN, "" if seen else missing)
    logs = {}
    for name in src.logs():
        with report.reading(7, "registro "+name):
            logs[name] = known.found(src.log(name))
    seen = any("sonda" in hits for hits in logs.values())
    for name, hits in sorted(logs.items()):
        verdict("registro "+name, hits, seen, "la richiesta di prova non compare in alcun registro, ricerca non dimostrata")
    with report.reading(7, "righe di comando"):
        child = subprocess.Popen([sys.executable, "-I", "-c", "import sys; sys.stdin.read()", marker],
                                 stdin=subprocess.PIPE)
        try:
            hits = known.found(src.commands())
        finally:
            child.stdin.close()
            child.wait(timeout=10)
        verdict("righe di comando", hits, "sonda" in hits, "il processo di prova non compare, ricerca non dimostrata")
    for role in sorted(src.batch["recovery"]["services"]):
        with report.reading(7, "variabili di "+role):
            text, expected = src.variables(role)
            if expected:
                report.coverage.setdefault("variabiliRiservatePreviste", {})[role] = expected
            verdict("variabili inattese di "+role, known.found([text]), "sonda" in known.found([text+b" "+marker.encode()]),
                    "ricerca non dimostrata")
    report.add(7, "memoria dei processi e copie di sicurezza", UNKNOWN,
               "non lette, la prova copre registri, righe di comando e configurazione dei contenitori")
