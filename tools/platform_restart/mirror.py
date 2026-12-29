"""One D-141 handoff for the weekly job and the sealed D-229 archive."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import uuid

from .identity import digest
from .profile import HEX, Held, unique
if __package__ == "platform_restart":
    from . import renewal_state as state
else:
    from ..site_profile import renewal_state as state


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def load(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def approved(peer):
    # Re-read both immutable D-213 inputs, including the independent plan,
    # even in the boot archive which does not ship the instance installer.
    stamp = peer["planSha256"]
    require(HEX.fullmatch(stamp), "INSTANCE_RECEIPT_MISMATCH")
    root = Path(peer["journal"]) / ("instance-" + stamp)
    body = load(root/"plan.json")
    return (load(root/"receipt.json") == peer and digest(body) == stamp
            and body["operation"] == "postgres-instance" and HEX.fullmatch(peer["postgresCid"])
            and peer == dict(body, status="READY", planSha256=stamp,
                             postgresCid=peer["postgresCid"], system=peer["system"])
            and peer["system"] != body["sourceSystem"] and peer["postgresCid"] != body["sourceCid"])


def base(tenant, pin):
    identity = uuid.uuid5(uuid.NAMESPACE_URL, f"urn:ouf:d213:{tenant}:{pin}")
    catalog = dict(publicationSetId=str(identity), version="1", turtle="", valueMaps=[])
    return catalog, dict(epoch=1, catalogHash="sha256:"+digest(catalog), mirrorManifestSha256=pin)


def file_hash(path):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size, "File OntoPiA mancante o non regolare")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(directory):
    require(directory.resolve() == directory and directory.is_dir(), "Percorso snapshot non regolare")
    pin = file_hash(directory / "manifest.json")
    m = load(directory / "manifest.json")
    require(m["formatVersion"] == 2 and re.fullmatch("[0-9a-f]{40}", m["commit"]) and m["files"]
            and m["topConceptLinksPreserved"] is True, "Commit o formato OntoPiA discordante")
    require({p.name for p in directory.iterdir()} <= {"manifest.json", "resources.json", "closure.json",
                                                       "LICENSE", "label-sources"}, "Materiali estranei al mirror")
    for name, expected in (("resources.json", m["artifactSha256"]), ("closure.json", m["closureSha256"])):
        require(file_hash(directory / name) == expected, "Impronta OntoPiA discordante " + name)
    labels = directory / "label-sources"
    require(not labels.is_symlink() and (not labels.exists() or labels.is_dir()), "Sorgenti storiche non regolari")
    sources = {}
    for path in labels.rglob("*"):
        require(not path.is_symlink(), "Link nelle sorgenti storiche")
        if not path.is_dir():
            key = path.relative_to(labels).as_posix()
            sources[key] = file_hash(path)
            require(sources[key] == m["files"].get(key), "Sorgente storica discordante")
    return dict(commit=m["commit"], manifestSha256=pin, licenseSha256=file_hash(directory/"LICENSE"),
                labelsSha256=digest(sources))


def local(batch, sql, *variables, timeout=20):
    """Local peer only, pinned to the D-213 instance, database and owner."""
    peer, r = batch["instanceReceipt"], batch["receipts"]["semantic"]
    cid = peer["postgresCid"]
    require(approved(peer)
            and r["status"] == "CREATED" and r["module"] == "semantic"
            and r["postgresCid"] == cid and r["system"] == peer["system"]
            and r["instanceSha256"] == peer["planSha256"] and HEX.fullmatch(r["planSha256"])
            and all(re.fullmatch("[a-z_][a-z0-9_]{0,62}", r[k]) for k in ("database", "role")),
            "Ricevuta Semantic diversa")
    args = ["/usr/bin/docker", "--host", "unix://" + peer["dockerSocket"], "exec", "-i", "-u", "postgres",
            cid, "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-h", "/var/run/postgresql"] + ["-d", r["database"]]
    for arg in (*variables, "system="+str(peer["system"]), "marker=module-bootstrap/"+r["planSha256"],
                "db="+r["database"], "owner="+r["role"], "oid="+str(r["databaseOid"]), "rid="+str(r["roleOid"])):
        args.extend(["-v", arg])
    guard = """
    begin;
    set local search_path=pg_catalog,ouf_sem;
    set local lock_timeout='3s';
    set local statement_timeout='5s';
    select 1/count(*) from pg_database d join pg_roles r on r.oid=d.datdba
      where d.datname=current_database() and d.datname=:'db' and d.oid=:'oid'
      and r.oid=:'rid' and r.rolname=:'owner' and not r.rolsuper
      and shobj_description(r.oid,'pg_authid')=:'marker'
      and (select system_identifier from pg_control_system())=:'system';
    """
    result = subprocess.run(args, input=(guard+sql+"\ncommit;").encode(), timeout=timeout,
                            capture_output=True, check=True)
    return result.stdout.strip().splitlines()


def quiet(batch):
    # No query text, relation names, user identities, payloads or row counts.
    names = [m["generation"]["database"] for m in batch["modules"].values()]
    return local(batch, """
        select not exists(select from pg_stat_activity where pid<>pg_backend_pid()
          and datname=any(string_to_array(:'names',',')) and backend_type='client backend'
          and state is distinct from 'idle');
        """, "names="+",".join(names), timeout=5) == [b"1", b"t"]


# The same quiescence predicate and ordinary confirmation as A2 D-141.
# BEGIN, confirmation and ACTIVATE either all commit or all disappear. An
# unknown commit outcome is reconciled against the immutable activation event.
TRANSITION = """
select exists(select from ouf_sem.discovery_frame f
 join ouf_sem.discovery_frame_event e on e.generation=f.generation-1
 where f.generation=:'g'::bigint+1 and f.configuration_digest=:'target'
 and f.state='ACTIVE' and not f.urgent and e.action='ACTIVATE'
 and e.configuration_digest=:'target' and e.decision_ref=:'decision') as done
\\gset
\\if :done
select true;
\\else
select 1/count(*) from (select from ouf_sem.discovery_frame
 where generation=:'g' and configuration_digest=:'old' and state='ACTIVE' and not urgent for update) locked;
select 1/ouf_sem.begin_discovery_drain(:'g',60,:'decision')::int;
update ouf_sem.discovery_frame set state='DRAINED' where generation=:'g' and state='DRAINING'
 and not urgent and case when ouf_sem.discovery_quiescent() then deadline>clock_timestamp() else false end;
select 1/ouf_sem.activate_discovery_frame(:'g',:'target',:'decision')::int;
select true;
\\endif
"""


def activate(batch, old, target, generation):
    require(all(HEX.fullmatch(v) for v in (old, target))
            and type(generation) is int and generation >= 0, "Frame inatteso")
    decision = digest([batch["ontopia"], generation, old, target])
    result = local(batch, 'set local role :"owner";\n'+TRANSITION, "old="+old, "target="+target,
                   "g="+str(generation), "decision="+decision)
    require(result in ([b"1", b"t"], [b"1"]*4+[b"t"]), "Attivazione non confermata")


def active_frame(batch, active):
    # Serialize with an in-flight ACTIVATE whose reply was lost.
    result = local(batch, """
        set local role :"owner";
        select exists(select from ouf_sem.discovery_frame where state='ACTIVE' and not urgent
          and generation=:'g' and configuration_digest=:'frame' for update);
        """, "g="+str(active["frameGeneration"]), "frame="+active["frame"])
    require(result in ([b"1", b"t"], [b"1", b"f"]), "Frame non verificato")
    return result[-1] == b"t"


def current_publication(batch, frame, proof):
    # The expensive two-snapshot proof is read outside both platform locks.
    # This final bounded read fences a concurrent activation or publication.
    sql = """
    set local role :"owner";
    select exists(select from ouf_sem.discovery_frame f
      cross join ouf_sem.row_model_live_catalog l
      join ouf_sem.row_model_catalog_outbox o using(tenant_id,epoch,publication_set_id)
      join ouf_sem.semantic_publication_set p using(publication_set_id)
      where f.configuration_digest=:'frame' and f.generation=:'g' and f.state='ACTIVE' and not f.urgent
        and l.tenant_id=:'tenant' and l.epoch=:'epoch' and l.publication_set_id=:'publication'
        and o.catalog_hash=:'catalog' and 'sha256:'||o.generation=:'generation'
        and o.state=:'event_state' and o.event_id=:'event' and p.status='PUBLISHED'
        and exists(select from ouf_sem.codelist_v2_run b
                   where b.tenant_id=l.tenant_id and b.publication_set_id=:'release' and b.id=:'run'
                     and b.is_current and b.includes_v3 and b.serving and b.state='DONE'
                     and b.generation='sha256:'||o.generation)
        and not exists(select from ouf_sem.semantic_publication_set
                       where status='PUBLISHED' and publication_no>p.publication_no)
        and not exists(select from ouf_sem.row_model_live_catalog
                       where tenant_id=l.tenant_id and epoch>l.epoch));
    """
    return local(batch, sql, "tenant="+batch["ontopia"]["tenant"], "frame="+frame,
                 "g="+str(proof["frameGeneration"]), "publication="+proof["publicationSetId"],
                 "epoch="+str(proof["epoch"]), "catalog="+proof["catalogHash"],
                 "generation="+proof["generation"], "event="+proof["eventId"],
                 "event_state="+proof["eventState"], "release="+proof["releaseSetId"],
                 "run="+proof["run"], timeout=5) == [b"1", b"t"]


def selector_bytes(directory, pins):
    # The site root is a validated absolute path. Escape Windows fixture paths too.
    def path(value):
        return str(value).replace("\\", "\\\\")
    return (f"ouf.semantic.providers.ontopia-mirror.manifest-sha256={directory.name}\n"
            f"ouf.semantic.providers.ontopia-mirror.snapshot-directory={path(directory)}\n"
            f"ouf.semantic.row-model.remote.release-file={path(pins)}\n").encode("ascii")


def target(row):
    return row["active"] if row["reason"] == "RETURN" else row["candidate"]["inventory"]


def rollback(row, now):
    require(row["reason"] == "SWITCH", "Ritorno inatteso")
    return dict(row, before=None, baseEpoch=row["baseEpoch"]+1) | state.stamp("WAITING", "RETURN", 0, now)


def selection(root, batch, item, epoch):
    """Derive both Spring inputs from the same manifest and base catalog."""
    folder = root/"ontopia-updates"
    initial = batch["ontopia"]["policy"]["manifestSha256"]
    pin = item["manifestSha256"]
    require(HEX.fullmatch(pin), "Impronta inattesa")
    directory = (root/"ontopia" if pin == initial else folder)/pin
    pins = folder/f"pins-{epoch}.json"
    _, catalog = base(batch["ontopia"]["tenant"], initial)
    record = dict(catalog, epoch=epoch, mirrorManifestSha256=pin)
    selector = folder/"current.properties"
    require(selector.resolve() == selector and pins.resolve() == pins, "Selettore non regolare")
    return directory, pins, record, selector, selector_bytes(directory, pins)


def selected(root, batch, item, epoch):
    _, pins, record, selector, raw = selection(root, batch, item, epoch)
    if epoch == 1:
        return not selector.exists() and item["manifestSha256"] == batch["ontopia"]["policy"]["manifestSha256"]
    return selector.read_bytes() == raw and load(pins) == record


def select(root, batch, row, before, gid, transition=None):
    """Persist intent before commit. Replay ACTIVATE even if the selector exists."""
    active, candidate = row["active"], row["candidate"]
    returning = row["reason"] == "RETURN"
    require(returning or row["reason"] == "SWITCH", "Transizione inattesa")
    old, new = (candidate, active) if returning else (active, candidate)
    epoch = row["baseEpoch"]
    require(epoch == active["baseEpoch"]+1+int(returning), "Epoca inattesa")
    item = target(row)
    directory, pins, record, selector, raw = selection(root, batch, item, epoch)
    require(all(item[k] == v for k,v in inventory(directory).items()), "Copia cambiata")
    if pins.exists():
        require(load(pins) == record, "Pin di avvio cambiati")
    else:
        state.save(pins, record, reader_gid=gid)
    if not row.get("before"):
        require(before, "Identita di avvio assente")
        row = dict(row, before=before)
        state.save(selector.parent/"release.json", row, reader_gid=gid)
    (transition or activate)(batch, old["frame"], new["frame"], active["frameGeneration"]+int(returning))
    if not selector.exists() or selector.read_bytes() != raw:
        state.save_bytes(selector, raw, reader_gid=gid)
    return row


def ordered(ctl, step, report, started):
    """Called after PostgreSQL readiness, under the receipt and A2 locks."""
    cfg = ctl.cfg
    spec = cfg["recovery"]["ontopia"]
    root = Path(spec["root"])
    folder = root/"ontopia-updates"
    receipt = folder/"release.json"
    selector = folder/"current.properties"
    if not receipt.exists():
        # D-229 is installed just before initialization of the weekly timer.
        require(not selector.exists(), "Selettore senza ricevuta")
        return False
    require(receipt.resolve() == receipt and receipt.stat().st_size <= 16384, "Ricevuta inattesa")
    row = load(receipt)
    if row["reason"] not in ("SWITCH", "RETURN"):
        return False
    batch = load(root/"servizi/live/d213.json")
    g = cfg["generation"]
    name = step["containerName"]
    peer = batch["instanceReceipt"]
    require(digest(batch) == spec["batchSha256"] and row["binding"] == digest(batch["ontopia"])
            and batch["modules"]["semantic"]["container"] == name
            and peer["postgresCid"] == g["active"][g["roles"]["postgres"]]
            and peer["dockerSocket"] == cfg["dockerSocket"]
            and file_hash(root/"servizi/live/semantic.properties") == batch["ontopia"]["propertiesSha256"],
            "Generazione cambiata")
    gid = receipt.stat().st_gid
    if row["reason"] == "SWITCH":
        try:
            old = active_frame(batch, row["active"])
        except subprocess.SubprocessError:
            raise TimeoutError from None
        if old:
            # Until commit the selector is unchanged. Let the timer drain
            # discovery when the previous worker is actually running again.
            active = row["active"]
            require(selected(root, batch, active, active["baseEpoch"]), "Selettore precedente cambiato")
            row.pop("before", None)
            row.pop("baseEpoch")
            row.update(state.stamp("WAITING", "PREPARED", 0, state.clock()))
            state.save(receipt, row, reader_gid=gid)
            return False

    def current():
        plan = ctl.plan("start", recovering=name)
        if plan["reasons"]:
            raise Held(plan["reasons"][0][0])
        return next(s for s in plan["steps"] if s["containerName"] == name)

    while True:
        ctl.allow_start()
        observed = step["observation"]
        try:
            row = select(root, batch, row, observed["startedAt"], gid)
        except subprocess.SubprocessError:
            raise TimeoutError from None
        if observed["running"] and row["before"] == observed["startedAt"]:
            ctl.level("stop", [step], report, {}, {}, set())
            step = current()
        try:
            ctl.level("start", [step], report, {}, {}, started)
            return True
        except Held as error:
            if row["reason"] != "SWITCH" or str(error) not in (
                    "READINESS_NOT_UP", "READINESS_TIMEOUT", "APPLICATION_EXITED", "LEVEL_TIMEOUT"):
                raise
            ctl.allow_start()
            step = current()
            row = rollback(row, state.clock())
            state.save(receipt, row, reader_gid=gid)
            report["events"].append(dict(container=name, operation="ontopia", outcome="RETURN"))
