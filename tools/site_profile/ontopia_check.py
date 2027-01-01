"""Read-only checks on the receipted D-213 databases. No direct writes or replay of CSV commands."""
import argparse
from datetime import date
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from tools.module_release import contract, postgres
from tools.row_model_profiles import load, require
from .ontopia import CITIES, ONTO, base, file_hash, hash_json, received, snapshot


IDENTITY = r"""
begin isolation level repeatable read read only;
set local statement_timeout='55s';
select exists(select from pg_database d join pg_roles r on r.oid=d.datdba
 where current_database()=:'database' and d.datname=current_database()
 and d.oid=:'oid' and r.oid=:'rid' and r.rolname=:'owner'
 and shobj_description(r.oid,'pg_authid')=:'marker'
 and current_user<>r.rolname and not pg_has_role(current_user,r.oid,'MEMBER')
 and not (select rolsuper from pg_roles where rolname=current_user)) as target
\gset
\if :target
"""

HEAD = """
with head as (
 select publication_set_id,publication_no from ouf_sem.semantic_publication_set
 where status='PUBLISHED' order by publication_no desc limit 1
), live as (
 select l.*,o.catalog_hash,o.state,o.last_error,o.generation,o.event_id,o.destination_hash
 from ouf_sem.row_model_live_catalog l join ouf_sem.row_model_catalog_outbox o
 using(tenant_id,epoch,publication_set_id)
 where l.tenant_id=:'tenant' order by l.epoch desc limit 1
), release as (
 select r.*,p.publication_no from ouf_sem.ontopia_release r join ouf_sem.semantic_publication_set p using(publication_set_id)
 where p.status='PUBLISHED' order by p.publication_no desc limit 1
), run as (
 -- Semantic moves the indices to the newest publication, including one made by a person.
 -- Until then those of the national release serve, if the generation is the same.
 select b.*,b.publication_set_id=h.publication_set_id as newest
 from ouf_sem.codelist_v2_run b cross join head h cross join release r cross join live l
 where b.tenant_id=:'tenant' and b.is_current and (b.publication_set_id=h.publication_set_id
   or b.publication_set_id=r.publication_set_id and b.generation='sha256:'||l.generation)
 order by newest desc limit 1
)
select json_build_object(
 'frame',(select json_build_array(configuration_digest,generation,
     case when state='DRAINING' and deadline<=clock_timestamp() then 'DRAIN_FAILED' else state end,
     urgent) from ouf_sem.discovery_frame),
 'external',exists(select from ouf_sem.discovery_attempt where provider_id<>'ONTOPIA_MIRROR'),
 'head',(select publication_set_id from head),
 'preserved',(select h.publication_no>r.publication_no and exists(
    select from ouf_sem.row_model_live_catalog origin
    join ouf_sem.row_model_catalog_outbox event using(tenant_id,epoch,publication_set_id)
    where origin.tenant_id=l.tenant_id and origin.publication_set_id=r.publication_set_id
      and origin.mirror_hash=r.manifest_sha256 and origin.epoch<l.epoch and event.generation=l.generation)
    and not exists(
      select from ouf_sem.semantic_publication_member required
      join ouf_sem.ontopia_revision owned using(revision_id)
      where required.publication_set_id=r.publication_set_id and not exists(
        select from ouf_sem.semantic_publication_member current_member
        join ouf_sem.artifact_revision v using(revision_id)
        join ouf_sem.artifact_active_revision ar using(artifact_id,revision_id)
        where current_member.publication_set_id=h.publication_set_id
          and current_member.semantic_id=required.semantic_id
          and current_member.revision_id=required.revision_id and v.lifecycle_status='ACTIVE'))
    from head h cross join release r cross join live l),
 'prior_ack',(select o.state='ACKED' and o.publication_set_id=l.publication_set_id
     and o.catalog_hash=l.catalog_hash and o.generation=l.generation and o.destination_hash=l.destination_hash
   from live l join ouf_sem.row_model_catalog_outbox o on o.tenant_id=l.tenant_id and o.epoch<l.epoch
   where o.state<>'BASELINE' order by o.epoch desc limit 1),
 'release',(select json_build_array(manifest_sha256,source_commit,frame_generation,policy_ref,
                                    publication_set_id,namespaces,admission_rules) from release),
 'live',(select row_to_json(live) from live),
 'maps',(select json_agg(json_build_array(m.semantic_id,v.revision_id,v.definition_json)) from head
   join ouf_sem.semantic_publication_member m using(publication_set_id)
   join ouf_sem.artifact_revision v using(revision_id)
   join ouf_sem.artifact_active_revision ar using(artifact_id,revision_id)
   join ouf_sem.semantic_artifact a on a.artifact_id=v.artifact_id and a.semantic_id=m.semantic_id
   where a.artifact_type='VALUE_MAP' and a.retired_at is null and v.lifecycle_status='ACTIVE'),
 'terms',(select json_agg(m.semantic_id order by m.semantic_id) from head
   join ouf_sem.semantic_publication_member m using(publication_set_id)
   join ouf_sem.artifact_revision v using(revision_id)
   join ouf_sem.artifact_active_revision a using(artifact_id,revision_id)
   where v.lifecycle_status='ACTIVE' and exists(
     select from release r join ouf_sem.semantic_publication_member original using(publication_set_id)
     where original.semantic_id=m.semantic_id and original.revision_id=m.revision_id)
   and m.semantic_id in (select json_array_elements_text(:'terms'::json))),
 'run',(select json_build_array(id,generation,state,includes_v3,serving,publication_set_id) from run),
 'schemes',(select json_agg(json_build_object('iri',s.scheme,'version',s.format_version,'state',s.state,
   'reason',s.reason,'hash',s.index_hash,'manifest',convert_from(s.manifest,'UTF8')::json,
   'pages',(select json_agg('sha256:'||encode(sha256(p.content),'hex') order by ordinal)
            from ouf_sem.codelist_v2_page p where p.scheme_id=s.id),
   'samples',case when s.format_version=3 and s.scheme=:'comuni' then
      (select json_agg(json_build_array(c->>'iri',c->'intervals') order by c->>'iri')
       from ouf_sem.codelist_v2_page p cross join lateral
       jsonb_array_elements(convert_from(p.content,'UTF8')::jsonb->'concepts') c
       where p.scheme_id=s.id) end)
   order by s.scheme,s.format_version)
   from run join ouf_sem.codelist_v2_scheme s on s.run_id=run.id
   where s.scheme in (select json_array_elements_text(:'schemes'::json))))
"""

UDP = """
select coalesce(json_agg(distinct leaf->'codelist'),'[]'::json) from ouf_udp.lot_profile p
 join ouf_udp.lot_installation i using(bundle_ref)
 cross join lateral jsonb_array_elements(p.bundle->'include') leaf
 where p.tenant_id=:'tenant' and p.source_id=:'source' and p.bundle_ref=:'bundle'
 and p.enabled and not p.revoked and leaf->'codelist' ? 'rule'
"""
INGESTION = """
select json_build_object(
 'artifacts',(select json_agg(json_build_array(digest,'sha256:'||encode(sha256(content),'hex')))
    from ouf_ingestion.codelist_artifact where tenant=:'tenant' and source_id=:'source' and available),
 'rules',(select json_agg(rule_hash) from ouf_ingestion.codelist_target
    where tenant=:'tenant' and source_id=:'source' and bundle_ref=:'bundle'))
"""


def query(service, receipt, sql, *, observe=None, **values):
    require(re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", service) and receipt["status"] == "CREATED"
            and contract.matches(contract.SHA, receipt["planSha256"]), "Servizio libpq o ricevuta D-213")
    values.update(database=receipt["database"], oid=receipt["databaseOid"], rid=receipt["roleOid"],
                  owner=receipt["role"], marker="module-bootstrap/"+receipt["planSha256"])
    cmd = ["psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose",
           "-d", "service="+service+" sslmode=verify-full connect_timeout=5 client_encoding=UTF8"]
    for k, v in values.items():
        cmd.extend(["-v", k+"="+str(v)])
    try:
        result = subprocess.run(cmd, input=(IDENTITY+sql+";\n\\else\nselect 'WRONG_DATABASE';\n\\endif\nrollback;\n").encode(),
                                capture_output=True, timeout=70)
    except subprocess.TimeoutExpired:
        raise TimeoutError from None
    if observe:
        observe(result.stdout + b"\n" + result.stderr)
    if result.returncode:
        if postgres.reading_denied(result):
            raise ValueError("Configurazione libpq, TLS o accesso rifiutato")
        if postgres.reading_wait(result):
            raise TimeoutError
        raise ValueError("Lettura SQL rifiutata, verificare V55, schema e privilegi SELECT")
    require(result.stdout.strip() != b"WRONG_DATABASE", "Banca, marcatore o ruolo osservatore discordante")
    return json.loads(result.stdout)


class PendingRelease(TimeoutError):
    """The expected D-180 publication has not appeared yet."""


class RejectedCopy(ValueError):
    """Semantic refused this exact candidate in its active frame."""


def wait_for(condition, message):
    if not condition:
        raise TimeoutError(message)


def valid_day(day):
    if day is None:
        return True
    if not isinstance(day, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day):
        return False
    try:
        # LocalDate permits year zero. Validate it in the same Gregorian cycle.
        date.fromisoformat("0400"+day[4:] if day.startswith("0000") else day)
        return True
    except ValueError:
        return False


def samples(rows, today):
    require(rows and len(rows) == len(dict(rows)), "Voci Comuni mancanti o duplicate")
    result = {}
    for iri, intervals in rows:
        # CodelistV2Contract.Anomalies.period counts empty intervals separately.
        # One invalid interval invalidates the whole concept, even beside a valid one.
        usable = []
        for period in intervals:
            start, end = period["from"], period["until"]
            if (not all(valid_day(day) for day in (start, end))
                    or start is not None and end is not None and start > end):
                usable.clear()
                break
            if start is None or start != end:
                usable.append(period)
        if len(usable) != 1:
            continue
        period, = usable
        start, end = period["from"], period["until"]
        if (start is None or start <= today.isoformat()) and (start or end):
            historical = end is not None and end <= today.isoformat()
            result.setdefault("historical" if historical else "current", dict(iri=iri, interval=period))
        if len(result) == 2:
            return result
    raise ValueError("Manca un Comune storico o attuale con intervallo verificabile")


def continuity(active, proof):
    same = active["publicationSetId"] == proof["publicationSetId"]
    require(proof["generation"] == active["generation"] and (
            same and proof["epoch"] == active["epoch"] and proof["catalogHash"] == active["catalogHash"]
            or not same and proof["epoch"] > active["epoch"] and proof["catalogHash"] != active["catalogHash"]),
            "Pubblicazione non in continuità con la copia confermata")


def reconcile(row, tenant, delivery, *, successor=None, current=None):
    policy = delivery["policy"]
    pin = policy["manifestSha256"]
    catalog, installed = base(tenant, delivery["initialManifest"] if successor or current else pin)
    require(not row["external"], "Tentativo discovery esterno")
    wait_for(row["frame"], "Frame")
    returning = delivery.get("returning", False)
    frame = successor["frameGeneration"] + 1 + int(returning) if successor else (current["frameGeneration"] if current else 0)
    if row["frame"] in ([delivery["frame"], frame, state, False] for state in ("DRAINING", "DRAINED")):
        raise TimeoutError("Cambio frame Semantic")
    require(row["frame"] == [delivery["frame"], frame, "ACTIVE", False], "Frame inatteso")
    live = row["live"]
    # Attempts are generation-specific in V58. BLOCKED is retried by
    # Semantic. Only the materialized publication and outbox prove success.
    if successor and not returning and (not row["release"] or row["release"][0] != pin):
        raise PendingRelease("Pubblicazione D-180")
    wait_for(row["release"] and live, "Pubblicazione D-180")
    if successor and "baseEpoch" in delivery:
        wait_for(live["base_epoch"] >= delivery["baseEpoch"] and row["release"][0] == pin,
                 "Passaggio del catalogo alla nuova copia")
    # A failure before D-180 may leave the original publication at the head.
    release_id = row["release"][4]
    retained = returning and release_id == successor.get("releaseSetId", successor["publicationSetId"])
    published = successor.get("publishedFrame", successor["frameGeneration"]) if retained else frame
    if current:
        published = current.get("publishedFrame", frame)
        require(release_id == current.get("releaseSetId", current["publicationSetId"]), "Rilascio cambiato")
    require(row["release"][:4] == [pin, policy["commit"], published, "D-180"] and row["release"][6] == "D-187/v1"
            and row["release"][5] == sorted(p for p in policy["namespaces"] if p.startswith(ONTO)),
            "Pubblicazione estranea")
    # When the candidate never reached admission the outbox records the
    # identical, previously ACKed catalog as BASELINE without emitting an event.
    unchanged = retained and live["state"] == "BASELINE"
    if current and live["state"] == "BASELINE":
        unchanged = current.get("eventState") == "BASELINE" and current["eventId"] == live["event_id"]
    # RowModelOutbox.claim also resumes legacy EXHAUSTED and ordinary BLOCKED.
    require(live["state"] in ("BASELINE", "READY", "CLAIMED", "ACKED", "BLOCKED", "EXHAUSTED")
            and not (live["state"] == "BLOCKED" and (live["last_error"] or "").startswith("HELD_")),
            "Outbox non consegnabile")
    require(unchanged or live["state"] != "BASELINE", "Prima pubblicazione senza evento Onboarding")
    wait_for(live["publication_set_id"] == row["head"] and (unchanged or live["state"] == "ACKED"), "ACK Onboarding")
    require(live["destination_hash"] == delivery["destinationSha256"], "Destinazione ACK discordante")
    require(row["head"] == release_id or row.get("preserved") is True,
            "Revisioni o generazione D-180 non conservate")
    catalog["publicationSetId"] = row["head"]
    # LiveCatalog.derive carries independent local value maps into the new set.
    # Comparator.comparing(Published::iri) uses UTF-16 code units, unlike COLLATE "C".
    for iri, revision, definition in sorted(row.get("maps") or [], key=lambda m: m[0].encode("utf-16-be")):
        catalog["valueMaps"].append(dict(valueMapRef=iri+"@"+row["head"], revisionId=revision,
            targetVocabulary=definition["targetVocabulary"], definitionSha256=hash_json(definition)[7:],
            definition=definition))
    require(live["base_hash"] == installed["catalogHash"] and live["base_epoch"] == delivery.get("baseEpoch", 1)
            and live["mirror_hash"] == pin and json.loads(live["manifest"]) == catalog
            and live["catalog_hash"] == hash_json(catalog), "Catalogo vivo incoerente")
    require(set(row["terms"] or []) == set(policy["terms"]), "Termini del perimetro non attivi")
    wait_for(row["run"], "Avvio indici")
    run, generation, state, third, serving, indexed = row["run"]
    # A current BLOCKED run can be claimed again. Retired runs are excluded by is_current.
    require(state in ("PENDING", "BUILDING", "PAUSED", "BLOCKED", "DONE")
            and third is True and generation == "sha256:"+live["generation"], "Generazione indici")
    wait_for(state == "DONE" and serving, "Costruzione indici")
    indices = {}
    for scheme in row["schemes"] or []:
        iri, version = scheme["iri"], scheme["version"]
        if scheme["reason"] == "INTEGRITY":
            raise TimeoutError("Ricostruzione indice")
        require(scheme["state"] == "READY", "Vocabolario richiesto degradato")
        m = dict(scheme["manifest"])
        index = m.pop("indexHash")
        require(m["schemeIri"] == iri and m["contract"] == f"ouf.codelist.manifest.v{version}"
                and m["generation"] == generation and m["publicationSetId"] == indexed
                and index == scheme["hash"] == hash_json(m) and scheme["pages"]
                and scheme["pages"] == [p["pageHash"] for p in m["pages"]]
                and m["conceptCount"] == sum(p["conceptCount"] for p in m["pages"]), "Manifesto o pagine discordanti")
        indices.setdefault(iri, {})[str(version)] = dict(index=index, pages=scheme["pages"], count=m["conceptCount"])
        if version == 3 and iri == CITIES:
            indices[iri]["3"]["samples"] = samples(scheme["samples"], date.today())
    require(set(indices) == set(policy["schemes"]) and all(v.keys() == {"2", "3"} for v in indices.values()),
            "Indici v2/v3 incompleti")
    if successor:
        require(type(live["epoch"]) is int and live["epoch"] > successor["epoch"], "Epoca precedente")
        if retained:
            require(generation == successor["generation"], "Generazione di ritorno incoerente")
            if row["head"] == successor["publicationSetId"]:
                require(live["catalog_hash"] == successor["catalogHash"], "Ritorno incoerente")
            elif unchanged:
                wait_for(row.get("prior_ack") is True, "ACK pubblicazione conservata")
        else:
            require((returning or generation != successor["generation"]) and row["head"] != successor["publicationSetId"]
                    and live["catalog_hash"] != successor["catalogHash"], "Pubblicazione precedente")
        return dict(frameGeneration=frame, publishedFrame=published, epoch=live["epoch"], generation=generation,
                    releaseSetId=release_id, publicationSetId=row["head"], catalogHash=live["catalog_hash"],
                    eventId=live["event_id"], eventState=live["state"], run=run,
                    indicesHash=hash_json(indices))
    return dict(phase="ACKED", catalogHash=live["catalog_hash"], publicationSetId=row["head"],
                generation=generation, epoch=live["epoch"], eventId=live["event_id"], run=run, indices=indices)


def publication(site, service, delivery, *, observe=None, successor=None, current=None):
    policy = delivery["policy"]
    values = dict(comuni=CITIES)
    values.update({k: json.dumps(policy[k]) for k in ("terms", "schemes")})
    receipt = site.get("bootstrapReceipts", {}).get("semantic")
    wait_for(receipt and receipt.get("status") == "CREATED", "Attesa ricevuta Semantic CREATED")

    sql = HEAD
    if "liveFiles" in delivery:
        # DiscoveryRecovery binds scope_subject to created_by_subject. A normal
        # authorized search must not invalidate the next mirror publication.
        values["catalogs"] = json.dumps([entry["id"] for entry in policy["liveCatalogues"]])
        sql = HEAD.replace("where provider_id<>'ONTOPIA_MIRROR'",
                           """where provider_id<>'ONTOPIA_MIRROR' and
                           (scope_subject='ouf-discovery-selfcheck' or not (:'catalogs'::jsonb ? provider_id))""")

    def read():
        row = query(service, receipt, sql, observe=observe, tenant=site["tenant"], **values)
        proof = reconcile(row, site["tenant"], delivery, successor=successor, current=current)
        if current:
            continuity(current, proof)
        return proof

    first = read()
    wait_for(first == read(), "Catalogo in aggiornamento")
    return first


def disk(directory, digest):
    require(contract.matches("sha256:"+contract.SHA, digest), "Digest artefatto non valido")
    path = directory / (digest[7:]+".json")
    require(not path.is_symlink() and directory.resolve() == directory, "Link nell'indice UDP")
    wait_for(path.exists(), "Attesa file UDP")
    require(path.is_file() and path.stat().st_size <= 64 << 20, "File UDP non regolare o troppo grande")
    obj = load(path)
    require(hash_json(obj) == digest, "Contenuto indice UDP discordante")
    return obj


def consumers(delivery, directory, tenant, source, publications, ing):
    wait_for(publications, "INSTALL UDP non ancora presente")
    required, rules, seen = set(), set(), set()
    for pub in publications:
        rule = pub["rule"]
        scheme = rule["target"]["schemeIri"]
        require(scheme in delivery["indices"], "Vocabolario fuori perimetro")
        version = "3" if "engineHash" in rule else "2"
        idx = delivery["indices"][scheme][version]
        require(rule["indexHash"] == idx["index"] and rule["generation"] == delivery["generation"]
                and rule["publicationSetId"] == delivery["publicationSetId"]
                and hash_json(rule) == pub["ruleHash"], "Regola UDP discordante")
        receipt = pub["verification"]["receiptHash"]
        body = disk(directory, receipt)
        require(body["tenant"] == tenant and body["sourceId"] == source and body["ruleHash"] == pub["ruleHash"]
                and body["indexHash"] == idx["index"] and body["assessmentRef"] == pub["verification"]["assessmentRef"],
                "Ricevuta UDP discordante")
        required.update([idx["index"], *idx["pages"], receipt, body["evidenceHash"]])
        rules.add(pub["ruleHash"])
        seen.add(scheme)
    require(seen == delivery["indices"].keys(), "Pratica incompleta per il perimetro")
    wait_for(rules <= set(ing["rules"] or []), "Attesa regole Ingestion")
    available = set()
    for digest, actual in ing["artifacts"] or []:
        if digest in required:
            require(digest == actual, "Contenuto Ingestion discordante")
            available.add(digest)
    stored = {key for key in required if disk(directory, key) is not None}
    received(required, available, stored)
    return sorted(required)


def graph_delivery(site, service, delivery, active, observe=None):
    if active is None:
        actual = publication(site, service, delivery, observe=observe)
        require(all(delivery[k] == v for k, v in actual.items()), "Verificare la ricevuta del catalogo attivo")
        return actual
    policy = dict(delivery["policy"], **{k:active[k] for k in
                  ("manifestSha256","commit","labelsSha256","licenseSha256")})
    expected = dict(delivery, policy=policy, initialManifest=delivery["policy"]["manifestSha256"],
                    frame=active["frame"], baseEpoch=active["baseEpoch"])
    return publication(site, service, expected, observe=observe, current=active)


def registered(providers, receipt):
    """Compare one inventory with the declared order, independently of local readiness."""
    from tools.ontopia_egress import projection
    wait_for(receipt is not None, "LIVE_CATALOG_UNAVAILABLE")
    require(isinstance(receipt, dict) and receipt.keys() == {"policy", "state", "registered"}
            and receipt["policy"] == projection.POLICY, "LIVE_CATALOG_CONFIGURATION_INVALID")
    wait_for(receipt["state"] != "TEMPORARILY_UNAVAILABLE", "LIVE_CATALOG_UNAVAILABLE")
    require(receipt["state"] != "INVALID_CONFIGURATION", "LIVE_CATALOG_CONFIGURATION_INVALID")
    expected = [entry["id"] for entry in providers["catalogs"]]
    require(expected and providers["source-policy"] == projection.POLICY, "LIVE_CATALOG_CONFIGURATION_INVALID")
    require(receipt["state"] == "READY" and receipt["registered"] == expected, "LIVE_CATALOG_NOT_REGISTERED")


def verify(args, *, observe=None, active=None):
    batch = load(args.batch)
    delivery = batch["ontopia"]
    require(batch["strategy"] == "D-213", "Richiesta distinta D-213")
    wait_for(batch["status"] == "CREATED" and delivery["phase"] == "ACKED", "Attesa distinta con catalogo vivo")
    modules = batch["modules"]
    require(modules["semantic"]["semanticFrameSha256"] == delivery["frame"]
            and [e["value"] for e in modules["mcp"]["install"]["env"]
                 if e["name"] == "OUF_ANALYSIS_TABLE_CATALOG_HASH"] == [delivery["catalogHash"]], "Frame o MCP discordante")
    for name in ("semantic.properties", "catalogo.json", "rilascio.json", *delivery.get("liveFiles", {})):
        require(file_hash(args.batch.parent/name) == batch["access"]["files"][name], "Materiali Semantic cambiati")
    root = Path(delivery["snapshot"]).parent.parent
    require(str(snapshot(root, delivery["policy"])) == delivery["snapshot"], "Mirror discordante")
    directory, = [Path(m["source"]) for m in modules["udp"]["install"]["binds"]
                  if m["target"] == "/stato/indice" and m["mode"] == "rw"]
    receipts = batch["receipts"]
    for role in ("semantic", "udp", "ingestion"):
        receipt, target = receipts[role], modules[role]["generation"]
        require(receipt["module"] == role and receipt["database"] == target["database"]
                and receipt["role"] == target["role"] and receipt["planSha256"] == target["bootstrapSha256"]
                and receipt["system"] == batch["instanceReceipt"]["system"]
                and receipt["system"] != batch["origin"].get("sourceSystem"), "Ricevuta fuori generazione")
    site = dict(tenant=delivery["tenant"], bootstrapReceipts=receipts)
    params = dict(tenant=site["tenant"], source=args.source, bundle=args.bundle)
    observed = previous = None
    for _ in range(2):
        actual = graph_delivery(site, args.semantic, delivery, active, observe)
        wait_for(previous is None or actual == previous, "Catalogo cambiato, ripetere la lettura")
        previous = actual
        pubs = query(args.udp, receipts["udp"], UDP, observe=observe, **params)
        ing = query(args.ingestion, receipts["ingestion"], INGESTION, observe=observe, **params)
        current = consumers(actual, directory, site["tenant"], args.source, pubs, ing)
        wait_for(observed is None or observed == current, "Consegna cambiata, ripetere la lettura")
        observed = current
    return len(observed)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verifica dopo attivazione del bundle CSV autorizzato")
    parser.add_argument("batch", type=Path)
    for name in ("semantic", "ingestion", "udp", "source", "bundle"):
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--wait", type=int, default=0, help="Secondi di attesa prima di uscire con 75")
    args = parser.parse_args(argv)
    deadline = time.monotonic()+args.wait
    while True:
        try:
            print("Confermata doppia lettura, artefatti per consumatore", verify(args))
            return 0
        except (PermissionError, FileNotFoundError):
            print("Verificare accesso ai materiali, distinta e programma psql", file=sys.stderr)
            return 2
        except OSError as exc:
            if time.monotonic() >= deadline:
                print(str(exc) if isinstance(exc, TimeoutError) and exc.args else "Consegna in attesa", file=sys.stderr)
                return 75
            time.sleep(min(5, max(0, deadline-time.monotonic())))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            print(str(exc) if type(exc) is ValueError else "Formato della prova non valido", file=sys.stderr)
            return 2


if __name__ == "__main__":
    sys.exit(main())
