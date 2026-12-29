"""Read-only checks on the receipted D-213 databases. No direct writes or replay of CSV commands."""
import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from tools.module_release import contract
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
 select publication_set_id from ouf_sem.semantic_publication_set
 where status='PUBLISHED' order by publication_no desc limit 1
), live as (
 select l.*,o.catalog_hash,o.state,o.generation,o.event_id,o.destination_hash
 from ouf_sem.row_model_live_catalog l join ouf_sem.row_model_catalog_outbox o
 using(tenant_id,epoch,publication_set_id)
 where l.tenant_id=:'tenant' order by l.epoch desc limit 1
), release as (
 select r.* from ouf_sem.ontopia_release r join ouf_sem.semantic_publication_set p using(publication_set_id)
 where p.status='PUBLISHED' order by p.publication_no desc limit 1
), run as (
 select b.* from ouf_sem.codelist_v2_run b join release using(publication_set_id)
 where b.tenant_id=:'tenant' and b.is_current
)
select json_build_object(
 'frame',(select json_build_array(configuration_digest,generation,state,urgent) from ouf_sem.discovery_frame),
 'external',exists(select from ouf_sem.discovery_attempt where provider_id<>'ONTOPIA_MIRROR'),
 'superseded',exists(select from ouf_sem.ontopia_publication_attempt
    where operation_id=:'operation' and state='BLOCKED' and rejected_pin='ONTOPIA_SUPERSEDED'),
 'rejected',exists(select from ouf_sem.ontopia_publication_attempt
    where operation_id=:'operation' and state in ('BLOCKED','EXHAUSTED'))
    or exists(select from ouf_sem.row_model_catalog_load where tenant_id=:'tenant'
       and (state='EXHAUSTED' or (state='BLOCKED' and rejected_pin like '%mirrorManifestSha256='||:'pin'||']'))),
 'head',(select publication_set_id from head),
 'release',(select json_build_array(manifest_sha256,source_commit,frame_generation,policy_ref,
                                    publication_set_id,namespaces,admission_rules) from release),
 'live',(select row_to_json(live) from live),
 'maps',(select json_agg(json_build_array(m.semantic_id,v.revision_id,v.definition_json)
                         order by m.semantic_id collate "C") from head
   join ouf_sem.semantic_publication_member m using(publication_set_id)
   join ouf_sem.artifact_revision v using(revision_id)
   join ouf_sem.artifact_active_revision ar using(artifact_id,revision_id)
   join ouf_sem.semantic_artifact a on a.artifact_id=v.artifact_id and a.semantic_id=m.semantic_id
   where a.artifact_type='VALUE_MAP' and a.retired_at is null and v.lifecycle_status='ACTIVE'),
 'terms',(select json_agg(m.semantic_id order by m.semantic_id) from head
   join ouf_sem.semantic_publication_member m using(publication_set_id)
   join ouf_sem.artifact_revision v using(revision_id)
   join ouf_sem.artifact_active_revision a using(artifact_id,revision_id)
   where v.lifecycle_status='ACTIVE' and m.semantic_id in (select json_array_elements_text(:'terms'::json))),
 'run',(select json_build_array(id,generation,state,includes_v3,serving) from run),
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
 and p.enabled and not p.revoked and leaf->'codelist' is not null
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
        if re.search(rb"(?i)password authentication failed|no password supplied|certificate verify failed|"
                     rb"definition of service|service file|no pg_hba|does not match host", result.stderr):
            raise ValueError("Configurazione libpq, TLS o accesso rifiutato")
        if result.returncode == 2 or re.search(rb"\b(08...|40...|53...|55P03|57014|57P0[123])\b", result.stderr):
            raise TimeoutError
        raise ValueError("Lettura SQL rifiutata, verificare V55, schema e privilegi SELECT")
    require(result.stdout.strip() != b"WRONG_DATABASE", "Banca, marcatore o ruolo osservatore discordante")
    return json.loads(result.stdout)


def wait_for(condition, message):
    if not condition:
        raise TimeoutError(message)


def samples(rows, today):
    require(rows and len(rows) == len(dict(rows)), "Voci Comuni mancanti o duplicate")
    result = {}
    for iri, intervals in rows:
        # V3 retains ambiguous and invalid intervals. They cannot witness either case.
        if len(intervals) != 1:
            continue
        period, = intervals
        try:
            start = date.fromisoformat(period["from"]) if period["from"] else date.min
            end = date.fromisoformat(period["until"]) if period["until"] else date.max
        except ValueError:
            continue
        if start < end and start <= today and (period["from"] or period["until"]):
            result.setdefault("historical" if end <= today else "current", dict(iri=iri, interval=period))
        if len(result) == 2:
            return result
    raise ValueError("Manca un Comune storico o attuale con intervallo verificabile")


def reconcile(row, tenant, delivery, *, successor=None):
    policy = delivery["policy"]
    pin = policy["manifestSha256"]
    catalog, installed = base(tenant, delivery["initialManifest"] if successor else pin)
    require(not row["external"], "Tentativo discovery esterno")
    wait_for(row["frame"], "Frame")
    returning = delivery.get("returning", False)
    frame = successor["frameGeneration"] + 1 + int(returning) if successor else 0
    require(row["frame"] == [delivery["frame"], frame, "ACTIVE", False], "Frame inatteso")
    live = row["live"]
    if returning and row.get("superseded"):
        # A terminal D-180 refusal is NOT a successful return. Only advance
        # the restart cursor after the prior mirror really is admitted again.
        require(row["release"] and row["release"][0] == delivery["failedManifest"]
                and row["release"][2] == frame-1 and row["release"][4] == row["head"]
                and live and live["mirror_hash"] == pin and live["base_epoch"] == delivery["baseEpoch"]
                and live["base_hash"] == installed["catalogHash"] and live["epoch"] > successor["epoch"]
                and "sha256:"+live["generation"] == successor["generation"], "Ritorno non riconciliato")
        return dict(unpublished=True, frameGeneration=frame, epoch=live["epoch"])
    require(not row["rejected"], "Pubblicazione o caricamento bloccato o esaurito")
    if live:
        require(live["state"] not in ("BLOCKED", "EXHAUSTED"), "Outbox non consegnabile")
    wait_for(row["release"] and live, "Pubblicazione D-180")
    if successor and "baseEpoch" in delivery:
        wait_for(live["base_epoch"] >= delivery["baseEpoch"] and row["release"][0] == pin,
                 "Passaggio del catalogo alla nuova copia")
    # A failure before D-180 may leave the original publication at the head.
    retained = returning and row["release"][4] == successor["publicationSetId"]
    published = successor.get("publishedFrame", successor["frameGeneration"]) if retained else frame
    require(row["release"][:4] == [pin, policy["commit"], published, "D-180"] and row["release"][6] == "D-187/v1"
            and row["release"][5] == sorted(p for p in policy["namespaces"] if p.startswith(ONTO)),
            "Pubblicazione estranea")
    # When the candidate never reached admission the outbox records the
    # identical, previously ACKed catalog as BASELINE without emitting an event.
    unchanged = retained and live["state"] == "BASELINE"
    require(unchanged or live["state"] != "BASELINE", "Prima pubblicazione senza evento Onboarding")
    wait_for(live["publication_set_id"] == row["head"] and (unchanged or live["state"] == "ACKED"), "ACK Onboarding")
    require(live["destination_hash"] == delivery["destinationSha256"], "Destinazione ACK discordante")
    require(row["head"] == row["release"][4], "La pubblicazione corrente non possiede gli indici D-180")
    catalog["publicationSetId"] = row["head"]
    # LiveCatalog.derive carries independent local value maps into the new set.
    for iri, revision, definition in row.get("maps") or []:
        catalog["valueMaps"].append(dict(valueMapRef=iri+"@"+row["head"], revisionId=revision,
            targetVocabulary=definition["targetVocabulary"], definitionSha256=hash_json(definition)[7:],
            definition=definition))
    require(live["base_hash"] == installed["catalogHash"] and live["base_epoch"] == delivery.get("baseEpoch", 1)
            and live["mirror_hash"] == pin and json.loads(live["manifest"]) == catalog
            and live["catalog_hash"] == hash_json(catalog), "Catalogo vivo incoerente")
    require(set(row["terms"] or []) == set(policy["terms"]), "Termini del perimetro non attivi")
    wait_for(row["run"], "Avvio indici")
    run, generation, state, third, serving = row["run"]
    require(state != "BLOCKED" and third and generation == "sha256:"+live["generation"], "Generazione indici")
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
                and m["generation"] == generation and m["publicationSetId"] == row["release"][4]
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
        if returning:
            require(generation == successor["generation"]
                    and (not retained or live["catalog_hash"] == successor["catalogHash"]), "Ritorno incoerente")
        else:
            require(generation != successor["generation"] and row["head"] != successor["publicationSetId"]
                    and live["catalog_hash"] != successor["catalogHash"], "Pubblicazione precedente")
        return dict(frameGeneration=frame, publishedFrame=published, epoch=live["epoch"], generation=generation,
                    publicationSetId=row["head"], catalogHash=live["catalog_hash"], eventId=live["event_id"])
    return dict(phase="ACKED", catalogHash=live["catalog_hash"], publicationSetId=row["head"],
                generation=generation, epoch=live["epoch"], eventId=live["event_id"], run=run, indices=indices)


def publication(site, service, delivery, *, observe=None, successor=None):
    policy = delivery["policy"]
    scope = json.dumps(sorted(p for p in policy["namespaces"] if p.startswith(ONTO)),
                       separators=(",", ":"), ensure_ascii=False)
    pin = policy["manifestSha256"]
    operation = hashlib.sha256(f"{site['tenant']}\n{pin}\n{scope}\nD-187/v1".encode()).hexdigest()
    values = dict(comuni=CITIES, operation=operation, pin=pin)
    values.update({k: json.dumps(policy[k]) for k in ("terms", "schemes")})
    receipt = site.get("bootstrapReceipts", {}).get("semantic")
    wait_for(receipt and receipt.get("status") == "CREATED", "Attesa ricevuta Semantic CREATED")

    def read():
        row = query(service, receipt, HEAD, observe=observe, tenant=site["tenant"], **values)
        return reconcile(row, site["tenant"], delivery, successor=successor)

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


def verify(args, *, observe=None):
    batch = load(args.batch)
    delivery = batch["ontopia"]
    require(batch["strategy"] == "D-213", "Richiesta distinta D-213")
    wait_for(batch["status"] == "CREATED" and delivery["phase"] == "ACKED", "Attesa distinta con catalogo vivo")
    modules = batch["modules"]
    require(modules["semantic"]["semanticFrameSha256"] == delivery["frame"]
            and [e["value"] for e in modules["mcp"]["install"]["env"]
                 if e["name"] == "OUF_ANALYSIS_TABLE_CATALOG_HASH"] == [delivery["catalogHash"]], "Frame o MCP discordante")
    for name in ("semantic.properties", "catalogo.json", "rilascio.json"):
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
    observed = None
    for _ in range(2):
        actual = publication(site, args.semantic, delivery, observe=observe)
        require(all(delivery[k] == v for k, v in actual.items()), "Rigenerare la distinta per il nuovo catalogo")
        pubs = query(args.udp, receipts["udp"], UDP, observe=observe, **params)
        ing = query(args.ingestion, receipts["ingestion"], INGESTION, observe=observe, **params)
        current = consumers(delivery, directory, site["tenant"], args.source, pubs, ing)
        require(observed is None or observed == current, "Consegna cambiata alla seconda lettura")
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
