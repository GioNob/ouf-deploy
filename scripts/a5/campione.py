"""Read the same six witnesses on the installed and recovered A5 site."""
import hashlib
import http.client
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time
from uuid import UUID

from tools.platform_restart.profile import canonical, require, sha
from tools.row_model_profiles import load as read_json
from tools.site_profile.ontopia import file_hash as digest_file

CHECKS = {"accesso", "pratica", "udp", "file", "openData", "permessi"}


def compare(expected, observed):
    require(expected.keys() == CHECKS and expected == observed and all(
        re.fullmatch("[0-9a-f]{64}", v) for v in expected.values()), "SAMPLE_DRIFT")


def login(root, batch):
    from tools.site_profile import renew, renewal
    path = root/"tokens-onboarding.json"
    require(digest_file(path) == batch["access"]["files"][path.name], "IAM_PROFILE")
    cfg = read_json(path)
    scope = cfg["files"]["catalog"]
    context = ssl.create_default_context(cafile=cfg["ca"])
    target = Path(cfg["directory"])/"catalog"
    keeper = renewal.keys.Keeper(dict(issuer=cfg["issuer"], caFile=cfg["ca"], groupId=cfg["gid"],
                                     tokenFile=str(target), publicKeyFile=None), context=context)
    try:
        token, _ = renewal.grant(cfg, scope, target, context)
        renewal.verified(keeper, token)
    except renewal.Retry as exc:
        require(not exc.refused, "IAM_REFUSED")
        raise TimeoutError from None
    renew.check_claims(token, cfg, scope, time.time())
    claims = renewal.payload(token)
    return sha(canonical([claims[k] for k in ("iss", "tenant_id", "sub")] + [scope]))


def permissions(root):
    from scripts.a5 import policy
    source = read_json(root/"journal/policy-source.json")
    plan = read_json(root/"servizi/live/authorization.json")
    routes = read_json(root/"rotte.json")["routes"]
    value = policy.read(source)
    policy.observe(plan, value, routes, time.time())
    require(value["active"]["grants"], "EMPTY_POLICY")
    return sha(canonical([value[k] for k in ("contentHash", "version", "roles", "bindings")]))


def sql(peer, db, query, value):
    from tools.module_release import instance
    require(isinstance(value, str) and 0 < len(value) <= 1024 and "\0" not in value, "SAMPLE_ID")
    # Keep identifiers supplied by the operator out of process arguments.
    literal = value.encode().hex()
    script = ("BEGIN READ ONLY;\nSET LOCAL statement_timeout='15s';\n"
              + query.replace(":sample", f"convert_from(decode('{literal}','hex'),'UTF8')")
              + ";\nROLLBACK;\n")
    proc = subprocess.run([*instance.local(peer, peer["postgresCid"]), "-d", db],
                          input=script.encode(), capture_output=True, timeout=30)
    if proc.returncode in (1, 2):
        raise TimeoutError
    require(proc.returncode == 0, "SAMPLE_SQL")
    return proc.stdout.strip()


def choose(batch):
    """Un testimone per famiglia disponibile. Gli errori SQL non sono assenze."""
    selection = {
        "practice": ("onboarding", """SELECT practice_id FROM ouf_onboarding.csv_execution
            WHERE phase='VISIBLE' AND incident IS NULL ORDER BY started_at DESC, practice_id"""),
        "asset": ("onboarding", """SELECT asset_id FROM ouf_onboarding.managed_file_asset
            WHERE status IN ('STAGED','PROFILED') AND size_bytes BETWEEN 1 AND 52428800
            AND staging_ref LIKE 'object://managed-files/%'
            ORDER BY created_at DESC, asset_id"""),
        "object": ("udp", """SELECT urban_object_id FROM ouf_udp.urban_object
            WHERE status='ACTIVE' AND current_revision_id IS NOT NULL
            ORDER BY updated_at DESC, urban_object_id"""),
        "slug": ("udp", """SELECT e.name FROM ouf_udp.open_data_edition e
            JOIN ouf_udp.open_data d USING (partition_id)
            WHERE d.status='ACTIVE' AND e.state='PUBLISHED' AND NOT e.draft
            AND EXISTS (SELECT FROM ouf_udp.open_data_file f WHERE f.edition_id=e.id
                        AND f.format='csv' AND NOT f.obsolete)
            ORDER BY e.published_at DESC, e.id"""),
    }
    sample = {}
    for field, (module, statement) in selection.items():
        value = sql(batch["instanceReceipt"], batch["receipts"][module]["database"],
                    statement+" LIMIT 1", field).decode()
        if value:
            sample[field] = value if field == "slug" else str(UUID(value))
    return sample


PRACTICE = """
        SELECT json_build_array(visible_head::jsonb->>'lotId', visible_head::jsonb->>'outcomeHash',
                                facts::jsonb#>>'{scope,bundleRef}', visible_head::jsonb->>'sequenceNo')
        FROM ouf_onboarding.csv_execution
        WHERE practice_id::text=:sample AND phase='VISIBLE' AND incident IS NULL"""
PROMOTED = """
        SELECT json_build_array(c.outcome->>'outcomeHash', c.bundle_ref, g.seq::text, g.visible_hash)
        FROM ouf_udp.lot_candidate c JOIN ouf_udp.lot_generation g ON c.id=g.candidate_id
        WHERE c.state='PROMOTED' AND c.receipt IS NOT NULL AND c.outcome->>'status'='COMPLETE'
        AND c.lot->>'lotId'=:sample"""


def practice_head(batch, sample):
    peer = batch["instanceReceipt"]
    dbs = batch["receipts"]
    practice = str(UUID(sample["practice"]))
    visible = sql(peer, dbs["onboarding"]["database"], PRACTICE, practice)
    lot, outcome, bundle, sequence = json.loads(visible)
    require(all((lot, outcome, bundle, sequence)), "PRACTICE_EMPTY")
    generation = sql(peer, dbs["udp"]["database"], PROMOTED, lot)
    head = json.loads(generation)
    require(head[:3] == [outcome, bundle, sequence] and head[3], "PRACTICE_UDP")
    return sha(visible), generation


def rows(batch, sample):
    practice, generation = (practice_head(batch, sample) if "practice" in sample
                            else (sha(b"no-visible-practice"), b"no-generation"))
    if "object" not in sample:
        return practice, sha(generation+b"no-active-object")
    raw = sql(batch["instanceReceipt"], batch["receipts"]["udp"]["database"], """
        SELECT encode(sha256(convert_to(jsonb_build_array(o,r)::text,'UTF8')),'hex')
        FROM ouf_udp.urban_object o JOIN ouf_udp.object_revision r
          ON r.urban_object_id=o.urban_object_id AND r.revision_id=o.current_revision_id
        WHERE o.urban_object_id=(:sample)::uuid AND o.status='ACTIVE'""", str(UUID(sample["object"])))
    require(re.fullmatch(rb"[0-9a-f]{64}", raw), "UDP_OBJECT")
    return practice, sha(generation + raw)


def original(storage, batch, asset):
    from tools.storage import generation as g
    meta = sql(batch["instanceReceipt"],batch["receipts"]["onboarding"]["database"],"""
        SELECT json_build_array(staging_ref, content_hash, size_bytes)
        FROM ouf_onboarding.managed_file_asset WHERE asset_id=(:sample)::uuid""", str(UUID(asset)))
    ref, expected, size = json.loads(meta)
    require(ref.startswith("object://managed-files/") and 0 < size <= 50 << 20, "ORIGINAL_REFERENCE")
    key = ref.removeprefix("object://")
    root = Path(storage["root"])
    g.site.configure(root/"site.json")
    require(key.startswith(storage["prefixes"]["onboarding"]) and ".." not in key.split("/"),
            "ORIGINAL_PATH")
    iam = read_json(root/storage["configDir"]/"s3.json")
    auth, = [g.credentials(x) for x in iam["identities"] if x["name"] == storage["identities"]["onboarding"]]
    try:
        status, body = g.request(storage, auth, "GET", storage["renewal"]["clients"]["onboarding"]["bucket"],
                                 key, limit=size)
    except g.Wait:
        raise TimeoutError from None
    require(status == 200 and len(body) == size and "sha256:"+sha(body) == expected, "ORIGINAL_MISSING")
    return sha(body)


def public(site, slug):
    from tools.site_profile.schema import open_data_settings
    require(re.fullmatch("[a-zA-Z0-9_-]+", slug), "OPEN_DATA_NAME")
    data = open_data_settings(site["access"]["openData"])
    context = ssl.create_default_context(cafile=str(Path(site["root"])/"ca.pem"))
    conn = http.client.HTTPSConnection(site["domain"], site["gatewayPort"], context=context, timeout=20)
    try:
        path = data["path"].rstrip("/")+"/"+slug+"/"+data["fileStem"]+".csv"

        def check(response):
            from tools.site_profile.authorization_step import http_result
            if response.status != 200:
                http_result(response.status, response.headers.get("Retry-After"))
            require(response.status == 200 and response.headers.get_content_type() == "text/csv", "OPEN_DATA")

        conn.request("HEAD", path, headers={"Accept":"text/csv"})
        with conn.getresponse() as response:
            check(response)
            response.read()
        conn.request("GET", path, headers={"Accept":"text/csv"})
        with conn.getresponse() as response:
            check(response)
            digest = hashlib.sha256()
            count = 0
            for line in response:
                digest.update(line)
                count += bool(line.strip())
            require(count >= 2, "OPEN_DATA_EMPTY")
            if response.length:
                raise TimeoutError
            return digest.hexdigest()
    except (ConnectionError, socket.gaierror, http.client.HTTPException, ssl.SSLError):
        raise TimeoutError from None
    finally:
        conn.close()


def measure(root, sample):
    site = read_json(root/"inbox/sito.json")
    batch = read_json(root/"servizi/live/d213.json")
    practice, obj = rows(batch, sample)
    return dict(accesso=login(root, batch), pratica=practice, udp=obj,
                file=original(site["access"]["storage"], batch, sample["asset"])
                     if "asset" in sample else sha(b"no-managed-file"),
                openData=public(site, sample["slug"]) if "slug" in sample else sha(b"no-public-csv"),
                permessi=permissions(root))
