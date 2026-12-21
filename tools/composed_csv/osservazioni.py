"""Proiezioni senza dati CSV, credenziali o corpi firmati. Solo transazioni read only."""
from uuid import UUID

ESECUZIONI = """
select json_build_object('id',x.practice_id,'source',p.source_id,'pub',x.publication_id,'fase',x.phase,
  'istante',clock_timestamp(),'generazione',x.proof_generation,'tecnica',x.technical is not null,
  'attestazioni',(select json_agg(a.producer order by a.producer) from ouf_onboarding.csv_assent a
    where a.practice_id=x.practice_id and a.proof_generation=x.proof_generation),
  'tentativi',x.attempts,'scope',x.scope_hash,'attesa',x.waiting_reason,
  'outcome',(select o.outcome_hash from ouf_onboarding.row_lot_outcome o where o.receipt_id=x.receipt_id),
  'ricevuta',x.receipt_id,'incidente',x.incident,
  'consenso',(select d.consent_until from ouf_onboarding.approval_decision d where d.challenge_id=x.challenge_id),'avviso',x.lot_notice is not null,
  'comando',encode(sha256(convert_to(x.request_body,'UTF8')),'hex'),
  'grant',encode(sha256(convert_to(x.pair,'UTF8')),'hex'))
from ouf_onboarding.csv_execution x join ouf_onboarding.csv_practice p using(practice_id)
"""
OUTBOX = """
select json_build_object('id',event_id,'stato',state,'epoca',epoch,'insieme',publication_set_id,
  'tentativi',attempts,'errore',last_error,'prossimo',next_at,'hash',catalog_hash,'istante',clock_timestamp())
from ouf_sem.row_model_catalog_outbox order by epoch desc
"""
EPOCA = "select coalesce(max(epoch),0) from ouf_onboarding.csv_catalog_epoch"


def letture(pratica):
    return f"""
    select json_build_object('grant',e.grant_ref,'tenant',e.tenant_id,'sourceId',e.source_id,
      'principal',e.stream::jsonb->>2,'revision',e.grant_revision)
    from ouf_onboarding.row_live_decision e join ouf_onboarding.csv_practice p using(source_id)
    where p.practice_id='{UUID(pratica)}' and e.operation='MAPPING_READ' and e.allowed
    order by e.recorded_at desc limit 1"""


def consegne(evento):
    return f"""
    select json_build_object('id',e.event_id,'destinatario',d.recipient,'stato',d.state,
      'tentativi',d.attempts+d.prior_attempts,'ricevuta',d.receipt_ref,'recuperata',d.recovered,
      'aperto',i.opened_at,'risolto',i.resolved_at,'istante',clock_timestamp(),
      'positivi', (select count(*) from ouf_onboarding.row_control_event c
         where c.source_id=e.source_id and c.allowed and c.recorded_at>r.effective_at))
    from ouf_authorization.row_iam_revocation r join ouf_onboarding.row_control_event e
      on e.source_id=r.source_id and e.recorded_at>=r.effective_at and not e.allowed
    join ouf_onboarding.row_control_delivery d on e.event_id=d.event_id
    left join ouf_onboarding.row_delivery_incident i on i.event_id=d.event_id and i.recipient=d.recipient
    where r.event_id='{UUID(evento)}'"""


PROVE = """
select json_build_object('attestazione',k.attestation_ref,'effetto',k.effect,'prova',k.proof_ref,
  'durata',extract(epoch from k.valid_until-k.checked_at),'istante',k.checked_at,'source',a.source_id)
from ouf_udp.lot_recheck k join ouf_udp.lot_attestation a using(attestation_ref)
"""


def verifica_prove(righe, effetto, outcome=None):
    if effetto=="PROMOTE":
        import re
        if not re.fullmatch("sha256:[0-9a-f]{64}",outcome or ""):
            raise ValueError("outcomeHash assente")
        effetto += ":"+outcome
    chiavi = {(r["attestazione"], r["effetto"]) for r in righe}
    if (len(chiavi) != len(righe) or len({r["prova"] for r in righe}) != len(righe)
            or sum(r["effetto"] == effetto for r in righe) != 1
            or any(not 0 < r["durata"] <= 30 or not r["prova"] or r["prova"] == r["attestazione"] for r in righe)):
        raise ValueError("prova UDP assente, duplicata o non fresca")


def verifica_consegne(righe):
    if (len(righe) != 2 or {r["destinatario"] for r in righe} != {"UDP","INGESTION_RUNTIME"}
            or len({r["id"] for r in righe}) != 1
            or any(r["stato"] != "ACK" or not r["ricevuta"] or r["positivi"] for r in righe)
            or any(not (r["aperto"] and r["risolto"] and r["recuperata"])
                   for r in righe if r["destinatario"] == "UDP")):
        raise ValueError("revoca non riconciliata o effetto duplicato")


DIPENDENZE = """
select json_build_object('id',i.incident_id,'stato',d.state,'incidente',i.state,'errore',i.code,
    'generazione',d.generation,'tentativi',i.attempts,'istante',clock_timestamp(),'risolto',i.resolved_at)
from ouf_sem.discovery_dependency d join ouf_sem.discovery_incident i using(scope_subject,provider_id)
where d.provider_id='SCHEMA_GOV_IT'
"""


def verifica_sonde(eventi):
    if not eventi or eventi[0]["status"] != 503 or eventi[0]["sonda"]:
        raise ValueError("indisponibilita non prodotta")
    for a,b in zip(eventi,eventi[1:]):
        if a["status"] != 503 or not a["retryAfter"] or b["istante"]-a["istante"] < a["retryAfter"]:
            raise ValueError("sonda duplicata o Retry-After ignorato")
    sonde = [i for i,r in enumerate(eventi) if r["sonda"]]
    if not sonde or eventi[-1]["status"] != 200 or any(not r["sonda"] for r in eventi[sonde[0]:]):
        raise ValueError("ripresa senza sonda autonoma")
