"""D-213 weekly maintenance. Use the installed D-229 plan and its gate witnesses."""
import contextlib
import os
from pathlib import Path
import re
import subprocess

from tools.module_release import contract, instance
from tools.platform_restart import controller, docker, identity, profile
from tools.platform_restart.recovery import check_memory
from tools.row_model_profiles import load, require
from . import recovery


class NotReady(Exception):
    pass


class Semantic:
    def __init__(self, ctl, name):
        self.ctl, self.name = ctl, name

    def plan(self, action):
        self.ctl.allow_start()
        plan = self.ctl.plan(action, recovering=self.name)
        profile.require(not plan["reasons"], "ORDERED_START_HELD")
        step, = [s for s in plan["steps"] if s["containerName"] == self.name]
        return plan, step

    def started(self):
        _, step = self.plan("start")
        return step["observation"]["startedAt"]

    def restart(self, before):
        # A stop and a start are independently resumable. A new StartedAt means
        # verify/resume the owned gate, never stop the replacement a second time.
        plan, step = self.plan("start")
        row = step["observation"]
        if row["startedAt"] == before and row["running"]:
            self.ctl.level("stop", [step], dict(plan=plan, events=[]), {}, {}, set())
            plan, step = self.plan("start")
        elif row["startedAt"] != before and not row["running"]:
            raise NotReady
        try:
            scoped = dict(plan, steps=[step])
            report = dict(schema="ouf.platform-restart-receipt.v1", mode="apply", action="start",
                          startedAt=controller.stamp(), profileSha256=self.ctl.profile_hash,
                          plan=scoped, planSha256=profile.sha(profile.canonical(scoped)), recovery=True, events=[])
            self.ctl.execute(scoped, report, False)
            controller.receipt(self.ctl.cfg["receipts"], dict(report, status="SUCCEEDED"))
        except profile.Held as error:
            if str(error) in ("READINESS_NOT_UP", "READINESS_TIMEOUT", "APPLICATION_EXITED", "LEVEL_TIMEOUT"):
                raise NotReady from None
            raise


@contextlib.contextmanager
def maintenance(root, batch):
    import fcntl
    receipts = recovery.STATE / "receipts"
    profile.private_dir(receipts)
    with contextlib.ExitStack() as stack:
        # Serialize with ordered boot and the guardian as well as dispatch.
        fd = os.open(receipts, os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for path in ("installation.json", "profile.json"):
            profile.custody(recovery.DEST/path)
        pin = load(recovery.DEST/"installation.json")["profileSha256"]
        cfg = profile.load_profile((recovery.DEST/"profile.json").read_bytes(), pin)
        g = cfg["generation"]
        name = batch["modules"]["semantic"]["container"]
        require(cfg["receipts"] == str(receipts) and g["roles"]["semantic"] == name
                and g["active"][g["roles"]["postgres"]] == batch["instanceReceipt"]["postgresCid"]
                and cfg["dockerSocket"] == batch["instanceReceipt"]["dockerSocket"], "Profilo di avvio diverso")
        ctl = controller.Controller(cfg, pin, docker.Docker(cfg))
        sources = [m["gate"]["identity"] for m in ctl.members.values() if "gate" in m]
        require({Path(s["executorRoot"]) for s in sources} == {identity.EXECUTOR}, "Esecutore A2 diverso")
        stack.enter_context(identity.release_locks(sources, exclusive=True))
        check_memory(cfg["recovery"])
        module = batch["modules"]["semantic"]
        source = ctl.members[name]["gate"]["identity"]
        require(source["module"] == "semantic" and source["journalRoot"] == module["journal"]
                and source["source"] == "module-install", "Rilascio Semantic diverso")
        raw = (root/"servizi/live/semantic.properties").read_bytes()
        require(profile.sha(raw) == batch["ontopia"]["propertiesSha256"]
                and ("spring.config.import=optional:file:"+str(root/"ontopia-updates/current.properties")).encode()
                in raw.splitlines(), "Importazione settimanale assente")
        yield Semantic(ctl, name)


def local(batch, sql, *variables, timeout=20):
    """Local peer only, pinned to the D-213 instance, database and owner."""
    peer, r = batch["instanceReceipt"], batch["receipts"]["semantic"]
    cid = peer["postgresCid"]
    require(peer == instance.approved(dict(instanceSha256=peer["planSha256"], journal=peer["journal"]))
            and r["status"] == "CREATED" and r["module"] == "semantic"
            and r["postgresCid"] == cid and r["system"] == peer["system"]
            and r["instanceSha256"] == peer["planSha256"] and contract.matches(contract.SHA, r["planSha256"])
            and all(re.fullmatch("[a-z_][a-z0-9_]{0,62}", r[k]) for k in ("database", "role")),
            "Ricevuta Semantic diversa")
    args = instance.local(peer, cid) + ["-d", r["database"]]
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
    require(all(contract.matches(contract.SHA, v) for v in (old, target))
            and type(generation) is int and generation >= 0, "Frame inatteso")
    decision = contract.digest([batch["ontopia"], generation, old, target])
    result = local(batch, 'set local role :"owner";\n'+TRANSITION, "old="+old, "target="+target,
                   "g="+str(generation), "decision="+decision)
    require(result in ([b"1", b"t"], [b"1"]*4+[b"t"]), "Attivazione non confermata")
