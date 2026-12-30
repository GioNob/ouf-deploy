"""D-213 weekly maintenance. Use the installed D-229 plan and its gate witnesses."""
import contextlib
import os
from pathlib import Path

from tools.platform_restart import controller, docker, identity, profile
from tools.platform_restart.recovery import check_memory
from tools.platform_restart.mirror import TRANSITION, activate, quiet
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
        binding = dict(root=str(root), batchSha256=profile.sha(profile.canonical(batch)))
        require(cfg["recovery"].get("ontopia") == binding and cfg["receipts"] == str(receipts)
                and g["roles"]["semantic"] == name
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
        suffix = ""
        if "liveFiles" in batch["ontopia"]:
            from tools.ontopia_egress import projection
            suffix = "," + projection.IMPORT
        require(profile.sha(raw) == batch["ontopia"]["propertiesSha256"]
                and ("spring.config.import=optional:file:"+str(root/"ontopia-updates/current.properties")+suffix).encode()
                in raw.splitlines(), "Importazione settimanale assente")
        yield Semantic(ctl, name)
