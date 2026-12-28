"""Three protected calls. Root records the expected next digest before returning it to Actions."""
from contextlib import ExitStack, contextmanager
import http.client
import hashlib
import json
from pathlib import Path
import time
from urllib.parse import quote

import subprocess
from module_release import generation as db_generation
from ingress import verified
from mandate import PROBE_RETRY, Held, check_r3_window, digest, hex64, intent, need, r3_window, requires_r3_window
from queue_inventory import Queue, permit, review_rows
from runbooks import Books, SUCCESS, origin_preflight, quota_transition, stop, stop_digest_changed, stop_quiesced
from semantic import (Engine, allocated_profile, backend_endpoint, check_compatibility, configuration,
                      dns_owners, installation_dns, never_started, original_networking, prepare,
                      profile_template, review_batch_enabled, row_model, row_projection, signal_once)
from semantic_t2_install_books import GENERATION_SITE, ROW_SITE, generation_site, ROW_DRIFT, V33, predecessor_migrations, row_candidate, row_environment, row_origin
from semantic_identity_v25 import semantic_configuration, semantic_observe, semantic_profile
import store
import semantic_database as database
from store import Journal, read, save, trusted
from successor_image import admit, inventory, live_manifest, migration_review
import semantic_discovery_drain as discovery

INGRESS_PAUSE = 2.0
D107_QUOTA_ROOT = Path("/etc/ouf/deploy-snapshots/semantic-provider-quota-d107")


def until(fn, seconds, code, pause=.25):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            return fn()
        except Held as error:
            last = str(error)
            time.sleep(pause)
        except (ValueError, OSError, RuntimeError, http.client.HTTPException):
            time.sleep(pause)
    # Public diagnosis: only the last public code of the inner check, never data.
    raise Held(code + "/" + last if last else code)


class Cutover:
    def __init__(self, cfg, root, req, source_get=None):
        self.cfg, self.root, self.req = cfg, root, req
        self.source_get = source_get
        self.path = root / req["run"]
        self.window = None
        self.window_guard = self.check_window if requires_r3_window(req, cfg) else None
        self.log = Journal(self.path, guard=self.window_guard)
        self.books = Books(cfg, self.path, guard=self.window_guard)
        self.queue = Queue(cfg["queue"], cfg["socket"])
        self.engine = Engine(cfg["socket"], guard=self.window_guard)
        self.forward = req.get("direction") == "forward"
        self.next_release = req.get("release") == "next"
        self.name = cfg["originalProfile"]["containerName"]

    def check_window(self):
        if "windowRun" in self.req:
            from d213 import active
            parent = self.root / self.req["windowRun"]
            active(self.root, parent, read(parent / "plan"))
        try:
            need(self.window is not None, "R3_WINDOW_UNPROVEN")
            return check_r3_window(self.window)
        except Held as error:
            if self.req["phase"] == "migrate":
                hold = self.migration_hold_path()
                if not hold.exists():
                    stage = self.record("stage")
                    save(hold, {"status": "HELD", "reason": str(error),
                                "database": stage.get("databaseMigration")})
                error.public_context = ("status=HELD phase=before-commit "
                                        "operator_action=review_migrations_and_choose_resume_or_return_in_new_R3_window")
            raise

    def with_window(self, plan, *, reviewed=None):
        if self.window_guard is None:
            return plan
        plan = {**plan, "r3Window": self.window}
        if reviewed is not None and "migrationRecovery" in reviewed:
            plan["migrationRecovery"] = reviewed["migrationRecovery"]
        return plan

    @property
    def source_head(self):
        if not self.next_release:
            return 27
        if self.forward and (not (self.root / "forward").exists() or inactive_forward(self)):
            if "semanticT2Base" in self.cfg and self.authorization_version() == 40:
                head = 40
            else:
                head = forward_source_head(self)
        else:
            head = self.original()["head"]
        need(head >= 28, "ACTIVE_RELEASE_MISMATCH")
        return head

    @property
    def retained_name(self):
        return self.cfg["retainedName"] + (f"-v{self.source_head}" if self.next_release else "")

    def record(self, file):
        return read(self.path / file)

    def supervisor(self, version):
        return read(Path(self.cfg["installRoot"]) / "versions" / str(version) / "supervisor/configuration.json")

    def completed_forward(self):
        # Completed forward and restored heads share the durable pointer.
        return completed_archive(self)

    def adoption_slot(self, version):
        return self.root / f"adopted-head-{version}"

    def semantic_t2_base(self, old, spec):
        """Bind the external adapter switch to the archived Semantic return."""
        base = self.cfg["semanticT2Base"]
        last = read(self.root / "last-closed")
        need(last["archive"] == base["returnArchiveSha256"] and self.authority() == base["authoritySha256"],
             "SEMANTIC_T2_BASE_AUTHORITY_DRIFT")
        directory = self.root / last["run"]
        archive, plan, stage, result = (read(directory / key)
                                        for key in ("closed-transaction", "plan", "stage", "result"))
        need(digest(archive) == last["archive"] and archive["result"] == digest(result)
             and stage["parent"] == digest(plan) and plan["sequence"] == 39
             and stage["cid"] == plan["old"] == old["Id"]
             and result["readiness"] == "UP" and result["ingress"] == "VERIFIED"
             and result["probe"] == "C_PROBE_PASSED", "SEMANTIC_T2_RETURN_ARCHIVE_DRIFT")
        first = archive["pointers"]["forward"]
        predecessor = read(self.root / first["run"] / "plan")
        need(first["plan"] == digest(predecessor) and "successorImage" in predecessor
             and inventory(spec["predecessorMigrations"]) ==
             inventory(predecessor["successorImage"]["migrations"]),
             "PREDECESSOR_MIGRATIONS_CHANGED")
        profile = semantic_profile(self.supervisor(40)["semanticIngress"]["profile"])
        need(profile == semantic_profile(stage["profile"]) and profile["image"] == old["Image"]
             and spec["ci"]["imageId"] != old["Image"], "NEXT_RELEASE_BASELINE_DRIFT")
        store.bound(base["wrapper"])
        switch = read(store.bound(base["upgradeReceipt"]))
        started = read(store.bound(base["startReceipt"]))
        observation = started["lastObservation"]
        d042 = read(store.bound(base["d042"]))
        roles = {role: row["cid"] for role, row in observation["candidates"].items()}
        need(d042["rule"] == "D-042" and set(roles) == {"adapter", "southbound"}
             and {role: row["containerId"] for role, row in d042["roles"].items()} == roles,
             "SEMANTIC_T2_D042_COHORT_DRIFT")
        head = Path(self.cfg["installRoot"]) / "authorization" / "40.json"
        need(observation["authorization"]["sha256"] == hashlib.sha256(trusted(head, private=True).read_bytes()).hexdigest(),
             "SEMANTIC_T2_SWITCH_HEAD_DRIFT")
        need(switch["status"] == SUCCESS["upgrade"]
             and switch["versionBefore"] == 39 and switch["versionAfter"] == 40
             and started["status"] == SUCCESS["start"]
             and observation["authorization"]["sequence"] == 40
             and observation["authorization"]["decision"] == "OPERATE"
             and set(roles.values()) == set(self.cfg["roleCids"]),
             "SEMANTIC_T2_SWITCH_RECEIPT_DRIFT")
        return profile

    def pointer(self, key):
        path = self.root / key
        if key in ("forward", "forward-stage") and not path.exists():
            other = "forward-stage" if key == "forward" else "forward"
            need(not (self.root / other).exists(), "INCOMPLETE_FORWARD_PUBLICATION")
            return completed_pointer(self.completed_forward(), key)
        return read(path)

    def owner(self, direction):
        return self.pointer(direction)["run"]

    def original(self):
        return reviewed_original(self, read(self.root / self.owner("forward") / "plan"))

    def forward_creation(self):
        plan = self.original()
        return self.root / plan.get("createdFrom", plan.get("beforeCreate", self.owner("forward")))

    def issuing_run(self, run):
        plan = read(self.root / run / "plan")
        return self.root / plan.get("committedFrom", run)

    def bind_return(self, sequence):
        need(not quota_transition(self.cfg, sequence), "R3_QUOTA_OPERATOR_REQUIRED")
        for op in SUCCESS:
            self.books.binding(op, sequence)

    def prepare_image(self, old, profile, image):
        options = semantic_create_options(self, installation_dns(self.cfg))
        if image is None:
            return prepare(old, profile, **options)
        iid = image["ci"]["imageId"]
        inspected = self.engine.call("GET", "images/" + quote(iid, safe="") + "/json")
        need(inspected["Id"] == iid, "IMAGE_REFERENCE_DRIFT")
        return prepare(old, profile, iid, inspected["Config"], **options)

    def dns_before_stop(self, row, profile, *, stable, scope=None):
        proof = dns_owners(self.cfg, profile, installation_dns(self.cfg), scope=scope,
                           cid=row["Id"], frame=row, stable=stable)
        return {**proof, "stable": stable}

    def create_successor(self, plan, journal, *, resume_verified=False):
        if "semanticDns" in plan:
            self.retained(plan)
            binding = installation_dns(self.cfg)
            check_compatibility(self.cfg, plan["template"], binding)
            proof = dns_owners(self.cfg, plan["original"], binding, scope=plan["semanticDns"]["scope"])
            path = self.path / "semantic-dns-before-create"
            if "windowRun" in self.req and path.exists():
                need(read(path) == {"parent": digest(plan), **proof}, "SUCCESSOR_PLAN_DRIFT")
            else:
                save(path, {"parent": digest(plan), **proof})
        if "rowModel" in plan:
            verify_row_request(self, plan)
        effect = journal.resume_verified if resume_verified else journal.effect
        return effect("create", {"request": digest(plan["request"]), "parent": digest(plan)},
                      lambda: self.engine.create(self.name, plan["request"], plan["target"]["image"]))

    def dns_after_start(self, plan, cid, profile):
        if "semanticDns" not in plan:
            return {}
        proof = plan["semanticDns"]
        observed = dns_owners(self.cfg, profile, installation_dns(self.cfg), scope=proof["scope"], cid=cid,
                              frame=self.engine.inspect(cid), stable=self.forward or proof["originalStable"])
        return {"semanticDns": observed}

    def retained(self, first):
        row = self.engine.inspect(first["old"])
        config = dict(row["Config"])
        config.pop("MacAddress", None)
        need(row["Id"] == first["old"] and row["Name"] == "/" + self.retained_name
             and row["Image"] == first["original"]["image"] and config == first["template"]["Config"]
             and row["State"]["Status"] == "exited" and row["State"]["Running"] is False
             and row["State"]["Pid"] == 0 and not row["NetworkSettings"]["Networks"], "RETAINED_CID_DRIFT")

    def interrupted_creation(self, version):
        """Reconstruct the reviewed create from its original immutable journal."""
        owner = self.owner("forward")
        origin = self.forward_creation()
        first = read(origin / "plan")
        active = self.original()
        need(read(self.root / "forward") == {"run": owner, "plan": digest(active)}
             and self.owner("forward-stage") in (owner, active.get("interrupted", owner))
             and not (self.root / owner / "start-gate.receipt").exists()
             and not (origin / "start-gate.receipt").exists()
             and (not self.forward or not (self.root / "return").exists())
             and version == first["head"] == first["installed"] == self.source_head
             and self.authority() == first["authority"], "CREATED_RESUME_UNPROVEN")
        original_commit = read(origin / "plan.review")["request"]["commit"]
        # Installing the fix changes the executor commit. All other installed
        # profile fields must still reproduce the original private digest.
        need(first["profileSha256"] in (digest(self.cfg), digest({**self.cfg, "commit": original_commit})),
             "CREATED_PROFILE_DRIFT")
        parent = digest(first)
        stopped = self.book_result(origin, "stop", first["stop"])
        need(stopped["lastObservation"]["authorization"]["sequence"] == version
             and stopped["lastObservation"]["authorization"]["decision"] == "OPERATE"
             and self.effect_result(origin, "detach", {"parent": parent, "cid": first["old"]}) == first["old"],
             "STOP_RECEIPT_REQUIRED")
        cid = self.effect_result(origin, "create", {"request": digest(first["request"]), "parent": parent})
        need(hex64(cid) and cid != first["old"], "CREATE_CID_REQUIRED")
        for directory, plan in ((origin, first), (self.root / owner, active)):
            claim = directory / "start-gate.claim"
            if claim.exists():
                need(read(claim) == {"cid": cid, "parent": digest(plan)}, "START_GATE_CLAIM_DRIFT")
        sup = self.supervisor(version)
        need(sup["coordinator"]["journalPath"] == self.cfg["leaseJournal"]
             and sup["semanticIngress"]["commands"]["socket"] == self.cfg["socket"], "INSTALLATION_BINDING")
        self.closed(sup)
        self.retained(first)
        row = self.engine.inspect(cid)
        need(row["Id"] == cid and row["Name"] == "/" + self.name and row["Image"] == first["target"]["image"]
             and never_started(row["State"]), "NEVER_STARTED_REQUIRED")
        return origin, first, row

    @staticmethod
    def effect_result(origin, name, claim):
        receipt = origin / (name + ".receipt")
        need(receipt.is_file(), "INTERRUPTED_RECEIPT_REQUIRED")
        row = read(receipt)
        need(read(origin / (name + ".claim")) == claim and row["planSha256"] == digest(claim),
             "CREATED_RECEIPT_DRIFT")
        return row["result"]

    def book_result(self, origin, op, claim):
        if (confirmed := book_receipt(self, origin, op, claim)) is not None:
            return confirmed
        # The pinned runbook may have durably published its own result before
        # our process could write a receipt. Never repeat the claimed apply.
        need((origin / (op + ".claim")).is_file() and read(origin / (op + ".claim")) == claim,
             "INTERRUPTED_RECEIPT_REQUIRED")
        proposal = claim if op == "stop" else claim["plan"]
        if op == "stop":
            for retry in (1, 2):
                if (origin / f"stop-retry-{retry}").is_file():
                    proposal = read(origin / f"stop-retry-{retry}")
        result = Path(proposal["outputDirectory"]) / "result.json"
        need(result.is_file(), "RUNBOOK_OUTCOME_REQUIRES_RECONCILIATION")
        row = read(result)
        need(row["planSha256"] == proposal["planSha256"] and row["status"] == SUCCESS[op],
             "RUNBOOK_RESULT_DRIFT")
        return row

    def before_create(self, version, origin):
        first = read(origin / "plan")
        pointer = self.pointer("forward")
        need(pointer["plan"] == digest(self.original()) and first["head"] == version == self.source_head
             and first["authority"] == self.authority() and first["profileSha256"] == digest(self.cfg)
             and not (self.root / "return").exists() and self.before_creation_allowed(origin, first),
             "CREATE_OUTCOME_REQUIRES_RECONCILIATION")
        stopped = self.book_result(origin, "stop", first["stop"])
        need(stopped["lastObservation"]["authorization"] == first["stop"]["observation"]["authorization"],
             "STOP_RECEIPT_REQUIRED")
        self.closed(self.supervisor(version))
        cid = first["old"]
        old = self.engine.inspect(cid)
        frozen = first["template"]
        frame = profile_template(old)
        remaining = frame.pop("NetworkSettings")["Networks"]
        need(frame == {k: v for k, v in frozen.items() if k != "NetworkSettings"}
             and old["Image"] == first["original"]["image"] and old["Id"] == cid
             and old["Name"] in ("/" + self.name, "/" + self.retained_name)
             and all(k in first["networks"] and v["NetworkID"] == first["networks"][k]
                     and v["IPAMConfig"] == frozen["NetworkSettings"]["Networks"][k]["IPAMConfig"]
                     for k, v in remaining.items()), "PRE_CREATE_FRAME_DRIFT")
        parked = old["Name"] == "/" + self.retained_name
        if parked:
            self.retained(first)
            need(self.engine.inspect(self.name, True) is None, "CREATE_NAME_IN_USE")
            if (origin / "create.claim").exists():
                require_absent_candidate(self)
        else:
            need(self.engine.inspect(self.retained_name, True) is None, "RETAINED_NAME_IN_USE")
        claim = {"parent": digest(first), "cid": cid}
        if (origin / "detach.claim").exists():
            need(read(origin / "detach.claim") == claim, "DETACH_CLAIM_DRIFT")
        if (origin / "detach.receipt").exists():
            need(parked and self.effect_result(origin, "detach", claim) == cid, "DETACH_RECEIPT_DRIFT")
        rows = self.queue.snapshot()
        permit(rows, self.req["queue"], rows)
        plan = {**first, "beforeCreate": origin.name, "interrupted": pointer["run"],
                "parked": parked, "remainingNetworks": {k: first["networks"][k] for k in remaining},
                "queue": rows, "intent": intent(self.req)}
        if not self.forward:
            plan.pop("successorImage", None)
            plan.update(request=self.return_request(first), target=first["original"], sequence=version)
        return plan

    def before_creation_allowed(self, origin, first):
        if not (origin / "create.claim").exists():
            return True
        # A missing CREATE result only authorizes restoration of the retained CID.
        return (not self.forward and "semanticGeneration" in first
                and (self.req["run"] == origin.name + "-return" and (origin / "automatic-return").is_file()
                     or self.req["run"].isdigit() and self.req["direction"] == "return" and "windowRun" not in self.req)
                and not (origin / "create.receipt").exists()
                and read(origin / "create.claim") == {"parent": digest(first), "request": digest(first["request"])}
                and not (origin / "start-gate.claim").exists())

    def stage_before_create(self, plan, sup):
        origin = self.root / plan["beforeCreate"]
        first = read(origin / "plan")
        need(self.with_window(self.before_create(plan["head"], origin)) == plan, "PRE_CREATE_PLAN_DRIFT")
        cid = first["old"]
        claim = {"parent": digest(first), "cid": cid}
        journal = Journal(origin, guard=self.window_guard)
        if not (origin / "detach.claim").exists():
            save(origin / "detach.claim", claim)
        if not plan["parked"]:
            self.log.effect("complete-detach", {"parent": digest(plan), "cid": cid},
                            lambda: self.engine.detach(cid, self.retained_name, plan["remainingNetworks"]))
        self.retained(first)
        if not (origin / "detach.receipt").exists():
            save(origin / "detach.receipt", {"planSha256": digest(claim), "result": cid,
                                             "observedBy": self.req["run"]})
        publish_creation(self, plan)
        if self.forward:
            cid = self.create_successor(first, journal)
        return self.launch_stage(plan, cid, sup)

    def created_plan(self, version):
        origin = self.forward_creation()
        if not (origin / "create.receipt").is_file():
            return self.before_create(version, origin)
        origin, first, row = self.interrupted_creation(version)
        cid = row["Id"]
        if self.forward:
            baseline = {**first["template"], "Name": "/" + self.name, "Image": first["original"]["image"]}
            request, target = self.prepare_image(baseline, first["original"], first.get("successorImage"))
            if "semanticDns" in first or "rowModel" in first:
                need(request == first["request"] and target == first["target"], "SUCCESSOR_PLAN_DRIFT")
            if "successorImage" not in first:
                self.image_binding(request, target)
            self.engine.stopped_gate(cid, self.name, request, target["image"])
            nets = row["NetworkSettings"]["Networks"]
            endpoints = request["NetworkingConfig"]["EndpointsConfig"]
            need(nets.keys() == endpoints.keys() and all(
                nets[k].get("NetworkID") in (None, "", first["networks"][k])
                and all(nets[k].get(f) == ep.get(f) for f in ("IPAMConfig", "DriverOpts", "Links"))
                and set(ep.get("Aliases") or []) <= set(nets[k].get("Aliases") or []) <=
                    set(ep.get("Aliases") or []) | {self.name, cid[:12]}
                for k, ep in endpoints.items()), "CREATED_NETWORK_DRIFT")
        else:
            request = self.return_request(first)
            target = first["original"]
        rows = self.queue.snapshot()
        permit(rows, self.req["queue"], rows)
        frame = {k: first[k] for k in ("old", "original", "networks", "template", "head", "authority", "installed")}
        frame.update({k: first[k] for k in ("originalNetworkingConfig", "semanticDns") if k in first})
        extra = ("semanticGeneration", "rowModel", "rowDatabase", "rowSiteSha256", "discoveryCalculations") + (("successorImage", "predecessorImage") if self.forward else ())
        frame.update({key: first[key] for key in extra if key in first})
        sequence = version + 1 if self.forward else version
        for op in ("start", "probe", *(("issue", "upgrade") if self.forward else ())):
            self.books.binding(op, sequence)
        return {**frame, "request": request, "target": target, "source": cid,
                "createdFrom": origin.name, "interrupted": self.owner("forward"), "originPlan": digest(first),
                "sequence": sequence, "queue": rows, "intent": intent(self.req), "profileSha256": digest(self.cfg)}

    @staticmethod
    def return_request(first):
        # In historical plans the forward endpoints were copied unchanged.
        return {**first["template"]["Config"], "HostConfig": first["template"]["HostConfig"],
                "NetworkingConfig": first.get("originalNetworkingConfig", first["request"]["NetworkingConfig"])}

    def close_forward(self):
        # forward-stage is retired last and anchors recovery after partial archival.
        if not (self.root / "forward-stage").exists() or (self.root / "return").exists():
            return
        stage = active_stage_tip(self, "forward")
        if not (stage / "result").exists():
            return
        path = stage / "closed-forward"
        keys = ("forward", "forward-stage")
        if not path.exists():
            pointers = {key: read(self.root / key) for key in keys}
            origin = self.original()
            plan, staged, result = (read(stage / key) for key in ("plan", "stage", "result"))
            cid = read(self.forward_creation() / "create.receipt")["result"]
            need(pointers["forward"]["plan"] == digest(origin) and staged["parent"] == digest(plan)
                 and plan["sequence"] == origin["sequence"] == origin["head"] + 1
                 and staged["cid"] == cid and staged["profile"] == allocated_profile(origin, cid)
                 and result["worker"] == "on" and result["readiness"] == "UP"
                 and result["ingress"] == "VERIFIED" and result["probe"] == "C_PROBE_PASSED",
                 "FORWARD_COMPLETION_UNPROVEN")
            save(path, {"pointers": pointers, "result": digest(result), "head": plan["sequence"]})
        archive = read(path)
        need(archive["result"] == digest(read(stage / "result")), "CLOSURE_RESULT_DRIFT")
        self.retire(stage, archive, keys, "completed-forward")

    def retire(self, stage, archive, keys, marker):
        pointers = archive["pointers"]
        need(set(pointers) == set(keys) and all(not (self.root / key).exists()
             or read(self.root / key) == pointers[key] for key in keys), "CLOSURE_POINTER_DRIFT")
        for name, closure in closure_records(stage, archive, marker):
            save(self.root / name, closure, replace=True)
        for pointer in (self.root / key for key in keys):
            if pointer.exists():
                pointer.unlink()
                store.sync_dir(self.root)

    def close_return(self):
        # The last pointer retired is the recovery anchor for partial archival.
        if not (self.root / "return-stage").exists():
            return
        stage = active_stage_tip(self, "return")
        if not (stage / "result").exists():
            return
        path = stage / "closed-transaction"
        if not path.exists():
            pointers = {key: self.pointer(key) for key in ("forward", "forward-stage", "return", "return-stage")}
            for key in ("forward", "return"):
                need(pointers[key]["plan"] == digest(read(self.root / pointers[key]["run"] / "plan")),
                     "CLOSURE_PLAN_DRIFT")
            plan = read(stage / "plan")
            staged = read(stage / "stage")
            result = read(stage / "result")
            creation = self.forward_creation()
            if "beforeCreate" in plan:
                need(self.before_creation_allowed(creation, read(creation / "plan")) and plan["source"] == plan["old"],
                     "CREATE_OUTCOME_REQUIRES_RECONCILIATION")
            else:
                need(read(creation / "create.receipt")["result"] == plan["source"], "RETURN_SOURCE_DRIFT")
            need(result["worker"] == ("off" if self.original()["head"] == 27 else "on")
                 and result["readiness"] == "UP" and result["ingress"] == "VERIFIED"
                 and staged["cid"] == plan["old"] and staged["parent"] == digest(plan),
                 "RETURN_COMPLETION_UNPROVEN")
            saved_cid = None if "createdFrom" in plan or "beforeCreate" in plan else plan["source"]
            save(path, return_archive(self, pointers, plan, staged, result, saved_cid))
        archive = read(path)
        need(archive["result"] == digest(read(stage / "result")), "CLOSURE_RESULT_DRIFT")
        completed = self.root / "completed-forward"
        if supersedes_forward_archive(self, completed, archive):
            completed.unlink()
            store.sync_dir(self.root)
        self.retire(stage, archive, ("forward", "forward-stage", "return", "return-stage"), "last-closed")

    def archived_failure(self):
        row = self.engine.inspect(self.cfg["failedName"], True)
        if row is None:
            return None
        need((self.root / "last-closed").exists(), "RETURN_NAME_IN_USE")
        last = read(self.root / "last-closed")
        archive = read(self.root / last["run"] / "closed-transaction")
        need(digest(archive) == last["archive"] and row["Id"] == archive["failedCid"]
             and row["Name"] == "/" + self.cfg["failedName"] and row["State"]["Status"] == "exited"
             and row["State"]["Pid"] == 0 and row["State"]["Running"] is False
             and not row["NetworkSettings"]["Networks"], "ARCHIVED_CID_DRIFT")
        return row["Id"]

    def authorization_version(self):
        directory = Path(self.cfg["installRoot"]) / "authorization"
        names = {p.name for p in directory.iterdir()}
        n = len(names) // 2
        need(n >= 27 and names == {f"{i}.{suffix}" for i in range(1, n+1)
             for suffix in ("json", "signature.json")}, "HEAD_RECONCILIATION_REQUIRED")
        return n

    def current_version(self):
        version = self.authorization_version()
        need(f"start-{version}" in self.cfg["runbooks"], "HEAD_RECONCILIATION_REQUIRED")
        return version

    def authority(self):
        directory = Path(self.cfg["installRoot"]) / "authorization"
        return digest({p.name: hashlib.sha256(trusted(p, private=True).read_bytes()).hexdigest()
                       for p in directory.iterdir()})

    def composed_return(self, first, version):
        """Bind the only extra path to the completed, verified D-107 round trip."""
        code = "RETURN_HEAD_DRIFT"
        cutover = first["head"] + 1
        need(version == cutover + 2 and self.window_guard is not None, code)
        try:
            archive = self.completed_forward()
            need(archive["head"] == cutover and archive["pointers"]["forward"]["plan"] == digest(first)
                 and first["r3Window"] == self.window, code)
            origin = self.issuing_run(archive["pointers"]["forward-stage"]["run"])
            issued = self.approved_issue(origin, read(origin / "stage"), cutover)
            directory = Path(self.cfg["installRoot"]) / "authorization"
            raw = [trusted(directory / f"{n}.json", private=True).read_bytes() for n in range(cutover, version + 1)]
            hashes = [hashlib.sha256(entry).hexdigest() for entry in raw]
            original, candidate, restored = map(json.loads, raw)
            need(hashes[0] == issued["payloadSha256"] and candidate["supersedes"] == hashes[0]
                 and restored["supersedes"] == hashes[1]
                 and all(row["sequence"] == n and row["decision"] == "OPERATE"
                         for n, row in enumerate((original, candidate, restored), cutover)), code)
            cids = {role: row["containerId"] for role, row in original["roles"].items()}
            switched = {role: row["containerId"] for role, row in candidate["roles"].items()}
            need(set(cids) == set(switched) == {"adapter", "southbound"}
                 and set(cids.values()) == set(self.cfg["roleCids"])
                 and cids["adapter"] == switched["adapter"] and cids["southbound"] != switched["southbound"]
                 and set(restored["roles"]) == set(cids)
                 and all(restored["roles"][role][field] == original["roles"][role][field] for role in cids
                         for field in ("containerId", "framePolicySha256"))
                 and restored["acceptanceSha256"] == original["acceptanceSha256"], code)
            sup = self.supervisor(version)
            journal_path = Path(self.cfg["leaseJournal"])
            need(sup["coordinator"]["journalPath"] == str(journal_path), code)
            journal = trusted(journal_path, private=True).read_bytes()
            state = json.loads(journal)
            need(state["state"] == "QUIESCED" and state["leaseAuthorized"] is False
                 and state["startAuthorized"] is False, code)
            journal_sha = hashlib.sha256(journal).hexdigest()
            proof = read(D107_QUOTA_ROOT / f"verified-return-{journal_sha}.json")
            active = read(D107_QUOTA_ROOT / "active.json")
            migration = active["migrationSha256"]
            need(hex64(migration) and active["status"] == "QUOTA_ACTIVATED"
                 and active["r3HeadSha256"] == hashes[1] and active["cids"] == switched
                 and proof == {"status": "QUOTA_PREDECESSOR_VERIFIED", "windowSha256": self.window["sha256"],
                               "migrationSha256": migration, "predecessorHeadSha256": hashes[0],
                               "candidateHeadSha256": hashes[1], "r3HeadSha256": hashes[2],
                               "acceptanceSha256": original["acceptanceSha256"], "cids": cids,
                               "journalSha256": journal_sha}, code)
            self.closed(sup)
            return {"receipt": digest(proof), "head": hashes[2], "configuration": restored["runtimeConfigurationSha256"]}
        except (Held, OSError, KeyError, TypeError, ValueError, RecursionError):
            raise Held(code) from None

    def verify_composed_return(self, plan):
        if "quotaReturn" in plan:
            try:
                need(not self.forward and plan["head"] == self.authorization_version()
                     and plan["authority"] == self.authority()
                     and plan["quotaReturn"] == self.composed_return(self.original(), plan["head"]), "RETURN_HEAD_DRIFT")
            except (Held, OSError):
                raise Held("RETURN_HEAD_DRIFT") from None

    def resume_gated(self, version):
        direction = self.req["direction"]
        origin = self.root / self.owner(direction)
        original = read(origin / "plan")
        previous = self.root / self.owner(direction + "-stage")
        self.verify_return_recovery(original, version)
        need(original["profileSha256"] == digest(self.cfg) and original["head"] == version
             and not (self.forward and (self.root / "return").exists())
             and (origin / "start-gate.receipt").exists() and not (previous / "start.claim").exists(),
             "GATED_RESUME_UNPROVEN")
        if (previous / "issue.claim").exists():
            need((previous / "issue-no-effect").is_file() and read(previous / "issue-no-effect")["plan"] == read(previous / "issue.claim")["plan"],
                 "PARTIAL_ISSUANCE_REQUIRES_RECONCILIATION")
        receipt = self.forward_creation() / "create.receipt" if self.forward else origin / "reconnect.receipt"
        cid = read(receipt)["result"]
        target = allocated_profile(original, cid) if self.forward else original["original"]
        sup = self.supervisor(version)
        self.closed(sup)
        generation = self.engine.process(cid, target, "GATE_WAITING")
        rows = self.queue.snapshot()
        permit(rows, self.req["queue"], rows)
        return {**original, "intent": intent(self.req), "queue": rows, "resume": {
            "origin": origin.name, "previous": previous.name, "cid": cid, "target": target,
            "generation": generation, "epoch": self.observe(cid, target, sup)}}

    def restore_plan(self, version):
        owner = self.owner("return")
        active = read(self.root / owner / "plan")
        origin = self.root / active.get("returnFrom", owner)
        first = read(origin / "plan")
        need(self.pointer("return") == {"run": owner, "plan": digest(active)}, "RETURN_STAGE_DRIFT")
        self.verify_return_recovery(first, version)
        need(version == first["head"] and ("quotaReturn" in first or version in (self.source_head, self.source_head + 1))
             and first["sequence"] == (version if version == self.source_head else version + 1)
             and self.authority() == first["authority"] and first["profileSha256"] == digest(self.cfg),
             "RETURN_STAGE_DRIFT")
        restore_stop_verified(self, origin, first, version)
        forward = self.original()
        cid = first["old"]
        old = self.engine.inspect(cid)
        template = profile_template(old)
        nets = template.pop("NetworkSettings")["Networks"]
        need(cid == forward["old"] == old["Id"] and old["Image"] == first["original"]["image"]
             and template == {k: v for k, v in forward["template"].items() if k != "NetworkSettings"}
             and old["Name"] in ("/" + self.retained_name, "/" + self.name)
             and old["State"]["Status"] == "exited" and not old["State"]["Running"] and old["State"]["Pid"] == 0
             and self.partial_networks(nets, first), "RETURN_PREDECESSOR_DRIFT")
        parked = old["Name"] == "/" + self.retained_name
        need(not parked or not nets, "RETAINED_CID_DRIFT")
        source = first["source"]
        candidate = None
        if source != cid:
            need(read(self.forward_creation() / "create.receipt")["result"] == source, "RETURN_SOURCE_DRIFT")
            row = self.engine.inspect(source, True)
            if row is None:
                need("createdFrom" in first and any((directory / "remove-created.claim").is_file()
                     for directory in (origin, self.root / owner)), "CREATE_CID_REQUIRED")
            else:
                request = forward["request"]
                config = dict(row["Config"])
                config.pop("MacAddress", None)
                if config["Hostname"] == source[:12] and not request["Hostname"]:
                    config["Hostname"] = ""
                networks = row["NetworkSettings"]["Networks"]
                need(row["Id"] == source and row["Image"] == forward["target"]["image"]
                     and config == configuration(request) and self.partial_networks(networks, forward)
                     and row["Name"] in ("/" + self.name, "/" + self.cfg["failedName"]), "RETURN_SOURCE_DRIFT")
                failed = row["Name"] == "/" + self.cfg["failedName"]
                need(not failed or (not networks and row["State"]["Status"] == "exited"
                     and not row["State"]["Running"] and row["State"]["Pid"] == 0), "RETURN_SOURCE_DRIFT")
                if "createdFrom" in first:
                    need(never_started(row["State"]) and not failed, "NEVER_STARTED_REQUIRED")
                candidate = {"failed": failed, "remaining": {k: first["networks"][k] for k in networks},
                             "state": row["State"]}
        rows = self.queue.snapshot()
        permit(rows, self.req["queue"], rows)
        return {**first, "returnFrom": origin.name, "returnOwner": owner, "candidate": candidate,
                "rename": parked, "missing": sorted(set(first["networks"]) - set(nets)),
                "intent": intent(self.req), "queue": rows}

    @staticmethod
    def partial_networks(networks, plan):
        endpoints = plan["request"]["NetworkingConfig"]["EndpointsConfig"]
        return all(k in plan["networks"] and v["NetworkID"] == plan["networks"][k]
                   and v.get("IPAMConfig") == endpoints[k].get("IPAMConfig") for k, v in networks.items())

    def restore_stage(self, plan, sup):
        need(self.with_window(self.restore_plan(plan["head"]), reviewed=plan) == plan, "RETURN_RECOVERY_DRIFT")
        source, cid = plan["source"], plan["old"]
        candidate = plan["candidate"]
        self.publish(plan, replace=True)
        if candidate and not candidate["failed"]:
            if "createdFrom" in plan:
                self.log.effect("remove-created", {"parent": digest(plan), "cid": source},
                                lambda: self.engine.remove_stopped(source, self.name, created=True))
            else:
                self.log.effect("detach", {"parent": digest(plan), "cid": source},
                                lambda: self.engine.detach(source, self.cfg["failedName"], candidate["remaining"]))
        endpoints = plan["request"]["NetworkingConfig"]["EndpointsConfig"]
        self.log.effect("reconnect", {"parent": digest(plan), "old": cid},
                        lambda: self.engine.reconnect_missing(cid, self.name, endpoints, plan["networks"],
                                                              rename=plan["rename"], missing=plan["missing"]))
        return self.start_stage(plan, cid, sup)

    def approved_issue(self, directory, stage, version):
        issue = stage["issue"]
        stamp = issue["planSha256"]
        if (directory / "compensation").is_file():
            plan = read(directory / "plan")
            parent = self.root / self.owner("forward-stage")
            approval = read(parent / "sign.review")
            need(read(directory / "compensation") == digest(approval) and directory.name == parent.name + "-return"
                 and plan["old"] == stage["cid"] and version == self.source_head + 2,
                 "RETURN_STAGE_DRIFT")
        else:
            need(read(directory / "sign.review")["request"]["digest"] == stamp, "SIGNED_STAGE_DRIFT")
        need(issue["payload"]["sequence"] == version
             and read(directory / "issue.claim") == {"parent": digest(stage), "plan": stamp}, "SIGNED_STAGE_DRIFT")
        head = Path(self.cfg["installRoot"]) / "authorization" / f"{version}.json"
        need(hashlib.sha256(trusted(head, private=True).read_bytes()).hexdigest() == issue["payloadSha256"],
             "SIGNED_PAYLOAD_DRIFT")
        return issue

    def committed_plan(self):
        directory = self.root / self.owner(self.req["direction"] + "-stage")  # keeps the one-shot claims
        first, stage = read(directory / "plan"), read(directory / "stage")
        verify_row_database(self, first)
        version = self.current_version()
        issued = stage["issue"] is not None
        before = self.source_head + int(not self.forward and issued)
        if "quotaReturn" in first:
            need(not self.forward and issued and first["head"] == self.source_head + 3
                 and stage["issue"]["payload"]["supersedes"] == first["quotaReturn"]["head"], "COMMITTED_STAGE_DRIFT")
            before = first["head"]
        need(version == first["sequence"] == before + int(issued) and first["head"] == before
             and committed_profile_matches(self, directory, first) and stage["parent"] == digest(first),
             "COMMITTED_STAGE_DRIFT")
        if self.forward:
            need(issued and not (self.root / "return").exists()
                 and stage["cid"] == read(self.forward_creation() / "create.receipt")["result"], "SIGNED_STAGE_DRIFT")
        else:
            receipt = read(self.root / self.owner("return") / "reconnect.receipt")
            need(stage["cid"] == first["old"] == self.original()["old"] == receipt["result"], "RETURN_STAGE_DRIFT")
        if issued:
            self.approved_issue(directory, stage, version)
        else:
            reviewed = read(directory / "sign.review")["request"]["digest"]
            need(reviewed == digest(stage) and self.authority() == first["authority"], "RETURN_STAGE_DRIFT")
        checkpoint, tip = {}, active_stage_tip(self, self.req["direction"])
        for op in ("issue", "upgrade", "start", "signal", "probe", "failure-stop"):
            for suffix in ("claim", "receipt"):
                path = checkpoint_owner(directory, tip, op) / (op + "." + suffix)
                if path.exists():
                    checkpoint[path.name] = digest(read(path))
        for op in ("upgrade", "start", "probe"):
            if op + ".claim" in checkpoint:
                claim = read(checkpoint_owner(directory, tip, op) / (op + ".claim"))
                need(claim["parent"] == digest(checkpoint_stage(directory, stage, tip, op)), "COMMITTED_STAGE_DRIFT")
                checked_checkpoint_book(self, directory, tip, op, claim)
        installed = first["sequence"] if "upgrade.claim" in checkpoint else first["head"]
        sup = self.supervisor(installed)
        state = committed_state(self, directory, tip, checkpoint, sup)
        need(state in committed_r3_states(checkpoint) and self.observe(stage["cid"], stage["profile"], sup) == stage["epoch"],
             "SIGNED_EPOCH_DRIFT")
        if state == "WAITING":
            self.closed(sup)
        kind = "APPLICATION_RUNNING" if "signal.claim" in checkpoint else "GATE_WAITING"
        need(self.engine.process(stage["cid"], stage["profile"], kind) == stage["generation"],
             "SIGNED_PROCESS_DRIFT")
        if "signal.claim" in checkpoint:
            need(read(tip / "signal.claim") == stage["generation"], "SIGNAL_GENERATION_DRIFT")
        rows = first["queue"]
        if "signal.claim" not in checkpoint:
            rows = self.queue.snapshot()
            permit(rows, self.req["queue"], rows)
        return {**first, "intent": intent(self.req), "committedFrom": directory.name, "profileSha256": digest(self.cfg),
                "authority": self.authority(), "queue": rows, "checkpoint": checkpoint, "r3State": state}

    def stop_unattempted(self, run):
        if not self.next_release or (self.root / run / "stop.reconciliation").is_file():
            return initial_stop_replan(self, run)
        path = self.root / run
        plan = read(path / "plan")
        if not self.forward and (not plan.get("stop") or plan["head"] != self.source_head + 1
                                 or plan["sequence"] != self.source_head + 2 or "returnFrom" in plan):
            return False
        return (self.pointer(self.req["direction"]) == {"run": run, "plan": digest(plan)}
                and stop_dispatch_unattempted(path, plan)
                and "createdFrom" not in plan
                and (not self.forward or not (self.root / "return").exists())
                and "beforeCreate" not in plan)

    def initial(self):
        self.close_return()
        self.close_forward()
        try:
            version = self.current_version()
        except Held:
            # Diagnose an advanced return head even when there is no runbook for it.
            if self.forward:
                raise
            version = self.authorization_version()
            if version <= self.source_head + 1:
                raise
        direction = checked_queue_direction(self)
        need(not self.forward or not (self.root / "return").exists(), "TRANSACTION_SUPERSEDED")
        source_head = self.source_head
        if self.next_release and (self.forward or version == source_head + 1):
            self.bind_return(source_head + 2)
        if (self.root / "forward").exists() and not (self.forward and inactive_forward(self)):
            need(self.original()["head"] == source_head, "ACTIVE_RELEASE_MISMATCH")
        if "generation" in self.cfg.get("modules", {}).get("semantic", {}):
            reconcile_generation_gate(self, version)
        prior = None
        if (self.root / direction).exists():
            prior = self.owner(direction)
            if (not self.next_release and not self.forward and (version == source_head or initial_stop_reconciled(self, prior))
                    and not (self.root / prior / "start-gate.receipt").is_file()):
                return self.restore_plan(version)
            previous = {} if self.forward else read(self.root / prior / "plan")
            if self.next_release or "quotaReturn" in previous:
                if self.forward and version == source_head + 1 and not inactive_forward(self):
                    return self.committed_plan()
                if not self.forward and not (stop_no_effect(self.root / prior) or self.stop_unattempted(prior)):
                    if not (self.root / prior / "start-gate.receipt").exists():
                        return self.restore_plan(version)
                    issued = previous["sequence"] if "quotaReturn" in previous else source_head + 2
                    if version == issued or (self.root / self.owner("return-stage") / "start.claim").exists():
                        return self.committed_plan()
            if not stop_no_effect(self.root / prior) and not self.stop_unattempted(prior):
                if self.forward and not (self.root / prior / "start-gate.receipt").exists():
                    return self.created_plan(version)
                return self.resume_gated(version)
        if self.forward:
            need(version == source_head, "EXPECTED_SOURCE_HEAD")
            profile = semantic_profile(self.cfg["originalProfile"])
            old = self.engine.inspect(self.name)
            spec, baseline, adopted = self.cfg.get("successorImage"), {}, None
            model = row_model(self.cfg)
            separate = database.generation_profile(self.cfg)
            if separate:
                need(self.next_release and version > 40 and self.req["queue"] == "empty"
                     and version == max(map(int, self.cfg["semanticT2Base"]["releases"])),
                     "SEMANTIC_GENERATION_PROFILE")
            if model is not None:
                need(self.next_release and version == max(map(int, self.cfg["semanticT2Base"]["releases"])), ROW_DRIFT)
            if self.next_release and version == 40 and "semanticT2Base" in self.cfg:
                spec = self.cfg.get("nextSuccessorImage")
                need(spec, "SUCCESSOR_IMAGE_PROFILE")
                profile = self.semantic_t2_base(old, spec)
            elif self.next_release:
                archive = self.completed_forward()
                adopted = adopted_head(self, version, archive) if archive["head"] != version else None
                profile = semantic_profile(self.supervisor(version)["semanticIngress"]["profile"])
                previous = read(base_stage(self, archive) / "stage")
                spec = self.cfg.get("nextSuccessorImage")
                need(spec and previous["profile"] == profile
                     and previous["cid"] == old["Id"] and (profile["image"] == spec["ci"]["imageId"]) == bool(model and model["enabled"]),
                     "NEXT_RELEASE_BASELINE_DRIFT")
                predecessor = archived_image(self, archive)
                need(predecessor and profile["image"] == predecessor["ci"]["imageId"], "NEXT_RELEASE_BASELINE_DRIFT")
                prior_migrations = inventory(predecessor["migrations"])
                check_predecessor_inventory(self.cfg, spec, model, prior_migrations)
                baseline = next_release_fields(self.cfg, version, spec, predecessor, adopted)
                if model is not None:
                    check_row_origin(self, baseline, archive, old, predecessor, spec, adopted)
            binding = installation_dns(self.cfg)
            options = semantic_create_options(self, binding)
            if model is not None:
                # Project the pinned image before admission. Rebuild with verified defaults below.
                request, target = prepare(old, profile, spec["ci"]["imageId"], {}, **options)
                need(target["configurationSha256"] == baseline["rowModel"]["targetSha256"], ROW_DRIFT)
            else:
                request, target = prepare(old, profile, **options)
            if spec is None:
                self.image_binding(request, profile)
            self.ready(old["Id"], profile, self.engine.process(old["Id"], profile, "APPLICATION_RUNNING"))
            probe_preflight = self.probe_preflight(version, old["Id"])
            nets = {k: v["NetworkID"] for k, v in old["NetworkSettings"]["Networks"].items()}
            frame = {**baseline, **semantic_review_plan(self.cfg), "old": old["Id"], "request": request, "networks": nets, "original": profile,
                     "probePreflight": probe_preflight, "template": profile_template(old), "target": target, "source": old["Id"], "previous": profile}
            if binding is not None:
                check_compatibility(self.cfg, old, binding)
                _, endpoint = backend_endpoint(old, profile)
                names = [self.name, *(endpoint.get("Aliases") or []), *(endpoint.get("DNSNames") or [])]
                stable = binding[0].lower() in {name.lower() for name in names}
                proof = self.dns_before_stop(old, profile, stable=stable)
                frame.update(originalNetworkingConfig=original_networking(row_projection(old) if model or separate else old),
                             semanticDns={**proof, "originalStable": stable})
            if self.next_release:
                frame["retainedName"] = self.retained_name
            need(self.engine.inspect(self.retained_name, True) is None, "RETAINED_NAME_IN_USE")
            frame["archivedFailure"] = self.archived_failure()
            if spec is not None:
                if separate:
                    release = self.cfg["semanticT2Base"]["releases"][str(version)]
                    site = read(store.bound(release["site"]))
                    generation_site(site, separate, need)
                    database.generation_receipt(separate, site, old)
                admission = {"row_archive": baseline["rowModel"]["archiveSha256"]} if model is not None else {}
                if "windowRun" in self.req:
                    permit(self.queue.snapshot(), "empty", [])
                image = admit({**self.cfg, "successorImage": spec}, self.log, self.source_get, **admission)
                if model is not None:
                    need(image["ci"] == spec["ci"] and image["archiveSha256"] == admission["row_archive"]
                         and not image["newMigrations"] and image["migrations"] == spec["predecessorMigrations"], ROW_DRIFT)
                frame["successorImage"] = image
                frame["request"], frame["target"] = self.prepare_image(old, profile, image)
                if model is not None:
                    need(frame["request"] == request and frame["target"] == target, ROW_DRIFT)
                    frame["discoveryCalculations"] = discovery.reviewed_calculations(self.cfg, frame)
                if separate:
                    need(frame["target"]["configurationSha256"] == site["generation"]["targetSha256"],
                         "SEMANTIC_GENERATION_PROFILE")
                    pair = database.generation_plan(self.cfg, self.queue, old, frame)
                    need(site["originalCid"] == old["Id"] and pair["destination"]["bootstrapReceiptSha256"]
                         == site["generation"]["receiptSha256"], "SEMANTIC_GENERATION_PROFILE")
                    frame["semanticGeneration"] = dict(pair, site=site["generation"])
        else:
            need((self.root / "forward").is_file() or (self.root / "completed-forward").is_file(), "ACTIVE_FORWARD_REQUIRED")
            first = self.original()
            need(first["head"] == source_head, "ACTIVE_RELEASE_MISMATCH")
            quota_return = None
            if version not in (source_head, source_head + 1):
                quota_return = self.composed_return(first, version)
                self.bind_return(version + 1)
            need(self.engine.inspect(self.cfg["failedName"], True) is None, "RETURN_NAME_IN_USE")
            if not (self.root / self.owner("forward") / "start-gate.receipt").exists():
                return self.created_plan(version)
            source = read(self.forward_creation() / "create.receipt")["result"]
            self.retained(first)
            frame = {**{k: first[k] for k in ("request", "networks", "old", "original")},
                     "source": source, "previous": allocated_profile(first, source), "target": first["original"]}
            if "semanticGeneration" in first:
                frame.update(semanticGeneration=first["semanticGeneration"], template=first["template"])
                verify_row_database(self, frame)
            if "rowModel" in first:
                check_row_transition(self, first["rowModel"], first["old"], version)
                frame.update({k: first[k] for k in ("rowModel", "rowDatabase", "rowSiteSha256", "discoveryCalculations")})
                database.verify(database.Database(self.cfg), first["rowDatabase"])
            frame["forwardOwner"] = self.pointer("forward")
            if quota_return is not None:
                frame["quotaReturn"] = quota_return
            frame["request"] = self.return_request(first)
            if "semanticDns" in first:
                proof = self.dns_before_stop(self.engine.inspect(source), frame["previous"], stable=True,
                                             scope=first["semanticDns"]["scope"])
                frame["semanticDns"] = {**proof, "originalStable": first["semanticDns"]["originalStable"]}
        sequence = version + 1 if self.forward or version != source_head else version
        reconciliation = None
        installed = version
        if not self.forward and version != source_head:
            origin = self.issuing_run(self.owner("forward-stage"))
            if not (origin / "upgrade.receipt").exists() and (origin / "upgrade.claim").exists():
                claim = read(origin / "upgrade.claim")
                need(claim["parent"] == digest(read(origin / "stage")), "COMMITTED_STAGE_DRIFT")
                self.book_result(origin, "upgrade", claim)
            elif not (origin / "upgrade.receipt").exists():
                issue = self.approved_issue(origin, read(origin / "stage"), version)
                reconciliation = Books(self.cfg, origin).call("upgrade", version)
                need(reconciliation["versionBefore"] == source_head and reconciliation["versionAfter"] == version
                     and reconciliation["authorization"]["sha256"] == issue["payloadSha256"]
                     and reconciliation["compositionInputHashes"]["semanticProfile"] == digest(frame["previous"]),
                     "RETURN_UPGRADE_DRIFT")
                installed = source_head
        sup = self.supervisor(installed)
        need(sup["coordinator"]["journalPath"] == self.cfg["leaseJournal"]
             and sup["semanticIngress"]["commands"]["socket"] == self.cfg["socket"], "INSTALLATION_BINDING")
        kind, reconciled = self.initial_r3_action(sup, version)
        need(not self.forward or kind == "stop", "FORWARD_REQUIRES_ACTIVE")
        need("quotaReturn" not in frame or kind == "start", "RETURN_HEAD_DRIFT")
        # The waiting candidate can differ from the signed source profile before issuance.
        staged_source = not self.forward and installed == source_head and kind == "start"
        if staged_source:
            creation = self.forward_creation()
            stopped = self.book_result(creation, "stop", read(creation / "plan")["stop"])
            need(stopped["lastObservation"]["authorization"]["sequence"] == installed
                 and (reconciliation is not None or self.authority() == first["authority"]), "STOP_RECEIPT_REQUIRED")
            r3 = None
        else:
            try:
                r3 = self.books.call(kind, version)
            except Held as error:
                if "quotaReturn" in frame and str(error) in ("RUNBOOK_HELD", "R3_HEAD_DRIFT"):
                    raise Held("RETURN_HEAD_DRIFT") from None
                raise
            observation = verify_source_observation(r3["observation"], adopted if self.forward else None)
            if "quotaReturn" in frame:
                # The read-only start proposal authenticates the installed signed chain.
                need(observation["authorization"]["sha256"] == frame["quotaReturn"]["head"]
                     and observation["configurationSha256"] == frame["quotaReturn"]["configuration"], "RETURN_HEAD_DRIFT")
            need(r3["installRoot"] == self.cfg["installRoot"] and
                 set(self.cfg["roleCids"]) == {v["cid"] for v in observation["candidates"].values()} and
                 set(self.cfg["roleTables"]) == {v["tableName"] for v in observation["tables"].values()},
                 "R3_INSTALLATION_DRIFT")
        self.observe(frame["source"], frame["previous"], sup)
        if kind == "start":
            self.closed(sup)
        else:
            # Ingress checks hold the R3 common lock: leave the supervisor room for its tick.
            until(lambda: self.check_verified(sup, frame["previous"], frame["source"], version),
                  60, "INITIAL_INGRESS_HELD", pause=INGRESS_PAUSE)
        for op in ("start", "probe", *(("issue", "upgrade") if sequence != version else ())):
            self.books.binding(op, sequence)
        rows = self.queue.snapshot()
        need("rowModel" in frame or self.req["queue"] != "empty" or not rows, "QUEUE_NOT_EMPTY")
        return {**frame, **reconciled, "prior": prior, "intent": intent(self.req), "profileSha256": digest(self.cfg), "head": version,
                "sequence": sequence, "installed": installed, "reconcileUpgrade": reconciliation,
                "authority": self.authority(), "stop": r3 if kind == "stop" else None, "queue": rows,
                "sourceEpoch": self.observe(frame["source"], frame["previous"], sup)}

    def source_probe(self, books: Books):
        return bind_source_probe(self, books)

    def adopt_external_head(self, path, approved=None):
        """Review or record the signed external head as the next release base."""
        return apply_external_adoption(self, path, approved)

    def probe_preflight(self, version, cid):
        books = self.source_probe(Books(self.cfg, Journal(self.path / "probe-preflight").path))
        plan = origin_preflight(self.cfg, lambda deadline: probe_preflight_plan(self, books, version, deadline))
        need(plan["observation"]["semantic"]["containerId"] == cid and plan["secretsRead"] == 0,
             "PROBE_PREFLIGHT_SCOPE")
        return plan["planSha256"]

    def image_binding(self, request, profile):
        current = self.engine.call("GET", "images/" + quote(request["Image"], safe="") + "/json")
        need(current["Id"] == profile["image"], "IMAGE_REFERENCE_DRIFT")

    def observe(self, cid, profile, sup):
        obs, _ = semantic_observe(profile, sup["semanticIngress"]["commands"])
        need(obs["containerId"] == cid, "OBSERVED_CID_DRIFT")
        return obs

    def closed(self, sup):
        from semantic_identity_v25 import semantic_command
        import json
        lease = read(sup["coordinator"]["journalPath"])
        need(lease["state"] == "QUIESCED" and lease["leaseAuthorized"] is False
             and read(sup["statusPath"])["state"] == "WAITING", "QUIESCENCE_REQUIRED")
        tables = json.loads(semantic_command(sup["coordinator"]["nftBinding"],
                            ["-j", "list", "tables"]))["nftables"]
        names = set(self.cfg["roleTables"])
        need(len(names) == 2 and sup["semanticIngress"]["table"] in names
             and not any(r.get("table", {}).get("name") in names for r in tables), "ROLE_TABLES_PRESENT")
        for cid in self.cfg["roleCids"]:
            row = self.engine.inspect(cid)
            need(row["Id"] == cid and row["State"]["Status"] == "exited"
                 and row["State"]["Pid"] == 0, "COHORT_NOT_STOPPED")

    def resume_generation_stage(self, plan):
        version = plan["head"]
        need(self.pointer(self.req["direction"]) == {"run": self.req["run"], "plan": digest(plan)}
             and self.owner(self.req["direction"] + "-stage") == self.req["run"]
             and self.current_version() == version and self.authority() == plan["authority"],
             "GATED_RESUME_UNPROVEN")
        verify_stage_inputs(self, plan)
        window = self.forward and "windowRun" in self.req and self.req["phase"] == "apply"
        missing = reconcile_generation_gate(self, version) is False
        if missing and not window:
            return None
        sup = self.supervisor(version)
        if missing:
            # Closed supervisor, retained predecessor and absent name verified above.
            need(self.effect_result(self.path, "detach", {"parent": digest(plan), "cid": plan["old"]})
                 == plan["old"] and not (self.path / "start-gate.claim").exists(), "DETACH_RECEIPT_DRIFT")
            permit(self.queue.snapshot(), "empty", [])
            cid = self.create_successor(plan, self.log, resume_verified=True)
            return self.start_stage(plan, cid, sup)
        if (self.path / "start-gate.receipt").exists():
            active = self.resume_gated(version)["resume"]
            cid = active["cid"]
            self.effect_result(self.path, "start-gate", {"cid": cid, "parent": digest(plan)})
            return self.issuance_stage(plan, cid, active["target"], sup)
        if self.forward and (self.path / "create.receipt").exists():
            current = self.created_plan(version)
            if (self.path / "start-gate.claim").exists():
                if window:  # created_plan verified the exact frame and never_started.
                    return self.start_stage(plan, current["source"], sup, resume_verified=True)
                return None
            return self.start_stage(plan, current["source"], sup)
        if self.forward and (self.path / "stop.claim").exists():
            current = self.before_create(version, self.path)
            if window:
                cid = plan["source"]
                need(not current["parked"] or (self.path / "detach.claim").exists(), "DETACH_CLAIM_DRIFT")
                effect = self.log.resume_verified if (self.path / "detach.claim").exists() else self.log.effect
                effect("detach", {"parent": digest(plan), "cid": cid},
                       lambda: cid if current["parked"] else self.engine.detach(
                           cid, self.retained_name, current["remainingNetworks"]))
            elif not current["parked"]:
                self.log.effect("detach", {"parent": digest(plan), "cid": plan["source"]},
                                lambda: self.engine.detach(plan["source"], self.retained_name, plan["networks"]))
            self.retained(plan)
            return self.start_stage(plan, self.create_successor(plan, self.log), sup)
        return self.prepare_stage(plan)

    def automatic_return(self, review):
        # A compensation belongs to this review. Never consume a second approval or
        # reuse the candidate's effect slots to run the retained application.
        need("windowRun" not in self.req or self.req["phase"] == "sign", "RETURN_REVIEW_REQUIRED")
        parent = self.record(self.req["phase"] + ".review")
        need(self.forward and self.next_release and self.req["queue"] == "empty"
             and parent == {"request": self.req, "review": review}, "SEMANTIC_RETRY_DRIFT")
        req = dict(self.req, direction="return", run=self.req["run"] + "-return")
        req.pop("windowRun", None)
        if not (self.path / "automatic-return").exists():
            save(self.path / "automatic-return", digest(parent))
        need(self.record("automatic-return") == digest(parent), "RETURN_STAGE_DRIFT")
        back = Cutover(self.cfg, self.root, req, self.source_get)
        back.window = self.window
        if back.window_guard:
            back.check_window()
        if not (back.path / "plan").exists():
            plan = back.with_window(back.initial())
            need(plan["old"] == self.record("plan")["old"] and "semanticGeneration" in plan
                 and plan["sequence"] in (self.source_head, self.source_head + 2)
                 and (plan["sequence"] == self.source_head or self.req["phase"] == "sign"),
                 "RETURN_STAGE_DRIFT")
            if not (back.path / "compensation").exists():
                save(back.path / "compensation", digest(parent))
            save(back.path / "plan", plan)
        plan = back.record("plan")
        need(back.record("compensation") == digest(parent) and plan["profileSha256"] == digest(self.cfg),
             "RETURN_STAGE_DRIFT")
        if not (back.path / "stage").exists():
            stage = (back.resume_generation_stage(plan) if (back.path / "start-gate.claim").exists()
                     else back.prepare_stage(plan))
            save(back.path / "stage", stage)
        stage = back.record("stage")
        need(stage["cid"] == plan["old"] and stage["parent"] == digest(plan), "RETURN_STAGE_DRIFT")
        if not (back.path / "result").exists():
            result = back.resume_generation_finish(plan, stage)
            save(back.path / "result", result)
        result = back.record("result")
        need(result["probe"] == "C_PROBE_PASSED" and result["readiness"] == "UP"
             and result["ingress"] == "VERIFIED", "RETURN_COMPLETION_UNPROVEN")
        back.close_return()
        need(read(self.root / "last-closed")["run"] == req["run"], "RETURN_COMPLETION_UNPROVEN")
        return {"status": "RETURNED", "digest": digest(result)}

    def prepare_stage(self, plan):
        if "committedFrom" in plan:
            need(self.with_window(self.committed_plan(), reviewed=plan) == plan, "SIGNED_PLAN_DRIFT")
            stage = read(self.root / plan["committedFrom"] / "stage")
            return {**stage, "parent": digest(plan), "issue": None}
        version = plan["head"]
        verify_stage_inputs(self, plan)
        need(version == self.current_version() and plan["authority"] == self.authority()
             and plan["profileSha256"] == digest(self.cfg), "PLAN_DRIFT")
        direction = checked_stage_direction(self, plan, version)
        if "forwardOwner" in plan:
            need(self.pointer("forward") == plan["forwardOwner"], "TRANSACTION_SUPERSEDED")
        if "resume" in plan:
            current = self.resume_gated(version)
            need(self.with_window(current, reviewed=plan) == plan, "GATED_PLAN_DRIFT")
            staged = plan["resume"]
            save(self.root / (direction + "-stage"), {"run": self.req["run"]}, replace=True)
            return self.issuance_stage(plan, staged["cid"], staged["target"], self.supervisor(version))
        sup = self.stage_supervisor(plan, version)
        if "returnFrom" in plan:
            return self.restore_stage(plan, sup)
        if "beforeCreate" in plan:
            return self.stage_before_create(plan, sup)
        if "createdFrom" in plan:
            need(self.with_window(self.created_plan(version)) == plan, "CREATED_PLAN_DRIFT")
            cid = plan["source"]
            if self.forward:
                self.log.effect("reuse", {"cid": cid, "origin": plan["createdFrom"], "plan": digest(plan)},
                                lambda: cid)
            else:
                need(self.engine.inspect(self.cfg["failedName"], True) is None, "RETURN_NAME_IN_USE")
            publish_creation(self, plan)
            if not self.forward:
                self.log.effect("remove-created", {"cid": cid, "parent": digest(plan)},
                                lambda: self.engine.remove_stopped(cid, self.name, created=True))
            return self.launch_stage(plan, cid, sup)
        need(self.observe(plan["source"], plan["previous"], sup) == plan["sourceEpoch"], "SOURCE_EPOCH_DRIFT")
        if self.forward:
            need(not (self.root / "return").exists(), "TRANSACTION_SUPERSEDED")
            image = plan.get("successorImage")
            old = self.engine.inspect(plan["old"])
            request, target = self.prepare_image(old, plan["original"], image)
            need(request == plan["request"] and target == plan["target"], "SUCCESSOR_PLAN_DRIFT")
            if "semanticDns" in plan:
                check_compatibility(self.cfg, old, installation_dns(self.cfg))
            if image is None:
                self.image_binding(request, target)
        if row_model(self.cfg) is not None:
            need("rowModel" in plan, ROW_DRIFT)
        name = (self.retained_name if self.forward else self.cfg["failedName"])
        need(self.engine.inspect(name, True) is None, "RETENTION_NAME_DRIFT")
        rows = self.queue.snapshot()
        verify_before_drain(self, plan, rows)
        replace = plan["prior"] is not None
        if ("windowRun" in self.req and (self.root / direction).is_file()
                and self.pointer(direction) == {"run": self.req["run"], "plan": digest(plan)}):
            # A crash can split publication of the two pointers before the stop claim.
            need(not (self.path / "stop.claim").exists()
                 and (not (self.root / (direction + "-stage")).exists()
                      or self.owner(direction + "-stage") in (self.req["run"], plan["prior"])), "STOP_CLAIM_DRIFT")
            replace = True
        elif replace:
            need(self.owner(direction) == plan["prior"] and (stop_no_effect(self.root / plan["prior"])
                 or self.stop_unattempted(plan["prior"])),
                 "STOP_CLAIM_DRIFT")
        else:
            need(not (self.root / direction).exists(), "TRANSACTION_SUPERSEDED")
        if "semanticDns" in plan:
            frozen = plan["semanticDns"]
            current = self.dns_before_stop(self.engine.inspect(plan["source"]), plan["previous"],
                                           stable=frozen["stable"], scope=frozen["scope"])
            need({**current, "originalStable": frozen["originalStable"]} == frozen, "SEMANTIC_DNS_CENSUS_DRIFT")
        failed = check_retention(self, plan)
        # Last gate before cleanup, owner publication and the initial stop.
        if "rowModel" in plan:
            drain_before_stop(self, plan, version, sup)
        if failed:
            removal = {"cid": failed, "parent": digest(plan)}
            self.log.effect("remove-archived", removal,
                            lambda: self.engine.remove_stopped(failed, self.cfg["failedName"]))
        self.publish(plan, replace)
        if plan["stop"]:
            def record(n, row):
                save(self.path / f"stop-retry-{n}", row)
            try:
                submit_initial_stop(self, plan, version, record)
            except Held as error:
                proof = stop_no_effect_proof(self.path, plan, str(error))
                if proof is not None:
                    save(self.path / "stop-no-effect", proof)
                raise
        verify_stopped(self, plan, sup)
        if plan["reconcileUpgrade"]:
            book = Books(self.cfg, self.issuing_run(self.owner("forward-stage")), guard=self.window_guard)
            upgrade = plan["reconcileUpgrade"]
            self.log.effect("reconcile-upgrade", upgrade,
                            lambda: book.call("upgrade", version, upgrade["planSha256"]))
            sup = self.supervisor(version)
            self.closed(sup)
        need(self.observe(plan["source"], plan["previous"], sup) == plan["sourceEpoch"], "SOURCE_EPOCH_DRIFT")
        self.log.effect("detach", {"parent": digest(plan), "cid": plan["source"]},
            lambda: self.engine.detach(plan["source"], (self.retained_name if self.forward else self.cfg["failedName"]),
                                       plan["networks"]))
        if self.forward:
            cid = self.create_successor(plan, self.log)
        else:
            cid = plan["old"]
        return self.launch_stage(plan, cid, sup)

    def publish(self, plan, replace):
        direction = self.req["direction"]
        for key, pointer in ((direction, {"run": self.req["run"], "plan": digest(plan)}),
                             (direction + "-stage", {"run": self.req["run"]})):
            save(self.root / key, pointer, replace=replace)
            need(read(self.root / key) == pointer, "OWNER_PUBLICATION_DRIFT")

    def launch_stage(self, plan, cid, sup):
        if not self.forward:
            cid = self.log.effect("reconnect", {"parent": digest(plan), "old": plan["old"]},
                lambda: self.engine.reconnect(plan["old"], self.name,
                    plan["request"]["NetworkingConfig"]["EndpointsConfig"], plan["networks"]))
        return self.start_stage(plan, cid, sup)

    def start_stage(self, plan, cid, sup, *, resume_verified=False):
        effect = self.log.resume_verified if resume_verified else self.log.effect
        effect("start-gate", {"cid": cid, "parent": digest(plan)},
               lambda: self.engine.start_gate(cid, self.name, plan["request"], plan["target"]["image"]))
        target = allocated_profile(plan, cid) if self.forward else plan["original"]
        return self.issuance_stage(plan, cid, target, sup)

    def issuance_stage(self, plan, cid, target, sup):
        seq, version = plan["sequence"], plan["head"]
        generation = until(lambda: self.engine.process(cid, target, "GATE_WAITING"), 15, "GATE_HELD")
        dns = self.dns_after_start(plan, cid, target)
        epoch = self.observe(cid, target, sup)
        need(epoch == self.observe(cid, target, sup), "GATED_EPOCH_DRIFT")
        issue, proof = None, gated_drain_proof(self, plan, cid)
        if seq != version:
            need(seq == version + 1, "ISSUANCE_SCOPE_DRIFT")
            if "semanticGeneration" in plan and self.forward:
                generation_tls("stage", seq, guard=self.window_guard)
            issue = self.books.call("issue", seq)
            need(issue["previousHead"]["sequence"] == version and issue["payload"]["sequence"] == seq
                 and issue["payload"]["supersedes"] == issue["previousHead"]["sha256"]
                 and issue["compositionInputHashes"]["semanticProfile"] == digest(target)
                 and issue["privateKeysRead"] == 0, "ISSUANCE_SCOPE_DRIFT")
            if "quotaReturn" in plan:
                need(issue["previousHead"]["sha256"] == plan["quotaReturn"]["head"], "RETURN_HEAD_DRIFT")
        return {"cid": cid, "profile": target, "generation": generation, "epoch": epoch,
                "issue": issue, "parent": digest(plan), **proof, **dns}

    def resume_generation_finish(self, plan, stage):
        if not any((self.path / (op + ".claim")).exists() for op in ("issue", "start", "signal")):
            return self.finish(plan, stage)
        if self.forward and (self.path / "issue.claim").exists() and self.current_version() == plan["head"]:
            need(self.record("issue.claim") == {"plan": stage["issue"]["planSha256"], "parent": digest(stage)}
                 and not (self.path / "issue.receipt").exists() and self.authority() == plan["authority"],
                 "SIGNED_STAGE_DRIFT")
            return None
        if self.forward and (self.path / "signal.claim").exists():
            need(self.record("signal.claim") == stage["generation"], "SIGNAL_GENERATION_DRIFT")
            try:
                self.engine.process(stage["cid"], stage["profile"], "APPLICATION_RUNNING")
            except Held as error:
                if str(error) != "PROCESS_KIND_UNPROVEN":
                    raise
                need(self.engine.process(stage["cid"], stage["profile"], "GATE_WAITING") == stage["generation"],
                     "SIGNAL_GENERATION_DRIFT")
                return None
        try:
            current = self.committed_plan()
        except Held as error:
            if not self.forward or str(error) != "RUNBOOK_OUTCOME_REQUIRES_RECONCILIATION":
                raise
            # A missing start/probe acknowledgement cannot justify another apply.
            # The return planner independently authenticates the head and upgrade.
            self.closed(self.supervisor(plan["sequence"]))
            return None
        need(current["committedFrom"] == self.req["run"], "SIGNED_STAGE_DRIFT")
        return self.finish_issued(current, stage, self.log, self.books, recovering=True)

    def finish(self, plan, stage):
        if "committedFrom" in plan:
            need(self.with_window(self.committed_plan(), reviewed=plan) == plan, "SIGNED_PLAN_DRIFT")
            original = self.root / plan["committedFrom"]
            frozen = read(original / "stage")
            return finish_committed(self, plan, stage, frozen, original,
                                    Journal(original, guard=self.window_guard))
        version, seq, cid = plan["head"], plan["sequence"], stage["cid"]
        self.verify_composed_return(plan)
        profile, generation = stage["profile"], stage["generation"]
        need(self.owner(self.req["direction"] + "-stage") == self.req["run"] and
             (not self.forward or not (self.root / "return").exists()), "TRANSACTION_SUPERSEDED")
        need(self.current_version() == version and self.engine.process(cid, profile, "GATE_WAITING") == generation
             and self.observe(cid, profile, self.supervisor(version)) == stage["epoch"], "SIGNING_EPOCH_DRIFT")
        if "semanticDns" in stage:
            need(self.dns_after_start(plan, cid, profile)["semanticDns"] == stage["semanticDns"],
                 "SEMANTIC_DNS_CENSUS_DRIFT")
        self.closed(self.supervisor(version))
        if stage["issue"]:
            verify_row_database(self, plan)
            if self.next_release and self.forward:
                self.bind_return(version + 2)
            # The existing issuer revalidates its frozen input bundle, mandate and head under lock.
            if "windowRun" in self.req:
                verify_window_migration(self, plan, stage)
            stamp = stage["issue"]["planSha256"]
            signed = self.log.effect("issue", {"plan": stamp, "parent": digest(stage)},
                                     lambda: self.books.call("issue", seq, stamp))
            need(signed["payloadSha256"] == stage["issue"]["payloadSha256"], "SIGNED_PAYLOAD_DRIFT")
        return self.finish_issued(plan, stage, self.log, self.books)

    def finish_issued(self, plan, stage, log, issuing_books, *, recovering=False):
        seq, cid = plan["sequence"], stage["cid"]
        profile, generation = stage["profile"], stage["generation"]
        parent = digest(stage)

        def recheck_dns():
            if "semanticDns" in plan:
                need(self.dns_after_start(plan, cid, profile).get("semanticDns") == stage.get("semanticDns"),
                     "SEMANTIC_DNS_CENSUS_DRIFT")

        def applied(op, books, check, before_apply=None):
            claim = log.path / (op + ".claim")
            if claim.exists():
                saved = read(claim)
                need(saved["parent"] == parent, "COMMITTED_STAGE_DRIFT")
                check(saved["plan"])
                self.book_result(log.path, op, saved)
                return saved["plan"]
            proposal = books.call(op, seq)
            check(proposal)
            if before_apply is not None:
                before_apply(proposal)
            log.effect(op, lifecycle_book_claim(parent, proposal, op),
                       lambda: books.call(op, seq, proposal["planSha256"]))
            return proposal

        if stage["issue"]:
            def upgrade_scope(upgrade):
                need(upgrade["versionBefore"] == plan["head"] and upgrade["versionAfter"] == seq
                     and upgrade["authorization"]["sha256"] == stage["issue"]["payloadSha256"]
                     and upgrade["compositionInputHashes"] == stage["issue"]["compositionInputHashes"],
                     "UPGRADE_SCOPE_DRIFT")
            if not (log.path / "upgrade.claim").exists():
                self.closed(self.supervisor(plan["head"]))
            applied("upgrade", issuing_books, upgrade_scope)
            if "semanticGeneration" in plan:
                generation_tls("activate" if self.forward else "carry", seq, guard=self.window_guard)
        sup = self.supervisor(seq)
        need(sup["semanticIngress"]["profile"] == profile, "START_PROFILE_DRIFT")
        if recovering or stage["issue"]:
            self.books.probe_source = issuing_books.home
        chain = self.authority()
        if not (log.path / "start.claim").exists():
            self.closed(sup)
        start = pending_start = None
        cleanup_name = "failure-stop"
        failed = False

        def before_start(proposal):
            nonlocal pending_start
            recheck_dns()
            pending_start = proposal

        try:
            start = applied("start", self.books, lambda row: need(
                row["observation"]["authorization"]["sequence"] == seq, "START_HEAD_DRIFT"), before_start)
            if recovering and "start.claim" in plan["checkpoint"] and plan["r3State"] == "WAITING":
                # The reviewed readback proves that a previously started cohort is now closed.
                start = None
                if (log.path / "failure-stop.claim").exists():
                    self.effect_result(log.path, "failure-stop", read(log.path / "failure-stop.claim"))
                self.closed(sup)
                proposal = self.books.call("start", seq)
                before_start(proposal)
                if self.path == log.path and "semanticGeneration" in plan:
                    # The prior R3 start was closed by a verified compensating stop.
                    # Never replay its slot, even if the new proposal is identical.
                    index = 1
                    while (log.path / f"restart-{index}.receipt").exists():
                        restart = read(log.path / f"restart-{index}.claim")
                        need(restart["parent"] == parent, "COMMITTED_STAGE_DRIFT")
                        self.effect_result(log.path, f"restart-{index}", restart)
                        stopped = f"failure-stop-{index}"
                        self.effect_result(log.path, stopped, read(log.path / (stopped + ".claim")))
                        index += 1
                    cleanup_name = f"failure-stop-{index}"
                    self.log.effect(f"restart-{index}", lifecycle_book_claim(parent, proposal, "start"),
                                    lambda: self.books.call("start", seq, proposal["planSha256"]))
                else:
                    self.apply_book("start", seq, proposal, digest(plan))
                start = proposal
            sent = recovering and (log.path / "signal.claim").exists()
            if sent:
                need(read(log.path / "signal.claim") == generation, "SIGNAL_GENERATION_DRIFT")
            else:
                recheck_dns()
                permit(self.queue.snapshot(), self.req["queue"], required_queue(plan))
                # JAR hashing and the TLS probe can outlast the kernel tick.
                # Run them immediately before taking the ingress lock.
                if "semanticGeneration" in plan:
                    proof = gated_drain_proof(self, plan, cid)
                    if self.forward:
                        need(proof["generationReview"] == stage["generationReview"],
                             "SEMANTIC_MIGRATION_INVENTORY_DRIFT")
                with ExitStack() as ingress:
                    deadline = until(lambda: ingress.enter_context(verified(sup, profile, cid, seq)),
                                     60, "GATE_RELEASE_HELD", pause=INGRESS_PAUSE)
                    need(self.authority() == chain, "RELEASE_HEAD_DRIFT")
                    verify_gate_release(self, plan, deadline, stage)
                    signal_once(self.engine, log, cid, profile, generation, deadline, before_send=recheck_dns)
            until(lambda: self.ready(cid, profile, generation), 120, "READINESS_HELD")
            verify_started_generation(self, plan, stage)
            if self.next_release and not self.forward and needs_source_probe(plan, stage):
                self.source_probe(self.books)
            applied("probe", self.books, lambda row: need(
                row["observation"]["semantic"]["containerId"] == cid, "PROBE_CID_DRIFT"))
            if "semanticGeneration" in plan and stage["issue"]:
                generation_tls("verify", seq)
            need(self.authority() == chain, "FINAL_HEAD_DRIFT")
            self.ready(cid, profile, generation)
            until(lambda: self.check_verified(sup, profile, cid, seq), 60, "FINAL_READBACK_HELD",
                  pause=INGRESS_PAUSE)
            dns = self.dns_after_start(plan, cid, profile)
        except Exception:
            failed = True
            raise
        finally:
            if failed and start is None and pending_start is not None:
                # Start can open ingress before the runbook returns a receipt.
                try:
                    self.closed(sup)
                except Exception:
                    start = pending_start
            if failed and start is not None:
                cleanup = self.books.call("stop", seq)
                need(cleanup["observation"]["authorization"] == start["observation"]["authorization"]
                     and cleanup["observation"]["configurationSha256"] == start["observation"]["configurationSha256"],
                     "FAILURE_STOP_SCOPE_DRIFT")
                # The scoped compensating stop must be able to close ingress after expiry.
                cleanup_log, cleanup_books = log, self.books
                if self.window_guard is not None:
                    cleanup_log, cleanup_books = Journal(log.path), Books(self.cfg, log.path)
                cleanup_log.effect(cleanup_name, fenced_stop_claim(log.path, cleanup, cleanup_name), lambda: stop(
                    cleanup_books, seq, cleanup, lambda i, p: save(log.path / f"{cleanup_name}-retry-{i}", p)))
                self.closed(sup)
        return {"ingress": "VERIFIED", "readiness": "UP", "probe": "C_PROBE_PASSED", "worker": "on" if self.forward or self.next_release else "off", **dns}

    @staticmethod
    def check_verified(sup, profile, cid, seq):
        with verified(sup, profile, cid, seq):
            return True

    def apply_book(self, op, seq, plan, parent):
        return self.log.effect(op, {"parent": parent, "plan": plan}, lambda: self.books.call(op, seq, plan["planSha256"]))

    def ready(self, cid, profile, generation):
        need(self.engine.process(cid, profile, "APPLICATION_RUNNING") == generation, "JAVA_PID_ONE_REQUIRED")
        conn = http.client.HTTPConnection(profile["ipv4"], self.cfg["readinessPort"], timeout=2)
        try:
            import json
            conn.request("GET", "/actuator/health/readiness")
            response = conn.getresponse()
            need(response.status == 200 and json.loads(response.read(8193))["status"] == "UP", "READINESS_HELD")
        finally:
            conn.close()
        need(self.engine.process(cid, profile, "APPLICATION_RUNNING") == generation, "READINESS_EPOCH_DRIFT")

    def database_operation(self, review):
        db = database.Database(self.cfg)
        head = self.current_version()
        profile = self.supervisor(head)["semanticIngress"]["profile"]
        doc = self.engine.inspect(self.name)
        cid = doc["Id"]
        need(profile["containerName"] == self.name and doc["Image"] == profile["image"], "LIVE_R3_IMAGE_DRIFT")
        generation = self.engine.process(cid, profile, "APPLICATION_RUNNING")
        need(doc["State"]["Pid"] == generation["pid"] and doc["State"]["StartedAt"] == generation["startedAt"],
             "LIVE_R3_GENERATION_DRIFT")
        authority = self.authority()

        def guard():
            need(self.current_version() == head and self.authority() == authority
                 and self.supervisor(head)["semanticIngress"]["profile"] == profile
                 and self.engine.process(cid, profile, "APPLICATION_RUNNING") == generation,
                 "LIVE_R3_GENERATION_DRIFT")

        rows, scripts = database.reviewed(doc, live_manifest(self.cfg, doc["Image"]))
        guard()
        context = {"intent": intent(self.req), "profile": digest(self.cfg), "head": head,
                   "authority": authority, "generation": generation}
        phase = self.req["phase"]
        save(self.path / (phase + ".review"), {"request": self.req, "review": review})
        if phase == "plan":
            proof = database.proposal(db, rows, scripts)
            guard()
            plan = {**context, "database": proof}
            save(self.path / "plan", plan)
            return {"digest": digest(plan), "pending": rows[proof["applied"]:], "head": head}
        plan = self.record("plan")
        need(phase == "apply" and self.req["digest"] == digest(plan)
             and plan == {**context, "database": plan["database"]}, "SEMANTIC_MIGRATION_PLAN_DRIFT")
        database.apply(self.root, self.req["run"], db, plan["database"], rows, scripts, guard)
        self.ready(cid, profile, generation)
        guard()
        result = {"plan": digest(plan), "lastVersion": rows[-1]["version"], "readiness": "UP", "head": head}
        save(self.path / "result", result)
        return {**result, "digest": digest(result)}

    def migration_guard(self, plan, stage):
        need(self.forward and self.owner("forward-stage") == self.req["run"]
             and not (self.root / "return").exists() and self.current_version() == plan["head"]
             and self.authority() == plan["authority"]
             and self.engine.process(stage["cid"], stage["profile"], "GATE_WAITING") == stage["generation"],
             "MIGRATION_STAGE_DRIFT")
        self.retained(plan)

    def staged_scripts(self, plan, stage):
        self.migration_guard(plan, stage)
        if self.window_guard is not None:
            self.check_window()
        doc = self.engine.inspect(stage["cid"])
        need(doc["Id"] == stage["cid"] and doc["State"]["Pid"] == stage["generation"]["pid"]
             and doc["State"]["StartedAt"] == stage["generation"]["startedAt"]
             and doc["Image"] == plan["successorImage"]["ci"]["imageId"]
             and database.route(doc["Config"]) == "governed-sql", "MIGRATION_STAGE_DRIFT")
        return database.reviewed(doc, plan["successorImage"]["migrations"])

    def migration_hold_path(self):
        # The forward owner survives a fresh gated-stage dispatch and archival.
        return self.root / self.owner("forward") / "migration-commit.held"

    def migration_recovery(self):
        if self.window_guard is None or not any((self.root / name).is_file()
                                               for name in ("forward", "completed-forward")):
            return None
        path = self.migration_hold_path()
        if not path.is_file():
            return None
        held = read(path)
        if held["database"] is None:
            return None
        applied = database.applied_migrations(database.Database(self.cfg), held["database"])
        return {"hold": digest(held), "applied": applied}

    def verify_migration_recovery(self, plan):
        if "migrationRecovery" in plan:
            need(self.migration_recovery() == plan["migrationRecovery"], "MIGRATION_RECOVERY_HISTORY_DRIFT")

    def interruption_context(self):
        direction = self.req["direction"]
        runs = {self.path, self.root / self.req.get("failureRun", self.req["run"])}
        for key in (direction, direction + "-stage", "forward", "forward-stage"):
            path = self.root / key
            if path.is_file():
                try:
                    run = read(path)["run"]
                except (OSError, KeyError, TypeError, ValueError, Held):
                    continue
                if isinstance(run, str) and run.isascii() and run.isdigit():
                    runs.add(self.root / run)
        claims = (p for run in runs for p in run.glob("*.claim"))
        latest = max(claims, key=lambda p: (p.stat().st_mtime_ns, p.name), default=None)
        claim = latest.name if latest else "none"
        residual = []
        for role, name in (("service", self.name), ("retained", self.cfg["retainedName"]),
                           ("failed", self.cfg["failedName"])):
            try:
                if role == "retained" and self.next_release:
                    name = self.retained_name
                doc = self.engine.inspect(name, True)
                state = "absent"
                if doc is not None:
                    status = doc["State"]["Status"]
                    state = (f"{status}({doc['Id']})" if hex64(doc["Id"]) and status in
                             ("created", "running", "paused", "restarting", "removing", "exited", "dead")
                             else "unobserved")
            except Exception:
                state = "unobserved"
            residual.append(role + "=" + state)
        return "owner=semantic residual=" + ",".join(residual) + " claim=" + claim

    def execute(self, review):
        separate = "generation" in self.cfg.get("modules", {}).get("semantic", {})
        phase = self.req["phase"]
        retry = self.path / (phase + ".retry") if separate else None
        self.resuming = separate and retry.is_file()
        claim = {"request": self.req, "review": review}
        pending = {"status": "RETRY", "digest": self.req["digest"], "review": review}
        window = "windowRun" in self.req
        if window:
            need(self.resuming and self.record(phase + ".review") == claim, "WINDOW_REVIEW_REQUIRED")
            saved = read(retry)
            if saved["status"] == "COMPLETE":
                need(saved == dict(pending, status="COMPLETE", result=saved["result"]), "SEMANTIC_RETRY_DRIFT")
                return saved["result"]
            need(saved == dict(pending, status="RUNNING", attempt=saved["attempt"]), "SEMANTIC_RETRY_DRIFT")
        elif self.resuming:
            from module_operation import same_review
            need(read(retry) == pending and same_review(self.path, phase, claim), "SEMANTIC_RETRY_DRIFT")
        try:
            try:
                result = self.execute_phase(review)
            except Held as error:
                if (str(error) != "R3_RENEWAL_REFUSED" or not separate or not self.forward
                        or (self.path / "automatic-return").exists()):
                    raise
                result = self.automatic_return(review)
            if self.resuming:
                save(retry, dict(pending, status="COMPLETE", **({"result": result} if window else {})), replace=True)
            return result
        except (Held, db_generation.op.Held, OSError, subprocess.SubprocessError) as error:
            if separate and (transient_generation(error) or window and isinstance(error, InterruptedError)):
                record = self.path / (phase + ".review")
                if not record.exists():
                    save(record, claim)
                need(read(record) == claim, "SEMANTIC_RETRY_DRIFT")
                save(retry, pending, replace=self.resuming)
                return {"status": "RETRY", "reason": "SEMANTIC_GENERATION_UNAVAILABLE",
                        "digest": self.req["digest"]}
            if self.resuming:
                save(retry, dict(pending, status="HELD"), replace=True)
            if isinstance(error, db_generation.op.Held):
                if str(error) in ("MIGRATION_NOT_STARTED", "MIGRATION_HISTORY_PENDING"):
                    raise Held("FLYWAY_HISTORY_UNPROVEN") from None
                raise Held(str(error)) from None
            if not isinstance(error, Held):
                raise
            if not any((self.root / key).is_file() for key in ("forward", "return", "completed-forward", "last-closed")):
                raise
            prior = getattr(error, "public_context", None)
            error.public_context = " ".join(filter(None, (self.interruption_context(), prior)))
            raise

    def execute_phase(self, review):
        phase = self.req["phase"]
        def accept():
            if not self.resuming:
                save(self.path / (phase + ".review"), {"request": self.req, "review": review})
        # The interruption journal records execute_phase and accept by qualified name.
        if self.req["direction"] in ("compensate", PROBE_RETRY):
            return retry_probe(self, review, accept) if self.req["direction"] == PROBE_RETRY else compensate(self, review)
        elif phase == "plan":
            if "windowRun" in self.req and (self.path / "plan").is_file():
                plan = self.record("plan")
                need(plan["intent"] == intent(self.req) and plan["profileSha256"] == digest(self.cfg),
                     "PARENT_MANDATE_DRIFT")
            else:
                plan = self.prepare_cutover_plan(accept)
            if "resume" in plan or not self.forward:
                recovery = self.migration_recovery()
                if recovery is not None:
                    self.check_window()
                    plan["migrationRecovery"] = recovery
            if "windowRun" in self.req:
                need("semanticGeneration" in plan and plan["queue"] == [] and "resume" not in plan,
                     "WINDOW_SEMANTIC_DRIFT")
            if not ("windowRun" in self.req and (self.path / "plan").is_file()):
                save(self.path / "plan", plan)
            response = {"digest": digest(plan), "queueCount": len(plan["queue"]), "queueDigest": digest(plan["queue"]),
                        "queue": review_rows(plan["queue"])}
            if "migrationRecovery" in plan:
                response["appliedMigrations"] = plan["migrationRecovery"]["applied"]
            if self.forward and self.next_release:
                response["returnAfterIssue"] = "available"
                response["returnSequence"] = plan["head"] + 2
            if "successorImage" in plan:
                image = plan["successorImage"]
                response["imageId"] = image["ci"]["imageId"]
                response["zipSha256"] = image["ci"]["zipSha256"]
                response["inventorySha256"] = digest(image["migrations"])
            if self.forward and "successorImage" in plan and "committedFrom" not in plan:
                response["migrationMode"] = database.route(plan["request"])
                if response["migrationMode"] == "governed-sql":
                    database.binding(self.cfg)
            return semantic_review_response(plan, response)
        plan = self.record("plan")
        need(plan["intent"] == intent(self.req) and plan["profileSha256"] == digest(self.cfg)
             and self.record("plan.review")["request"]["digest"] == intent(self.req), "PARENT_MANDATE_DRIFT")
        if self.window_guard is not None:
            self.window = plan.get("r3Window")
            if phase != "migrate":
                self.check_window()
        if phase == "apply":
            if self.next_release and self.forward:
                self.bind_return(plan["head"] + 2)
            need(self.req["digest"] == digest(plan), "APPROVED_PLAN_DRIFT")
            self.verify_migration_recovery(plan)
            accept()
            if self.resuming and (self.path / "automatic-return").exists():
                return self.automatic_return(review)
            if "windowRun" in self.req and (self.path / "stage").is_file():
                stage = self.record("stage")
                need(stage["parent"] == digest(plan), "APPROVED_PLAN_DRIFT")
            elif self.resuming and "semanticGeneration" in plan and any(
                    (self.path / name).exists() for name in ("stop.claim", "start-gate.claim")):
                stage = self.resume_generation_stage(plan)
                if stage is None:
                    return self.automatic_return(review)
            else:
                stage = self.prepare_stage(plan)
            if (self.forward and "successorImage" in plan and "committedFrom" not in plan
                    and database.route(plan["request"]) == "governed-sql"):
                rows, scripts = self.staged_scripts(plan, stage)
                proof = database.proposal(database.Database(self.cfg), rows, scripts)
                if "migrationRecovery" in plan:
                    need(rows[:proof["applied"]] == plan["migrationRecovery"]["applied"],
                         "MIGRATION_RECOVERY_HISTORY_DRIFT")
                if "rowModel" in plan:
                    need(proof["applied"] == len(rows), "SEMANTIC_ROW_MODEL_PENDING_SQL")
                stage["databaseMigration"] = proof
            if not ("windowRun" in self.req and (self.path / "stage").is_file()):
                save(self.path / "stage", stage)
            migration = migration_review(plan, stage)
            if migration:
                proof = stage.get("databaseMigration")
                if "generationReview" in stage:
                    new = plan["successorImage"]["migrations"]
                else:
                    new = proof["rows"][proof["applied"]:] if proof else plan["successorImage"]["newMigrations"]
                return {"digest": migration, "migrationCount": len(new), "migrationsSha256": digest(new),
                        **({"pending": new} if proof else {}),
                        "imageId": stage["profile"]["image"]}
            return {"digest": stage["issue"]["planSha256"] if stage["issue"] else digest(stage)}
        stage = self.record("stage")
        need(self.record("apply.review")["request"]["digest"] == stage["parent"] == digest(plan),
             "APPROVED_ISSUANCE_DRIFT")
        signing = stage["issue"]["planSha256"] if stage["issue"] else digest(stage)
        migration = migration_review(plan, stage)
        if "windowRun" in self.req:
            need(migration and stage["issue"] and "generationReview" in stage and "databaseMigration" not in stage,
                 "WINDOW_SEMANTIC_DRIFT")
        if phase == "migrate":
            need(migration and self.req["digest"] == migration, "APPROVED_MIGRATION_DRIFT")
            # The mandate is recorded before checking the live stage.
            if self.window_guard is not None:
                self.check_window()
            accept()
            if "windowRun" in self.req:
                verify_window_migration(self, plan, stage)
                if (self.path / "migrate.complete").exists():
                    need(self.record("migrate.complete") == {"migration": migration}, "MIGRATION_EFFECT_UNPROVEN")
                else:
                    save(self.path / "migrate.complete", {"migration": migration})
            if "databaseMigration" in stage:
                rows, scripts = self.staged_scripts(plan, stage)
                database.apply(self.root, self.req["run"], database.Database(self.cfg), stage["databaseMigration"],
                               rows, scripts, lambda: self.migration_guard(plan, stage), effect_guard=self.window_guard)
                save(self.path / "migrate.complete", {"migration": migration})
            return {"digest": signing}
        need(phase == "sign" and self.req["digest"] == signing, "APPROVED_ISSUANCE_DRIFT")
        if not self.forward:
            self.verify_migration_recovery(plan)
        if migration:
            need((self.path / "migrate.review").is_file() and
                 self.record("migrate.review")["request"] == {**self.req, "phase": "migrate", "digest": migration},
                 "MIGRATION_REVIEW_REQUIRED")
            if "windowRun" in self.req:
                need(self.record("migrate.complete") == {"migration": migration}, "MIGRATION_EFFECT_UNPROVEN")
            if "databaseMigration" in stage:
                need((self.path / "migrate.complete").is_file() and
                     self.record("migrate.complete") == {"migration": migration}, "MIGRATION_EFFECT_UNPROVEN")
                self.migration_guard(plan, stage)
                database.verify(database.Database(self.cfg), stage["databaseMigration"])
        accept()
        if self.resuming and (self.path / "automatic-return").exists():
            return self.automatic_return(review)
        if self.resuming and (self.path / "result").exists():
            result = self.record("result")
        else:
            result = (self.resume_generation_finish(plan, stage) if self.resuming and "semanticGeneration" in plan
                      else self.finish(plan, stage))
            if result is None:
                return self.automatic_return(review)
            save(self.path / "result", result)
        if "committedFrom" in plan:
            save(self.root / (self.req["direction"] + "-stage"), {"run": self.req["run"]}, replace=True)
        if self.forward:
            self.close_forward()
        else:
            self.close_return()
        return {"digest": digest(result), "ingress": result["ingress"], "readiness": result["readiness"],
                "worker": result["worker"]}

    def prepare_cutover_plan(self, accept):
        accept()
        if self.window_guard is not None:
            self.window = r3_window()
        return self.with_window(self.initial())

    def initial_r3_action(self, sup, version):
        reconciled = self.partial_stop_return(version)
        kind = "start" if read(sup["statusPath"])["state"] == "WAITING" else "stop"
        return kind, reconciled

    def stage_supervisor(self, plan, version):
        sup = self.supervisor(plan["installed"])
        if "returnFrom" not in plan:
            self.verify_partial_stop_return(plan, version)
        return sup

    def verify_return_recovery(self, plan, version):
        self.verify_composed_return(plan)
        self.verify_partial_stop_return(plan, version)

    def verify_partial_stop_return(self, plan, version):
        if self.req["direction"] == "return":
            need(self.partial_stop_return(version).get("failureStopReconciliation") ==
                 plan.get("failureStopReconciliation"), "PARTIAL_STOP_RECONCILIATION_DRIFT")

    def partial_stop_origin(self, version):
        if not (self.root / "forward-stage").is_file():
            return None
        origin = active_stage_tip(self, "forward")
        if ((origin / "failure-stop.claim").is_file()
                and read(origin / "failure-stop.claim")["observation"]["authorization"]["sequence"] == version):
            return origin
        return None

    def partial_stop_claim(self, origin, effect="failure-stop", *, consumed=False):
        claim, stamp = recovery_claim(origin, effect)
        if effect == "stop":
            first, _, _ = recovery_review(self, origin, "apply")
            need(first["stop"] == claim and first["head"] == claim["observation"]["authorization"]["sequence"]
                 and not any((origin / (op + ".claim")).exists()
                             for op in ("detach", "create", "reconnect", "start-gate")), "PARTIAL_STOP_CLAIM_DRIFT")
        else:
            first, _, _ = recovery_review(self, origin, "sign")
            need(first["sequence"] == claim["observation"]["authorization"]["sequence"], "PARTIAL_STOP_CLAIM_DRIFT")
        need((consumed or not (origin / (effect + ".receipt")).exists()) and not (origin / "result").exists()
             and claim["action"] == "stop" and claim["installRoot"] == self.cfg["installRoot"],
             "PARTIAL_STOP_CLAIM_DRIFT")
        return claim, stamp

    def partial_stop_state(self, observation, original):
        candidates, tables = observation["candidates"], observation["tables"]
        roles = {"adapter", "southbound"}
        authority = observation["authorization"]
        need(authority == original["authorization"]
             and authority["decision"] == "OPERATE"
             and observation["configurationSha256"] == original["configurationSha256"]
             and set(candidates) == set(tables) == roles
             and {row["cid"] for row in candidates.values()} == set(self.cfg["roleCids"])
             and {row["tableName"] for row in tables.values()} == set(self.cfg["roleTables"])
             and all(row["tableName"] == original["tables"][role]["tableName"] for role, row in tables.items()),
             "PARTIAL_STOP_R3_SCOPE_DRIFT")
        sup = observation["supervisor"]
        need(sup["state"] == "WAITING" and observation["lease"] == PARTIAL_STOP_CLOSED,
             "PARTIAL_STOP_LEASE_DRIFT")
        live = []
        for role, row in candidates.items():
            dock, epoch = row["docker"], row["epoch"]
            prior = original["candidates"][role]
            need(row["cid"] == prior["cid"] and hex64(row["cid"]) and epoch is not None
                 and prior["epoch"] is not None
                 and all(epoch[k] == prior["epoch"][k] for k in ("epoch", "bootId"))
                 and dock["StartedAt"] == prior["docker"]["StartedAt"],
                 "PARTIAL_STOP_EPOCH_DRIFT")
            if dock["Running"] is True and dock["Status"] == "running" and dock["Pid"] > 1:
                need(epoch == prior["epoch"] and epoch["state"] == "STARTED" and epoch["live"] is True
                     and all(dock[key] == prior["docker"][key] for key in ("Pid", "StartedAt"))
                     and sup["reason"] == "EPOCH_NOT_LIVE", "PARTIAL_STOP_COHORT_DRIFT")
                live.append(role)
            else:
                terminal = {"DELETED", "FAILED", "ABANDONED"}
                need(dock["Running"] is False and dock["Status"] == "exited" and dock["Pid"] == 0
                     and epoch["state"] in terminal and epoch["live"] is False
                     and (prior["epoch"]["state"] == "STARTED" or epoch == prior["epoch"])
                     and self.partial_stop_role_tables(role, observation, prior),
                     "PARTIAL_STOP_COHORT_DRIFT")
        if not live:
            unit = sup.get("unit", {})
            need(unit.get("ActiveState") == "active" and unit.get("SubState") == "running",
                 "PARTIAL_STOP_SUPERVISOR_NOT_RUNNING")
        return live

    def partial_stop_return(self, version):
        if self.req["direction"] != "return":
            return {}
        origin = self.partial_stop_origin(version)
        if origin is None or (origin / "failure-stop.receipt").is_file():
            return {}
        path = origin / "failure-stop.reconciliation"
        need(path.is_file(), "PARTIAL_STOP_RECONCILIATION_REQUIRED")
        claim, stamp = self.partial_stop_claim(origin)
        receipt = read(path)
        if receipt["status"] == "STOP_NOT_EXECUTED":
            need(receipt == probe_stop_checkpoint(self, origin)[0], "PARTIAL_STOP_RECONCILIATION_DRIFT")
            return {}
        scope = receipt["scope"]
        need(receipt["status"] == "RECONCILED" and scope["run"] == origin.name
             and scope["claimSha256"] == stamp and scope["head"] == version
             and receipt["authority"] == self.authority()
             and not self.partial_stop_state(receipt["observation"], claim["observation"]),
             "PARTIAL_STOP_RECONCILIATION_DRIFT")
        self.closed(self.supervisor(version))
        self.verify_partial_stop_epochs(version, receipt["observation"], claim["observation"])
        return {"failureStopReconciliation": digest(receipt)}

    def compensate_partial_stop(self, review, origin, effect):
        req, path = self.req, self.path
        phase = req["phase"]
        reconciliation = origin / (effect + ".reconciliation")
        need(not reconciliation.exists(), "PARTIAL_STOP_TRANSACTION_DRIFT")
        claim, stamp = self.partial_stop_claim(origin, effect)
        original = claim["observation"]
        head = original["authorization"]["sequence"]
        need(stamp == req["claimSha256"] and self.current_version() == head, "PARTIAL_STOP_CLAIM_DRIFT")
        sup = self.supervisor(head)
        need(sup["coordinator"]["journalPath"] == self.cfg["leaseJournal"]
             and sup["semanticIngress"]["commands"]["socket"] == self.cfg["socket"], "INSTALLATION_BINDING")
        authority = self.authority()
        record = {"request": req, "review": review}
        if phase == "plan":
            self.window = r3_window()
        else:
            plan = approved_recovery_plan(self)
            self.window = plan["r3Window"]
        self.check_window()
        book = self.books.call("stop", head, observe_stopped=True) if phase == "plan" else plan["book"]
        live = book["lastObservation"]
        zero = effect == "stop" and live == original and original["lease"] != PARTIAL_STOP_CLOSED
        roles = [] if zero else self.partial_stop_state(live, original)
        mutates = bool(roles or "failedRoleTables" in live)
        need((mutates or zero) == (book["status"] == "PLAN_READY")
             and (not mutates or (book["observation"] == live and book["action"] == "stop"
                                  and book["installRoot"] == self.cfg["installRoot"])), "PARTIAL_STOP_PROPOSAL_DRIFT")
        if not mutates and not zero:
            self.closed(sup)
        scope = {"run": origin.name, "claim": effect, "claimSha256": stamp, "head": head,
                 "epochs": {role: row["epoch"]["epoch"] for role, row in live["candidates"].items()},
                 "stopRoles": roles, **self.partial_stop_scope(live)}
        # A live role in the same epoch can still have a Docker stop pending.
        if roles or zero:
            scope["zeroStop"] = prove_stop_not_executed(origin, effect, head, claim, effect + "-fence")
        name = self.partial_stop_effect_slot(origin, effect, head) if mutates else None
        current = self.with_window({"intent": intent(req), "profileSha256": digest(self.cfg),
                                    "authority": authority, "scope": scope, "book": book, "stopEffect": name})
        self.check_window()
        if phase == "plan":
            save(path / "plan.review", record)
            save(path / "plan", current)
            return {"digest": digest(current), "compensation": scope}
        need(current == plan, "PARTIAL_STOP_COMPENSATION_CLAIM_DRIFT")
        save(path / "apply.review", record)
        if mutates:
            lease = read(Path(self.cfg["leaseJournal"]))
            need(all(lease[k] == v for k, v in PARTIAL_STOP_CLOSED.items()), "PARTIAL_STOP_LEASE_DRIFT")
            log = Journal(origin, guard=self.window_guard)
            result = log.effect(name, {"run": req["run"], "planSha256": req["digest"]},
                                lambda: stop_quiesced(self.books, head, book))
            need(result["dockerStopRequests"] == len(roles), "PARTIAL_STOP_EFFECT_DRIFT")
        else:
            result = recovery_stop_readback(self, head, observe_stopped=True)
            need(result["status"] == book["status"] and result["lastObservation"] == live,
                 "PARTIAL_STOP_NOOP_DRIFT")
        observed = result["lastObservation"]
        if not zero:
            need(not self.partial_stop_state(observed, original) and "failedRoleTables" not in observed,
                 "PARTIAL_STOP_READBACK_DRIFT")
            self.closed(sup)
        need(self.authority() == authority, "PARTIAL_STOP_READBACK_DRIFT")
        receipt = {"status": "STOP_NOT_EXECUTED" if zero else "RECONCILED", "run": req["run"], "planSha256": req["digest"], "scope": scope,
                   "authority": authority, "observation": observed, "review": review}
        save(reconciliation, receipt)
        return {"digest": digest(receipt), "compensation": scope, "status": receipt["status"]}

    def verify_partial_stop_epochs(self, version, reconciled, original):
        current = recovery_stop_readback(self, version, observe_stopped=True)
        need(current["status"] == "HELD" and not self.partial_stop_state(current["lastObservation"], original),
             "PARTIAL_STOP_RECONCILIATION_DRIFT")
        candidates = current["lastObservation"]["candidates"]
        need(all(candidates[role]["epoch"] == row["epoch"] for role, row in reconciled["candidates"].items()),
             "PARTIAL_STOP_EPOCH_DRIFT")

    def partial_stop_effect_slot(self, origin, effect, head):
        # Each successor preserves the previous claim and is bound into its own approved plan.
        prefix = effect + "-compensation"
        name = prefix
        while (path := origin / (name + ".claim")).exists():
            claim = read(path)
            need(self.partial_stop_no_effect(origin, name, claim, head), "PARTIAL_STOP_OUTCOME_REQUIRES_RECONCILIATION")
            name = prefix + "-" + digest(claim)
        return name

    def partial_stop_no_effect(self, origin, name, claim, head):
        directory = self.root / claim["run"]
        if (origin / (name + ".receipt")).exists() or not (directory / "plan").is_file():
            return False
        plan = read(directory / "plan")
        if digest(plan) != claim["planSha256"] or plan.get("stopEffect") != name:
            return False
        invocations = (read(path) for path in directory.glob("book-*"))
        applies = [row for row in invocations if row["mode"] == "apply"]
        if len(applies) != 1:
            return False
        row, = applies
        return (row["operation"] == "stop" and row["version"] == head
                and row["approved"] == plan["book"]["planSha256"] and row["result"].get("action") == "stop"
                and stop_digest_changed(row["returncode"], row["result"]))

    def partial_stop_role_tables(self, role, observation, prior):
        table = observation["tables"][role]
        if table["inet"] is False and table["bridge"] is False:
            return True
        failed = observation["candidates"][role]
        if not (table["inet"] is True and table["bridge"] is True
                and failed["epoch"].get("failure") == "TWO_PHASE_BROKER_DENIED"
                and failed["docker"]["StartedAt"] == prior["docker"]["StartedAt"]):
            return False
        proof = observation.get("failedRoleTables")
        hashes = ("driverSha256", "structureSha256", "preexecRecordSha256")
        return (type(proof) is dict and proof.keys() == {"role", "normalizationRequired", *hashes}
                              and proof["role"] == role and type(proof["normalizationRequired"]) is bool
                              and all(hex64(proof[key]) for key in hashes))

    def partial_stop_scope(self, observation):
        scope = {"cids": {role: row["cid"] for role, row in observation["candidates"].items()}}
        if "failedRoleTables" in observation:
            scope["failedRoleTables"] = observation["failedRoleTables"]
        return scope

    def initial_stop_reconciliation(self, origin, claim):
        receipt = read(origin / "stop.reconciliation")
        plan = read(self.root / receipt["run"] / "plan")
        approval = read(self.root / receipt["run"] / "apply.review")
        original = claim["observation"]
        head = original["authorization"]["sequence"]
        scope = receipt["scope"]
        need(receipt["status"] in ("RECONCILED", "STOP_NOT_EXECUTED") and receipt["planSha256"] == digest(plan)
             and scope == plan["scope"] and scope["run"] == origin.name and scope["claim"] == "stop"
             and scope["claimSha256"] == recovery_claim(origin, "stop")[1] and scope["head"] == head
             and approval["request"]["digest"] == digest(plan) and approval["review"] == receipt["review"]
             and self.authority() == receipt["authority"], "PARTIAL_STOP_RECONCILIATION_DRIFT")
        if receipt["status"] == "STOP_NOT_EXECUTED":
            current = recovery_stop_readback(self, head)
            need(current["observation"] == receipt["observation"] == original
                 and scope["zeroStop"] == prove_stop_not_executed(origin, "stop", head, claim, "stop-fence"),
                 "PARTIAL_STOP_RECONCILIATION_DRIFT")
        else:
            self.verify_partial_stop_epochs(head, receipt["observation"], original)
        return receipt["observation"]

PARTIAL_STOP_CLOSED = {"state": "QUIESCED", "leaseAuthorized": False}


import os
import re
import r3_namespace_recovery as netns

START_RECOVERY_EFFECT = "start-namespace-recovery"
STALE_TASK_RECOVERY_EFFECT = "start-stale-task-recovery"
START_RECONCILIATION = "start.reconciliation"
START_RETRY_EFFECT = "start-retry"


def recovery_claim(origin, name):
    path = origin / (name + ".claim")
    need(path.is_file(), "RECOVERY_CLAIM_REQUIRED")
    raw = store.trusted(path, private=True).read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def approved_recovery_plan(self):
    plan = self.record("plan")
    need(self.req["phase"] == "apply" and self.req["digest"] == digest(plan)
         and plan["intent"] == intent(self.req) and plan["profileSha256"] == digest(self.cfg)
         and self.record("plan.review")["request"] == dict(self.req, phase="plan", digest=intent(self.req)),
         "APPROVED_PLAN_DRIFT")
    return plan


def recovery_review(self, origin, phase):
    first = read(origin / "plan")
    request = read(origin / (phase + ".review"))["request"]
    need(request["run"] == origin.name and request["phase"] == phase and request["attempt"] == "1"
         and request["direction"] in ("forward", "return") and request.get("release") == self.req.get("release")
         and first["intent"] == intent(request) and committed_profile_matches(self, origin, first),
         "RECOVERY_REVIEW_DRIFT")
    if phase == "apply":
        need(request["digest"] == digest(first) and self.pointer(request["direction"]) ==
             {"run": origin.name, "plan": digest(first)}, "RECOVERY_OWNER_DRIFT")
        return first, None, request
    stage = read(origin / "stage")
    signed = stage["issue"]["planSha256"] if stage["issue"] is not None else digest(stage)
    need(stage["parent"] == digest(first) and request["digest"] == signed
         and read(origin / "apply.review")["request"] == dict(request, phase="apply", digest=digest(first)),
         "RECOVERY_REVIEW_DRIFT")
    return first, stage, request


def active_stage_tip(self, direction):
    return stage_lineage(self, direction)[-1]


def stage_lineage(self, direction):
    origin = self.root / self.owner(direction + "-stage")
    lineage = [origin]
    visited = {origin.name}
    while (path := origin / (START_RETRY_EFFECT + ".claim")).is_file():
        claim = read(path)
        run = claim["run"]
        need(isinstance(run, str) and re.fullmatch("[1-9][0-9]{0,19}", run) and run not in visited,
             "FAILED_START_RETRY_DRIFT")
        successor = self.root / run
        first, stage, signed = recovery_review(self, successor, "sign")
        old_stage = read(origin / "stage")
        checkpoint = first["checkpoint"]
        # R-069 checkpoints bind the reconciliation digest to the parent claim.
        recovery_owner = checkpoint.get("startReconciliationRun", origin.name)
        need(recovery_owner in visited, "FAILED_START_RETRY_DRIFT")
        reconciliation = read(self.root / recovery_owner / START_RECONCILIATION)
        need(signed["direction"] == direction and claim ==
             {"run": run, "planSha256": digest(first), "reconciliation": digest(reconciliation)}
             and checkpoint[START_RECONCILIATION] == digest(reconciliation)
             and checkpoint.get("startRecoveryRun", origin.name) == origin.name
             and stage == {**old_stage, "parent": digest(first), "issue": None},
             "FAILED_START_RETRY_DRIFT")
        visited.add(run)
        origin = successor
        lineage.append(origin)
    return lineage


def active_recovery_stage(self, origin):
    first, stage, signed = recovery_review(self, origin, "sign")
    direction = signed["direction"]
    need((self.root / (direction + "-stage")).is_file()
         and (self.root / "return").exists() == (direction == "return")
         and active_stage_tip(self, direction) == origin and not (origin / "result").exists()
         and self.current_version() == first["sequence"], "RECOVERY_OWNER_DRIFT")
    anchor = self.root / self.owner(direction + "-stage")
    anchored, original_stage, _ = recovery_review(self, anchor, "sign")
    owner = self.pointer(direction)
    creation = self.root / owner["run"]
    need(owner["plan"] == digest(read(creation / "plan")) and anchored["sequence"] == first["sequence"]
         and original_stage["cid"] == stage["cid"], "RECOVERY_OWNER_DRIFT")
    if direction == "forward":
        need(read(self.forward_creation() / "create.receipt")["result"] == stage["cid"], "RECOVERY_OWNER_DRIFT")
    else:
        need(stage["cid"] == first["old"] == self.original()["old"]
             and read(creation / "reconnect.receipt")["result"] == stage["cid"], "RECOVERY_OWNER_DRIFT")
    if original_stage["issue"] is not None:
        head = anchored["sequence"]
        issue = self.approved_issue(anchor, original_stage, head)
        upgrade = read(anchor / "upgrade.claim")
        installed = self.book_result(anchor, "upgrade", upgrade)
        need(upgrade["parent"] == digest(original_stage) and installed["versionBefore"] == anchored["head"]
             and installed["versionAfter"] == head and installed["authorization"]["sha256"] == issue["payloadSha256"],
             "RECOVERY_UPGRADE_DRIFT")
    else:
        need(anchored["authority"] == self.authority(), "RECOVERY_HEAD_DRIFT")
    return first, stage, signed


def compensate(self, review):
    origin = self.root / self.req["failureRun"]
    matches = [op for op in ("stop", "failure-stop", "start") if (origin / (op + ".claim")).is_file()
               and recovery_claim(origin, op)[1] == self.req["claimSha256"]]
    need(len(matches) == 1, "RECOVERY_CLAIM_DRIFT")
    effect, = matches
    if effect != "stop":
        active_recovery_stage(self, origin)
    if effect == "start":
        return compensate_failed_start(self, review, origin)
    return self.compensate_partial_stop(review, origin, effect)


def committed_profile_matches(self, directory, first):
    if first["profileSha256"] == digest(self.cfg):
        return True
    # Recovery can be deployed from a newer executor commit. Every other
    # installed profile field remains bound to the reviewed original.
    review = directory / "sign.review"
    if not review.is_file():
        review = directory / "apply.review"
    if not review.is_file():
        return False
    old_commit = read(review)["request"].get("commit")
    return isinstance(old_commit, str) and first["profileSha256"] == digest({**self.cfg, "commit": old_commit})


def failed_start_evidence(self, origin, *, tip=True):
    first, stage, _ = active_recovery_stage(self, origin) if tip else recovery_review(self, origin, "sign")
    need(not any((origin / key).exists() for key in ("start.receipt", "signal.claim", "probe.claim", "result")),
         "FAILED_START_TRANSACTION_DRIFT")
    if (origin / "failure-stop.claim").exists():
        stop_claim = read(origin / "failure-stop.claim")
        if (origin / "failure-stop.receipt").is_file():
            observed = self.effect_result(origin, "failure-stop", stop_claim)["lastObservation"]
            need(not self.partial_stop_state(observed, stop_claim["observation"]), "FAILED_START_ROLLBACK_DRIFT")
        else:
            start_rollback(self, first, stopped_at=origin)
    stamp, claim, failed = failed_start_attempt(self, origin, stage, first["sequence"])
    sup = self.supervisor(first["sequence"])
    need(self.engine.process(stage["cid"], stage["profile"], "GATE_WAITING") == stage["generation"]
         and self.observe(stage["cid"], stage["profile"], sup) == stage["epoch"], "FAILED_START_GENERATION_DRIFT")
    return stamp, claim, failed, first


def start_rollback(self, first, *, stopped_at=None):
    if stopped_at is None:
        stamp = first.get("failureStopReconciliation")
        if stamp is None:
            return None
        head = first["head"]
        origin = self.partial_stop_origin(head)
        need(origin is not None, "FAILED_START_ROLLBACK_REQUIRED")
    else:
        origin = stopped_at
        head = first["sequence"]
        stamp = None
    need((origin / "failure-stop.reconciliation").is_file(), "FAILED_START_ROLLBACK_REQUIRED")
    claim, claim_sha = self.partial_stop_claim(origin)
    receipt = read(origin / "failure-stop.reconciliation")
    scope = receipt["scope"]
    approval = self.root / receipt["run"]
    plan = read(approval / "plan")
    review = read(approval / "apply.review")
    need((stamp is None or digest(receipt) == stamp) and receipt["status"] == "RECONCILED"
         and receipt["planSha256"] == digest(plan) == review["request"]["digest"]
         and receipt["review"] == review["review"] and scope == plan["scope"]
         and scope["run"] == origin.name and scope["claimSha256"] == claim_sha
         and scope["head"] == head
         and not self.partial_stop_state(receipt["observation"], claim["observation"]),
         "FAILED_START_ROLLBACK_DRIFT")
    if plan.get("stopEffect"):
        stopped = self.effect_result(origin, plan["stopEffect"],
                                     {"run": approval.name, "planSha256": digest(plan)})
        need(stopped["status"] == SUCCESS["stop"] and stopped["planSha256"] == plan["book"]["planSha256"]
             and stopped["lastObservation"] == receipt["observation"], "FAILED_START_ROLLBACK_DRIFT")
    return receipt if "failedRoleTables" in scope else None


def rollback_for_start(self, origin, first):
    if (origin / "failure-stop.reconciliation").is_file():
        rollback = start_rollback(self, first, stopped_at=origin)
        if rollback is not None:
            return rollback
    return start_rollback(self, first)


def recovery_scope(self, origin, root, sup, *, cleaned=None, interrupted=None, tip=True):
    stamp, claim, failed, first = failed_start_evidence(self, origin, tip=tip)
    if "lastObservation" not in failed:
        failed = {"lastObservation": netns.stopped_start_readback(self, root, sup, claim["plan"])}
        recovered = failed["lastObservation"]
    else:
        recovered = None
    rollback = rollback_for_start(self, origin, first)
    current = failed["lastObservation"]["candidates"]
    if rollback:
        role = rollback["scope"]["failedRoleTables"]["role"]
    else:
        residuals = [role for role, row in current.items()
                     if (root / "registry" / row["cid"] / "epochs" / str(row["epoch"]["epoch"])
                         / "admission.json").is_file()]
        need(len(residuals) == 1, "FAILED_START_RESIDUE_UNPROVEN")
        role, = residuals
    proof, namespace = netns.inspect(self, root, sup, claim, failed, role=role, rollback=rollback,
                                     cleaned=cleaned, interrupted=interrupted)
    scope = {"run": origin.name, "claimSha256": stamp, "head": first["sequence"], "namespaceCleanup": proof}
    if rollback:
        scope.update(rollbackRun=rollback["run"], rollbackSha256=digest(rollback))
    if recovered is not None:
        scope["startReadback"] = recovered
    return scope, namespace


def compensate_failed_start(self, review, origin):
    req = self.req
    first, _, _ = active_recovery_stage(self, origin)
    head = first["sequence"]
    previous = namespace_predecessor(self, origin, first)
    stale_task = previous is not None
    previous_scope = previous[1]["scope"] if stale_task else {}
    effect = STALE_TASK_RECOVERY_EFFECT if stale_task else START_RECOVERY_EFFECT
    phase = req["phase"]
    plan = approved_recovery_plan(self) if phase == "apply" else None
    self.window = plan["r3Window"] if plan else r3_window()
    self.check_window()
    sup = self.supervisor(head)
    role = previous_scope["namespaceCleanup"]["role"] if stale_task else None
    with recovery_locks(self, sup, role) as (root, runtime_lock):
        need(self.supervisor(head) == sup and not (origin / START_RECONCILIATION).exists(),
             "FAILED_START_RECOVERY_ALREADY_CLAIMED")
        authority = self.authority()
        stamp, claim, failed, _ = failed_start_evidence(self, origin)
        if failed.get("zeroEffects"):
            need(not (origin / (effect + ".claim")).exists(), "FAILED_START_RECOVERY_ALREADY_CLAIMED")
            scope = zero_start_scope(self, root, sup, origin, stamp, claim, failed)
            effect, scope = zero_start_recovery_slot(self, origin, scope, authority)
            cleanup = lambda: scope["zeroEffects"]
        elif stale_task:
            scope, recovery = task_recovery_plan(self, origin, root, sup, authority)
            effect = recovery["effect"]

            def cleanup():
                if recovery["taskDeleted"]:
                    return recovery["runtimeCleanup"]
                return recover_stale_task(self, origin, root, sup, runtime_lock, effect_claim, authority,
                                          time.monotonic() + self.check_window())
        else:
            scope, namespace, resumed = namespace_recovery_slot(self, origin, root, sup, authority)
            effect = scope.get("namespaceRecovery", {}).get("effect", effect)
            cleanup = lambda: netns.finish_unmount(namespace, scope["namespaceCleanup"], resumed,
                                                  time.monotonic() + self.check_window())
        need(scope["claimSha256"] == req["claimSha256"], "FAILED_START_CLAIM_DRIFT")
        current = self.with_window({"intent": intent(req), "profileSha256": digest(self.cfg),
                                    "authority": authority, "scope": scope, "effect": effect})
        self.check_window()
        record = {"request": req, "review": review}
        if phase == "plan":
            save(self.path / "plan.review", record)
            save(self.path / "plan", current)
            return {"digest": digest(current), "compensation": scope}
        need(current == plan, "FAILED_START_RECOVERY_PLAN_DRIFT")
        save(self.path / "apply.review", record)
        effect_claim = {"run": req["run"], "planSha256": req["digest"], "scope": scope}
        receipt = Journal(origin, guard=self.window_guard).effect(effect, effect_claim, cleanup)
        if "namespaceCleanup" in scope and not stale_task:
            observed, _ = recovery_scope(self, origin, root, sup, cleaned=receipt)
            need(observed == start_observation(scope), "FAILED_START_RECOVERY_READBACK_DRIFT")
        need(self.authority() == authority, "FAILED_START_RECOVERY_READBACK_DRIFT")
        reconciled = {"status": "RECONCILED", **effect_claim, "authority": authority, "cleanup": receipt, "review": review}
        save(origin / START_RECONCILIATION, reconciled)
        return {"digest": digest(reconciled), "compensation": scope, "status": reconciled["status"]}


def committed_start_recovery(self, directory, tip, checkpoint):
    lineage = stage_lineage(self, self.req["direction"])
    need(not (tip / "result").is_file() and lineage[0] == directory and lineage[-1] == tip,
         "FAILED_START_RECONCILIATION_REQUIRED")
    reconciled = next((path for path in reversed(lineage) if (path / START_RECONCILIATION).is_file()), None)
    need(reconciled is not None, "FAILED_START_RECONCILIATION_REQUIRED")
    if reconciled != tip:
        need(not any((tip / (op + ".claim")).exists() for op in ("start", "signal", "probe", "failure-stop")),
             "FAILED_START_RECONCILIATION_REQUIRED")
    receipt = start_reconciliation(self, reconciled)
    scope = receipt["scope"]
    sup = self.supervisor(scope["head"])
    role = scope["namespaceCleanup"]["role"] if "taskCleanup" in scope else None
    with recovery_locks(self, sup, role) as (root, _):
        if role:
            current, cleanup = stale_task_scope(self, reconciled, root, sup, deleted=scope["taskCleanup"], tip=reconciled == tip)
            need(cleanup == receipt["cleanup"], "FAILED_START_RECONCILIATION_DRIFT")
        elif "namespaceCleanup" in scope:
            current, _ = recovery_scope(self, reconciled, root, sup, cleaned=receipt["cleanup"], tip=reconciled == tip)
        else:
            stamp, claim, failed, _ = failed_start_evidence(self, reconciled, tip=reconciled == tip)
            current = zero_start_scope(self, root, sup, reconciled, stamp, claim, failed)
        need(current == start_observation(scope) and self.authority() == receipt["authority"],
             "FAILED_START_RECONCILIATION_DRIFT")
    checkpoint.update({START_RECONCILIATION: digest(receipt), "startRecoveryRun": tip.name,
                       "startReconciliationRun": reconciled.name})


def finish_committed(self, plan, stage, frozen, original, journal):
    if START_RECONCILIATION not in plan["checkpoint"]:
        if "effectRun" in plan["checkpoint"]:
            owner = self.root / plan["checkpoint"]["effectRun"]
            frozen = read(owner / "stage")
            journal = Journal(owner, guard=self.window_guard)
        return self.finish_issued(plan, frozen, journal, Books(self.cfg, original, guard=self.window_guard), recovering=True)
    self.books.probe_source = original
    journal = Journal(self.root / plan["checkpoint"]["startRecoveryRun"], guard=self.window_guard)
    return journal.effect(START_RETRY_EFFECT, {"run": self.req["run"], "planSha256": digest(plan),
                                               "reconciliation": plan["checkpoint"][START_RECONCILIATION]},
                          lambda: self.finish_issued(plan, stage, self.log, self.books))


def committed_r3_states(checkpoint):
    return ("WAITING",) if START_RECONCILIATION in checkpoint else ("WAITING", "ACTIVE")


def needs_source_probe(plan, stage):
    return stage["issue"] is None and START_RECONCILIATION not in plan.get("checkpoint", {})


def failed_start_attempt(self, origin, stage, head):
    claim, stamp = recovery_claim(origin, "start")
    proposal = claim["plan"]
    need(claim["parent"] == digest(stage)
         and proposal["action"] == "start" and proposal["installRoot"] == self.cfg["installRoot"]
         and proposal["observation"]["authorization"]["sequence"] == head and hex64(proposal["planSha256"]),
         "FAILED_START_CLAIM_DRIFT")
    result = Path(proposal["outputDirectory"]) / "result.json"
    invocations = effect_invocations(origin, "start", head, proposal)
    need(len(invocations) <= 1, "FAILED_START_OUTCOME_UNPROVEN")
    if result.is_file():
        failed = read(result)
        need((not invocations or invocations[0]["result"] == failed)
             and failed["status"] == "HELD" and failed["planSha256"] == proposal["planSha256"]
             and failed["action"] == "start" and failed["doNotRerunApply"] is True
             and type(failed["dockerStartRequests"]) is int and 0 <= failed["dockerStartRequests"] <= 2,
             "FAILED_START_OUTCOME_UNPROVEN")
    elif invocations and lifecycle_no_effect(invocations[0]["result"]):
        failed = {"zeroEffects": True, "readback": digest(invocations[0])}
    elif not invocations and claim.get("lockedBook") is True and not os.path.lexists(result.parent):
        failed = {"zeroEffects": True, "readback": digest(claim)}
    else:
        # Inspect the current journals under the recovery locks. Calling the
        # stop book there could reacquire the coordinator lock.
        failed = {}
    return stamp, claim, failed


def zero_start_scope(self, root, sup, origin, stamp, claim, failed):
    proposal = claim["plan"]
    head = proposal["observation"]["authorization"]["sequence"]
    original = proposal["observation"]
    now = netns.stopped_start_readback(self, root, sup, proposal)
    need(original["lease"] == PARTIAL_STOP_CLOSED
         and all(netns.same_stopped_epoch(row, original["candidates"][role])
                 for role, row in now["candidates"].items()), "FAILED_START_ZERO_EFFECT_DRIFT")
    return {"run": origin.name, "claimSha256": stamp, "head": head, "zeroEffects": failed["readback"]}


def lifecycle_no_effect(result):
    return (result.get("status") == "HELD" and result.get("doNotRerunApply") is False
            and result.get("outputCreated", False) is False
            and all(type(result.get(key)) is int and result[key] == 0 for key in LIFECYCLE_COUNTERS))


def start_reconciliation(self, directory):
    path = directory / START_RECONCILIATION
    need(path.is_file(), "FAILED_START_RECONCILIATION_REQUIRED")
    receipt = read(path)
    approved = self.root / receipt["run"]
    plan = read(approved / "plan")
    effect = {"run": receipt["run"], "planSha256": receipt["planSha256"], "scope": receipt["scope"]}
    review = read(approved / "apply.review")
    need(receipt["status"] == "RECONCILED" and receipt["planSha256"] == digest(plan) == review["request"]["digest"]
         and review["request"]["run"] == approved.name and review["request"]["phase"] == "apply"
         and review["request"]["direction"] == "compensate"
         and review["request"]["claimSha256"] == receipt["scope"]["claimSha256"]
         and review["request"]["failureRun"] == directory.name and receipt["review"] == review["review"]
         and receipt["scope"] == plan["scope"] and receipt["authority"] == plan["authority"]
         and self.effect_result(directory, plan["effect"], effect) == receipt["cleanup"],
         "FAILED_START_RECONCILIATION_DRIFT")
    return receipt


def namespace_predecessor(self, origin, first):
    checkpoint = first.get("checkpoint", {})
    if START_RECONCILIATION not in checkpoint:
        return None
    direction = read(origin / "sign.review")["request"]["direction"]
    lineage = stage_lineage(self, direction)
    parents = {child: parent.name for parent, child in zip(lineage, lineage[1:])}
    visited = {origin.name}
    while START_RECONCILIATION in checkpoint:
        need(origin in parents, "FAILED_START_RETRY_DRIFT")
        run = checkpoint.get("startReconciliationRun", parents[origin])
        need(run not in visited, "FAILED_START_RETRY_DRIFT")
        visited.add(run)
        previous = self.root / run
        receipt = start_reconciliation(self, previous)
        need(digest(receipt) == checkpoint[START_RECONCILIATION], "FAILED_START_RETRY_DRIFT")
        if "taskCleanup" in receipt["scope"]:
            return None
        if "namespaceCleanup" in receipt["scope"]:
            return previous, receipt
        origin = previous
        checkpoint = read(origin / "plan").get("checkpoint", {})
    return None


def stale_task_scope(self, origin, root, sup, *, deleted=None, deadline=None, tip=True):
    stamp, claim, failed, first = failed_start_evidence(self, origin, tip=tip)
    predecessor = namespace_predecessor(self, origin, first)
    need(predecessor is not None, "FAILED_START_RETRY_DRIFT")
    previous, ns = predecessor
    frozen_scope = ns["scope"]
    proposal = claim["plan"]
    previous_stage = read(previous / "stage")
    prior = frozen_scope["namespaceCleanup"]
    old_stamp, old_claim, old_failed, old_first = failed_start_evidence(self, previous, tip=False)
    if "startReadback" in frozen_scope:
        need(not old_failed or old_failed["lastObservation"] == frozen_scope["startReadback"],
             "FAILED_START_OUTCOME_UNPROVEN")
        old_failed = {"lastObservation": frozen_scope["startReadback"]}
    if not failed:
        failed = {"lastObservation": netns.stopped_start_readback(self, root, sup, proposal)}
    need(frozen_scope["run"] == previous.name and frozen_scope["claimSha256"] == old_stamp
         and ns["authority"] == self.authority()
         and read(origin / "stage") == {**previous_stage, "parent": digest(first), "issue": None}
         and proposal["bindings"] == old_claim["plan"]["bindings"],
         "FAILED_START_RETRY_DRIFT")
    proof, namespace = netns.inspect(self, root, sup, old_claim, old_failed, role=prior["role"],
                                    rollback=rollback_for_start(self, previous, old_first), cleaned=ns["cleanup"],
                                    retry=(proposal["observation"], failed["lastObservation"]))
    stable = {"cid", "role", "bootId", "head", "epoch", "mount", "generation", "runtimeRoot", "umount", "systemctl",
              "admissionSha256", "driverSha256", "preexecSha256", "preparerSha256"}
    need(all(prior[k] == proof[k] for k in stable), "FAILED_START_NAMESPACE_DRIFT")
    transport = netns.inspect_stale_task(proof, proposal["bindings"], expected=deleted, deadline=deadline)
    scope = {"run": origin.name, "claimSha256": stamp, "head": first["sequence"],
             "namespaceReconciliationSha256": digest(ns), "namespaceCleanup": proof, "taskCleanup": transport}
    if deleted is None:
        return scope, namespace
    folder = namespace.parent
    row, _ = netns.document(folder / "adapter.json", proof[proof["role"] + "EpochSha256"])
    return scope, netns.runtime_cleanup(root / "versions" / str(scope["head"]), folder, row)


def residue_lock(root, role, head):
    authorization = read(root / "authorization" / f"{head}.json")
    cid = authorization["roles"][role]["containerId"]
    need(hex64(cid), "FAILED_START_RUNTIME_LOCK_SCOPE")
    return root / "registry" / cid / "operation.lock"


@contextmanager
def recovery_locks(self, sup, role):
    if role is None:
        with netns.locked(self, sup) as root:
            yield root, None
        return
    root = Path(self.cfg["installRoot"])
    lock = residue_lock(root, role, self.current_version())
    with netns.locked(self, sup, delegated_lock=lock) as locked:
        with ExitStack() as lease:
            lease.enter_context(netns.lock(lock, empty=True))
            yield locked, lease


def recovery_effect_plan(self, origin, effect, authority):
    claim = read(origin / (effect + ".claim"))
    directory = self.root / claim["run"]
    plan = read(directory / "plan")
    approval = read(directory / "apply.review")["request"]
    need(claim == {"run": approval["run"], "planSha256": digest(plan), "scope": plan["scope"]}
         and approval["phase"] == "apply" and approval["direction"] == "compensate"
         and approval["digest"] == claim["planSha256"] and approval["failureRun"] == origin.name
         and approval["claimSha256"] == plan["scope"]["claimSha256"] and plan["authority"] == authority
         and plan["effect"] == effect, "FAILED_START_RECOVERY_ALREADY_CLAIMED")
    return claim


def namespace_recovery_slot(self, origin, root, sup, authority):
    effect = START_RECOVERY_EFFECT
    prior = None
    while (origin / (effect + ".claim")).is_file():
        used = effect
        prior = recovery_effect_plan(self, origin, used, authority)
        effect = START_RECOVERY_EFFECT + "-" + digest(prior)
    if prior is None:
        scope, namespace = recovery_scope(self, origin, root, sup)
        return scope, namespace, False
    old = prior["scope"]
    scope, namespace = recovery_scope(self, origin, root, sup, interrupted=old["namespaceCleanup"])
    need(scope == start_observation(old), "FAILED_START_RECOVERY_READBACK_DRIFT")
    path = namespace.parent / netns.RECEIPT
    native = netns.document(path)[0] if path.is_file() else None
    if (origin / (used + ".receipt")).is_file():
        need(self.effect_result(origin, used, prior) == native, "R3_NETNS_RECEIPT_DRIFT")
    return {**scope, "namespaceRecovery": {"effect": effect, "previousClaimSha256": digest(prior),
                                         "nativeReceipt": digest(native)}}, namespace, True


def zero_start_recovery_slot(self, origin, scope, authority):
    prefix = "start-zero-effects"
    effect, prior = prefix, None
    while (origin / (effect + ".claim")).is_file():
        prior = recovery_effect_plan(self, origin, effect, authority)
        need(start_observation(prior["scope"]) == scope, "FAILED_START_ZERO_EFFECT_DRIFT")
        if (origin / (effect + ".receipt")).is_file():
            need(self.effect_result(origin, effect, prior) == scope["zeroEffects"], "FAILED_START_ZERO_EFFECT_DRIFT")
        effect = prefix + "-" + digest(prior)
    if prior is not None:
        scope = {**scope, "zeroRecovery": digest(prior)}
    return effect, scope


def start_observation(scope):
    return {key: value for key, value in scope.items() if key not in ("taskRecovery", "namespaceRecovery", "zeroRecovery")}


def observed_runtime_cleanup(root, namespace, scope):
    folder = namespace.parent
    if not os.path.lexists(folder / "runtime-cleanup.json"):
        return None
    row, _ = netns.document(folder / "adapter.json", scope["namespaceCleanup"][scope["namespaceCleanup"]["role"] + "EpochSha256"])
    return netns.runtime_cleanup(root / "versions" / str(scope["head"]), folder, row)


def stale_task_slot(self, origin, root, namespace, scope, authority, *, completed=None):
    """Continue at the next proved phase, preserving every consumed claim."""
    effect, previous, cleanup = STALE_TASK_RECOVERY_EFFECT, None, None
    blocked = "FAILED_START_RECOVERY_ALREADY_CLAIMED"
    while (origin / (effect + ".claim")).is_file():
        claim = recovery_effect_plan(self, origin, effect, authority)
        stamp = digest(claim)
        need(start_observation(claim["scope"]) == scope, blocked)
        recorded = claim["scope"]["taskRecovery"]
        need(recorded["effect"] == effect and recorded["previous"] == previous, blocked)
        observed = completed if completed is not None else observed_runtime_cleanup(root, namespace, scope)
        failure = origin / (effect + ".failure")
        readback_path = origin / (effect + ".readback")
        if (origin / (effect + ".receipt")).is_file():
            need(completed is not None and self.effect_result(origin, effect, claim) == completed, blocked)
        phase_two_claim = origin / (effect + ".task-delete")
        if phase_two_claim.is_file():
            need(observed is not None and read(phase_two_claim) ==
                 {"planSha256": stamp, "runtimeCleanup": observed}, "R3_TASK_RUNTIME_CLEANUP_DRIFT")
            if completed is None:
                need(readback_path.is_file() and failure.is_file()
                     and read(readback_path) == {"planSha256": stamp, "scope": scope, "reason": "R3_TASK_DELETE_PENDING",
                                                 "runtimeCleanup": observed}
                     and read(failure) == {"planSha256": stamp, "reason": "R3_TASK_DELETE_PENDING"}, blocked)
        readback = read(readback_path) if readback_path.is_file() else None
        if readback and readback["reason"] == "R3_RUNTIME_DELETE_NO_EFFECT":
            successor = STALE_TASK_RECOVERY_EFFECT + "-" + stamp
            need(cleanup is None and recorded["runtimeCleanup"] is None and not phase_two_claim.is_file()
                 and (observed is None or (origin / (successor + ".claim")).is_file())
                 and readback == {"planSha256": stamp, "scope": scope, "reason": "R3_RUNTIME_DELETE_NO_EFFECT",
                                  "runtimeCleanup": None}
                 and failure.is_file() and read(failure) == {"planSha256": stamp, "reason": readback["reason"]}, blocked)
            proof = digest(readback)
        elif observed is not None:
            journaled = origin / (effect + ".runtime-cleanup")
            need(cleanup in (None, observed) and recorded["runtimeCleanup"] in (None, observed)
                 and (not journaled.is_file() or read(journaled) ==
                      {"planSha256": stamp, "runtimeCleanup": observed}), "R3_TASK_RUNTIME_CLEANUP_DRIFT")
            cleanup = observed
            proof = digest(observed)
        else:
            raise Held(blocked)
        previous = {"run": claim["run"], "claimSha256": stamp, "evidenceSha256": proof}
        effect = STALE_TASK_RECOVERY_EFFECT + "-" + stamp
    if previous is None:
        need(completed is None and not os.path.lexists(namespace.parent / "runtime-cleanup.json"),
             "R3_TASK_RUNTIME_CLEANUP_EXISTS")
    return {"effect": effect, "previous": previous, "runtimeCleanup": cleanup, "taskDeleted": completed is not None}


def task_recovery_plan(self, origin, root, sup, authority):
    try:
        scope, namespace = stale_task_scope(self, origin, root, sup)
    except Held as error:
        if str(error) != "R3_TASK_NOT_EXPECTED_STOPPED":
            raise
        name = STALE_TASK_RECOVERY_EFFECT
        prior = None
        while (origin / (name + ".claim")).exists():
            prior = recovery_effect_plan(self, origin, name, authority)
            name = STALE_TASK_RECOVERY_EFFECT + "-" + digest(prior)
        if prior is None:
            raise
        scope, cleanup = stale_task_scope(self, origin, root, sup, deleted=prior["scope"]["taskCleanup"])
        recovery = stale_task_slot(self, origin, root, None, scope, authority, completed=cleanup)
    else:
        recovery = stale_task_slot(self, origin, root, namespace, scope, authority)
    return {**scope, "taskRecovery": recovery}, recovery


def recover_stale_task(self, origin, root, sup, southbound, claim, authority, deadline):
    scope = claim["scope"]
    approved = start_observation(scope)
    recovery, task, proof = scope["taskRecovery"], scope["taskCleanup"], scope["namespaceCleanup"]
    prefix = recovery["effect"]
    stamp = digest(claim)

    def invoke(delete, *args):
        # The admitted wrapper takes this same nonblocking lock, directly
        # or via the shim. Keep the peer, authorization and coordinator
        # locks, and re-acquire the released lock before any readback.
        southbound.close()
        try:
            return delete(*args, deadline)
        finally:
            southbound.enter_context(netns.lock(residue_lock(root, proof["role"], scope["head"]), empty=True))

    def observe(*, deleted=False, window=True):
        window and self.check_window()  # phase 1 readback: record before any Held
        current, result = stale_task_scope(self, origin, root, sup, deleted=task if deleted else None, deadline=deadline)
        need(current == approved and self.authority() == authority, "FAILED_START_RECOVERY_READBACK_DRIFT")
        receipt = result if deleted else observed_runtime_cleanup(root, result, current)
        window and self.check_window()
        return receipt

    def held(reason, cleanup):
        save(origin / (prefix + ".readback"),
             {"planSha256": stamp, "scope": approved, "reason": reason, "runtimeCleanup": cleanup})
        raise Held(reason)

    cleanup = recovery["runtimeCleanup"]
    if cleanup is None:
        status = invoke(netns.force_runtime_delete, task["wrapper"], proof["runtimeRoot"], proof["cid"])
        cleanup = observe(window=False)
        # A normal command exit plus a full unchanged readback proves that
        # neither phase took effect. Timeouts and interrupted readbacks do not.
        if cleanup is None:
            held("R3_RUNTIME_DELETE_NO_EFFECT", None)
        need(status == 0, "R3_RUNTIME_DELETE_OUTCOME_UNPROVEN")
    save(origin / (prefix + ".runtime-cleanup"), {"planSha256": stamp, "runtimeCleanup": cleanup})
    try:
        self.check_window()
    except Held:
        held("R3_TASK_DELETE_PENDING", cleanup)
    save(origin / (prefix + ".task-delete"), {"planSha256": stamp, "runtimeCleanup": cleanup})
    status = phase_two(invoke, held, cleanup, task["ctr"], proof["cid"])
    if status != 0:
        need(observe() == cleanup, "R3_TASK_DELETE_OUTCOME_UNPROVEN")
        held("R3_TASK_DELETE_PENDING", cleanup)
    netns.wait_shim_exit(task["shim"], deadline)
    need(observe(deleted=True) == cleanup, "R3_TASK_DELETE_OUTCOME_UNPROVEN")
    return cleanup


def phase_two(invoke, held, cleanup, ctr, cid):
    """Record the pending phase 2 when the window closes before ctr starts."""
    try:
        return invoke(netns.delete_task, ctr, netns.CONTAINERD_SOCKET, "moby", cid)
    except Held as error:
        if "R3_TASK_DELETE_WINDOW_CLOSED" in str(error):
            held("R3_TASK_DELETE_PENDING", cleanup)
        raise


PROBE_RETRY_READY = {"state": "LEASE_READY", "leaseAuthorized": True}
PROBE_RETRY_CASES = {"P1", "P2", "P3", *(f"N{i}" for i in range(1, 8))}
LIFECYCLE_COUNTERS = ("dockerStartRequests", "dockerStopRequests", "dockerUpdateRequests", "dockerRestartRequests")


def retry_probe(self, review, accept):
    origin = self.root / self.req["failureRun"]
    planned = self.req["phase"] == "plan"
    plan = None if planned else approved_recovery_plan(self)
    self.window = r3_window() if planned else plan["r3Window"]
    self.check_window()
    frozen, observed_result = probe_retry_plan(self, origin)
    book = self.books.call("probe", frozen["head"]) if planned else plan["book"]
    current = probe_retry_check(self, origin, frozen, book)
    if planned:
        accept()
        save(self.path / "plan", current)
        return probe_retry_response(current, digest(current), "PLANNED")
    need(current == plan, "PROBE_RETRY_PLAN_DRIFT")
    if observed_result is not None:
        # The C book reserves one plan per HOME. Reobserve under a separate
        # HOME when closing from a saved result, without running a C apply.
        reader = Books(self.cfg, Journal(self.path / "probe-readback").path, guard=self.window_guard)
        copy_probe_source(reader, self.books)
        readback = reader.call("probe", plan["head"])
        probe_retry_check(self, origin, frozen, readback)
        need(readback["observation"] == book["observation"], "PROBE_RETRY_PLAN_DRIFT")
    accept()

    reconciliation = origin / "failure-stop.reconciliation"
    if plan["stopReconciliation"] is not None:
        if not reconciliation.exists():
            save(reconciliation, plan["stopReconciliation"])
        need(read(reconciliation) == plan["stopReconciliation"], "PROBE_RETRY_STOP_RECONCILIATION_DRIFT")

    head = plan["head"]
    claim = {"run": self.req["run"], "planSha256": digest(plan), "review": review}
    if netns.dispatch_lock_options() and observed_result is None:
        claim["lockedRetryBook"] = True
    log = Journal(origin, guard=self.window_guard)
    probe_result = log.effect(plan["effect"], claim,
                              lambda: observed_result if observed_result is not None else probe_retry_apply(self, book, head))

    stage = read(origin / "stage")
    sup = self.supervisor(head)
    self.ready(stage["cid"], stage["profile"], stage["generation"])
    until(lambda: self.check_verified(sup, stage["profile"], stage["cid"], head),
          60, "FINAL_READBACK_HELD", pause=INGRESS_PAUSE)
    probe_retry_check(self, origin, frozen, book)
    receipt = {"run": origin.name, "attemptRun": self.req["run"], "parentStage": frozen["parentStage"],
               "planSha256": digest(plan), "bookPlanSha256": probe_result["planSha256"],
               "approvalSha256": digest(self.record("apply.review")), "effect": plan["effect"],
               "claimSha256": digest(claim), "receiptSha256": digest(read(origin / (plan["effect"] + ".receipt"))),
               "checkpoint": plan["checkpoint"], "stopReconciliationSha256": digest(plan["stopReconciliation"])}
    direction = plan["direction"]
    result = {"ingress": "VERIFIED", "readiness": "UP", "probe": SUCCESS["probe"],
              "worker": "on" if direction == "forward" or self.next_release else "off",
              "probeRetry": receipt,
              **self.dns_after_start(read(origin / "plan"), stage["cid"], stage["profile"])}
    save(origin / "result", result)
    close = self.close_forward if direction == "forward" else self.close_return
    close()
    return {**probe_retry_response(plan, digest(result), direction.upper() + "_COMPLETED"),
            **{k: result[k] for k in ("ingress", "readiness", "worker")}}


def probe_stop_checkpoint(self, origin):
    if not (origin / "failure-stop.claim").exists():
        return None, None
    stop_plan, stamp = recovery_claim(origin, "failure-stop")
    head = stop_plan["observation"]["authorization"]["sequence"]
    need(stop_plan["action"] == "stop" and stop_plan["installRoot"] == self.cfg["installRoot"]
         and not (origin / "failure-stop.receipt").exists()
         and not (origin / "failure-stop-compensation.claim").exists(), "PROBE_RETRY_STOP_OUTCOME_UNPROVEN")
    attempts = prove_stop_not_executed(origin, "failure-stop", head, stop_plan, "failure-stop-fence",
                                      reason="PROBE_RETRY_STOP_OUTCOME_UNPROVEN")
    failure = origin / "failure-stop.failure"
    failed = read(failure) if failure.is_file() else None
    need(failed is None or failed["planSha256"] == digest(stop_plan), "PROBE_RETRY_STOP_OUTCOME_UNPROVEN")
    result = {"status": "STOP_NOT_EXECUTED", "run": origin.name, "dockerRequests": 0, "claimSha256": stamp,
              "failureSha256": digest(failed), "bookSha256": attempts}
    return result, stop_plan["observation"]


def stop_attempts(origin, effect, claim):
    return [claim, *(read(origin / f"{effect}-retry-{i}") for i in (1, 2)
                     if (origin / f"{effect}-retry-{i}").is_file())]


def stop_output_absent(proposal):
    output = proposal.get("outputDirectory")
    if not isinstance(output, str):
        return False
    path = Path(output)
    if not path.is_absolute():
        return False
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    return False


def prove_stop_not_executed(origin, effect, head, claim, fence_name, *, reason="PARTIAL_STOP_ZERO_EFFECT_UNPROVEN"):
    proposals = stop_attempts(origin, effect, claim)
    keys = [(head, p["planSha256"]) for p in proposals]
    need(len(set(keys)) == len(keys), reason)

    all_applies = [row for row in book_invocations(origin) if row["mode"] == "apply" and row["operation"] == "stop"]
    initial = origin / "stop.claim"
    if effect == "failure-stop" and initial.is_file():
        earlier = {(p["observation"]["authorization"]["sequence"], p["planSha256"])
                   for p in stop_attempts(origin, "stop", read(initial))}
        need(earlier.isdisjoint(keys), reason)
        all_applies = [row for row in all_applies if (row["version"], row["approved"]) not in earlier]
    need(all((row["version"], row["approved"]) in keys for row in all_applies), reason)

    applies = []
    for index, (proposal, key) in enumerate(zip(proposals, keys)):
        # Native R3 creates the directory before any lifecycle request.
        need(stop_output_absent(proposal), reason)
        rows = [row for row in all_applies if (row["version"], row["approved"]) == key]
        if not rows:
            need(index == len(proposals) - 1, reason)
            break
        need(len(rows) == 1 and rows[0]["returncode"] == 1 and rows[0]["result"].get("action") == "stop"
             and lifecycle_no_effect(rows[0]["result"]), reason)
        applies.extend(rows)
    if len(applies) == len(proposals):
        return digest(applies)

    fence = origin / fence_name
    proof = read(fence) if fence.is_file() else None
    if proof == {"planSha256": digest(claim)}:
        if not applies:
            return digest(proof)
    else:
        # Older journals can prove the final wait failed before it called apply.
        failure = origin / (effect + ".failure")
        proof = read(failure) if failure.is_file() else None
        need(proof == {"planSha256": digest(claim), "reason": "RENEWAL_TIMEOUT"}, reason)
    return digest({"books": applies, "unsubmitted": digest(proposals[-1]), "proof": proof})


def probe_retry_plan(self, origin):
    first, stage, signed = active_recovery_stage(self, origin)
    direction = signed["direction"]
    head = first["sequence"]
    start, start_sha = recovery_claim(origin, "start")
    probe, probe_sha = recovery_claim(origin, "probe")
    historical = probe["plan"]
    need(probe_sha == self.req["claimSha256"] and start["parent"] == probe["parent"] == digest(stage)
         and self.effect_result(origin, "signal", stage["generation"]) == {"sent": 1},
         "PROBE_RETRY_CLAIM_DRIFT")
    started = self.book_result(origin, "start", start)
    need(started["status"] == SUCCESS["start"] and started["action"] == "start"
         and started["planSha256"] == start["plan"]["planSha256"] and started["dockerStartRequests"] == 2,
         "PROBE_RETRY_START_UNPROVEN")
    previous = historical["observation"]["r3"]
    probe_retry_r3(previous, started["lastObservation"], self.cfg["roleCids"], head)
    reconciliation, original_stop = probe_stop_checkpoint(self, origin)
    if original_stop is not None:
        probe_retry_r3(original_stop, previous, self.cfg["roleCids"], head, require_ready=False)
    if (origin / "failure-stop.reconciliation").exists():
        need(read(origin / "failure-stop.reconciliation") == reconciliation, "PROBE_RETRY_STOP_RECONCILIATION_DRIFT")
    result, outcome = probe_outcome(self, origin, origin, "probe", historical, head)
    checkpoint = {"stage": digest(stage), "plan": digest(first), "start.claim": start_sha,
                  "startOutcome": digest(started), "probe.claim": probe_sha, "probeOutcome": outcome,
                  "signal.claim": digest(stage["generation"]),
                  "signal.receipt": digest(read(origin / "signal.receipt")), "stop": digest(reconciliation)}
    active = self.owner(direction + "-stage")
    active_plan = read(self.root / active / "plan")
    issuing = active_plan.get("committedFrom", active)
    if read(self.root / issuing / "stage")["issue"] is not None:
        self.books.probe_source = self.root / issuing
    elif direction == "return" and self.next_release:
        need(first["head"] == head, "PROBE_SOURCE_HEAD_DRIFT")
        self.source_probe(self.books)
    self.books.binding("probe", head)
    effect, result, attempts = probe_retry_slot(self, origin, head, result)
    checkpoint["attempts"] = attempts
    return {"intent": intent(self.req), "r3Window": self.window, "profileSha256": digest(self.cfg),
            "authority": self.authority(), "head": head, "origin": origin.name, "parentStage": active,
            "direction": direction, "transactionOwner": self.pointer(direction), "checkpoint": checkpoint,
            "stopReconciliation": reconciliation, "effect": effect,
            "observedProbe": digest(result) if result is not None else None,
            "bookSha256": self.cfg["runbooks"][f"probe-{head}"]["sha256"]}, result


def probe_retry_check(self, origin, frozen, book):
    historical = read(origin / "probe.claim")["plan"]
    observed, previous = book["observation"], historical["observation"]
    head = frozen["head"]
    need(book["status"] == "PLAN_READY" and book["secretsRead"] == 0 and hex64(book["planSha256"])
         and book["outputDirectory"] != historical["outputDirectory"]
         and {k: v for k, v in book["bindings"].items() if k != "output_directory"} ==
             {k: v for k, v in historical["bindings"].items() if k != "output_directory"},
         "PROBE_RETRY_BOOK_DRIFT")
    probe_retry_r3(observed["r3"], previous["r3"], self.cfg["roleCids"], head)
    epochs = {role: row["epoch"]["epoch"] for role, row in previous["r3"]["candidates"].items()}
    stage = read(origin / "stage")
    cid, profile, generation = (stage[k] for k in ("cid", "profile", "generation"))
    sup = self.supervisor(head)
    supervisor = read(Path(sup["statusPath"]))
    lease = read(Path(sup["coordinator"]["journalPath"]))
    need(supervisor["state"] == "ACTIVE" and supervisor["epochs"] == epochs
         and supervisor["authorizationSequence"] == head
         and all(lease.get(k) == v for k, v in PROBE_RETRY_READY.items()), "PROBE_RETRY_LEASE_DRIFT")
    for row in observed["r3"]["candidates"].values():
        live = self.engine.inspect(row["cid"])
        need(live["Id"] == row["cid"] and all(live["State"][key] == row["docker"][key]
             for key in ("Status", "Running", "Pid", "StartedAt")), "PROBE_RETRY_EPOCH_DRIFT")
    need(observed["semantic"] == previous["semantic"] and observed["semantic"]["containerId"] == cid
         and self.observe(cid, profile, sup) == stage["epoch"], "PROBE_RETRY_SEMANTIC_DRIFT")
    self.ready(cid, profile, generation)
    permit(self.queue.snapshot(), "empty", [])
    need(self.current_version() == head and self.authority() == frozen["authority"], "PROBE_RETRY_HEAD_DRIFT")
    self.check_window()
    return {**frozen, "book": book}


def probe_retry_r3(observed, previous, cids, head, *, require_ready=True):
    auth, old = observed["authorization"], previous["authorization"]
    need(auth == old and auth["sequence"] == head and auth["decision"] == "OPERATE"
         and observed["configurationSha256"] == previous["configurationSha256"], "PROBE_RETRY_HEAD_DRIFT")
    rows = observed["candidates"]
    need(set(rows) == set(netns.ROLES) and set(cids) == {row["cid"] for row in rows.values()},
         "PROBE_RETRY_COHORT_DRIFT")
    epochs = {}
    for role, row in rows.items():
        prior = previous["candidates"][role]
        epoch, dock = row["epoch"], row["docker"]
        need(hex64(row["cid"]) and row["cid"] == prior["cid"] and epoch is not None and epoch == prior["epoch"]
             and epoch["state"] == "STARTED" and epoch["live"] is True
             and dock["Status"] == "running" and dock["Running"] is True and dock["Pid"] > 1
             and all(dock[key] == prior["docker"][key] for key in ("Pid", "StartedAt")), "PROBE_RETRY_EPOCH_DRIFT")
        epochs[role] = epoch["epoch"]
    for field in ("tables", "leaseKernel"):
        need(observed.get(field) == previous.get(field), "PROBE_RETRY_COHORT_DRIFT")
    if require_ready:
        supervisor = observed["supervisor"]
        need(supervisor["state"] == "ACTIVE" and supervisor["epochs"] == epochs
             and supervisor["authorizationSequence"] == head
             and observed["lease"] == PROBE_RETRY_READY, "PROBE_RETRY_LEASE_DRIFT")


def book_invocations(directory):
    return (read(path) for path in directory.glob("book-*") if path.is_file())


def effect_invocations(directory, operation, head, plan):
    return [row for row in book_invocations(directory) if row["mode"] == "apply" and row["operation"] == operation
            and row["version"] == head and row["approved"] == plan["planSha256"]]


def probe_outcome(self, journal, directory, effect, plan, head):
    invocations = effect_invocations(directory, "probe", head, plan)
    need(len(invocations) <= 1, "PROBE_RETRY_BOOK_OUTCOME_UNPROVEN")
    inv = invocations[0] if invocations else None
    result_path = Path(plan["outputDirectory"]) / "result.json"
    if (journal / (effect + ".receipt")).is_file():
        row = self.effect_result(journal, effect, read(journal / (effect + ".claim")))
    elif result_path.is_file():
        row = read(result_path)
    else:
        row = inv["result"] if inv else None
    if row and row.get("status") == SUCCESS["probe"]:
        check_probe_success(row, plan)
        return row, digest(row)
    if row and probe_provider_unavailable({"returncode": inv["returncode"] if inv else 1, "result": row}, plan):
        return None, digest(row)
    if inv and row and inv["returncode"] == 1 and row.get("status") == "HELD":
        need(row.get("reason") == "C_PLAN_DIGEST_CHANGED" and row.get("outputCreated", False) is False
             and row.get("doNotRerunApply") is False
             and all(type(row.get(k)) is int and row[k] == 0 for k in ("containerLifecycleOperations", "nftWrites")),
             "PROBE_RETRY_ORIGINAL_FAILURE_UNPROVEN")
        return None, digest(inv)
    claim = read(journal / (effect + ".claim"))
    if row is None and (claim.get("lockedBook") is True or claim.get("lockedRetryBook") is True):
        # The C book durably creates its output directory before issuing any
        # HTTP request. The inherited executor lock excludes an orphaned book.
        need(not os.path.lexists(Path(plan["outputDirectory"])), "PROBE_RETRY_BOOK_OUTCOME_UNPROVEN")
        return None, digest(claim)
    raise Held("PROBE_RETRY_BOOK_OUTCOME_UNPROVEN" if row is None else "PROBE_RETRY_ORIGINAL_FAILURE_UNPROVEN")


def probe_provider_unavailable(invocation, plan):
    result = invocation["result"]
    cases = result.get("cases", {})
    p2 = cases.get("P2", {})
    body = b'{"error":"PROVIDER_UNAVAILABLE"}'
    return (invocation["returncode"] == 1 and result.get("status") == "C_PROBE_FAILED"
            and result.get("reason") == "C_P2_FAILED" and result.get("planSha256") == plan["planSha256"]
            and result.get("before") == plan["observation"] and result.get("outputCreated") is True
            and result.get("r3Unchanged") is True and result.get("after") == result.get("before")
            and result.get("diagnosisSaved", True) is True
            and result.get("containerLifecycleOperations") == result.get("nftWrites") == 0
            and result.get("tlsPreflight", {}).get("outcome") == "TLS_VERIFIED"
            and cases.get("P1", {}).get("passed") is True and cases["P1"].get("httpStatus") == 200
            and p2.get("httpStatus") == 502 and p2.get("outcome") == "HTTP" and p2.get("passed") is False
            and p2.get("bodyLength") == len(body) and p2.get("bodySha256") == hashlib.sha256(body).hexdigest())


def probe_retry_slot(self, origin, head, observed):
    name = "probe-retry"
    attempts = []
    while (path := origin / (name + ".claim")).exists():
        claim = read(path)
        stamp = digest(claim)
        attempt = self.root / claim["run"]
        plan = read(attempt / "plan")
        approval = read(attempt / "apply.review")
        need(plan["effect"] == name and plan["origin"] == origin.name
             and plan["head"] == head and digest(plan) == claim["planSha256"]
             and approval["review"] == claim["review"] and approval["request"]["digest"] == digest(plan)
             and approval["request"]["failureRun"] == origin.name
             and approval["request"]["claimSha256"] == plan["checkpoint"]["probe.claim"]
             and plan["checkpoint"]["attempts"] == attempts, "PROBE_RETRY_OUTCOME_REQUIRES_RECONCILIATION")
        need(plan["observedProbe"] == (digest(observed) if observed is not None else None),
             "PROBE_RETRY_OUTCOME_REQUIRES_RECONCILIATION")
        if observed is None:
            observed, outcome = probe_outcome(self, origin, attempt, name, plan["book"], head)
        else:
            if (origin / (name + ".receipt")).is_file():
                need(self.effect_result(origin, name, claim) == observed, "PROBE_RETRY_RESULT_DRIFT")
            outcome = digest(observed)
        attempts.append({"claim": stamp, "outcome": outcome})
        name = "probe-retry-" + stamp
    return name, observed, attempts


def probe_retry_apply(self, book, head):
    try:
        result = self.books.call("probe", head, book["planSha256"])
    except Held as error:
        invocations = effect_invocations(self.path, "probe", head, book)
        if str(error) == "RUNBOOK_HELD" and len(invocations) == 1 and probe_provider_unavailable(invocations[0], book):
            held = Held("C_P2_PROVIDER_UNAVAILABLE")
            held.public_context = "status=HELD phase=probe operator_action=new_approved_probe_attempt"
            raise held from None
        raise
    check_probe_success(result, book)
    return result


def check_probe_success(result, book):
    need(result["status"] == SUCCESS["probe"] and result["planSha256"] == book["planSha256"]
         and result.get("diagnosisSaved", True) is True
         and result["before"] == result["after"] == book["observation"] and result["r3Unchanged"] is True
         and result["containerLifecycleOperations"] == result["nftWrites"] == 0
         and not result["failedCases"] and result["cases"].keys() == PROBE_RETRY_CASES
         and all(case["passed"] is True for case in result["cases"].values()), "PROBE_RETRY_RESULT_DRIFT")


def probe_retry_response(plan, stamp, status):
    epochs = {role: row["epoch"]["epoch"] for role, row in plan["book"]["observation"]["r3"]["candidates"].items()}
    scope = {"run": plan["origin"], "head": plan["head"], "epochs": epochs,
             "claimSha256": plan["checkpoint"]["probe.claim"], "bookSha256": plan["bookSha256"],
             "bookPlanSha256": plan["book"]["planSha256"], "effect": plan["effect"],
             "stopReconciliation": plan["stopReconciliation"],
             "action": "record-observed" if plan["observedProbe"] is not None else "probe"}
    return {"digest": stamp, "status": status, "queueCount": 0, "queueDigest": digest([]), "queue": [],
            "probeRetry": scope}


def checkpoint_owner(original, tip, op):
    return original if op in ("issue", "upgrade") else tip


def checkpoint_stage(original, stage, tip, op):
    return stage if checkpoint_owner(original, tip, op) == original else read(tip / "stage")


def checked_checkpoint_book(self, original, tip, op, claim):
    owner = checkpoint_owner(original, tip, op)
    if op != "start" or not (owner / START_RECONCILIATION).is_file():
        self.book_result(owner, op, claim)


def committed_state(self, directory, tip, checkpoint, sup):
    if (tip / START_RECONCILIATION).is_file() or (tip != directory and "start.claim" not in checkpoint):
        committed_start_recovery(self, directory, tip, checkpoint)
    if tip != directory:
        checkpoint["effectRun"] = tip.name
    return read(sup["statusPath"])["state"]


def book_receipt(self, origin, op, claim):
    if (origin / (op + ".receipt")).is_file():
        return self.effect_result(origin, op, claim)
    if op == "stop" and (origin / "stop.reconciliation").is_file():
        need(read(origin / "stop.claim") == claim
             and read(origin / "stop.reconciliation")["status"] == "RECONCILED", "STOP_RECEIPT_REQUIRED")
        return {"status": SUCCESS["stop"], "lastObservation": self.initial_stop_reconciliation(origin, claim)}
    return None


def restore_stop_verified(self, origin, first, version):
    self.closed(self.supervisor(version))
    if first.get("stop") and (origin / "stop.claim").is_file() and not (origin / "detach.claim").is_file():
        self.book_result(origin, "stop", first["stop"])


def initial_stop_reconciled(self, run):
    path = self.root / run / "stop.reconciliation"
    return path.is_file() and read(path)["status"] == "RECONCILED"


def initial_stop_replan(self, run):
    origin = self.root / run
    path = origin / "stop.reconciliation"
    if not path.is_file() or read(path)["status"] != "STOP_NOT_EXECUTED":
        return False
    plan = read(origin / "plan")
    need(self.pointer(self.req["direction"]) == {"run": run, "plan": digest(plan)}
         and not any((origin / (op + ".claim")).exists() for op in ("detach", "create", "reconnect", "start-gate"))
         and (not self.forward or not (self.root / "return").exists()), "STOP_CLAIM_DRIFT")
    self.initial_stop_reconciliation(origin, plan["stop"])
    return True


def fenced_stop_claim(path, proposal, name):
    if netns.dispatch_lock_options() and not (path / (name + ".claim")).exists():
        save(path / (name + "-fence"), {"planSha256": digest(proposal)})
    return proposal


def submit_initial_stop(self, plan, version, record):
    claim = fenced_stop_claim(self.path, plan["stop"], "stop")
    return self.log.effect("stop", claim, lambda: stop(self.books, version, claim, record))


def dispatch_invocations(directory):
    return [row for row in book_invocations(directory)
            if row["mode"] == "apply"]


def lifecycle_book_claim(parent, proposal, op):
    claim = {"parent": parent, "plan": proposal}
    if op in ("start", "probe") and netns.dispatch_lock_options():
        claim["lockedBook"] = True
    return claim


def recovery_stop_readback(self, head, *, observe_stopped=False):
    home = Journal(self.path / "stop-readback").path
    return Books(self.cfg, home, guard=self.window_guard).call("stop", head, observe_stopped=observe_stopped)


def install_cert_renewal(req, review, root, trusted_book):
    import subprocess

    commit = req["commit"]
    book = trusted_book(root / "books" / "seaweedfs-cert-renewal" / commit
                        / "seaweedfs-cert-renewal-install.sh", private=True)
    result = subprocess.run(["/usr/bin/bash", str(book), commit], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=480)
    status = "SEAWEEDFS_CERT_RENEWAL_INSTALLED"
    need(result.returncode == 0 and result.stdout.splitlines()[-1:] == [f"{status} {commit}".encode()],
         "CERT_RENEWAL_INSTALL_UNPROVEN")
    return dict(status=status, commit=commit, digest=req["digest"], review=review)


def base_stage(self, archive):
    key = "return-stage" if "restoredImage" in archive else "forward-stage"
    return self.root / archive["pointers"][key]["run"]


def adopted_head(self, version, archive):
    path = self.adoption_slot(version)
    need(path.is_file(), "EXTERNAL_HEAD_ADOPTION_REQUIRED")
    receipt = read(path)
    plan = receipt["plan"]
    need(receipt["planSha256"] == digest(plan) and plan["archive"] == digest(archive)
         and plan["installation"] == digest(self.cfg)
         and plan["authority"] == self.authority() and plan["origin"] == version,
         "EXTERNAL_HEAD_ADOPTION_DRIFT")
    adoption_slots_free(self, version)
    return receipt


def adoption_slots_free(self, version):
    versions = Path(self.cfg["installRoot"]) / "versions"
    need(self.authorization_version() == version
         and all(not os.path.lexists(versions / str(n)) for n in (version + 1, version + 2)),
         "ADOPTION_RELEASE_SEQUENCE_OCCUPIED")


def external_head_plan(self, evidence):
    previous = inactive_forward(self)
    need(previous is not None or not any((self.root / key).exists()
                                        for key in ("forward", "forward-stage", "return", "return-stage")),
         "ADOPTION_TRANSACTION_ACTIVE")
    archive = self.completed_forward()
    version = self.current_version()
    need(version > archive["head"], "ADOPTION_EXTERNAL_HEAD_REQUIRED")
    self.bind_return(version + 1)
    self.bind_return(version + 2)
    adoption_slots_free(self, version)
    stage = base_stage(self, archive)
    issuing = self.issuing_run(stage.name)
    approved = self.approved_issue(issuing, read(issuing / "stage"), archive["head"])
    old = read(stage / "stage")
    authority = self.authority()
    verified = self.books.adopt(version, evidence, approved["payloadSha256"])
    need(verified["origin"] == version and verified["installRoot"] == self.cfg["installRoot"]
         and verified["cid"] == old["cid"] and verified["peer"] == old["profile"]
         and len(verified["steps"]) == version - archive["head"]
         and self.authority() == authority, "EXTERNAL_HEAD_ADOPTION_DRIFT")
    adoption_slots_free(self, version)
    return {**verified, "archive": digest(archive), "installation": digest(self.cfg),
            "authority": authority, "evidence": evidence,
            **({"noEffectDispatch": previous} if previous is not None else {})}


def apply_external_adoption(self, path, approved=None):
    evidence = {"path": str(path),
                "sha256": hashlib.sha256(trusted(path, private=True).read_bytes()).hexdigest()}
    plan = external_head_plan(self, evidence)
    stamp = digest(plan)
    if approved is None:
        return {"status": "ADOPTION_PLAN_READY", "planSha256": stamp,
                "origin": plan["origin"], "headSha256": plan["headSha256"],
                "steps": plan["steps"],
                **({"noEffectDispatch": plan["noEffectDispatch"]} if "noEffectDispatch" in plan else {})}
    need(approved == stamp, "APPROVED_ADOPTION_DRIFT")
    receipt = {"status": "EXTERNAL_HEAD_ADOPTED", "planSha256": stamp, "plan": plan}
    history = self.root / f"adoption-{stamp}"
    if history.exists():
        need(read(history) == receipt, "EXTERNAL_HEAD_ADOPTION_DRIFT")
    else:
        save(history, receipt)
    slot = self.adoption_slot(plan["origin"])
    if not slot.exists() or read(slot) != receipt:
        save(slot, receipt, replace=True)
    return {"status": receipt["status"], "origin": plan["origin"], "receipt": digest(receipt)}


def forward_source_head(self):
    archive = self.completed_forward()
    head = archive["head"]
    if self.cfg.get("semanticT2Base", {}).get("releases"):
        version = self.current_version()
        if version > head:
            adopted_head(self, version, archive)
            return version
    return head


def completed_archive(self):
    path = self.root / "completed-forward"
    need(path.is_file(), "COMPLETED_FORWARD_REQUIRED")
    pointer = read(path)
    restored = pointer.get("restored", False)
    name = "closed-transaction" if restored else "closed-forward"
    archive = read(self.root / pointer["run"] / name)
    need(digest(archive) == pointer["archive"], "CLOSURE_POINTER_DRIFT")
    if restored:
        head = Path(self.cfg["installRoot"]) / "authorization" / f"{archive['head']}.json"
        need(hashlib.sha256(trusted(head, private=True).read_bytes()).hexdigest()
             == archive["headSha256"], "SIGNED_PAYLOAD_DRIFT")
    return archive


def completed_pointer(archive, key):
    need("restoredImage" not in archive, "ACTIVE_FORWARD_REQUIRED")
    return archive["pointers"][key]


def closure_records(stage, archive, marker):
    closure = {"run": stage.name, "archive": digest(archive)}
    yield marker, closure
    if "restoredImage" in archive:
        yield "completed-forward", {**closure, "restored": True}


def return_archive(self, pointers, plan, staged, result, saved_cid):
    archive = {"pointers": pointers, "result": digest(result), "failedCid": saved_cid}
    original = self.original()
    if "predecessorImage" in original and plan["sequence"] == original["head"] + 2:
        issuing = self.issuing_run(pointers["return-stage"]["run"])
        issued_stage = read(issuing / "stage")
        issued = self.approved_issue(issuing, issued_stage, plan["sequence"])
        need(result["probe"] == "C_PROBE_PASSED" and issued_stage["cid"] == staged["cid"]
             and issued_stage["profile"] == staged["profile"] == original["original"],
             "RETURN_COMPLETION_UNPROVEN")
        archive.update(head=plan["sequence"], headSha256=issued["payloadSha256"],
                       restoredImage=original["predecessorImage"])
    return archive


def supersedes_forward_archive(self, completed, archive):
    return ("restoredImage" not in archive and completed.exists()
            and self.completed_forward()["pointers"]["forward"] == archive["pointers"]["forward"])


def archived_image(self, archive):
    if "restoredImage" in archive:
        return archive["restoredImage"]
    source = archive["pointers"]["forward"]
    plan = read(self.root / source["run"] / "plan")
    need(source["plan"] == digest(plan), "NEXT_RELEASE_BASELINE_DRIFT")
    return plan.get("successorImage")


def next_release_fields(cfg, version, spec, predecessor, adopted):
    fields = {"externalHeadAdoption": digest(adopted)} if adopted else {}
    release = cfg.get("semanticT2Base", {}).get("releases", {}).get(str(version))
    if release:
        site = read(store.bound(release["site"]))
        need(site["image"] == spec["ci"]["imageId"] and
             (site.get("schema") == GENERATION_SITE) == ("generation" in cfg.get("modules", {}).get("semantic", {})),
             "SEMANTIC_T2_RELEASE_SITE_DRIFT")
        fields["predecessorImage"] = {"ci": {"imageId": predecessor["ci"]["imageId"]},
                                      "migrations": predecessor["migrations"]}
    return fields


def verify_source_observation(observation, adopted):
    if adopted:
        need(observation["authorization"]["sha256"] == adopted["plan"]["headSha256"],
             "EXTERNAL_HEAD_ADOPTION_DRIFT")
    return observation


def bind_source_probe(self, books):
    if not self.next_release or (self.source_head == 40 and "semanticT2Base" in self.cfg):
        return books
    archive = self.completed_forward()
    version = self.source_head
    if archive["head"] == version:
        books.probe_source = self.issuing_run(base_stage(self, archive).name)
    else:
        receipt = read(self.adoption_slot(version))
        need(receipt["plan"]["archive"] == digest(archive)
             and receipt["plan"]["origin"] == version, "PROBE_SOURCE_HEAD_DRIFT")
        books.probe_inputs = receipt["plan"]["inputs"]
    return books


def checked_stage_direction(self, plan, version):
    if self.forward and "externalHeadAdoption" in plan:
        receipt = adopted_head(self, version, self.completed_forward())
        need(digest(receipt) == plan["externalHeadAdoption"], "EXTERNAL_HEAD_ADOPTION_DRIFT")
    return self.req["direction"]


def copy_probe_source(reader, books):
    reader.probe_source = books.probe_source
    reader.probe_inputs = books.probe_inputs


def complete_policy(root):
    """The shared installation lock protects this check even before the operation lock."""
    cfg = store.read(root / "profile.json")
    need("contract" not in cfg and not any(root.glob("a2-initial-*"))
         and not any(root.glob("a2-capabilities-*")), "COMPLETE_INSTALLATION_REQUIRED")
    return cfg


def prepare_entry_environment():
    os.umask(0o077)
    os.chdir("/")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")


def adopt_cli(root, args):
    import fcntl

    plan = len(args) == 3 and args[:2] == ["adopt", "plan"]
    apply = len(args) == 4 and args[:2] == ["adopt", "apply"] and hex64(args[3])
    need(plan or apply, "ROOT_ADOPTION_ARGUMENTS")
    with trusted(root / "lock", private=True).open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cfg = complete_policy(root)
        request = {"run": "adoption-observations", "release": "next", "direction": "forward",
                   "phase": "plan"}
        controller = Cutover(cfg, root / "state", request)
        result = controller.adopt_external_head(Path(args[2]), args[3] if apply else None)
    print(json.dumps(result, separators=(",", ":")))


def stop_dispatch_unattempted(directory, plan):
    return (no_other_effects(directory, stop_admission_evidence(directory, plan))
            and not dispatch_invocations(directory)
            and not any((directory / name).exists() for name in ("result", "stage")))


def dispatch_effect_files(directory, *, allowed):
    return any(path.name not in allowed and path.suffix in (".claim", ".receipt", ".failure")
               for path in directory.iterdir())


def stop_admission_evidence(directory, plan):
    # Image admission is journaled at plan time. A complete, plan-bound pair
    # accounts for the image load, while an incomplete pair still blocks.
    claim, receipt = (directory / name for name in ("load-image.claim", "load-image.receipt"))
    image, drain = plan.get("successorImage"), discovery.stop_evidence(directory, plan)
    if image is None:
        return drain if not any(os.path.lexists(path) for path in (claim, receipt)) else None
    if not (claim.is_file() and receipt.is_file() and read(claim) == image):
        return None
    row = read(receipt)
    if row != {"planSha256": digest(image), "result": None}:
        return None
    return None if drain is None else {"imageAdmission": row, **drain}


def stop_no_effect_proof(directory, plan, reason):
    if reason not in ("STOP_RETRY_LIMIT", "STOP_REQUIRES_NEW_REVIEW", "RENEWAL_TIMEOUT",
                      "R3_WINDOW_CLOSED", "R3_WINDOW_DRIFT", "R3_WINDOW_UNPROVEN"):
        return None
    expected = plan["stop"]
    claim, failure = (directory / name for name in ("stop.claim", "stop.failure"))
    admission = stop_admission_evidence(directory, plan)
    if (not claim.is_file() or not failure.is_file() or read(claim) != expected
            or read(failure) != {"planSha256": digest(expected), "reason": reason}
            or admission is None
            or not no_other_effects(directory, admission,
                                    allowed={"stop.claim", "stop.failure"})
            or (directory / "result").exists()
            or (directory / "stage").exists()):
        return None
    proposals = stop_attempts(directory, "stop", expected)
    if not all(stop_output_absent(proposal) for proposal in proposals):
        return None
    keys = [(plan["head"], p["planSha256"]) for p in proposals]
    applies = dispatch_invocations(directory)
    observed = {(row["version"], row["approved"]): row for row in applies}
    if (len(observed) != len(applies) or set(observed) != set(keys[:len(applies)])
            or len(keys) != len(set(keys)) or len(keys) - len(applies) not in (0, 1)
            or not all(row["operation"] == "stop" and row["result"].get("action") == "stop"
                       and stop_digest_changed(row["returncode"], row["result"])
                       and lifecycle_no_effect(row["result"]) for row in applies)):
        return None
    # The failure is written by Journal.effect after the guarded stop returns.
    # An unsubmitted last plan can therefore be distinguished from a crash.
    return {"plan": digest(plan), "reason": reason,
            "evidence": digest({"attempts": proposals, "receipts": [observed[k] for k in keys if k in observed],
                                "failure": read(failure), **admission})}


def stop_no_effect(directory):
    path = directory / "stop-no-effect"
    if not path.is_file():
        return None
    receipt = read(path)
    proof = stop_no_effect_proof(directory, read(directory / "plan"), receipt["reason"])
    need(proof is not None and (receipt == proof or legacy_stop_receipt(directory, receipt, proof)),
         "STOP_NO_EFFECT_UNPROVEN")
    return proof


def inactive_forward(self):
    path = self.root / "forward"
    if not path.is_file() or any((self.root / key).exists() for key in ("return", "return-stage")):
        return None
    pointer = read(path)
    run = pointer["run"]
    proof = stop_no_effect(self.root / run)
    if proof is not None:
        need(pointer == {"run": run, "plan": proof["plan"]}
             and read(self.root / "forward-stage") == {"run": run}, "STOP_CLAIM_DRIFT")
        return {"run": run, "receipt": digest(proof)}


def semantic_create_options(self, dns):
    return {"worker_enabled": self.next_release, "dns": dns, "generation_profile": database.generation_profile(self.cfg), "mirror": self.cfg.get("semantic", {}).get("ontopia"),
            "review_batch": review_batch_enabled(self.cfg), "row_model": row_model(self.cfg)}


def semantic_review_plan(cfg):
    value = review_batch_enabled(cfg)
    return {"reviewBatch": {"enabled": value is True, "configured": value is not None}}


def check_row_origin(self, fields, archive, old, predecessor, spec, adopted):
    cfg, base = self.cfg, self.cfg["semanticT2Base"]
    origin = max(map(int, base["releases"]))
    release = base["releases"].get(str(origin))
    need(release and adopted is None and archive["head"] == origin, ROW_DRIFT)
    site = read(store.bound(release["site"]))
    model = site.get("rowModel")
    check_row_transition(self, model, old["Id"], origin, site=site, archive=archive)
    need(model["sourceSha256"] == semantic_configuration(old), ROW_DRIFT)
    present = row_environment(old["Config"]["Env"], need, origin=old)[1]
    need(model["origin"] == origin and model["sourceImage"] == old["Image"]
         and cfg["semantic"].get("ontopia") == model.get("ontopia")
         and model["after"] == row_model(cfg) and model["present"] == present, ROW_DRIFT)
    row_candidate(model, spec, need)
    row_origin(model, predecessor, spec, need)
    fields.update(rowModel=model, rowSiteSha256=release["site"]["sha256"], predecessorImage=predecessor,
                  rowDatabase=row_database(cfg, old, predecessor["migrations"]))


def row_database(cfg, old, migrations):
    rows, _ = database.reviewed(old, migrations)
    rows = reviewed_frame_rows(cfg, rows)
    db = database.Database(cfg)
    # Check the prefix first. No pending SQL may even enter migration review.
    facts = db.history()
    marker, count = database.prefix(facts, rows, db.db["schema"])
    need(count == len(rows), "SEMANTIC_ROW_MODEL_PENDING_SQL")
    return {"databaseOid": facts["databaseOid"], "marker": marker, "rows": rows, "applied": count}


def semantic_review_response(plan, response):
    if "rowModel" in plan:
        direction = "forward" if plan["sequence"] == plan["rowModel"]["forward"] else "return"
        response["rowModel"] = public_row_model(plan["rowModel"], direction)
    if "reviewBatch" in plan:
        import sys
        response["reviewBatch"] = plan["reviewBatch"]
        if plan["reviewBatch"]["configured"]:
            enabled = str(plan["reviewBatch"]["enabled"]).lower()
            print(f"OUF_SEM_REVIEW_BATCH_ENABLED={enabled}", file=sys.stderr)
        else:
            warning = "SEMANTIC_REVIEW_BATCH_NOT_CONFIGURED"
            response["warnings"] = [warning]
            print(warning, file=sys.stderr)
    return response


def probe_preflight_plan(self, books, version, deadline):
    # C plan publishes a one-shot pointer even if the native read subsequently
    # fails. Each retry gets private custody and leaves previous evidence intact.
    pointer = books.home / f".ouf-c-probe-v{version}-state"
    if pointer.exists() or pointer.is_symlink():
        from uuid import uuid4
        home = Journal(books.home / ("retry-" + uuid4().hex)).path
        books = self.source_probe(Books(self.cfg, home))
    return books.call("probe", version, deadline=deadline)


def reviewed_original(self, plan):
    if self.req.get("direction") == "return" and "head" in plan:
        need(f"retiredReturn{plan['head'] + 2}" not in self.cfg.get("semanticT2Base", {}),
             "SEMANTIC_T2_RETURN_RETIRED")
    return plan


def checked_queue_direction(self):
    if row_model(self.cfg) is not None:
        need(self.req["queue"] == "empty", ROW_DRIFT)
    return self.req["direction"]


def generation_tls(action, version, *, guard=None):
    program = trusted(Path("/opt/ouf-a2/lib/r3_cert/r3.py"), private=True)
    if guard:
        guard()
    result = subprocess.run(["/usr/bin/python3", "-I", "-B", str(program), action, str(version)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=300)
    need(result.returncode != 75 and result.returncode >= 0, "R3_RENEWAL_RETRY")
    need(result.returncode == 0, "R3_RENEWAL_REFUSED")


def transient_generation(error):
    if isinstance(error, db_generation.op.Held):
        return str(error) not in ("MIGRATION_NOT_STARTED", "MIGRATION_HISTORY_PENDING") and db_generation.transient(error)
    if isinstance(error, Held):
        reason, _, cause = str(error).partition("/")
        if cause and cause not in {"READINESS_HELD", "PROCESS_KIND_UNPROVEN", "LEASE_EXPIRED",
                                   "INGRESS_VERIFICATION_REQUIRED", "INGRESS_CLOSED", "VERIFICATION_TIMEOUT"}:
            return False
        return reason in {
            "READINESS_HELD", "GATE_RELEASE_HELD", "INGRESS_WINDOW_EXPIRED", "FINAL_READBACK_HELD",
            "INITIAL_INGRESS_HELD", "GATE_HELD", "LEASE_EXPIRED", "MCP_WORKER_PROOF_PENDING",
            "R3_RENEWAL_RETRY"}
    return isinstance(error, (ConnectionError, TimeoutError, BlockingIOError, subprocess.TimeoutExpired)) or (
        isinstance(error, subprocess.CalledProcessError) and error.returncode == 2
        and isinstance(error.cmd, list) and "psql" in error.cmd)


def require_absent_candidate(self):
    label = "ouf.semantic.bootstrap=" + self.cfg["modules"]["semantic"]["generation"]["bootstrapSha256"]
    filters = quote(json.dumps({"label": [label]}), safe="")
    need(self.engine.call("GET", "containers/json?all=1&filters=" + filters) == [], "CREATE_NAME_IN_USE")


def reconcile_generation_gate(self, version):
    """Repair only a lost receipt for an observed, owned effect. Never dispatch here."""
    direction = "return" if (self.root / "return").exists() else "forward"
    if not (self.root / direction).exists():
        return
    pointer = self.pointer(direction)
    directory = self.root / pointer["run"]
    plan = read(directory / "plan")
    if "semanticGeneration" not in plan or (directory / "start-gate.receipt").exists():
        return
    need(pointer["plan"] == digest(plan) and plan["head"] == version
         and plan["profileSha256"] == digest(self.cfg) and self.authority() == plan["authority"],
         "GATED_RESUME_UNPROVEN")
    if direction == "forward":
        origin = self.forward_creation()
        if not (origin / "create.receipt").exists() and (origin / "create.claim").exists():
            first = read(origin / "plan")
            claim = read(origin / "create.claim")
            request = first["request"]
            need(claim == {"request": digest(request), "parent": digest(first)}
                 and request == plan["request"] and first["semanticGeneration"] == plan["semanticGeneration"],
                 "CREATE_CLAIM_DRIFT")
            self.closed(self.supervisor(version))
            self.retained(first)
            doc = self.engine.inspect(self.name, True)
            if doc is None:
                require_absent_candidate(self)
                return False
            cid = doc["Id"]
            need(hex64(cid) and cid != first["old"] and never_started(doc["State"])
                 and doc["Config"]["Labels"]["ouf.semantic.bootstrap"]
                 == self.cfg["modules"]["semantic"]["generation"]["bootstrapSha256"], "CREATE_CID_REQUIRED")
            self.engine.stopped_gate(cid, self.name, request, first["target"]["image"])
            save(origin / "create.receipt", {"planSha256": digest(claim), "result": cid,
                                              "observedBy": self.req["run"]})
    if not (directory / "start-gate.claim").exists():
        return
    claim = read(directory / "start-gate.claim")
    cid = (read(self.forward_creation() / "create.receipt") if direction == "forward"
           else read(directory / "reconnect.receipt"))["result"]
    need(claim == {"cid": cid, "parent": digest(plan)}, "START_GATE_CLAIM_DRIFT")
    if not self.engine.inspect(cid)["State"]["Running"]:
        return
    self.closed(self.supervisor(version))
    target = allocated_profile(plan, cid) if direction == "forward" else plan["original"]
    self.engine.process(cid, target, "GATE_WAITING")
    save(directory / "start-gate.receipt", {"planSha256": digest(claim), "result": None,
                                             "observedBy": self.req["run"]})


def verify_window_migration(self, plan, stage):
    from d213 import active
    parent = self.root / self.req["windowRun"]
    self.migration_guard(plan, stage)
    need(gated_drain_proof(self, plan, stage["cid"]) == {"generationReview": stage["generationReview"]},
         "SEMANTIC_MIGRATION_INVENTORY_DRIFT")
    permit(self.queue.snapshot(), "empty", [])
    active(self.root, parent, read(parent / "plan"))


def verify_started_generation(self, plan, stage):
    if "semanticGeneration" not in plan:
        return
    if self.forward:
        candidate = self.engine.inspect(stage["cid"])
        database.verify_generation(self.cfg, self.queue, plan, candidate=candidate, proof=stage["generationReview"])
    else:
        verify_row_database(self, plan)


def verify_row_database(self, plan, *, deadline=None):
    if "semanticGeneration" in plan:
        need(self.req["queue"] == "empty" and "rowModel" not in plan, "SEMANTIC_GENERATION_PROFILE")
        database.verify_generation(self.cfg, self.queue, plan, deadline=deadline)
    if "rowModel" in plan:
        need(self.req["queue"] == "empty" and "rowDatabase" in plan, ROW_DRIFT)
        database.verify(database.Database(self.cfg), plan["rowDatabase"], deadline=deadline)


def verify_stage_inputs(self, plan):
    self.verify_composed_return(plan)
    verify_row_database(self, plan)


def verify_row_request(self, plan):
    # The signed template pins paths and ENV, not the contents of the host binds.
    model = plan["rowModel"]
    origin = plan["template"] if self.forward else self.original()["template"]
    need(semantic_configuration(origin) == model["sourceSha256"], ROW_DRIFT)
    # Both directions copy the signed Docker declarations verbatim. Compare
    # their JSON types too (in Python, ReadOnly=True compares equal to 1).
    host = plan["request"].get("HostConfig")
    need(type(host) is dict, ROW_DRIFT)
    for field in ("Mounts", "Binds", "VolumesFrom", "Tmpfs"):
        need(digest(host.get(field)) == digest(origin["HostConfig"].get(field)), ROW_DRIFT)
    mirror = model.get("ontopia") if self.forward else None
    expected, _ = row_environment(origin["Config"]["Env"], need, origin=origin, mirror=mirror)
    need(plan["request"]["Env"] == expected, ROW_DRIFT)


def verify_gate_release(self, plan, deadline, stage):
    # Fail before consuming the one-shot signal claim. Both reads share the ingress deadline.
    if "semanticGeneration" in plan:
        pair = plan["semanticGeneration"]
        need(database.active_frame(self.queue, pair["origin"]["databaseOid"], deadline=deadline)
             == pair["sourceFrame"], "ORIGIN_CHANGED")
    else:
        verify_row_database(self, plan, deadline=deadline)
    permit(self.queue.snapshot(deadline=deadline), self.req["queue"], required_queue(plan))
    if "rowModel" in plan:
        verify_row_request(self, plan)
        drain = discovery.Drain(self, plan)
        cid = stage["cid"]
        discovery.verify_materials(plan, drain.target, self.engine.inspect(cid), cid, pid=stage["generation"]["pid"], deadline=deadline)
        drain.activate(stage["discoveryDrained"], deadline)


def check_retention(self, plan):
    if not self.forward:
        self.retained(self.original())
        return None
    failed = self.archived_failure()
    need(failed == plan.get("archivedFailure"), "ARCHIVED_CID_DRIFT")
    return failed


def check_row_transition(self, model, old, head, sequence=None, *, site=None, archive=None, drained=False):
    """Supply the sealed site for this A2 plan or reload it before stop."""
    from semantic_t2_install_books import verify_row_transition
    try:
        base = self.cfg["semanticT2Base"]
        release = base["releases"][str(model["origin"])]
        binding = release["site"]
        if site is None:
            site = read(store.bound(binding))
        need(site["rowModel"] == model and site["originalCid"] == old
             and release["rowRoles"] == model["roles"]
             and self.cfg["semantic"]["discoveryDrain"] == model["discoveryDrain"], ROW_DRIFT)
        verify_row_transition(model["roles"][self.req["direction"]], site, binding,
                              Path(self.cfg["installRoot"]), need, head=head,
                              sequence=sequence, installed=(base, self.root), archive=archive, drained=drained)
    except (Held, OSError, KeyError, TypeError, ValueError):
        raise Held(ROW_DRIFT) from None


def public_row_model(model, direction):
    public = {**model, "direction": direction, "role": model["roles"][direction]}
    if "ontopia" in model:
        public["ontopia"] = {"manifestSha256": model["ontopia"]["manifestSha256"]}
    return public


def verify_before_drain(self, plan, rows):
    if "rowModel" in plan:
        # Approve the outgoing inventory. Its only allowed successor is an empty queue.
        need(self.req["queue"] == "empty" and rows == plan["queue"], "QUEUE_APPROVAL_DRIFT")
    else:
        permit(rows, self.req["queue"], plan["queue"])


def required_queue(plan):
    return [] if "rowModel" in plan else plan["queue"]


def check_predecessor_inventory(cfg, spec, model, prior):
    expected = spec["predecessorMigrations"]
    if model is not None:
        expected = predecessor_migrations(spec, cfg["semantic"]["discoveryDrain"], not model["enabled"], need)
    need(prior == inventory(expected), "PREDECESSOR_MIGRATIONS_CHANGED")


def drain_before_stop(self, plan, version, sup):
    check_row_transition(self, plan["rowModel"], plan["old"], version, plan["sequence"])
    verify_row_request(self, plan)
    drain = discovery.Drain(self, plan)
    discovery.verify_materials(plan, drain.source, self.engine.inspect(plan["source"]), plan["source"])
    drain.outgoing()
    # Draining may outlive the queue snapshot, installed evidence or source epoch.
    permit(self.queue.snapshot(), self.req["queue"], required_queue(plan))
    verify_row_database(self, plan)
    need(self.observe(plan["source"], plan["previous"], sup) == plan["sourceEpoch"]
         and self.authority() == plan["authority"], ROW_DRIFT)
    check_row_transition(self, plan["rowModel"], plan["old"], version, plan["sequence"], drained=True)


def gated_drain_proof(self, plan, cid):
    if "semanticGeneration" in plan:
        if not self.forward:
            need(cid == plan["old"] and plan["request"] == self.return_request(self.original()),
                 "RETURN_BASELINE_CHANGED")
            verify_row_database(self, plan)
            return {}
        candidate = self.engine.inspect(cid)
        rows, _ = database.reviewed(candidate, plan["successorImage"]["migrations"])
        proof = database.full_inventory(rows)
        need(semantic_configuration(row_projection(candidate)) == plan["semanticGeneration"]["site"]["targetSha256"]
             and candidate["Image"] == plan["successorImage"]["ci"]["imageId"]
             and database.route(candidate["Config"]) == "spring-flyway", "SEMANTIC_GENERATION_PROFILE")
        database.verify_generation(self.cfg, self.queue, plan, candidate=candidate)
        return {"generationReview": proof}
    if "rowModel" not in plan:
        return {}
    check_row_transition(self, plan["rowModel"], plan["old"], plan["head"], plan["sequence"], drained=True)
    if self.forward:
        rows, _ = database.reviewed(self.engine.inspect(cid), plan["successorImage"]["migrations"])
        need(rows == plan["rowDatabase"]["rows"], "SEMANTIC_ROW_MODEL_V33_REQUIRED")
    return {"discoveryDrained": digest(discovery.Drain(self, plan).stopped())}


def reviewed_frame_rows(cfg, rows):
    drain = cfg["semantic"]["discoveryDrain"]
    expected = dict(version="33", script=V33, checksum=drain["v33Checksum"], success=True, type="SQL")
    if not cfg["semantic"]["rowModel"]["enabled"]:
        need(rows and rows[-1]["version"] == "32", "SEMANTIC_ROW_MODEL_V32_REQUIRED")
        rows = [*rows, expected]
    need(len(rows) >= 2 and rows[-2]["version"] == "32" and rows[-1] == expected,
         "SEMANTIC_ROW_MODEL_V33_REQUIRED")
    return rows


def publish_creation(self, plan):
    if "rowModel" in plan and not self.forward:
        check_row_transition(self, plan["rowModel"], plan["old"], plan["head"], plan["sequence"])
        discovery.Drain(self, plan).outgoing(already_drained=True)
    self.publish(plan, replace=self.forward)


def legacy_stop_receipt(directory, receipt, proof):
    return "rowModel" not in read(directory / "plan") and receipt == {k: proof[k] for k in ("plan", "reason")}


def verify_stopped(self, plan, sup):
    self.closed(sup)
    if "rowModel" in plan:
        discovery.Drain(self, plan).stopped()


def no_other_effects(directory, admission, allowed=frozenset()):
    if admission is None:
        return False
    if "imageAdmission" in admission:
        allowed = allowed | {"load-image.claim", "load-image.receipt"}
    if "discovery" in admission and admission["discovery"]["begin"]["run"] == directory.name:
        allowed = allowed | discovery.BEGIN_FILES
    return not dispatch_effect_files(directory, allowed=allowed)
