"""Three protected calls. Root records the expected next digest before returning it to Actions."""
from contextlib import ExitStack, contextmanager
import http.client
import hashlib
import json
from pathlib import Path
import time
from urllib.parse import quote

from ingress import verified
from mandate import FAILED_PROBE_RUN, PARTIAL_STOP_RUN, PROBE_RETRY, Held, check_r3_window, digest, hex64, intent, need, r3_window, requires_r3_window
from queue_inventory import Queue, permit, review_rows
from runbooks import Books, SUCCESS, stop, stop_digest_changed, stop_quiesced
from semantic import (Engine, allocated_profile, backend_endpoint, check_compatibility, configuration,
                      dns_owners, installation_dns, never_started, original_networking, prepare,
                      profile_template, signal_once)
from semantic_identity_v25 import semantic_observe, semantic_profile
import store
import semantic_database as database
from store import Journal, read, save, trusted
from successor_image import admit, inventory, live_manifest, migration_review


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
        if self.forward and not (self.root / "forward").exists():
            head = self.completed_forward()["head"]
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
        need((self.root / "completed-forward").is_file(), "COMPLETED_FORWARD_REQUIRED")
        pointer = read(self.root / "completed-forward")
        archive = read(self.root / pointer["run"] / "closed-forward")
        need(digest(archive) == pointer["archive"], "CLOSURE_POINTER_DRIFT")
        return archive

    def pointer(self, key):
        path = self.root / key
        if key in ("forward", "forward-stage") and not path.exists():
            other = "forward-stage" if key == "forward" else "forward"
            need(not (self.root / other).exists(), "INCOMPLETE_FORWARD_PUBLICATION")
            return self.completed_forward()["pointers"][key]
        return read(path)

    def owner(self, direction):
        return self.pointer(direction)["run"]

    def original(self):
        return read(self.root / self.owner("forward") / "plan")

    def forward_creation(self):
        plan = self.original()
        return self.root / plan.get("createdFrom", plan.get("beforeCreate", self.owner("forward")))

    def issuing_run(self, run):
        plan = read(self.root / run / "plan")
        return self.root / plan.get("committedFrom", run)

    def bind_return(self, sequence):
        for op in SUCCESS:
            self.books.binding(op, sequence)

    def prepare_image(self, old, profile, image):
        options = {"worker_enabled": self.next_release, "dns": installation_dns(self.cfg)}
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

    def create_successor(self, plan, journal):
        if "semanticDns" in plan:
            self.retained(plan)
            binding = installation_dns(self.cfg)
            check_compatibility(self.cfg, plan["template"], binding)
            proof = dns_owners(self.cfg, plan["original"], binding, scope=plan["semanticDns"]["scope"])
            save(self.path / "semantic-dns-before-create", {"parent": digest(plan), **proof})
        return journal.effect("create", {"request": digest(plan["request"]), "parent": digest(plan)},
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
        if (origin / (op + ".receipt")).is_file():
            return self.effect_result(origin, op, claim)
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
             and not (self.root / "return").exists() and not (origin / "create.claim").exists(),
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
        self.publish(plan, replace=self.forward)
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
            if "semanticDns" in first:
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
        if self.forward and "successorImage" in first:
            frame["successorImage"] = first["successorImage"]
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
        stage = self.root / self.owner("forward-stage")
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
        save(self.root / marker, {"run": stage.name, "archive": digest(archive)}, replace=True)
        for key in keys:
            pointer = self.root / key
            if pointer.exists():
                pointer.unlink()
                store.sync_dir(self.root)

    def close_return(self):
        # The last pointer retired is the recovery anchor for partial archival.
        if not (self.root / "return-stage").exists():
            return
        stage = return_completion_stage(self)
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
                need(not (creation / "create.claim").exists() and plan["source"] == plan["old"],
                     "CREATE_OUTCOME_REQUIRES_RECONCILIATION")
            else:
                need(read(creation / "create.receipt")["result"] == plan["source"], "RETURN_SOURCE_DRIFT")
            need(result["worker"] == ("off" if self.original()["head"] == 27 else "on")
                 and result["readiness"] == "UP" and result["ingress"] == "VERIFIED"
                 and staged["cid"] == plan["old"] and staged["parent"] == digest(plan),
                 "RETURN_COMPLETION_UNPROVEN")
            saved_cid = None if "createdFrom" in plan or "beforeCreate" in plan else plan["source"]
            save(path, {"pointers": pointers, "result": digest(result), "failedCid": saved_cid})
        archive = read(path)
        need(archive["result"] == digest(read(stage / "result")), "CLOSURE_RESULT_DRIFT")
        completed = self.root / "completed-forward"
        if completed.exists() and self.completed_forward()["pointers"]["forward"] == archive["pointers"]["forward"]:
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
        self.closed(self.supervisor(version))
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
        need(issue["payload"]["sequence"] == version and read(directory / "sign.review")["request"]["digest"] == stamp
             and read(directory / "issue.claim") == {"parent": digest(stage), "plan": stamp}, "SIGNED_STAGE_DRIFT")
        head = Path(self.cfg["installRoot"]) / "authorization" / f"{version}.json"
        need(hashlib.sha256(trusted(head, private=True).read_bytes()).hexdigest() == issue["payloadSha256"],
             "SIGNED_PAYLOAD_DRIFT")
        return issue

    def committed_plan(self):
        # The stage owner keeps all one-shot claims across recovery dispatches.
        directory = self.root / self.owner(self.req["direction"] + "-stage")
        first, stage = (read(directory / key) for key in ("plan", "stage"))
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
        checkpoint = {}
        for op in ("issue", "upgrade", "start", "signal", "probe", "failure-stop"):
            for suffix in ("claim", "receipt"):
                path = directory / (op + "." + suffix)
                if path.exists():
                    checkpoint[path.name] = digest(read(path))
        for op in ("upgrade", "start", "probe"):
            if op + ".claim" in checkpoint:
                claim = read(directory / (op + ".claim"))
                need(claim["parent"] == digest(stage), "COMMITTED_STAGE_DRIFT")
                committed_book_result(self, directory, op, claim, checkpoint)
        installed = first["sequence"] if "upgrade.claim" in checkpoint else first["head"]
        sup = self.supervisor(installed)
        state = read(sup["statusPath"])["state"]
        need(state in committed_r3_states(checkpoint) and self.observe(stage["cid"], stage["profile"], sup) == stage["epoch"],
             "SIGNED_EPOCH_DRIFT")
        if state == "WAITING":
            self.closed(sup)
        kind = "APPLICATION_RUNNING" if "signal.claim" in checkpoint else "GATE_WAITING"
        need(self.engine.process(stage["cid"], stage["profile"], kind) == stage["generation"],
             "SIGNED_PROCESS_DRIFT")
        if "signal.claim" in checkpoint:
            need(read(directory / "signal.claim") == stage["generation"], "SIGNAL_GENERATION_DRIFT")
        rows = first["queue"]
        if "signal.claim" not in checkpoint:
            rows = self.queue.snapshot()
            permit(rows, self.req["queue"], rows)
        return {**first, "intent": intent(self.req), "committedFrom": directory.name, "profileSha256": digest(self.cfg),
                "authority": self.authority(), "queue": rows, "checkpoint": checkpoint, "r3State": state}

    def stop_unattempted(self, run):
        if not self.next_release:
            return False
        path = self.root / run
        plan = read(path / "plan")
        if not self.forward and (not plan.get("stop") or plan["head"] != self.source_head + 1
                                 or plan["sequence"] != self.source_head + 2 or "returnFrom" in plan):
            return False
        return (self.pointer(self.req["direction"]) == {"run": run, "plan": digest(plan)}
                and not any((path / key).exists() for key in
                            ("stop.claim", "detach.claim", "create.claim", "reconnect.claim", "start-gate.claim"))
                and (not self.forward or not (self.root / "return").exists())
                and "beforeCreate" not in plan and "createdFrom" not in plan)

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
        direction = self.req["direction"]
        need(not self.forward or not (self.root / "return").exists(), "TRANSACTION_SUPERSEDED")
        source_head = self.source_head
        if self.next_release and (self.forward or version == source_head + 1):
            self.bind_return(source_head + 2)
        if (self.root / "forward").exists():
            need(self.original()["head"] == source_head, "ACTIVE_RELEASE_MISMATCH")
        prior = None
        if (self.root / direction).exists():
            prior = self.owner(direction)
            if (not self.next_release and not self.forward and version == source_head
                    and not (self.root / prior / "start-gate.receipt").is_file()):
                return self.restore_plan(version)
            previous = {} if self.forward else read(self.root / prior / "plan")
            if self.next_release or "quotaReturn" in previous:
                if self.forward and version == source_head + 1:
                    return self.committed_plan()
                if not self.forward and not self.stop_unattempted(prior):
                    if not (self.root / prior / "start-gate.receipt").exists():
                        return self.restore_plan(version)
                    issued = previous["sequence"] if "quotaReturn" in previous else source_head + 2
                    if version == issued or (self.root / self.owner("return-stage") / "start.claim").exists():
                        return self.committed_plan()
            if not (self.root / prior / "stop-no-effect").is_file() and not self.stop_unattempted(prior):
                if self.forward and not (self.root / prior / "start-gate.receipt").exists():
                    return self.created_plan(version)
                return self.resume_gated(version)
        if self.forward:
            need(version == source_head, "EXPECTED_SOURCE_HEAD")
            profile = semantic_profile(self.cfg["originalProfile"])
            old = self.engine.inspect(self.name)
            spec = self.cfg.get("successorImage")
            if self.next_release:
                archive = self.completed_forward()
                previous = read(self.root / archive["pointers"]["forward-stage"]["run"] / "stage")
                profile = semantic_profile(self.supervisor(version)["semanticIngress"]["profile"])
                source_plan = read(self.root / archive["pointers"]["forward"]["run"] / "plan")
                spec = self.cfg.get("nextSuccessorImage")
                need(archive["pointers"]["forward"]["plan"] == digest(source_plan)
                     and archive["head"] == version and previous["profile"] == profile and spec
                     and previous["cid"] == old["Id"]
                     and spec["ci"]["imageId"] != profile["image"], "NEXT_RELEASE_BASELINE_DRIFT")
                predecessor = source_plan.get("successorImage")
                need(predecessor and predecessor["ci"]["imageId"] == profile["image"], "NEXT_RELEASE_BASELINE_DRIFT")
                need(inventory(spec["predecessorMigrations"]) == inventory(predecessor["migrations"]),
                     "PREDECESSOR_MIGRATIONS_CHANGED")
            binding = installation_dns(self.cfg)
            request, target = prepare(old, profile, worker_enabled=self.next_release, dns=binding)
            if spec is None:
                self.image_binding(request, profile)
            self.ready(old["Id"], profile, self.engine.process(old["Id"], profile, "APPLICATION_RUNNING"))
            probe_preflight = self.probe_preflight(version, old["Id"])
            nets = {k: v["NetworkID"] for k, v in old["NetworkSettings"]["Networks"].items()}
            frame = {"old": old["Id"], "request": request, "networks": nets, "original": profile,
                     "probePreflight": probe_preflight, "template": profile_template(old), "target": target, "source": old["Id"], "previous": profile}
            if binding is not None:
                check_compatibility(self.cfg, old, binding)
                _, endpoint = backend_endpoint(old, profile)
                names = [self.name, *(endpoint.get("Aliases") or []), *(endpoint.get("DNSNames") or [])]
                stable = binding[0].lower() in {name.lower() for name in names}
                proof = self.dns_before_stop(old, profile, stable=stable)
                frame.update(originalNetworkingConfig=original_networking(old),
                             semanticDns={**proof, "originalStable": stable})
            if self.next_release:
                frame["retainedName"] = self.retained_name
            need(self.engine.inspect(self.retained_name, True) is None, "RETAINED_NAME_IN_USE")
            frame["archivedFailure"] = self.archived_failure()
            if spec is not None:
                image = admit({**self.cfg, "successorImage": spec}, self.log, self.source_get)
                frame["successorImage"] = image
                frame["request"], frame["target"] = self.prepare_image(old, profile, image)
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
            observation = r3["observation"]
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
        need(self.req["queue"] != "empty" or not rows, "QUEUE_NOT_EMPTY")
        return {**frame, **reconciled, "prior": prior, "intent": intent(self.req), "profileSha256": digest(self.cfg), "head": version,
                "sequence": sequence, "installed": installed, "reconcileUpgrade": reconciliation,
                "authority": self.authority(), "stop": r3 if kind == "stop" else None, "queue": rows,
                "sourceEpoch": self.observe(frame["source"], frame["previous"], sup)}

    def source_probe(self, books):
        if self.next_release:
            archive = self.completed_forward()
            need(archive["head"] == self.source_head, "PROBE_SOURCE_HEAD_DRIFT")
            books.probe_source = self.issuing_run(archive["pointers"]["forward-stage"]["run"])
        return books

    def probe_preflight(self, version, cid):
        home = Journal(self.path / "probe-preflight").path
        plan = self.source_probe(Books(self.cfg, home)).call("probe", version)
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

    def prepare_stage(self, plan):
        if "committedFrom" in plan:
            need(self.with_window(self.committed_plan(), reviewed=plan) == plan, "SIGNED_PLAN_DRIFT")
            stage = read(self.root / plan["committedFrom"] / "stage")
            return {**stage, "parent": digest(plan), "issue": None}
        version = plan["head"]
        self.verify_composed_return(plan)
        need(version == self.current_version() and plan["authority"] == self.authority()
             and plan["profileSha256"] == digest(self.cfg), "PLAN_DRIFT")
        direction = self.req["direction"]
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
            self.publish(plan, replace=self.forward)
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
        name = (self.retained_name if self.forward else self.cfg["failedName"])
        need(self.engine.inspect(name, True) is None, "RETENTION_NAME_DRIFT")
        rows = self.queue.snapshot()
        permit(rows, self.req["queue"], plan["queue"])
        replace = plan["prior"] is not None
        if replace:
            need(self.owner(direction) == plan["prior"] and ((self.root / plan["prior"] / "stop-no-effect").is_file()
                 or self.stop_unattempted(plan["prior"])),
                 "STOP_CLAIM_DRIFT")
        else:
            need(not (self.root / direction).exists(), "TRANSACTION_SUPERSEDED")
        if "semanticDns" in plan:
            frozen = plan["semanticDns"]
            current = self.dns_before_stop(self.engine.inspect(plan["source"]), plan["previous"],
                                           stable=frozen["stable"], scope=frozen["scope"])
            need({**current, "originalStable": frozen["originalStable"]} == frozen, "SEMANTIC_DNS_CENSUS_DRIFT")
        if self.forward:
            failed = self.archived_failure()
            need(failed == plan.get("archivedFailure"), "ARCHIVED_CID_DRIFT")
            if failed:
                self.log.effect("remove-archived", {"cid": failed, "parent": digest(plan)},
                                lambda: self.engine.remove_stopped(failed, self.cfg["failedName"]))
        else:
            self.retained(self.original())
        self.publish(plan, replace)
        if plan["stop"]:
            def record(n, row):
                save(self.path / f"stop-retry-{n}", row)
            try:
                self.log.effect("stop", plan["stop"], lambda: stop(self.books, version, plan["stop"], record))
            except Held as error:
                if str(error) in ("STOP_RETRY_LIMIT", "STOP_REQUIRES_NEW_REVIEW", "RENEWAL_TIMEOUT",
                                  "R3_WINDOW_CLOSED", "R3_WINDOW_DRIFT", "R3_WINDOW_UNPROVEN"):
                    save(self.path / "stop-no-effect", {"plan": digest(plan), "reason": str(error)})
                raise
        self.closed(sup)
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

    def start_stage(self, plan, cid, sup):
        self.log.effect("start-gate", {"cid": cid, "parent": digest(plan)},
                        lambda: self.engine.start_gate(cid, self.name, plan["request"], plan["target"]["image"]))
        target = allocated_profile(plan, cid) if self.forward else plan["original"]
        return self.issuance_stage(plan, cid, target, sup)

    def issuance_stage(self, plan, cid, target, sup):
        seq, version = plan["sequence"], plan["head"]
        generation = until(lambda: self.engine.process(cid, target, "GATE_WAITING"), 15, "GATE_HELD")
        dns = self.dns_after_start(plan, cid, target)
        epoch = self.observe(cid, target, sup)
        need(epoch == self.observe(cid, target, sup), "GATED_EPOCH_DRIFT")
        issue = None
        if seq != version:
            need(seq == version + 1, "ISSUANCE_SCOPE_DRIFT")
            issue = self.books.call("issue", seq)
            need(issue["previousHead"]["sequence"] == version and issue["payload"]["sequence"] == seq
                 and issue["payload"]["supersedes"] == issue["previousHead"]["sha256"]
                 and issue["compositionInputHashes"]["semanticProfile"] == digest(target)
                 and issue["privateKeysRead"] == 0, "ISSUANCE_SCOPE_DRIFT")
            if "quotaReturn" in plan:
                need(issue["previousHead"]["sha256"] == plan["quotaReturn"]["head"], "RETURN_HEAD_DRIFT")
        return {"cid": cid, "profile": target, "generation": generation, "epoch": epoch,
                "issue": issue, "parent": digest(plan), **dns}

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
            if self.next_release and self.forward:
                self.bind_return(version + 2)
            # The existing issuer revalidates its frozen input bundle, mandate and head under lock.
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
            log.effect(op, {"parent": parent, "plan": proposal},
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
        sup = self.supervisor(seq)
        need(sup["semanticIngress"]["profile"] == profile, "START_PROFILE_DRIFT")
        if recovering or stage["issue"]:
            self.books.probe_source = log.path
        chain = self.authority()
        if not (log.path / "start.claim").exists():
            self.closed(sup)
        start = pending_start = None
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
                self.apply_book("start", seq, proposal, digest(plan))
                start = proposal
            sent = recovering and (log.path / "signal.claim").exists()
            if sent:
                need(read(log.path / "signal.claim") == generation, "SIGNAL_GENERATION_DRIFT")
                time_floor = read(log.path / "proof-since")
            else:
                recheck_dns()
                permit(self.queue.snapshot(), self.req["queue"], plan["queue"])
                # PostgreSQL on the local Engine shares the host realtime clock.
                time_floor = time.time_ns() // 1000
                if self.next_release:
                    save(log.path / "proof-since", time_floor, replace=True)
                with ExitStack() as ingress:
                    deadline = until(lambda: ingress.enter_context(verified(sup, profile, cid, seq)),
                                     60, "GATE_RELEASE_HELD", pause=INGRESS_PAUSE)
                    need(self.authority() == chain, "RELEASE_HEAD_DRIFT")
                    permit(self.queue.snapshot(deadline=deadline), self.req["queue"], plan["queue"])
                    signal_once(self.engine, log, cid, profile, generation, deadline, before_send=recheck_dns)
            until(lambda: self.ready(cid, profile, generation), 120, "READINESS_HELD")
            if self.next_release and not self.forward and needs_source_probe(plan, stage):
                self.source_probe(self.books)
            applied("probe", self.books, lambda row: need(
                row["observation"]["semantic"]["containerId"] == cid, "PROBE_CID_DRIFT"))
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
                cleanup_log, cleanup_books = self.log, self.books
                if self.window_guard is not None:
                    cleanup_log, cleanup_books = Journal(self.path), Books(self.cfg, self.path)
                cleanup_log.effect("failure-stop", cleanup, lambda: stop(
                    cleanup_books, seq, cleanup, lambda i, p: save(self.path / f"failure-stop-retry-{i}", p)))
                self.closed(sup)
        return {"ingress": "VERIFIED", "readiness": "UP", "probe": "C_PROBE_PASSED", "worker": "on" if self.forward or self.next_release else "off",
                "proofSince": time_floor, **dns}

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
        runs = {self.path, self.root / FAILED_PROBE_RUN} if direction == PROBE_RETRY else {self.path}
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
        try:
            return self.execute_phase(review)
        except Held as error:
            if not any((self.root / key).is_file() for key in ("forward", "return", "completed-forward", "last-closed")):
                raise
            prior = getattr(error, "public_context", None)
            error.public_context = " ".join(filter(None, (self.interruption_context(), prior)))
            raise

    def execute_phase(self, review):
        phase = self.req["phase"]
        def accept():
            save(self.path / (phase + ".review"), {"request": self.req, "review": review})
        # The interruption journal records execute_phase and accept by qualified name.
        if self.req["direction"] in ("compensate", PROBE_RETRY):
            return retry_probe(self, review, accept) if self.req["direction"] == PROBE_RETRY else compensate(self, review)
        elif phase == "plan":
            plan = self.prepare_cutover_plan(accept)
            if "resume" in plan or not self.forward:
                recovery = self.migration_recovery()
                if recovery is not None:
                    self.check_window()
                    plan["migrationRecovery"] = recovery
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
            return response
        plan = self.record("plan")
        need(plan["intent"] == intent(self.req) and plan["profileSha256"] == digest(self.cfg)
             and self.record("plan.review")["request"]["digest"] == intent(self.req), "PARENT_MANDATE_DRIFT")
        if self.window_guard is not None and phase != "proof":
            self.window = plan.get("r3Window")
            if phase != "migrate":
                self.check_window()
        if phase == "proof":
            result = self.record("result")
            need(self.forward and result["worker"] == "on" and self.req["digest"] == digest(result)
                 and self.owner("forward-stage") == self.req["run"] and not (self.root / "return").exists(),
                 "WORKER_PROOF_SCOPE")
            need("proof" in self.cfg["queue"], "WORKER_PROOF_PROFILE_REQUIRED")
            accept()
            proof = self.queue.worker(result["proofSince"])
            save(self.path / "worker-proof", proof)
            return {"digest": digest(proof), "proof": proof["state"]}
        if phase == "apply":
            if self.next_release and self.forward:
                self.bind_return(plan["head"] + 2)
            need(self.req["digest"] == digest(plan), "APPROVED_PLAN_DRIFT")
            self.verify_migration_recovery(plan)
            accept()
            stage = self.prepare_stage(plan)
            if (self.forward and "successorImage" in plan and "committedFrom" not in plan
                    and database.route(plan["request"]) == "governed-sql"):
                rows, scripts = self.staged_scripts(plan, stage)
                proof = database.proposal(database.Database(self.cfg), rows, scripts)
                if "migrationRecovery" in plan:
                    need(rows[:proof["applied"]] == plan["migrationRecovery"]["applied"],
                         "MIGRATION_RECOVERY_HISTORY_DRIFT")
                stage["databaseMigration"] = proof
            save(self.path / "stage", stage)
            migration = migration_review(plan, stage)
            if migration:
                proof = stage.get("databaseMigration")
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
        if phase == "migrate":
            need(migration and self.req["digest"] == migration, "APPROVED_MIGRATION_DRIFT")
            # authorize() has consumed the approval, and check_window can journal this stage.
            if self.window_guard is not None:
                self.check_window()
            accept()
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
            if "databaseMigration" in stage:
                need((self.path / "migrate.complete").is_file() and
                     self.record("migrate.complete") == {"migration": migration}, "MIGRATION_EFFECT_UNPROVEN")
                self.migration_guard(plan, stage)
                database.verify(database.Database(self.cfg), stage["databaseMigration"])
        accept()
        result = self.finish(plan, stage)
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

    def partial_stop_origin(self):
        path = self.root / PARTIAL_STOP_RUN
        if not (self.root / "forward-stage").is_file():
            return None
        active = self.owner("forward-stage")
        if active == path.name or ((path / "plan").is_file() and read(path / "plan").get("committedFrom") == active):
            return path
        return None

    def partial_stop_claim(self, origin):
        path = origin / "failure-stop.claim"
        need(path.is_file(), "PARTIAL_STOP_CLAIM_DRIFT")
        raw = store.trusted(path, private=True).read_bytes()
        claim, stamp = json.loads(raw), hashlib.sha256(raw).hexdigest()
        review = read(origin / "sign.review")["request"]
        need(not (origin / "failure-stop.receipt").exists() and not (origin / "result").exists()
             and review["run"] == origin.name and review["phase"] == "sign"
             and review["direction"] == "forward" and review.get("release") == "next"
             and read(origin / "plan")["sequence"] == PARTIAL_STOP_HEAD
             and read(origin / "failure-stop.failure") == {"planSha256": stamp, "reason": "RENEWAL_TIMEOUT"}
             and claim["action"] == "stop" and claim["installRoot"] == self.cfg["installRoot"],
             "PARTIAL_STOP_CLAIM_DRIFT")
        return claim, stamp

    def partial_stop_state(self, observation, original, *, historical=False):
        candidates, tables = observation["candidates"], observation["tables"]
        roles = {"adapter", "southbound"}
        authority = observation["authorization"]
        need(authority == original["authorization"] and authority["sequence"] == PARTIAL_STOP_HEAD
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
                 and epoch["epoch"] == PARTIAL_STOP_EPOCH and epoch["bootId"] == prior["epoch"]["bootId"],
                 "PARTIAL_STOP_EPOCH_DRIFT")
            if dock["Running"] is True and dock["Status"] == "running" and dock["Pid"] > 1:
                need(role == "adapter" and epoch["state"] == "STARTED" and epoch["live"] is True
                     and all(dock[key] == prior["docker"][key] for key in ("Pid", "StartedAt"))
                     and sup["reason"] == "EPOCH_NOT_LIVE", "PARTIAL_STOP_COHORT_DRIFT")
                live.append(role)
            else:
                terminal = {"FAILED"} if role == "southbound" else {"DELETED", "FAILED", "ABANDONED"}
                need(dock["Running"] is False and dock["Status"] == "exited" and dock["Pid"] == 0
                     and epoch["state"] in terminal and epoch["live"] is False
                     and (role != "southbound" or epoch == prior["epoch"])
                     and self.partial_stop_role_tables(role, observation, prior, historical),
                     "PARTIAL_STOP_COHORT_DRIFT")
        if not live:
            unit = sup.get("unit", {})
            need(unit.get("ActiveState") == "active" and unit.get("SubState") == "running",
                 "PARTIAL_STOP_SUPERVISOR_NOT_RUNNING")
        return live

    def partial_stop_return(self, version):
        if self.req["direction"] != "return" or version != PARTIAL_STOP_HEAD:
            return {}
        origin = self.partial_stop_origin()
        if origin is None or (origin / "failure-stop.receipt").is_file():
            return {}
        path = origin / "failure-stop.reconciliation"
        need(path.is_file(), "PARTIAL_STOP_RECONCILIATION_REQUIRED")
        claim, stamp = self.partial_stop_claim(origin)
        receipt = read(path)
        scope = receipt["scope"]
        need(receipt["status"] == "RECONCILED" and scope["run"] == origin.name
             and scope["claimSha256"] == stamp and scope["head"] == version
             and receipt["authority"] == self.authority()
             and not self.partial_stop_state(receipt["observation"], claim["observation"]),
             "PARTIAL_STOP_RECONCILIATION_DRIFT")
        self.closed(self.supervisor(version))
        self.verify_partial_stop_epochs(version, receipt["observation"], claim["observation"])
        return {"failureStopReconciliation": digest(receipt)}

    def compensate_partial_stop(self, review):
        req, path = self.req, self.path
        phase = req["phase"]
        origin = self.partial_stop_origin()
        need(origin is not None and origin.name == req["failureRun"] and not (self.root / "return").exists()
             and not (origin / "failure-stop.reconciliation").exists(), "PARTIAL_STOP_TRANSACTION_DRIFT")
        claim, stamp = self.partial_stop_claim(origin)
        need(stamp == req["claimSha256"] and self.current_version() == PARTIAL_STOP_HEAD,
             "PARTIAL_STOP_CLAIM_DRIFT")
        original = claim["observation"]
        need(self.partial_stop_state(original, original, historical=True) == ["adapter"], "PARTIAL_STOP_CLAIM_DRIFT")
        sup = self.supervisor(PARTIAL_STOP_HEAD)
        need(sup["coordinator"]["journalPath"] == self.cfg["leaseJournal"]
             and sup["semanticIngress"]["commands"]["socket"] == self.cfg["socket"], "INSTALLATION_BINDING")
        authority = self.authority()
        review_record = {"request": req, "review": review}
        if phase == "plan":
            self.window = r3_window()
            book = self.books.call("stop", PARTIAL_STOP_HEAD, observe_stopped=True)
            observation = book["lastObservation"]
            roles = self.partial_stop_state(observation, original)
            need(bool(roles) == (book["status"] == "PLAN_READY"), "PARTIAL_STOP_PROPOSAL_DRIFT")
            if roles:
                need(book["observation"] == observation
                     and book["action"] == "stop" and book["installRoot"] == self.cfg["installRoot"],
                     "PARTIAL_STOP_PROPOSAL_DRIFT")
            else:
                self.closed(sup)
            self.check_window()
            scope = {"run": origin.name, "claimSha256": stamp, "head": PARTIAL_STOP_HEAD,
                     "epoch": PARTIAL_STOP_EPOCH, "stopRoles": roles,
                     **self.partial_stop_scope(roles, observation)}
            plan = self.with_window({"intent": intent(req), "profileSha256": digest(self.cfg),
                                     "authority": authority, "scope": scope, "book": book})
            if roles:
                plan["stopEffect"] = self.partial_stop_effect_slot(origin)
            save(path / "plan.review", review_record)
            save(path / "plan", plan)
            return {"digest": digest(plan), "compensation": scope}

        need(phase == "apply", "PARTIAL_STOP_REQUEST_SCOPE")
        plan = self.record("plan")
        need(req["digest"] == digest(plan) and plan["intent"] == intent(req)
             and plan["profileSha256"] == digest(self.cfg) and plan["authority"] == authority
             and self.record("plan.review")["request"] == dict(req, phase="plan", digest=intent(req)),
             "APPROVED_PLAN_DRIFT")
        self.window = plan["r3Window"]
        self.check_window()
        save(path / "apply.review", review_record)
        scope, book = plan["scope"], plan["book"]
        if scope["stopRoles"]:
            name = self.partial_stop_effect_slot(origin)
            need(plan.get("stopEffect", PARTIAL_STOP_EFFECT) == name, "PARTIAL_STOP_COMPENSATION_CLAIM_DRIFT")
            lease = read(Path(self.cfg["leaseJournal"]))
            need(lease["state"] == PARTIAL_STOP_CLOSED["state"] and lease["leaseAuthorized"] is False,
                 "PARTIAL_STOP_LEASE_DRIFT")
            effect = Journal(origin, guard=self.window_guard)
            result = effect.effect(name, {"run": req["run"], "planSha256": req["digest"]},
                                   lambda: stop_quiesced(self.books, PARTIAL_STOP_HEAD, book))
            need(result["dockerStopRequests"] == 1, "PARTIAL_STOP_EFFECT_DRIFT")
        else:
            result = self.books.call("stop", PARTIAL_STOP_HEAD, observe_stopped=True)
            need(result["status"] == "HELD", "PARTIAL_STOP_NOOP_DRIFT")
        observed = result["lastObservation"]
        need(not self.partial_stop_state(observed, original) and self.authority() == authority,
             "PARTIAL_STOP_READBACK_DRIFT")
        if not scope["stopRoles"]:
            need(observed == book["lastObservation"], "PARTIAL_STOP_NOOP_DRIFT")
        self.closed(sup)
        receipt = {"status": "RECONCILED", "run": req["run"], "planSha256": req["digest"], "scope": scope,
                   "authority": authority, "observation": observed, "review": review}
        save(origin / "failure-stop.reconciliation", receipt)
        return {"digest": digest(receipt), "compensation": scope, "status": receipt["status"]}

    def verify_partial_stop_epochs(self, version, reconciled, original):
        current = self.books.call("stop", version, observe_stopped=True)
        need(current["status"] == "HELD" and not self.partial_stop_state(current["lastObservation"], original),
             "PARTIAL_STOP_RECONCILIATION_DRIFT")
        candidates = current["lastObservation"]["candidates"]
        need(all(candidates[role]["epoch"] == row["epoch"] for role, row in reconciled["candidates"].items()),
             "PARTIAL_STOP_EPOCH_DRIFT")

    def partial_stop_effect_slot(self, origin):
        # Each successor preserves the previous claim and is bound into its own approved plan.
        name = PARTIAL_STOP_EFFECT
        while (path := origin / (name + ".claim")).exists():
            claim = read(path)
            need(self.partial_stop_no_effect(origin, name, claim), "PARTIAL_STOP_OUTCOME_REQUIRES_RECONCILIATION")
            name = PARTIAL_STOP_EFFECT + "-" + digest(claim)
        return name

    def partial_stop_no_effect(self, origin, name, claim):
        directory = self.root / claim["run"]
        if (origin / (name + ".receipt")).exists() or not (directory / "plan").is_file():
            return False
        plan = read(directory / "plan")
        if digest(plan) != claim["planSha256"] or plan.get("stopEffect", PARTIAL_STOP_EFFECT) != name:
            return False
        invocations = (read(path) for path in directory.glob("book-*"))
        applies = [row for row in invocations if row["mode"] == "apply"]
        if len(applies) != 1:
            return False
        row, = applies
        return (row["operation"] == "stop" and row["version"] == PARTIAL_STOP_HEAD
                and row["approved"] == plan["book"]["planSha256"] and row["result"].get("action") == "stop"
                and stop_digest_changed(row["returncode"], row["result"]))

    def partial_stop_role_tables(self, role, observation, prior, historical):
        table = observation["tables"][role]
        if table["inet"] is False and table["bridge"] is False:
            return True
        adapter = observation["candidates"]["adapter"]["docker"]
        failed = observation["candidates"][role]
        if not (role == "southbound" and table["inet"] is True and table["bridge"] is True
                and adapter["Running"] is True and failed["epoch"].get("failure") == "TWO_PHASE_BROKER_DENIED"
                and failed["docker"]["StartedAt"] == prior["docker"]["StartedAt"]):
            return False
        # Historical claims recorded table presence only.
        proof = observation.get("failedRoleTables")
        hashes = ("driverSha256", "structureSha256", "preexecRecordSha256")
        return historical or (type(proof) is dict and proof.keys() == {"role", "normalizationRequired", *hashes}
                              and proof["role"] == role and type(proof["normalizationRequired"]) is bool
                              and all(hex64(proof[key]) for key in hashes))

    def partial_stop_scope(self, roles, observation):
        scope = {"cids": {role: row["cid"] for role, row in observation["candidates"].items()}}
        if roles and "failedRoleTables" in observation:
            scope["failedRoleTables"] = observation["failedRoleTables"]
        return scope


PARTIAL_STOP_HEAD, PARTIAL_STOP_EPOCH = 38, 41
PARTIAL_STOP_CLOSED = {"state": "QUIESCED", "leaseAuthorized": False}
PARTIAL_STOP_EFFECT = "failure-stop-compensation"


from mandate import FAILED_START_RUN, STALE_TASK_START_RUN
import os
import r3_namespace_recovery as netns

START_RECOVERY_EFFECT = "start-namespace-recovery"
STALE_TASK_RECOVERY_EFFECT = "start-stale-task-recovery"
START_RECONCILIATION = "start.reconciliation"
START_RETRY_EFFECT = "start-retry"


def compensate(self, review):
    if self.req["failureRun"] in (FAILED_START_RUN, STALE_TASK_START_RUN):
        return compensate_failed_start(self, review)
    return self.compensate_partial_stop(review)


def committed_profile_matches(self, directory, first):
    if first["profileSha256"] == digest(self.cfg):
        return True
    if (self.forward or directory.name != FAILED_START_RUN or first["sequence"] != netns.HEAD
            or not (directory / "start.claim").is_file() or (directory / "start.receipt").exists()):
        return False
    old_commit = read(directory / "sign.review")["request"]["commit"]
    return first["profileSha256"] == digest({**self.cfg, "commit": old_commit})


def failed_start_evidence(self, origin):
    first, stage = (read(origin / key) for key in ("plan", "stage"))
    sign = read(origin / "sign.review")["request"]
    return_pointer = self.pointer("return")
    returned = self.root / return_pointer["run"]
    return_plan = read(returned / "plan")
    need(self.owner("return-stage") == origin.name == FAILED_START_RUN
         and return_pointer["plan"] == digest(return_plan) and first["head"] == PARTIAL_STOP_HEAD
         and first["sequence"] == netns.HEAD and self.current_version() == netns.HEAD
         and committed_profile_matches(self, origin, first) and stage["parent"] == digest(first)
         and sign["run"] == origin.name and sign["phase"] == "sign" and sign["direction"] == "return"
         and sign["release"] == "next" and stage["cid"] == first["old"]
         and self.effect_result(returned, "reconnect", {"parent": digest(return_plan), "old": stage["cid"]}) == stage["cid"]
         and not any((origin / key).exists() for key in ("start.receipt", "signal.claim", "probe.claim",
                                                         "failure-stop.claim", "result")),
         "FAILED_START_TRANSACTION_DRIFT")
    issue = self.approved_issue(origin, stage, netns.HEAD)
    upgrade = read(origin / "upgrade.claim")
    installed = self.book_result(origin, "upgrade", upgrade)
    stamp, claim, failed = failed_start_attempt(self, origin, stage)
    need(claim["parent"] == upgrade["parent"]
         and installed["authorization"]["sha256"] == issue["payloadSha256"]
         and installed["versionBefore"] == PARTIAL_STOP_HEAD and installed["versionAfter"] == netns.HEAD
         and claim["plan"]["observation"]["authorization"]["sha256"] == issue["payloadSha256"],
         "FAILED_START_CLAIM_DRIFT")

    previous = self.partial_stop_origin()
    need(previous is not None, "FAILED_START_ROLLBACK_REQUIRED")
    stop_claim, stop_stamp = self.partial_stop_claim(previous)
    rollback = read(previous / "failure-stop.reconciliation")
    scope = rollback["scope"]
    approval = self.root / netns.ROLLBACK_RUN
    accepted = read(approval / "plan")
    proof = scope["failedRoleTables"]
    need(rollback["status"] == "RECONCILED" and rollback["run"] == netns.ROLLBACK_RUN
         and rollback["planSha256"] == digest(accepted) == read(approval / "apply.review")["request"]["digest"]
         and rollback["review"] == read(approval / "apply.review")["review"]
         and first["failureStopReconciliation"] == digest(rollback)
         and scope == accepted["scope"] and scope["run"] == previous.name and scope["claimSha256"] == stop_stamp
         and scope["head"] == PARTIAL_STOP_HEAD and scope["epoch"] == PARTIAL_STOP_EPOCH
         and scope["stopRoles"] == ["adapter"] and proof == accepted["book"]["observation"]["failedRoleTables"]
         and not self.partial_stop_state(rollback["observation"], stop_claim["observation"]),
         "FAILED_START_ROLLBACK_DRIFT")
    stopped = self.effect_result(previous, accepted.get("stopEffect", PARTIAL_STOP_EFFECT),
                                 {"run": approval.name, "planSha256": digest(accepted)})
    need(stopped["status"] == SUCCESS["stop"] and stopped["planSha256"] == accepted["book"]["planSha256"]
         and stopped["dockerStopRequests"] == 1 and stopped["lastObservation"] == rollback["observation"],
         "FAILED_START_ROLLBACK_DRIFT")
    return stamp, claim, failed, rollback


def recovery_scope(self, origin, root, sup, *, cleaned=None):
    stamp, claim, failed, rollback = failed_start_evidence(self, origin)
    proof, namespace = netns.inspect(self, root, sup, claim, failed, rollback["observation"],
                                     rollback["scope"]["failedRoleTables"], cleaned=cleaned)
    scope = {"run": origin.name, "claimSha256": stamp, "head": netns.HEAD, "rollbackRun": netns.ROLLBACK_RUN,
             "rollbackSha256": digest(rollback), "namespaceCleanup": proof}
    return scope, namespace


def compensate_failed_start(self, review):
    req = self.req
    origin = self.root / req["failureRun"]
    stale_task = origin.name == STALE_TASK_START_RUN
    effect = STALE_TASK_RECOVERY_EFFECT if stale_task else START_RECOVERY_EFFECT
    need(req["phase"] in ("plan", "apply") and req["release"] == "next" and req["queue"] == "empty",
         "FAILED_START_REQUEST_SCOPE")
    record = {"request": req, "review": review}
    phase = req["phase"]
    if phase == "plan":
        self.window = r3_window()
    else:
        plan = self.record("plan")
        need(req["digest"] == digest(plan) and plan["intent"] == intent(req)
             and plan["profileSha256"] == digest(self.cfg)
             and self.record("plan.review")["request"] == dict(req, phase="plan", digest=intent(req)),
             "APPROVED_PLAN_DRIFT")
        self.window = plan["r3Window"]
    self.check_window()
    sup = self.supervisor(netns.HEAD)
    with recovery_locks(self, sup, stale_task) as (root, southbound):
        need(self.supervisor(netns.HEAD) == sup and not (origin / START_RECONCILIATION).exists()
             and (stale_task or not (origin / (effect + ".claim")).exists()), "FAILED_START_RECOVERY_ALREADY_CLAIMED")
        scope, namespace = (stale_task_scope(self, origin, root, sup) if stale_task
                            else recovery_scope(self, origin, root, sup))
        need(scope["claimSha256"] == req["claimSha256"], "FAILED_START_CLAIM_DRIFT")
        authority = self.authority()
        if stale_task:
            recovery = stale_task_slot(self, origin, root, namespace, scope, authority)
            effect = recovery["effect"]
            scope["taskRecovery"] = recovery
        current = self.with_window({"intent": intent(req), "profileSha256": digest(self.cfg),
                                    "authority": authority, "scope": scope})
        self.check_window()
        if phase == "plan":
            save(self.path / "plan.review", record)
            save(self.path / "plan", current)
            return {"digest": digest(current), "compensation": scope}
        need(current == plan, "FAILED_START_RECOVERY_PLAN_DRIFT")
        save(self.path / "apply.review", record)
        claim = {"run": req["run"], "planSha256": req["digest"], "scope": scope}

        def cleanup():
            remaining = self.check_window()
            deadline = time.monotonic() + remaining
            if stale_task:
                return recover_stale_task(self, origin, root, sup, southbound, claim, authority, deadline)
            return netns.unmount(namespace, scope["namespaceCleanup"], deadline)

        receipt = Journal(origin, guard=self.window_guard).effect(effect, claim, cleanup)
        if not stale_task:
            observed, _ = recovery_scope(self, origin, root, sup, cleaned=receipt)
            need(observed == scope and self.authority() == authority, "FAILED_START_RECOVERY_READBACK_DRIFT")
        reconciled = {"status": "RECONCILED", **claim, "authority": authority, "cleanup": receipt, "review": review}
        save(origin / START_RECONCILIATION, reconciled)
        return {"digest": digest(reconciled), "compensation": scope, "status": reconciled["status"]}


def committed_book_result(self, directory, op, claim, checkpoint):
    if (op != "start" or self.forward or directory.name != FAILED_START_RUN
            or (directory / "start.receipt").exists()):
        return self.book_result(directory, op, claim)
    retry = directory / (START_RETRY_EFFECT + ".claim")
    stale_task = retry.is_file() and read(retry)["run"] == STALE_TASK_START_RUN
    need(stale_task or not retry.exists(), "FAILED_START_RECONCILIATION_REQUIRED")
    if stale_task:
        directory = self.root / STALE_TASK_START_RUN
    need(not (directory / (START_RETRY_EFFECT + ".claim")).exists(), "FAILED_START_RECONCILIATION_REQUIRED")
    receipt = start_reconciliation(self, directory, STALE_TASK_RECOVERY_EFFECT if stale_task else START_RECOVERY_EFFECT)
    sup = self.supervisor(netns.HEAD)
    with netns.locked(self, sup) as root:
        if stale_task:
            current, cleanup = stale_task_scope(self, directory, root, sup, deleted=True)
            need(cleanup == receipt["cleanup"], "FAILED_START_RECONCILIATION_DRIFT")
        else:
            current, _ = recovery_scope(self, directory, root, sup, cleaned=receipt["cleanup"])
        need(current == start_observation(receipt["scope"]) and self.authority() == receipt["authority"],
             "FAILED_START_RECONCILIATION_DRIFT")
    checkpoint[START_RECONCILIATION] = digest(receipt)


def finish_committed(self, plan, stage, frozen, original, journal):
    if START_RECONCILIATION not in plan["checkpoint"]:
        return self.finish_issued(plan, frozen, journal, Books(self.cfg, original, guard=self.window_guard), recovering=True)
    self.books.probe_source = original
    if (original / (START_RETRY_EFFECT + ".claim")).exists():
        need(read(original / (START_RETRY_EFFECT + ".claim"))["run"] == STALE_TASK_START_RUN,
             "FAILED_START_RECONCILIATION_REQUIRED")
        journal = Journal(self.root / STALE_TASK_START_RUN, guard=self.window_guard)
    return journal.effect(START_RETRY_EFFECT, {"run": self.req["run"], "planSha256": digest(plan),
                                               "reconciliation": plan["checkpoint"][START_RECONCILIATION]},
                          lambda: self.finish_issued(plan, stage, self.log, self.books))


def committed_r3_states(checkpoint):
    return ("WAITING",) if START_RECONCILIATION in checkpoint else ("WAITING", "ACTIVE")


def needs_source_probe(plan, stage):
    return stage["issue"] is None and START_RECONCILIATION not in plan.get("checkpoint", {})


def failed_start_attempt(self, origin, stage):
    raw = trusted(origin / "start.claim", private=True).read_bytes()
    claim = json.loads(raw)
    proposal = claim["plan"]
    need(claim["parent"] == digest(stage)
         and proposal["action"] == "start" and proposal["installRoot"] == self.cfg["installRoot"]
         and read(origin / "start.failure") == {"planSha256": digest(claim), "reason": "RUNBOOK_HELD"}
         and hex64(proposal["planSha256"]), "FAILED_START_CLAIM_DRIFT")
    applies = [row for path in sorted(origin.glob("book-*")) if (row := read(path))["operation"] == "start"
               and row["mode"] == "apply"]
    need(len(applies) == 1, "FAILED_START_OUTCOME_UNPROVEN")
    book, = applies
    failed = book["result"]
    need(book["version"] == netns.HEAD and book["returncode"] == 1
         and book["approved"] == proposal["planSha256"] == failed["planSha256"]
         and failed["status"] == "HELD" and failed["reason"] == "R3_READBACK_TIMEOUT"
         and failed["action"] == "start" and failed["doNotRerunApply"] is True
         and failed["dockerStartRequests"] == 2 and "deniedRequest" not in failed
         and failed["requestErrors"] == [{"role": role, "reason": "R3_COMMAND_FAILED"} for role in netns.EPOCHS]
         and failed == read(Path(proposal["outputDirectory"]) / "result.json"),
         "FAILED_START_OUTCOME_UNPROVEN")
    return hashlib.sha256(raw).hexdigest(), claim, failed


def start_reconciliation(self, directory, effect_name):
    path = directory / START_RECONCILIATION
    need(path.is_file(), "FAILED_START_RECONCILIATION_REQUIRED")
    receipt = read(path)
    approved = self.root / receipt["run"]
    plan = read(approved / "plan")
    effect = {"run": receipt["run"], "planSha256": receipt["planSha256"], "scope": receipt["scope"]}
    review = read(approved / "apply.review")
    if effect_name == STALE_TASK_RECOVERY_EFFECT:
        effect_name = receipt["scope"].get("taskRecovery", {}).get("effect", effect_name)
    need(receipt["status"] == "RECONCILED" and receipt["planSha256"] == digest(plan) == review["request"]["digest"]
         and review["request"]["run"] == approved.name and review["request"]["phase"] == "apply"
         and review["request"]["claimSha256"] == receipt["scope"]["claimSha256"]
         and review["request"]["failureRun"] == directory.name and receipt["review"] == review["review"]
         and receipt["scope"] == plan["scope"] and receipt["authority"] == plan["authority"]
         and self.effect_result(directory, effect_name, effect) == receipt["cleanup"],
         "FAILED_START_RECONCILIATION_DRIFT")
    return receipt


def stale_task_scope(self, origin, root, sup, *, deleted=False, deadline=None):
    previous = self.root / FAILED_START_RUN
    old_stamp, old_claim, old_failed, rollback = failed_start_evidence(self, previous)
    ns = start_reconciliation(self, previous, START_RECOVERY_EFFECT)
    first, stage, applied, signed = (read(origin / key) for key in ("plan", "stage", "apply.review", "sign.review"))
    stamp, claim, failed = failed_start_attempt(self, origin, stage)
    retry = {"run": origin.name, "planSha256": digest(first), "reconciliation": digest(ns)}
    original_stage = read(previous / "stage")
    frozen_scope = ns["scope"]
    need(self.supervisor(netns.HEAD) == sup and origin.name == STALE_TASK_START_RUN
         and frozen_scope["run"] == previous.name and frozen_scope["claimSha256"] == old_stamp
         and frozen_scope["rollbackSha256"] == digest(rollback) and ns["authority"] == self.authority()
         and read(previous / (START_RETRY_EFFECT + ".claim")) == retry
         and read(previous / (START_RETRY_EFFECT + ".failure")) == {"planSha256": digest(retry), "reason": "RUNBOOK_HELD"}
         and not (previous / (START_RETRY_EFFECT + ".receipt")).exists()
         and first["committedFrom"] == previous.name and first["head"] == PARTIAL_STOP_HEAD
         and first["sequence"] == netns.HEAD and first["r3State"] == "WAITING" and first["authority"] == ns["authority"]
         and first["checkpoint"]["start.claim"] == digest(old_claim)
         and first["checkpoint"][START_RECONCILIATION] == digest(ns)
         and first["profileSha256"] == digest({**self.cfg, "commit": signed["request"]["commit"]})
         and stage == {**original_stage, "parent": digest(first), "issue": None}
         and all(request["run"] == origin.name and request["direction"] == "return" and request["release"] == "next"
                 and request["phase"] == phase and request["digest"] == approved
                 for request, phase, approved in ((applied["request"], "apply", digest(first)),
                                                  (signed["request"], "sign", digest(stage))))
         and not any((origin / key).exists() for key in ("start.receipt", "signal.claim", "probe.claim",
                                                         "failure-stop.claim", "result")),
         "FAILED_START_RETRY_DRIFT")
    proposal = claim["plan"]
    need(proposal["bindings"] == old_claim["plan"]["bindings"], "FAILED_START_RETRY_BINDINGS_DRIFT")
    proof, namespace = netns.inspect(self, root, sup, old_claim, old_failed, rollback["observation"],
                                    rollback["scope"]["failedRoleTables"], cleaned=ns["cleanup"],
                                    retry=(proposal["observation"], failed["lastObservation"]))
    prior = frozen_scope["namespaceCleanup"]
    need(all(prior[k] == proof[k] for k in prior if not k.startswith("adapter")), "FAILED_START_NAMESPACE_DRIFT")
    transport = netns.inspect_stale_task(proof, proposal["bindings"], present=not deleted, deadline=deadline)
    scope = {"run": origin.name, "claimSha256": stamp, "head": netns.HEAD,
             "namespaceReconciliationSha256": digest(ns), "namespaceCleanup": proof,
             "taskCleanup": {**transport, "pid": netns.STALE_INIT["pid"], "shim": netns.STALE_SHIM}}
    if not deleted:
        return scope, namespace
    folder = namespace.parent
    row, _ = netns.document(folder / "adapter.json", proof["southboundEpochSha256"])
    return scope, netns.runtime_cleanup(root / "versions" / str(netns.HEAD), folder, row)


def southbound_lock(root):
    return root / "registry" / netns.STALE_CID / "operation.lock"


@contextmanager
def recovery_locks(self, sup, stale_task):
    if not stale_task:
        with netns.locked(self, sup) as root:
            yield root, None
        return
    path = southbound_lock(Path(self.cfg["installRoot"]))
    with netns.locked(self, sup, delegated_lock=path) as root, ExitStack() as southbound:
        southbound.enter_context(netns.lock(path, empty=True))
        yield root, southbound


LEGACY_TASK_DELETE = ("47323817771", "4a785115a6505ef2e8f91f68fc9890551976bb4d1e4b3527281b3b86d043595b")


def start_observation(scope):
    return {key: value for key, value in scope.items() if key != "taskRecovery"}


def observed_runtime_cleanup(root, namespace, scope):
    folder = namespace.parent
    if not os.path.lexists(folder / "runtime-cleanup.json"):
        return None
    row, _ = netns.document(folder / "adapter.json", scope["namespaceCleanup"]["southboundEpochSha256"])
    return netns.runtime_cleanup(root / "versions" / str(netns.HEAD), folder, row)


def stale_task_slot(self, origin, root, namespace, scope, authority):
    """Keep each claim immutable and bind its successor to verified readback."""
    effect, previous, cleanup = STALE_TASK_RECOVERY_EFFECT, None, None
    blocked = "FAILED_START_RECOVERY_ALREADY_CLAIMED"
    while (path := origin / (effect + ".claim")).exists():
        claim = read(path)
        stamp = digest(claim)
        directory = self.root / claim["run"]
        need(not (origin / (effect + ".receipt")).exists() and (origin / (effect + ".failure")).is_file()
             and (directory / "plan").is_file() and (directory / "apply.review").is_file(), blocked)
        failed, plan, approval = (read(origin / (effect + ".failure")), read(directory / "plan"),
                                  read(directory / "apply.review")["request"])
        need(claim == {"run": approval["run"], "planSha256": digest(plan), "scope": plan["scope"]}
             and approval["phase"] == "apply" and approval["direction"] == "compensate"
             and approval["digest"] == claim["planSha256"] and approval["failureRun"] == origin.name
             and approval["claimSha256"] == scope["claimSha256"] and plan["authority"] == authority
             and start_observation(claim["scope"]) == scope,
             blocked)
        recorded = claim["scope"].get("taskRecovery")
        if recorded is None:
            # Operator readback for this 89-l approval observed a wrapper
            # denial before runtime cleanup. Verify its journal and
            # re-prove the approved frame before any successor.
            need(effect == STALE_TASK_RECOVERY_EFFECT and (claim["run"], claim["planSha256"]) == LEGACY_TASK_DELETE
                 and failed == {"planSha256": stamp, "reason": "R3_TASK_DELETE_OUTCOME_UNPROVEN"}, blocked)
            proof = digest(failed)
        else:
            need(recorded == {"effect": effect, "previous": previous, "runtimeCleanup": cleanup}
                 and (origin / (effect + ".readback")).is_file(), blocked)
            readback = read(origin / (effect + ".readback"))
            reason = readback["reason"]
            need(failed == {"planSha256": stamp, "reason": reason}
                 and readback == {"planSha256": stamp, "reason": reason, "scope": scope,
                                  "runtimeCleanup": readback["runtimeCleanup"]}, blocked)
            if reason == "R3_RUNTIME_DELETE_NO_EFFECT":
                need(cleanup is None and readback["runtimeCleanup"] is None, blocked)
            else:
                need(reason == "R3_TASK_DELETE_PENDING" and readback["runtimeCleanup"] is not None
                     and (cleanup is None or readback["runtimeCleanup"] == cleanup)
                     and read(origin / (effect + ".runtime-cleanup")) ==
                         {"planSha256": stamp, "runtimeCleanup": readback["runtimeCleanup"]}, blocked)
                cleanup = readback["runtimeCleanup"]
            proof = digest(readback)
        previous = {"run": claim["run"], "claimSha256": stamp, "evidenceSha256": proof}
        effect = STALE_TASK_RECOVERY_EFFECT + "-" + stamp
    if cleanup is None:
        need(not os.path.lexists(namespace.parent / "runtime-cleanup.json"), "R3_TASK_RUNTIME_CLEANUP_EXISTS")
    else:
        need(observed_runtime_cleanup(root, namespace, scope) == cleanup, "R3_TASK_RUNTIME_CLEANUP_DRIFT")
    return {"effect": effect, "previous": previous, "runtimeCleanup": cleanup}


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
            southbound.enter_context(netns.lock(southbound_lock(root), empty=True))

    def observe(*, deleted=False, window=True):
        window and self.check_window()  # phase 1 readback: record before any Held
        current, result = stale_task_scope(self, origin, root, sup, deleted=deleted, deadline=deadline)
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
    status = phase_two(invoke, held, cleanup, task["ctr"], proof["cid"])
    if status != 0:
        need(observe() == cleanup, "R3_TASK_DELETE_OUTCOME_UNPROVEN")
        held("R3_TASK_DELETE_PENDING", cleanup)
    netns.wait_shim_exit(deadline)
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


PROBE_RETRY_HEAD = 39
PROBE_RETRY_EPOCHS = {"adapter": 44, "southbound": 42}
PROBE_RETRY_READY = {"state": "LEASE_READY", "leaseAuthorized": True}
PROBE_RETRY_CASES = {"P1", "P2", "P3", *(f"N{i}" for i in range(1, 8))}
PROBE_RETRY_HELD = "C_P2_PROVIDER_UNAVAILABLE"
PROBE_RETRY_COUNTERS = ("dockerStartRequests", "dockerStopRequests", "dockerUpdateRequests", "dockerRestartRequests")


def retry_probe(self, review, accept):
    origin = self.root / FAILED_PROBE_RUN
    if self.req["phase"] == "plan":
        self.window = r3_window()
        self.check_window()
        accept()
        frozen = probe_retry_plan(self, origin)
        book = self.books.call("probe", PROBE_RETRY_HEAD)
        plan = probe_retry_check(self, origin, frozen, book)
        save(self.path / "plan", plan)
        return probe_retry_response(plan, digest(plan), "PLANNED")

    plan = self.record("plan")
    need(self.req["phase"] == "apply" and self.req["digest"] == digest(plan)
         and self.record("plan.review")["request"] == dict(self.req, phase="plan", digest=intent(self.req)),
         "PROBE_RETRY_APPROVAL_DRIFT")
    self.window = plan["r3Window"]
    self.check_window()
    frozen = probe_retry_plan(self, origin)
    need(probe_retry_check(self, origin, frozen, plan["book"]) == plan, "PROBE_RETRY_PLAN_DRIFT")
    accept()
    reconciliation = origin / "failure-stop.reconciliation"
    if not reconciliation.exists():
        save(reconciliation, plan["stopReconciliation"])
    need(read(reconciliation) == plan["stopReconciliation"], "PROBE_RETRY_STOP_RECONCILIATION_DRIFT")

    claim = {"run": self.req["run"], "planSha256": digest(plan), "review": review}
    log = Journal(origin, guard=self.window_guard)
    log.effect(plan["effect"], claim, lambda: probe_retry_apply(self, plan["book"]))

    stage = read(origin / "stage")
    sup = self.supervisor(PROBE_RETRY_HEAD)
    self.ready(stage["cid"], stage["profile"], stage["generation"])
    until(lambda: self.check_verified(sup, stage["profile"], stage["cid"], PROBE_RETRY_HEAD),
          60, "FINAL_READBACK_HELD", pause=INGRESS_PAUSE)
    need(self.observe(stage["cid"], stage["profile"], sup) == stage["epoch"]
         and self.authority() == plan["authority"], "PROBE_RETRY_FINAL_DRIFT")
    permit(self.queue.snapshot(), "empty", [])
    self.check_window()
    receipt = {"run": origin.name, "attemptRun": self.req["run"], "parentStage": frozen["parentStage"],
               "planSha256": digest(plan), "bookPlanSha256": plan["book"]["planSha256"],
               "approvalSha256": digest(self.record("apply.review")), "effect": plan["effect"],
               "claimSha256": digest(claim), "receiptSha256": digest(read(origin / (plan["effect"] + ".receipt"))),
               "checkpoint": plan["checkpoint"], "stopReconciliationSha256": digest(read(reconciliation))}
    result = {"ingress": "VERIFIED", "readiness": "UP", "probe": SUCCESS["probe"], "worker": "on",
              "proofSince": plan["proofSince"], "probeRetry": receipt}
    # Publish to the original return journal before using the normal closure protocol.
    save(origin / "result", result)
    self.close_return()
    return {**probe_retry_response(plan, digest(result), "RETURN_COMPLETED"),
            **{k: result[k] for k in ("ingress", "readiness", "worker")}}


def probe_retry_plan(self, origin):
    need(self.req.get("failureRun") == origin.name and self.req["run"] != origin.name
         and not (origin / "result").exists(), "PROBE_RETRY_ORIGIN_REQUIRED")
    first, stage, planned, applied, signed = (read(origin / key) for key in
                                              ("plan", "stage", "plan.review", "apply.review", "sign.review"))
    request = signed["request"]
    expected = {"run": origin.name, "direction": "return", "release": "next", "attempt": "1"}
    need(all(request.get(k) == v for k, v in expected.items()) and request["phase"] == "sign"
         and request["digest"] == digest(stage) and stage["parent"] == digest(first) and stage["issue"] is None
         and planned["request"] == dict(request, phase="plan", digest=intent(request))
         and applied["request"] == dict(request, phase="apply", digest=digest(first))
         and first["intent"] == intent(request) and first["profileSha256"] in
             (digest(self.cfg), digest({**self.cfg, "commit": request["commit"]})),
         "PROBE_RETRY_ORIGIN_DRIFT")
    parent = first["committedFrom"]
    starting = self.root / STALE_TASK_START_RUN
    start_retry = {"run": origin.name, "planSha256": digest(first),
                   "reconciliation": first["checkpoint"][START_RECONCILIATION]}
    returned = self.pointer("return")
    need(self.pointer("return-stage") == {"run": parent} and parent == FAILED_START_RUN
         and returned["plan"] == digest(read(self.root / returned["run"] / "plan"))
         and stage["cid"] == first["old"] == self.original()["old"]
         and read(starting / (START_RETRY_EFFECT + ".claim")) == start_retry
         and read(starting / (START_RETRY_EFFECT + ".failure")) ==
             {"planSha256": digest(start_retry), "reason": "STOP_REQUIRES_NEW_REVIEW"}
         and not (starting / (START_RETRY_EFFECT + ".receipt")).exists(),
         "PROBE_RETRY_TRANSACTION_DRIFT")
    authority = self.authority()
    need(first["sequence"] == self.current_version() == PROBE_RETRY_HEAD and first["authority"] == authority,
         "PROBE_RETRY_HEAD_DRIFT")
    names = ("start.claim", "start.receipt", "signal.claim", "signal.receipt", "probe.claim", "probe.failure",
             "failure-stop.claim", "failure-stop.failure")
    evidence = {name: read(origin / name) for name in names}
    start, probe, stop_plan = (evidence[op + ".claim"] for op in ("start", "probe", "failure-stop"))
    need(start["parent"] == probe["parent"] == digest(stage)
         and digest(probe) == self.req["claimSha256"]
         and self.effect_result(origin, "signal", stage["generation"]) == {"sent": 1}
         and not any((origin / (op + ".receipt")).exists() for op in ("probe", "failure-stop")),
         "PROBE_RETRY_CLAIM_DRIFT")
    started = self.effect_result(origin, "start", start)
    need(started["status"] == SUCCESS["start"] and started["action"] == "start"
         and started["planSha256"] == start["plan"]["planSha256"] and started["dockerStartRequests"] == 2,
         "PROBE_RETRY_START_UNPROVEN")
    failed_probe = probe_apply_record(origin, "probe", probe["plan"])
    need(evidence["probe.failure"] == {"planSha256": digest(probe), "reason": "RUNBOOK_HELD"}
         and probe_provider_unavailable(failed_probe, probe["plan"]), "PROBE_RETRY_ORIGINAL_FAILURE_UNPROVEN")
    stopped = probe_apply_record(origin, "stop", stop_plan)
    stop_result = stopped["result"]
    need(evidence["failure-stop.failure"] == {"planSha256": digest(stop_plan), "reason": "STOP_REQUIRES_NEW_REVIEW"}
         and stop_plan["action"] == stop_result["action"] == "stop" and stop_plan["installRoot"] == self.cfg["installRoot"]
         and stop_digest_changed(stopped["returncode"], stop_result)
         and all(type(stop_result.get(k)) is int and stop_result[k] == 0 for k in PROBE_RETRY_COUNTERS),
         "PROBE_RETRY_STOP_OUTCOME_UNPROVEN")
    previous = probe["plan"]["observation"]["r3"]
    probe_retry_r3(previous, started["lastObservation"], self.cfg["roleCids"])
    probe_retry_r3(stop_result["lastObservation"], previous, self.cfg["roleCids"], require_ready=False)
    checkpoint = {name: digest(row) for name, row in evidence.items()}
    checkpoint.update({"start-retry.claim": digest(start_retry), "probeBook": digest(failed_probe),
                       "stopBook": digest(stopped), "returnStage": digest(stage), "returnPlan": digest(first)})
    reconciliation = {"status": "STOP_NOT_EXECUTED", "run": origin.name, "dockerRequests": 0,
                      "claimSha256": checkpoint["failure-stop.claim"], "failureSha256": checkpoint["failure-stop.failure"],
                      "bookSha256": checkpoint["stopBook"]}
    if (origin / "failure-stop.reconciliation").exists():
        need(read(origin / "failure-stop.reconciliation") == reconciliation, "PROBE_RETRY_STOP_RECONCILIATION_DRIFT")
    self.books.probe_source = self.root / parent
    binding = self.cfg["runbooks"][f"probe-{PROBE_RETRY_HEAD}"]
    self.books.binding("probe", PROBE_RETRY_HEAD)
    return {"intent": intent(self.req), "r3Window": self.window, "profileSha256": digest(self.cfg),
            "authority": authority, "head": PROBE_RETRY_HEAD, "origin": origin.name, "parentStage": parent,
            "returnOwner": returned, "checkpoint": checkpoint, "stopReconciliation": reconciliation,
            "effect": probe_retry_slot(self.root, origin), "proofSince": read(origin / "proof-since"),
            "bookSha256": binding["sha256"]}


def probe_retry_check(self, origin, frozen, book):
    historical = read(origin / "probe.claim")["plan"]
    observed, previous = book["observation"], historical["observation"]
    need(book["status"] == "PLAN_READY" and book["secretsRead"] == 0 and hex64(book["planSha256"])
         and book["outputDirectory"] != historical["outputDirectory"]
         and {k: v for k, v in book["bindings"].items() if k != "output_directory"} ==
             {k: v for k, v in historical["bindings"].items() if k != "output_directory"},
         "PROBE_RETRY_BOOK_DRIFT")
    probe_retry_r3(observed["r3"], previous["r3"], self.cfg["roleCids"])
    stage = read(origin / "stage")
    cid, profile, generation = (stage[k] for k in ("cid", "profile", "generation"))
    sup = self.supervisor(PROBE_RETRY_HEAD)
    supervisor = read(Path(sup["statusPath"]))
    lease = read(Path(sup["coordinator"]["journalPath"]))
    need(supervisor["state"] == "ACTIVE" and supervisor["epochs"] == PROBE_RETRY_EPOCHS
         and supervisor["authorizationSequence"] == PROBE_RETRY_HEAD
         and all(lease.get(k) == v for k, v in PROBE_RETRY_READY.items()), "PROBE_RETRY_LEASE_DRIFT")
    for row in observed["r3"]["candidates"].values():
        live = self.engine.inspect(row["cid"])
        need(live["Id"] == row["cid"] and all(live["State"][key] == row["docker"][key]
             for key in ("Status", "Running", "Pid", "StartedAt")), "PROBE_RETRY_EPOCH_DRIFT")
    need(observed["semantic"] == previous["semantic"] and observed["semantic"]["containerId"] == cid
         and self.observe(cid, profile, sup) == stage["epoch"], "PROBE_RETRY_SEMANTIC_DRIFT")
    self.ready(cid, profile, generation)
    permit(self.queue.snapshot(), "empty", [])
    need(self.current_version() == PROBE_RETRY_HEAD and self.authority() == frozen["authority"],
         "PROBE_RETRY_HEAD_DRIFT")
    self.check_window()
    return {**frozen, "book": book}


def probe_retry_r3(observed, previous, cids, *, require_ready=True):
    auth, old = observed["authorization"], previous["authorization"]
    need(auth["sequence"] == old["sequence"] == PROBE_RETRY_HEAD and auth["decision"] == old["decision"] == "OPERATE"
         and auth["sha256"] == old["sha256"] and observed["configurationSha256"] == previous["configurationSha256"],
         "PROBE_RETRY_HEAD_DRIFT")
    rows = observed["candidates"]
    need(rows.keys() == PROBE_RETRY_EPOCHS.keys() and set(cids) == {row["cid"] for row in rows.values()},
         "PROBE_RETRY_COHORT_DRIFT")
    for role, number in PROBE_RETRY_EPOCHS.items():
        row, prior = rows[role], previous["candidates"][role]
        epoch, dock = row["epoch"], row["docker"]
        need(hex64(row["cid"]) and row["cid"] == prior["cid"] and epoch is not None and epoch == prior["epoch"]
             and epoch["epoch"] == number and epoch["state"] == "STARTED" and epoch["live"] is True
             and dock["Status"] == "running" and dock["Running"] is True and dock["Pid"] > 1
             and all(dock[key] == prior["docker"][key] for key in ("Pid", "StartedAt")),
             "PROBE_RETRY_EPOCH_DRIFT")
    if require_ready:
        supervisor = observed["supervisor"]
        need(supervisor["state"] == "ACTIVE" and supervisor["epochs"] == PROBE_RETRY_EPOCHS
             and supervisor["authorizationSequence"] == PROBE_RETRY_HEAD
             and observed["lease"] == PROBE_RETRY_READY, "PROBE_RETRY_LEASE_DRIFT")


def probe_apply_record(directory, operation, plan):
    applies = [row for path in directory.glob("book-*") if (row := read(path))["mode"] == "apply"
               and row["operation"] == operation]
    need(len(applies) == 1, "PROBE_RETRY_BOOK_OUTCOME_UNPROVEN")
    invocation, = applies
    need(invocation["version"] == PROBE_RETRY_HEAD and invocation["approved"] == plan["planSha256"],
         "PROBE_RETRY_BOOK_OUTCOME_UNPROVEN")
    return invocation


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


def probe_retry_slot(root, origin):
    name = "probe-retry"
    while (path := origin / (name + ".claim")).exists():
        claim = read(path)
        failure = origin / (name + ".failure")
        need(failure.is_file() and not (origin / (name + ".receipt")).exists()
             and read(failure) == {"planSha256": digest(claim), "reason": PROBE_RETRY_HELD},
             "PROBE_RETRY_OUTCOME_REQUIRES_RECONCILIATION")
        attempt = root / claim["run"]
        plan = read(attempt / "plan")
        need(plan["effect"] == name and plan["origin"] == origin.name and digest(plan) == claim["planSha256"]
             and probe_provider_unavailable(probe_apply_record(attempt, "probe", plan["book"]), plan["book"]),
             "PROBE_RETRY_OUTCOME_REQUIRES_RECONCILIATION")
        name = "probe-retry-" + digest(claim)
    return name


def probe_retry_apply(self, book):
    try:
        result = self.books.call("probe", PROBE_RETRY_HEAD, book["planSha256"])
    except Held as error:
        if str(error) == "RUNBOOK_HELD" and probe_provider_unavailable(
                probe_apply_record(self.path, "probe", book), book):
            held = Held(PROBE_RETRY_HELD)
            held.public_context = "status=HELD phase=probe operator_action=new_approved_probe_attempt"
            raise held from None
        raise
    need(result["status"] == SUCCESS["probe"] and result["planSha256"] == book["planSha256"]
         and result["before"] == result["after"] == book["observation"] and result["r3Unchanged"] is True
         and result["containerLifecycleOperations"] == result["nftWrites"] == 0
         and not result["failedCases"] and result["cases"].keys() == PROBE_RETRY_CASES
         and all(case["passed"] is True for case in result["cases"].values()), "PROBE_RETRY_RESULT_DRIFT")
    return result


def probe_retry_response(plan, stamp, status):
    scope = {"run": plan["origin"], "head": plan["head"], "epochs": PROBE_RETRY_EPOCHS,
             "claimSha256": plan["checkpoint"]["probe.claim"], "bookSha256": plan["bookSha256"],
             "bookPlanSha256": plan["book"]["planSha256"], "effect": plan["effect"],
             "stopReconciliation": plan["stopReconciliation"]}
    return {"digest": stamp, "status": status, "queueCount": 0, "queueDigest": digest([]), "queue": [],
            "probeRetry": scope}


def return_completion_stage(self):
    active = self.root / self.owner("return-stage")
    origin = self.root / FAILED_PROBE_RUN
    if active.name == FAILED_START_RUN and (origin / "result").is_file():
        completion = read(origin / "result").get("probeRetry")
        if completion is not None and completion["parentStage"] == active.name:
            return origin
    return active
