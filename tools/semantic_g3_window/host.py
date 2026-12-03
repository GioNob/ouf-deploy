"""g3 window integration with existing delivery, R3 and D-050 controllers."""
from pathlib import Path
import os
import re
import shlex
import time
from uuid import uuid4

from tools.semantic_lease_kernel_migration import boot_dispatcher as B, g3_journal as J, transition_g3 as T
from tools.semantic_lease_kernel_migration.cli import arguments as migration_arguments
from tools.semantic_lease_kernel_migration.native import UNITS
from tools.semantic_lease_kernel_migration.native_g3 import NativeG3
from tools.semantic_lease_kernel_migration.site_composer import file_hash, verified_executable
from tools.semantic_provider_r3 import install_common as I

from . import observations as O
from .controllers import (DELIVERY_LAUNCHER, RUN_DELIVERY, SCRIPTS, binding_args, compose_transition,
                          exit_record, options, pinned_tool, plan_body, responses, verify_delivery)
from .driver import RETURN_REBOOT_GUARD, Recovery, atomic, atomic_bytes, read, reference, require, return_kind
from .smoke import Application


ISSUED = "SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED"
UPGRADED = "SEMANTIC_PROVIDER_R3_UPGRADED_WAITING"
OPERATED = {"start": "SEMANTIC_PROVIDER_R3_STARTED", "stop": "SEMANTIC_PROVIDER_R3_STOPPED"}
MIGRATED = {
    "stage": ("LEASE_KERNEL_G3_STAGED", "LEASE_KERNEL_G2_RETURN_STAGED"),
    "cas": ("LEASE_KERNEL_G3_SELECTED", "LEASE_KERNEL_G2_RETURN_SELECTED"),
    "finalize": ("LEASE_KERNEL_G3_FINALIZED", "LEASE_KERNEL_G2_RETURNED"),
    "restore": ("LEASE_KERNEL_G2_RESTORED", "LEASE_KERNEL_G2_RESTORED"),
}
KNOWN = {"semantic": "evidence/semantic-recovery-functional-read-20261107.json",
         "objects": "evidence/csv-post-native-activation-objects-20261025.json"}
DEFAULT_PATHS = {
    "installRoot": "/etc/ouf/deploy-snapshots/semantic-provider-r3-install-v1",
    "wrapper": "/usr/local/sbin/ouf-semantic-admitted-v2",
    "pointer": "/etc/ouf/coordinated-boot-installation.json",
    "guardLock": "/run/ouf-semantic-boot-guard/guard.lock",
    "readers": "/usr/local/libexec/ouf-readers/r3",
    "unshare": "/usr/bin/unshare",
}


def find(state, step, *, forward=False):
    if not forward or state["leg"]["kind"] == "forward":
        return state["done"].get(step)
    return state["history"][0]["done"].get(step)


def optional(path):
    try:
        return B.document(B.private(path))
    except FileNotFoundError:
        return None


class Host:
    def __init__(self, window, window_ref, root, commands):
        self.window, self.window_ref, self.root, self.commands = window, window_ref, root, commands
        self.value = window.value
        paths = {**DEFAULT_PATHS, **self.value.get("paths", {})}
        require(set(paths) == set(DEFAULT_PATHS), "WINDOW_PATH_FIELDS")
        self.install, self.wrapper, self.pointer, self.guard, self.readers, self.unshare = (
            B.safe(paths[key]) for key in DEFAULT_PATHS)
        self.chain = self.install / "authorization"
        self.checkout = B.safe(self.value["checkout"])
        self.pin = self.value["commit"]
        require(re.fullmatch(r"[a-f0-9]{40}", self.pin), "DELIVERY_PIN_INVALID")
        self.autostart = read(self.value["autostartConfig"])
        self.python_ref = self.value["python"]
        with verified_executable(self.python_ref):
            self.python = self.python_ref["path"]
        roots = self.value["claimRoots"]
        require(isinstance(roots, list) and roots and len(set(roots)) == len(roots), "WINDOW_CLAIM_ROOTS")
        self.claim_roots = [str(B.safe(p)) for p in roots]

    def config(self, state):
        site = find(state, "site", forward=True)
        if site:
            return read(site["observer"])
        # Before composition, derive the observation inputs from the installed
        # wrapper version. The authenticated head below checks the signed hash.
        wrapper = I.native_switch().custody(self.wrapper, 0o755)[0]
        root = I.wrapper_code_root(self.install, wrapper)
        cfg_path = root / "runtime-configuration.json"
        cfg = B.document(B.private(cfg_path))
        op = cfg["operation"]
        require(Path(op["authorizationRoot"]) == self.chain, "AUTHORIZATION_ROOT_DRIFT")
        config = {name: op[name] for name in ("anchorBinding", "mandateRoot", "installationRef", "entityRef", "issuerRef")}
        config.update(opensslBinding=cfg["opensslBinding"], pointer=str(self.pointer),
                      guardLock=str(self.guard), installRoot=str(self.install), wrapper=str(self.wrapper),
                      supervisorUnit=I.UNIT, docker=self.autostart["bindings"]["docker"],
                      systemctl=self.autostart["bindings"]["systemctl"], dockerSocket=self.autostart["dockerSocket"])
        head = O.authenticated(config, self.chain)
        require(B.sha(B.private(cfg_path)) == head["authorization"]["runtimeConfigurationSha256"]
                and (cfg["pythonPath"], cfg["pythonSha256"]) ==
                (self.python_ref["path"], self.python_ref["sha256"]), "INSTALLED_CONFIGURATION_DRIFT")
        return config

    def live(self, state, pending=None):
        config = self.config(state)
        raw = None
        if pending and pending["step"] == "issue":
            proposal = pending["controller"]["proposal"]
            work = Path(proposal["outputDirectory"])
            claim = optional(work / "issue-claim.json")
            if claim is not None:
                require(claim == plan_body("issue", proposal), "ISSUE_CLAIM_DRIFT")
                raw = B.canonical(claim["payload"])
        live = O.live(self.pointer, self.wrapper, config, self.chain, self.read_bound, raw)
        baseline = find(state, "preflight", forward=True)
        if baseline:
            require(O.cids(live) == O.cids(baseline["live"]), "BASELINE_CID_CHANGED")
        return live

    def read_command(self, argv):
        return self.commands.run(argv, before_open=True)

    def read_bound(self, ref, argv):
        return self.commands.run_bound(ref, argv, before_open=True)

    def cli(self, state, kind, args, **kwargs):
        delivered = find(state, "delivery", forward=True)
        source = verify_delivery(read(delivered["delivery"]), self.pin, self.root / "delivery")
        return self.commands.run_bound(self.python_ref, ["-I", "-B", source / "scripts" / SCRIPTS[kind], *args],
                                       **kwargs)

    def technical(self, state, live, output, previous=None):
        config = self.config(state)
        require(os.path.samefile(config["docker"]["path"], "/usr/bin/docker")
                and os.path.samefile(config["dockerSocket"].removeprefix("unix://"), "/var/run/docker.sock"),
                "R3_READER_DAEMON_DRIFT")
        for name in ("r3_common.py", "r3-status.py", "r3-supervisor-journal.py"):
            file_hash(self.readers / name)
        raw = self.read_bound(self.python_ref, ["-I", "-B", self.readers / "r3-status.py"])
        rows = [B.document(line) for line in raw.splitlines()]
        epochs = O.technical(rows, live, previous)
        if output is not None:
            B.write_once(output / "status.jsonl", raw)
        if output is not None and previous is not None:
            B.write_once(output / "supervisor.txt",
                         self.read_bound(self.python_ref, ["-I", "-B", self.readers / "r3-supervisor-journal.py"]))
        require(self.live(state) == live, "R3_TECHNICAL_SAMPLE_DRIFT")
        return epochs

    def new_capture(self, folder, prefix):
        output = folder / (prefix + "-" + uuid4().hex)
        J.make_directory(B, output)
        return output

    def application(self, refs):
        return Application(self.window, read(self.value["smoke"]), read(refs["semantic"]), read(refs["objects"]))

    def approved_baseline(self, live, epochs=None):
        approved = read(self.value["baseline"])
        require(type(approved["sequence"]) is int and live["sequence"] == approved["sequence"],
                "BASELINE_SEQUENCE_CHANGED")
        expected = approved["epochs"]
        require(isinstance(expected, dict) and set(expected) == O.ROLES
                and all(type(n) is int and n > 0 for n in expected.values())
                and (epochs is None or epochs == expected), "BASELINE_EPOCH_CHANGED")

    def preflight(self, state, folder, live):
        require(live["generation"] == live["signedGeneration"] == 2 and live["running"] and live["fence"] is None
                and live["leaseAuthorized"] is True, "PREFLIGHT_G2_ACTIVE_REQUIRED")
        self.approved_baseline(live)
        O.require_open(self.pointer)
        refs = {}
        with pinned_tool(self.commands, self.checkout, self.pin) as (blob, _):
            checkout_head = self.read_command(["git", "--no-replace-objects", "-C", self.checkout, "rev-parse", "HEAD"])
            require(checkout_head.decode("ascii").strip() == self.pin, "DELIVERY_CHECKOUT_PIN")
            for label, name in KNOWN.items():
                path = folder / (label + ".json")
                atomic(path, B.document(blob(name)))
                refs[label] = reference(path)
        self.application(refs)
        config = self.config(state)
        raw = self.read_bound(config["systemctl"], ["show", "docker.service", Path(UNITS["guard"]).name,
                                                   I.UNIT, "--all", "-p", "NeedDaemonReload"])
        require(raw.splitlines().count(b"NeedDaemonReload=no") == 3, "PREFLIGHT_SYSTEMD_RELOAD")
        epochs = self.technical(state, live, folder)
        self.approved_baseline(live, epochs)
        return {"known": refs, "epochs": epochs, "sample": reference(folder / "status.jsonl")}

    def compose_site(self, state, folder, live):
        delivery = read(find(state, "delivery")["delivery"])
        verify_delivery(delivery, self.pin, self.root / "delivery")
        config = self.config(state)
        obs_path, launcher = folder / "observer.json", folder / "observe-g3"
        if os.path.lexists(obs_path):
            require(optional(obs_path) == config, "OBSERVER_CONFIGURATION_CHANGED")
        else:
            atomic(obs_path, config)
        argv = [self.python, "-I", "-B", str(Path(delivery["delivery"]) / "scripts" /
                                            "observe-semantic-lease-kernel-g3.py"),
                *binding_args(configuration=reference(obs_path))]
        script = ("#!/bin/bash\nexec " + shlex.join(argv) + ' "$@"\n').encode("ascii")
        if not os.path.lexists(launcher):
            atomic_bytes(launcher, script, mode=0o700)
        require(file_hash(launcher, executable=True) == B.sha(script), "OBSERVER_LAUNCHER_CHANGED")
        candidates = sorted(folder.glob("compose-*"))
        complete = [p for p in candidates if os.path.lexists(p / "site.json")]
        require(len(complete) <= 1, "MULTIPLE_COMPOSED_SITES")
        if complete:
            out = complete[0]
        else:
            out = self.new_capture(folder, "compose")
            self.cli(state, "site", [
                *options(output_directory=out, install_root=self.install, wrapper=self.wrapper,
                         boot_pointer=self.pointer, autostart_config=self.value["autostartConfig"]["path"],
                         unshare=self.unshare.resolve(strict=True), delivery=delivery["delivery"],
                         opens_at=self.window.opens, closes_at=self.window.closes,
                         tick_seconds=self.value["tickSeconds"], renewal_margin_seconds=self.value["renewalMarginSeconds"],
                         apply_budget_seconds=self.value["applyBudgetSeconds"]),
                "--delivery-manifest", delivery["deliveryManifest"]["path"], delivery["deliveryManifest"]["sha256"],
                "--reconcile-observer", str(launcher), B.sha(script),
                "--window", self.window_ref["path"], self.window_ref["sha256"],
                *(item for root in self.claim_roots for item in ("--claim-root", root))])
        site_path = out / "site.json"
        site = optional(site_path)
        require(site and site["deliveryManifest"] == delivery["deliveryManifest"]
                and site["window"] == self.window_ref and site["python"] == self.python_ref
                and site["delivery"] == delivery["delivery"] and site["bootId"] == live["bootId"]
                and site["currentHead"]["sha256"] == live["head"]
                and site["volatileConfiguration"] == self.value["autostartConfig"]
                and Path(site["g3Profile"]["path"]) == out / "g3-profile.json", "COMPOSE_SITE_BINDINGS")
        profile = read(site["g3Profile"])
        require(profile["reconcileObserver"] == {"path": str(launcher), "sha256": B.sha(script)}
                and all(profile[k] == self.value[k] for k in
                        ("tickSeconds", "renewalMarginSeconds", "applyBudgetSeconds")), "COMPOSE_PROFILE_BINDINGS")
        for candidate in candidates:
            partial = optional(candidate / "g3-profile.json")
            require(partial is None or partial == profile, "COMPOSE_PARTIAL_PROFILE_DRIFT")
        nft, dispatcher, authority = O.baseline(site, self.pointer, live)
        commands = O.boot_commands(site, self.pointer)
        paths = {"owner": site["bootOwner"], "bootProfile": site["bootProfile"], "pointer": site["bootPointer"],
                 "units": {k: reference(v) for k, v in UNITS.items()}, "dispatcherPath": dispatcher,
                 "executables": {k: site[k] for k in ("python", "unshare")}}
        input_path = folder / "d050-inputs.json"
        atomic(input_path, {"schema": "ouf.semantic-lease-kernel-migration-inputs.v1", **paths})
        return {"status": "COMPOSED", "site": reference(site_path), "observer": reference(obs_path),
                "d050Inputs": reference(input_path), "nft": nft, "authority": authority,
                "bootCommands": commands, "pointer": live["pointer"], "bootId": live["bootId"]}

    def bindings(self, state):
        site_result = find(state, "site", forward=True)
        site = read(site_result["site"])
        read(site["g3Profile"])
        read(site_result["d050Inputs"])
        for ref in (site["docker"], site["systemctl"], site_result["nft"]):
            with verified_executable(ref):
                pass
        common = [*options(install_root=self.install, wrapper=self.wrapper, docker_socket=site["dockerSocket"]),
                  *binding_args(docker=site["docker"], systemctl=site["systemctl"])]
        network = binding_args(nft=site_result["nft"])
        return site_result, site, common, network

    def migration_args(self, state, wrapper_sha):
        src, site, common, network = self.bindings(state)
        key = self.root.name.removeprefix("g3-")
        parent = Path(site["generationParent"])
        forward = self.root / "d050-forward"
        args = [*common, *network, *options(lock=self.guard, wrapper_sha256=wrapper_sha,
                    to_generation=3, generation_directory=parent / ("g3-" + key),
                    output_directory=forward, migration_directory=forward),
                *binding_args(g3_profile=site["g3Profile"], inputs=src["d050Inputs"])]
        leg = state["leg"]
        if leg["kind"] == "reverse":
            args += options(operation="return", return_directory=self.root / ("d050-" + leg["id"]),
                            return_generation_directory=parent / ("g2-" + key + "-" + leg["id"]))
            if "rebootGuardSha256" in leg:
                args += options(return_reboot_guard_sha256=leg["rebootGuardSha256"])
        return args

    def operate_args(self, state, step, live, work):
        _, site, common, network = self.bindings(state)
        args = [*common, *network, *options(action=step, wrapper_sha256=live["wrapper"], output_directory=work)]
        if step == "stop":
            # Cover Docker's 30-second stop grace period and give poll its own deadline.
            args += options(timeout_seconds=40)
        if step == "start":
            args += [*binding_args(volatile_rootfs_result=site["volatileResult"]),
                     *options(volatile_source=site["volatileSource"])]
        return args

    def change_args(self, state, step, context, live, work):
        src, _, common, _ = self.bindings(state)
        transition = self.stage_plan(state)
        old = transition.get("previousHead", transition.get("source", {}).get("head"))
        tables = old["authorization"]["roles"]
        args = ["--lease-transition", *binding_args(inputs=context["inputs"]),
                *options(issued_at=context["issuedAt"], output_directory=work),
                "--table-name", *[role + "=" + tables[role]["tableName"] for role in sorted(tables)]]
        read(context["inputs"])
        if step == "issue":
            authority = read(src["authority"])
            return [*args, "--supersede", *options(install_root=self.install),
                    *binding_args(authority_profile=src["authority"]),
                    *(item for key in sorted({v["path"] for v in authority["keyBindings"].values()})
                      for item in ("--private-key-path", key))]
        return [*args, *common, *options(lock=self.guard, current_wrapper_sha256=live["wrapper"])]

    def stage_plan(self, state):
        stage = find(state, "stage")
        require(stage, "D050_STAGE_RECEIPT_REQUIRED")
        return read(stage["controllerPlan"])

    def gate(self, state, step, live):
        leg = state["leg"]
        initial = find(state, "preflight", forward=True)
        if step in ("site", "site-approval", "nft-review", "stop") and leg["kind"] == "forward":
            require(initial["live"] == live, "G2_PREFLIGHT_BINDING_CHANGED")
        if step == "nft-review":
            require(state["done"]["site-approval"]["site"] == state["done"]["site"]["site"],
                    "SITE_APPROVAL_REQUIRED")
        if step == "stop" and leg["kind"] == "forward":
            self.approved_baseline(live, initial["epochs"])
            approval = find(state, "nft-review")
            reviewed = read(approval["review"])
            require(set(reviewed["listings"]) == {"inet", "bridge"} and approval["approval"]
                    and reviewed["site"] == state["done"]["site-approval"]["site"],
                    "NFT_APPROVAL_REQUIRED")
        if step == "stop":
            require(live["running"] and live["fence"] is None, "STOP_ACTIVE_COHORT_REQUIRED")
        if step in ("stage", "issue", "cas", "upgrade", "finalize", "restore", "start"):
            require(live["stopped"], "STOPPED_COHORT_REQUIRED")
        if step in ("stage", "issue") and leg["kind"] == "forward":
            require(initial["live"]["bootId"] == live["bootId"], "FORWARD_BOOT_CHANGED")
        if step in ("stage", "issue") and leg["kind"] == "reverse":
            require(leg["bootId"] == live["bootId"], "RETURN_BOOT_CHANGED")
        if step in ("upgrade", "finalize"):
            stage = self.stage_plan(state)
            require(live["selectionPlan"] == stage["planSha256"]
                    and live["fence"] is not None and T.matches_fence(live["fence"], stage),
                    "D050_SELECTION_OR_FENCE_CHANGED")
            if leg["kind"] == "forward":
                O.closed_g3(self.pointer, live["head"], initial["live"]["bootId"], inhibited=True)
        if step == "start":
            O.require_open(self.pointer)
            require(live["generation"] == live["signedGeneration"]
                    and live["leaseState"] == "QUIESCED" and live["leaseAuthorized"] is False,
                    "START_QUIESCED_SELECTION_REQUIRED")
            if leg["kind"] != "original":
                final = state["done"]["finalize"]
                require(live["pointer"] == final["pointer"] and live["head"] == final["head"],
                        "START_FINALIZE_BINDING_CHANGED")
                result = read(final["native"])
                stage = self.stage_plan(state)
                require(result["planSha256"] == stage["planSha256"] and result["pointerSha256"] == live["pointer"]
                        and result["head"] == live["head"], "START_FINALIZE_RECEIPT_CHANGED")
            if leg["kind"] == "forward":
                O.closed_g3(self.pointer, live["head"], live["bootId"], inhibited=False)
            else:
                require((leg["head"] if leg["kind"] == "original" else state["done"]["issue"]["head"])
                        == live["head"], "RETURN_START_HEAD_CHANGED")

    def prepare(self, state, step, folder, live):
        work = folder / "work"
        self.gate(state, step, live)
        if step == "preflight":
            return self.preflight(state, folder, live)
        if step == "delivery":
            with pinned_tool(self.commands, self.checkout, self.pin):
                pass
            return {"commit": self.pin}
        if step == "site":
            return {"delivery": find(state, "delivery")["delivery"]}
        if step == "site-approval":
            ref = find(state, "site")["site"]
            site = read(ref)
            profile = read(site["g3Profile"])
            O.baseline(site, self.pointer, live)
            require(O.boot_commands(site, self.pointer) == find(state, "site")["bootCommands"],
                    "SITE_BOOT_COMMANDS_CHANGED")
            return {"site": ref, "document": site, "profile": profile}
        if step == "nft-review":
            return {"site": state["done"]["site-approval"]["site"],
                    **O.sample_nft(self.pointer, find(state, "site"), self.read_bound)}
        if step == "return":
            return self.return_context(state, live)
        if step == "smoke":
            start = state["done"]["start"]
            require(start["live"] == live, "SMOKE_START_BINDING_CHANGED")
            return {"start": start["receipt"]}
        if step in ("cas", "finalize", "restore"):
            stage = read(state["leg"]["restorePlan"]) if step == "restore" else self.stage_plan(state)
            return {"migration": stage, "wrapper": live["wrapper"]}

        result = {}
        if step == "stage":
            kind, args = "migration", self.migration_args(state, live["wrapper"])
        elif step in OPERATED:
            kind, args = "operate", self.operate_args(state, step, live, work)
        elif step in ("issue", "upgrade"):
            kind = step
            if step == "issue":
                _, site, _, _ = self.bindings(state)
                delivery = read(find(state, "delivery", forward=True)["delivery"])
                result["transition"] = compose_transition(Path(delivery["delivery"]), site, folder,
                                                            self.stage_plan(state), int(time.time()))
            else:
                result["transition"] = find(state, "issue")["transition"]
            args = self.change_args(state, step, result["transition"], live, work)
        proposal = B.document(self.cli(state, kind, [*args, "--plan"], allow_held=True))
        require(proposal["status"] == "PLAN_READY", proposal.get("reason", "CONTROLLER_PLAN_REQUIRED"))
        body = plan_body(kind, proposal)
        self.check_plan(state, step, live, work, body)
        atomic(folder / "controller-plan.json", body)
        return {**result, "proposal": proposal, "nativePlan": reference(folder / "controller-plan.json")}

    def check_plan(self, state, step, live, work, body):
        leg = state["leg"]
        if step == "stage":
            prior = body["previousHead"] if leg["kind"] == "reverse" else body["source"]["head"]
            require(prior["sha256"] == live["head"], "D050_PLAN_HEAD_CHANGED")
            if leg["kind"] == "forward":
                review = read(state["done"]["nft-review"]["review"])
                require(body["source"]["bootId"] == live["bootId"] and body["destination"]["generation"] == 3
                        and body["source"]["nftProfile"] == review["nftProfile"]
                        and sorted(body["source"]["cids"]) == sorted(O.cids(live).values()), "D050_PLAN_BASELINE")
            else:
                require(leg["head"] == prior["sha256"] and leg["bootId"] == live["bootId"], "RETURN_CONTEXT_CHANGED")
            return
        require(Path(body["outputDirectory"]) == work and not os.path.lexists(work), "CONTROLLER_WORK_BINDING")
        if step in OPERATED:
            obs = body["observation"]
            auth = obs["authorization"]
            require(body["action"] == step and auth["decision"] == "OPERATE"
                    and (auth["sha256"], auth["sequence"]) == (live["head"], live["sequence"])
                    and {k: v["cid"] for k, v in obs["candidates"].items()} == O.cids(live)
                    and (step != "start" or obs["leaseKernel"]["generation"] == live["generation"]),
                    "OPERATE_PLAN_BINDING")
            if step == "stop" and leg["kind"] == "forward":
                initial = find(state, "preflight")
                require({k: v["epoch"]["epoch"] for k, v in obs["candidates"].items()} == initial["epochs"],
                        "STOP_BASELINE_EPOCH_CHANGED")
        elif step == "issue":
            stage = self.stage_plan(state)
            prior = stage.get("previousHead", stage.get("source", {}).get("head"))
            payload = body["payload"]
            require(body["previousHead"] == prior and prior["sha256"] == live["head"]
                    and payload["sequence"] == prior["sequence"] + 1 and payload["supersedes"] == prior["sha256"]
                    and payload["decision"] == "OPERATE" and B.digest(payload) == body["payloadSha256"],
                    "ISSUE_SUCCESSOR_BINDING")
        else:
            emitted = state["done"]["issue"]
            require(body["versionAfter"] == emitted["sequence"] and body["authorization"]["sha256"] == emitted["head"]
                    and body["leaseTransitionPlanSha256"] == self.stage_plan(state)["planSha256"],
                    "UPGRADE_PLAN_BINDING")


    def unsigned(self, state, live, pending=None, folder=None):
        require(live["head"] == (state["leg"].get("head") or find(state, "preflight")["live"]["head"]),
                "UNSIGNED_PREDECESSOR_REQUIRED")
        number = live["sequence"] + 1
        require(not any(os.path.lexists(self.chain / name) for name in
                        (f"{number}.json", f"{number}.signature.json")), "SUCCESSOR_PUBLICATION_UNCERTAIN")
        if pending is None:
            for selection in self.approved_plans(state, "issue"):
                path = Path(selection["plan"]["path"])
                self.unsigned(state, live, read(selection["plan"]), path.parent)
            return
        work = folder / "work"
        if pending["step"] == "issue" and os.path.lexists(work):
            claim = self.check_claim("issue", plan_body("issue", pending["controller"]["proposal"]), work)
            require(claim is None, "ISSUE_SIGNING_OUTCOME_UNCERTAIN")

    def approved_plans(self, state, step):
        for selection in [state.get("selected"), *reversed(state.get("superseded", []))]:
            if selection and selection["approved"]:
                plan = read(selection["plan"])
                if plan["step"] == step and plan["leg"] == state["leg"]["id"]:
                    yield selection

    def previous_stage(self, state):
        staged = find(state, "stage")
        if staged:
            return staged["controllerPlan"]
        selection = next(self.approved_plans(state, "stage"), None)
        return read(selection["plan"])["controller"]["nativePlan"] if selection else None

    def verify_rollover(self, state, live):
        claim = self.root / ("d050-" + state["leg"]["id"])
        fence = live["fence"]
        attached = fence is not None and fence["claim"] == str(claim)
        ref = self.previous_stage(state)
        if ref is None:
            require(not os.path.lexists(claim) and not attached, "RETURN_PREVIOUS_D050_UNPROVEN")
            return
        plan = read(ref)
        previous = plan["previousHead"]
        require(plan["schema"] == T.RETURN and plan["bindings"]["claim"] == str(claim)
                and (previous["sha256"], previous["sequence"]) == (live["head"], live["sequence"]),
                "RETURN_PREVIOUS_D050_UNPROVEN")
        if attached:
            require(T.matches_fence(fence, plan), "RETURN_PREVIOUS_FENCE_CHANGED")
        if os.path.lexists(claim):
            J.private_directory(B, claim)
            stored = optional(claim / "plan.json")
            require(stored in (None, plan) and (attached or
                    stored is None and not any(claim.iterdir())), "RETURN_PREVIOUS_D050_UNPROVEN")
        require(not find(state, "stage") or attached and optional(claim / "plan.json") == plan,
                "RETURN_PREVIOUS_D050_UNPROVEN")

    def can_leave(self, state, pending, folder, live, recovery):
        route = return_kind(state, live)
        if route == "cas-reboot":
            # Driver.plan has already qualified the live return under D-050 locks.
            return pending["step"] in ("cas", "upgrade")
        if route in ("original", "new-boot") and pending["step"] in ("stage", "issue"):
            self.unsigned(state, live, pending, folder)
            return True
        if route == "signed":
            if pending["step"] == "smoke":
                return True
            if live["stopped"] and pending["step"] == "start":
                return not os.path.lexists(folder / "work")
            if live["stopped"] and pending["step"] in ("cas", "upgrade", "finalize"):
                return pending["step"] != "finalize" or recovery.kind == "ready"
        return False

    def stop_receipt_epochs(self, state, live):
        stop = next((entry["done"]["stop"] for entry in [state, *reversed(state["history"])]
                     if "stop" in entry["done"]), None)
        require(stop is not None, "REBOOT_RETURN_STOP_RECEIPT_REQUIRED")
        native_stop = read(stop["native"])
        observed = native_stop["lastObservation"]
        candidates = observed["candidates"]
        require(native_stop["status"] == OPERATED["stop"] and native_stop["action"] == "stop"
                and observed["authorization"]["sha256"] == stop["head"]
                and {role: row["cid"] for role, row in candidates.items()} == O.cids(live)
                and {role: row["epoch"]["epoch"] for role, row in candidates.items()} == stop["epochs"],
                "REBOOT_RETURN_STOP_RECEIPT_CHANGED")
        stopped_epochs = {row["cid"]: {key: row["epoch"][key] for key in ("epoch", "state", "bootId", "failure")}
                          for row in candidates.values()}
        require(all(row["epoch"] > 0 and row["state"] in ("DELETED", "FAILED", "ABANDONED")
                    and row["bootId"] == stop["live"]["bootId"] for row in stopped_epochs.values()),
                "REBOOT_RETURN_STOP_RECEIPT_CHANGED")
        return stopped_epochs

    def verify_return_stopped(self, state, live):
        stopped = self.stop_receipt_epochs(state, live)
        args = migration_arguments([*self.migration_args(state, live["wrapper"]), "--plan"])
        io = NativeG3(args)
        with I.module_scope(), io.locks():
            head = io.head()
            require(head["sha256"] == live["head"] and J.current_boot_id() == live["bootId"]
                    and B.sha(io.pointer().encode("ascii")) == live["pointer"], "RETURN_STOP_BINDING_CHANGED")
            io.verify_installed_stopped(head, sorted(stopped), expected_epochs=stopped)

    def verify_reboot_return(self, state, live, *, upgraded=False):
        baseline = state["done"]["preflight"]["live"]
        forward = self.stage_plan(state)
        issue = state["done"]["issue"]
        require(live["stopped"] and live["generation"] == live["signedGeneration"] == 3
                and O.cids(live) == O.cids(baseline)
                and (upgraded or live["wrapper"] == baseline["wrapper"])
                and live["sequence"] == baseline["sequence"] + 1
                and live["selectionPlan"] == forward["planSha256"]
                and live["fence"] is not None and T.matches_fence(live["fence"], forward),
                "REBOOT_RETURN_BINDING_CHANGED")
        cas = state["done"].get("cas")
        if cas is not None:
            receipt = read(cas["native"])
            require(cas["head"] == issue["head"] == live["head"]
                    and cas["pointer"] == receipt["pointerSha256"] == live["pointer"]
                    and receipt["status"] == MIGRATED["cas"][0]
                    and receipt["planSha256"] == forward["planSha256"], "REBOOT_RETURN_CAS_RECEIPT_CHANGED")
        else:
            selection = next(self.approved_plans(state, "cas"), None)
            require(selection is not None, "REBOOT_RETURN_CAS_APPROVAL_REQUIRED")
            pending = read(selection["plan"])
            require(pending["controller"]["migration"] == forward
                    and pending["before"]["bootId"] == baseline["bootId"]
                    and pending["before"]["head"] == issue["head"]
                    and pending["before"]["wrapper"] == baseline["wrapper"], "REBOOT_RETURN_CAS_APPROVAL_CHANGED")
        stopped_epochs = self.stop_receipt_epochs(state, live)
        args = migration_arguments([*self.migration_args(state, live["wrapper"]), "--plan"])
        io = NativeG3(args)
        with I.module_scope(), io.locks():
            return io.verify_reboot_return(forward, live, baseline, stopped_epochs, upgraded=upgraded)

    def return_context(self, state, live):
        route = return_kind(state, live)
        require(route, "D080_RETURN_UNPROVEN")
        prior = state["leg"]
        if route == "original":
            self.unsigned(state, live)
            original = find(state, "preflight")["live"]
            require(live["generation"] == 2 and live["pointer"] == original["pointer"]
                    and live["wrapper"] == original["wrapper"], "R1_ORIGINAL_SELECTION_REQUIRED")
            restore_plan = self.previous_stage(state)
            if restore_plan:
                plan = read(restore_plan)
                work = Path(plan["bindings"]["claim"])
                if live["fence"] is not None:
                    require(T.matches_fence(live["fence"], plan), "RESTORE_FENCE_CHANGED")
                elif find(state, "stage") or os.path.lexists(work) or os.path.lexists(plan["bindings"]["generation"]):
                    receipt = optional(work / "restore-receipt.json")
                    require(receipt == {"schema": T.SCHEMA, "planSha256": plan["planSha256"],
                                        "status": MIGRATED["restore"][0]}, "RESTORE_RECEIPT_REQUIRED")
                else:
                    restore_plan = None
            else:
                require(live["fence"] is None and not os.path.lexists(self.root / "d050-forward"),
                        "RESTORE_APPROVED_STAGE_REQUIRED")
            return {"status": "R1_SELECTED", "leg": {
                "kind": "original", "id": "original", "head": live["head"], "bootId": live["bootId"],
                "skip": [] if restore_plan else ["restore"], "restorePlan": restore_plan}}
        if route == "new-boot":
            require(live["generation"] != 3, RETURN_REBOOT_GUARD)
            self.unsigned(state, live)
            self.verify_rollover(state, live)
        guard = self.verify_reboot_return(state, live) if route == "cas-reboot" else None
        require(live["stopped"] or live["running"] and live["generation"] == 3 and live["fence"] is None,
                "RETURN_COHORT_UNPROVEN")
        if guard is None and live["stopped"]:
            self.verify_return_stopped(state, live)
        identifier = f'return-{live["sequence"]}-{live["head"][:12]}-{live["bootId"]}'
        require(identifier != prior["id"], "RETURN_CONTEXT_REUSED")
        evidence = state["done"].get("cas") if route == "next-successor" else None
        if evidence:
            read(evidence["native"])
        source = next((entry["done"]["issue"] for entry in [state, *reversed(state["history"])]
                       if entry["done"].get("issue", {}).get("head") == live["head"]), None)
        require(source and read(source["native"])["payloadSha256"] == live["head"],
                "RETURN_AUTHENTICATED_ISSUE_RECEIPT_REQUIRED")
        return {"status": "R3_REPLANNED" if route == "next-successor" else "R2_SELECTED",
                **({"guard": guard} if guard is not None else {}),
                "leg": {"kind": "reverse", "id": identifier, "head": live["head"], "bootId": live["bootId"],
                        **({"rebootGuardSha256": B.digest(guard)} if guard is not None else {}),
                        "skip": ["stop"] if live["stopped"] else [], "cause": route,
                        "predecessor": prior["id"], "source": source["native"],
                        "denial": evidence["native"] if evidence else None}}

    def check_claim(self, kind, body, work):
        J.private_directory(B, work)
        name = "operate" if kind in OPERATED else kind
        claim = optional(work / (name + "-claim.json"))
        if claim is None:
            prefix = B.canonical(body)
            for leaf in work.iterdir():
                require(leaf.name.startswith(".lease-transition-") and prefix.startswith(B.private(leaf)),
                        "PRECLAIM_DIRECTORY_UNPROVEN")
        else:
            require(claim == body, "CONTROLLER_CLAIM_DRIFT")
        return claim

    def recover_effect(self, state, plan, folder, live):
        step, controller, before = plan["step"], plan["controller"], plan["before"]
        kind = "operate" if step in OPERATED else step
        body = plan_body(kind, controller["proposal"])
        work = folder / "work"
        require(read(controller["nativePlan"]) == body and Path(body["outputDirectory"]) == work,
                "CONTROLLER_PLAN_CUSTODY")
        has_work = os.path.lexists(work)
        claim = self.check_claim(step, body, work) if has_work else None
        if claim is None:
            drift = any(row.get("status") == "HELD" and row.get("reason") in
                        ("PLAN_DIGEST_MISMATCH", "R3_PLAN_DIGEST_CHANGED") for _, row in responses(folder))
            if (not has_work and live != before) or (live == before and drift):
                return Recovery("replan", reason="CONTROLLER_PLAN_CHANGED_BEFORE_CLAIM")
            if not has_work:
                self.gate(state, step, live)
                return Recovery("ready")
        native = work / "result.json"
        result = optional(native)
        if result is None and step in OPERATED:
            if claim is None and live == before:
                return Recovery("replan", reason="OPERATE_PRECLAIM_NEW_PLAN")
            return Recovery("held", reason="OPERATE_DURABLE_RESULT_REQUIRED")
        if step == "issue":
            payload, expected = body["payload"], body["payloadSha256"]
            number = payload["sequence"]
            signature = work / "prepared-signature.json"
            if live["head"] == expected:
                require(claim and live["sequence"] == number
                        and B.private(self.chain / f"{number}.json", expected) == B.canonical(payload)
                        and B.private(self.chain / f"{number}.signature.json") ==
                        B.private(signature), "ISSUE_SIGNED_HEAD_UNPROVEN")
            else:
                require(live["head"] == before["head"] and live["pointer"] == before["pointer"]
                        and result is None, "ISSUE_HEAD_CHANGED")
                if claim is None:
                    require(live == before, "ISSUE_PRECLAIM_LIVE_DRIFT")
                    self.gate(state, step, live)
            if result is None:
                if claim is not None:
                    # The signer removes scratch material before publishing its envelope.
                    require(os.path.lexists(signature), "ISSUE_SIGNING_OUTCOME_UNCERTAIN")
                    J.sync_verified(B, signature, B.private(signature), "ISSUE_PREPARED_SIGNATURE_CHANGED")
                return Recovery("ready")
            require(result["status"] == ISSUED and result["sequence"] == number and result["payloadSha256"] == expected
                    and result["decision"] == "OPERATE" and result["authorizationRoot"] == str(self.chain)
                    and live["head"] == expected, "ISSUE_RESULT_BINDING")
        elif step == "upgrade":
            auth = body["authorization"]
            expected = body["wrapperProposed"]["sha256"]
            require(live["head"] == auth["sha256"] and live["pointer"] == before["pointer"]
                    and live["wrapper"] in (before["wrapper"], expected), "UPGRADE_LIVE_BINDING")
            forward_reboot = state["leg"]["kind"] == "forward" and before["bootId"] != live["bootId"]
            if forward_reboot:
                require(result is not None, "UPGRADE_DURABLE_RESULT_REQUIRED_AFTER_REBOOT")
            else:
                self.gate(state, step, live)
            if result is None:
                if claim is None:
                    require(live == before and not os.path.lexists(self.install / "versions" / str(body["versionAfter"]))
                            and I.native_switch().custody(I.UNIT_PATH, 0o600)[0] == body["unitBefore"]["text"].encode(),
                            "UPGRADE_PRECLAIM_PUBLICATION")
                return Recovery("ready")
            require(result["status"] == UPGRADED and result["authorization"] == auth
                    and result["versionAfter"] == body["versionAfter"] and result["versionBefore"] == body["versionBefore"]
                    and result["wrapperAfter"] == live["wrapper"] == expected
                    and result["configurationSha256"] == body["configurationSha256"], "UPGRADE_RESULT_BINDING")
            B.private(self.install / "versions" / str(body["versionAfter"]) / "runtime-configuration.json",
                      result["configurationSha256"])
            if forward_reboot:
                require(result["phase"] == "COMPLETE" and result["switchOutcome"] == "REPLACED"
                        and body["bootId"] == before["bootId"]
                        and body["wrapperBefore"]["sha256"] == before["wrapper"]
                        and body["selectionSha256"] == live["pointer"], "UPGRADE_RESULT_BINDING")
                unit = body["unit"]
                raw, _ = I.native_switch().custody(I.UNIT_PATH, 0o600)
                require(unit["path"] == str(I.UNIT_PATH) and B.sha(raw) == unit["sha256"]
                        and raw == unit["text"].encode("ascii"), "UPGRADE_UNIT_BINDING")
        else:
            require(result["status"] == OPERATED[step] and result["action"] == step
                    and (live["running"] if step == "start" else live["stopped"])
                    and live["bootId"] == before["bootId"] and live["pointer"] == before["pointer"]
                    and live["head"] == before["head"], "OPERATE_RESULT_LIVE_BINDING")
            old, after = body["observation"], result["lastObservation"]
            require(after["authorization"] == old["authorization"]
                    and {r: v["cid"] for r, v in after["candidates"].items()} == O.cids(live),
                    "OPERATE_RESULT_COHORT")
            for role, row in after["candidates"].items():
                was, now = old["candidates"][role]["epoch"], row["epoch"]
                require(now["epoch"] == ((was["epoch"] if was else 0) + int(step == "start")),
                        "OPERATE_RESULT_EPOCH")
            success = False
            for path, stdout in responses(folder):
                require(stdout.get("status") != "HELD", stdout.get("reason", "OPERATE_CONTROLLER_HELD"))
                require(stdout == result, "OPERATE_STDOUT_DRIFT")
                outcome = optional(exit_record(path))
                if outcome is not None:
                    require(outcome == {"code": 0, "stdoutSha256": B.sha(B.private(path))}
                            and type(outcome["code"]) is int,
                            "OPERATE_CONTROLLER_EXIT_UNPROVEN")
                    success = True
            require(success, "OPERATE_CONTROLLER_EXIT_UNPROVEN")
            self.technical(state, live, None, result)
        require(claim and result["schema"] == body["schema"]
                and result["planSha256"] == controller["proposal"]["planSha256"], "CONTROLLER_RESULT_PLAN")
        verdict = {"status": result["status"], "native": reference(native), "head": live["head"],
                   "sequence": live["sequence"], "live": live}
        if step == "issue":
            J.sync_verified(B, native, B.canonical(result), "ISSUE_RESULT_BINDING")
            verdict["transition"] = controller["transition"]
        if step == "upgrade" and forward_reboot:
            self.verify_reboot_return(state, live, upgraded=True)
            J.sync_verified(B, native, B.canonical(result), "UPGRADE_RESULT_BINDING")
        return Recovery("done", verdict)

    def accept(self, state, plan, folder, result):
        step = plan["step"]
        if (step == "cas" and result["status"] != "REVERSE_SEAL_CHANGED") or step in ("finalize", "restore"):
            # Finish a rename or unlink whose writer may have died before syncing
            # the directory. All lifecycle effects remain in the native controller.
            with B.lock(self.guard):
                pointer = B.private(self.pointer, result["pointer"])
                J.sync_verified(B, self.pointer, pointer, "BOOT_POINTER_CHANGED")
                if step != "cas":
                    J.require_open(self.pointer, B)
                    native = result["native"]
                    J.sync_verified(B, Path(native["path"]), B.private(native["path"], native["sha256"]),
                                    "D050_COMPLETION_CHANGED")
                B.sync(self.pointer.parent)
        if step not in OPERATED:
            return result
        sample = self.new_capture(folder, "observe")
        epochs = self.technical(state, result["live"], sample, read(result["native"]))
        return {**result, "epochs": epochs, "sample": reference(sample / "status.jsonl")}

    def migration_plan(self, plan):
        controller = plan["controller"]
        return read(controller["nativePlan"]) if plan["step"] == "stage" else controller["migration"]

    def recover_migration(self, state, plan, folder, live):
        step = plan["step"]
        body = self.migration_plan(plan)
        claim = Path(body["bindings"]["claim"])
        reverse = body["schema"] == T.RETURN
        digest = body["planSha256"]
        fence = live["fence"]
        attached = fence is not None and T.matches_fence(fence, body)
        status = MIGRATED[step][reverse]
        before = plan["before"]
        if step == "cas" and reverse:
            for path, row in responses(folder):
                if row.get("status") == "HELD" and row.get("reason") == T.STALE_SEAL:
                    require(row["schema"] == T.RETURN and row["planSha256"] == digest
                            and row["startAuthorized"] is False and row["leaseAuthorized"] is False
                            and attached and live["head"] == before["head"] and live["stopped"]
                            and (live["pointer"] == before["pointer"] or live.get("selectionPlan") == digest),
                            "REVERSE_CAS_DENIAL_UNPROVEN")
                    return Recovery("done", {"status": "REVERSE_SEAL_CHANGED", "native": reference(path),
                                             "head": live["head"], "pointer": live["pointer"]})
        if step == "stage":
            path = claim / "staged.json"
            stage = optional(path)
            if stage is not None:
                require(attached and live["stopped"] and live["head"] == before["head"]
                        and live["pointer"] == before["pointer"] and stage["planSha256"] == digest
                        and optional(claim / "plan.json") == body
                        and B.document(B.private(stage["ownerPath"], stage["ownerSha256"])) == stage["owner"],
                        "D050_STAGED_UNPROVEN")
                # The native apply rereads the live pair, including the recorded
                # instance, on every explicit resume before a stage is accepted.
                if self.controller_status(folder, status, digest):
                    return Recovery("done", {"status": status, "native": reference(path),
                                             "controllerPlan": plan["controller"]["nativePlan"]})
            drift = any(row.get("reason") == T.DRIFT for _, row in responses(folder))
            if (live != before or drift) and not attached:
                unused = not os.path.lexists(claim) and not os.path.lexists(body["bindings"]["generation"])
                return Recovery("replan" if unused else "held", reason="D050_STAGE_CLAIM_CHANGED")
            if reverse and state["leg"]["bootId"] != live["bootId"]:
                return Recovery("held", reason="RETURN_BOOT_CHANGED")
        elif step == "cas":
            require(attached and live["head"] == before["head"] and live["stopped"],
                    "CAS_HEAD_FENCE_OR_COHORT_CHANGED")
            if live["selectionPlan"] == digest:
                _, receipt, _ = O.selected(self.pointer)
                target = optional(claim / "staged.json")
                require(target["ownerSha256"] == receipt["configurationHash"]
                        and receipt["generation"] == (2 if reverse else 3)
                        and live["leaseAuthorized"] is False and live["startAuthorized"] is False,
                        "CAS_SELECTION_CHANGED")
                for name, value in receipt["closure"].items():
                    path = Path(receipt["directory"]) / name
                    require(not Path(name).is_absolute() and ".." not in Path(name).parts, "CAS_CLOSURE_PATH")
                    B.private(path, value)
                for path, row in responses(folder):
                    if (path.name.startswith("call-" + live["bootId"] + "-")
                            and row.get("status") == status and row.get("planSha256") == digest
                            and row.get("pointerSha256") == live["pointer"]):
                        return Recovery("done", {"status": status, "pointer": live["pointer"], "head": live["head"],
                                                 "native": reference(path)})
                # The controller accepts the selected pointer on the original
                # digest and revalidates the live seal under its locks.
            else:
                require(live["pointer"] == before["pointer"], "CAS_POINTER_CHANGED")
        else:
            path = claim / ("restore-receipt.json" if step == "restore" else "finalize-receipt.json")
            result = optional(path)
            if result is not None and fence is None:
                require(result["schema"] == body["schema"] and result["planSha256"] == digest and result["status"] == status
                        and live["stopped"] and live["pointer"] == before["pointer"]
                        and live["head"] == before["head"], "D050_COMPLETION_CHANGED")
                if step == "finalize":
                    require(result["pointerSha256"] == live["pointer"] and result["head"] == live["head"],
                            "FINALIZE_RECEIPT_CHANGED")
                O.require_open(self.pointer)
                return Recovery("done", {"status": status, "native": reference(path), "head": live["head"],
                                         "pointer": live["pointer"]})
            require(attached and live["pointer"] == before["pointer"] and live["head"] == before["head"],
                    "D050_COMPLETION_FENCE_CHANGED")
        self.gate(state, step, live)
        return Recovery("ready")

    def controller_status(self, folder, status, digest):
        return any(row.get("status") == status and row.get("planSha256") == digest
                   for _, row in responses(folder))

    def recover(self, state, plan, folder, live):
        step = plan["step"]
        if step in OPERATED or step in ("issue", "upgrade"):
            return self.recover_effect(state, plan, folder, live)
        if step in MIGRATED:
            return self.recover_migration(state, plan, folder, live)
        if live != plan["before"]:
            return Recovery("replan", reason="LIVE_CHANGED_REPLAN")
        if step == "smoke":
            denial = optional(folder / "smoke-denial.json")
            if denial:
                return Recovery("held", reason=denial["reason"])
            for sample in sorted(folder.glob("smoke-*/application.json")):
                app = optional(sample)
                start = state["done"]["start"]
                if app is not None:
                    require(app["status"] == "APPLICATION_PASS" and app["bootId"] == live["bootId"]
                            and app["start"] == start["receipt"], "SMOKE_RECEIPT_BINDING")
                    result = {"status": "APPLICATION_PASS", "live": live, "application": reference(sample)}
                    if app["renewal"]:
                        read(app["renewal"])
                        result["renewal"] = app["renewal"]
                    return Recovery("done", result)
        self.gate(state, step, live)
        return Recovery("ready")

    def verify_saved(self, state, plan, folder, result, live):
        step = plan["step"]
        if step == "issue" or step in OPERATED:
            recovered = self.recover_effect(state, plan, folder, live)
            fields = ("status", "native", "head", "sequence") + (("transition",) if step == "issue" else ())
            require(recovered.kind == "done" and all(recovered.receipt[key] == result[key] for key in fields),
                    "SAVED_CONTROLLER_RESULT_UNPROVEN")
            saved = result["live"]
            if step == "issue" and saved["bootId"] != live["bootId"]:
                bindings = ("head", "sequence", "pointer", "wrapper", "owner", "generation",
                            "signedGeneration", "selectionPlan", "fence")
                require(saved["stopped"] and live["stopped"] and live["leaseAuthorized"] is False
                        and not live["startAuthorized"] and O.cids(saved) == O.cids(live)
                        and all(saved[key] == live[key] for key in bindings), "SAVED_ISSUE_BINDING_CHANGED")
            else:
                require(saved == live, "SAVED_RESULT_LIVE_BINDING_CHANGED")
        elif step == "upgrade" and state["leg"]["kind"] == "forward" and plan["before"]["bootId"] != live["bootId"]:
            recovered = self.recover_effect(state, plan, folder, live)
            fields = ("status", "native", "head", "sequence")
            require(recovered.kind == "done" and all(recovered.receipt[key] == result[key] for key in fields),
                    "SAVED_CONTROLLER_RESULT_UNPROVEN")
            saved = result["live"]
            bindings = ("head", "sequence", "pointer", "wrapper", "owner", "generation",
                        "signedGeneration", "selectionPlan", "fence")
            require(saved["stopped"] and O.cids(saved) == O.cids(live)
                    and all(saved[key] == live[key] for key in bindings), "SAVED_UPGRADE_BINDING_CHANGED")
        elif step in ("upgrade", "smoke"):
            require(result["live"] == live, "SAVED_RESULT_LIVE_BINDING_CHANGED")
        elif step in MIGRATED:
            require(result.get("head", plan["before"]["head"]) == live["head"]
                    and result.get("pointer", plan["before"]["pointer"]) == live["pointer"]
                    and live["stopped"], "SAVED_D050_RECEIPT_LIVE_BINDING")
            body = self.migration_plan(plan)
            closed = step in ("restore", "finalize")
            require(live["fence"] is None if closed
                    else live["fence"] is not None and T.matches_fence(live["fence"], body), "D050_RECEIPT_FENCE")
        else:
            require(plan["before"] == live, "SAVED_RESULT_LIVE_BINDING_CHANGED")
        if step == "return":
            require(result == self.return_context(state, live), "RETURN_CONTEXT_CHANGED")
        for field in ("native", "delivery", "site", "review", "application", "renewal", "sample"):
            if field in result:
                binding = result[field]
                B.private(binding["path"], binding["sha256"])
        return Recovery("done", result)

    def execute(self, state, plan, folder, live):
        step, controller = plan["step"], plan["controller"]
        if step == "preflight":
            for ref in [*controller["known"].values(), controller["sample"]]:
                B.private(ref["path"], ref["sha256"])
            self.approved_baseline(live, self.technical(state, live, None))
            self.application(controller["known"])
            return {"status": "PREFLIGHT_PASS", "live": live, **controller}
        if step == "delivery":
            parent = self.root / "delivery"
            with pinned_tool(self.commands, self.checkout, self.pin) as (_, fd):
                J.make_directory(B, parent)
                argv = ["-I", "-B", "-c", RUN_DELIVERY, fd, self.checkout / DELIVERY_LAUNCHER,
                        *options(repo=self.checkout, commit=self.pin, destination=parent)]
                raw = self.commands.run_bound(self.python_ref, argv, pass_fds=(fd,))
            receipt = B.document(raw)
            verify_delivery(receipt, self.pin, parent)
            path = folder / "delivery.json"
            atomic(path, receipt)
            return {"status": "DELIVERED", "delivery": reference(path)}
        if step == "site":
            return self.compose_site(state, folder, live)
        if step == "site-approval":
            site = read(controller["site"])
            require(site == controller["document"] and read(site["g3Profile"]) == controller["profile"],
                    "SITE_APPROVAL_CHANGED")
            O.baseline(site, self.pointer, live)
            require(O.boot_commands(site, self.pointer) == find(state, "site")["bootCommands"],
                    "SITE_BOOT_COMMANDS_CHANGED")
            return {"status": "SITE_APPROVED", "site": controller["site"]}
        if step == "nft-review":
            path = folder / "nft-review.json"
            atomic(path, controller)
            return {"status": "NFT_APPROVAL_6_RECORDED", "review": reference(path)}
        if step == "return":
            require(controller == self.return_context(state, live), "RETURN_CONTEXT_CHANGED")
            return controller
        if step == "smoke":
            return self.smoke(state, folder, live)

        self.window.remaining()
        capture = folder / ("call-" + live["bootId"] + "-" + uuid4().hex + ".json")
        if step in MIGRATED:
            body = self.migration_plan(plan)
            kind = "migration"
            args = self.migration_args(state, plan["before"]["wrapper"])
            mode = {"cas": "switch", "stage": "apply"}.get(step, step)
            digest = body["planSha256"]
        else:
            kind = "operate" if step in OPERATED else step
            if step in OPERATED:
                args = self.operate_args(state, step, plan["before"], folder / "work")
            else:
                args = self.change_args(state, step, controller["transition"], plan["before"], folder / "work")
            mode, digest = "apply", controller["proposal"]["planSha256"]
        reply = B.document(self.cli(state, kind, [*args, "--" + mode, "--plan-sha256", digest],
                                    capture=capture, allow_held=True))
        if step in OPERATED:
            require(reply["status"] != "HELD", reply.get("reason", "OPERATE_CONTROLLER_HELD"))
        after = self.live(state, plan)
        recovery = self.recover(state, plan, folder, after)
        if recovery.kind == "done":
            return recovery.receipt
        require(reply["status"] != "HELD", reply.get("reason", "CONTROLLER_HELD"))
        require(False, recovery.reason or "CONTROLLER_DURABLE_EVIDENCE_REQUIRED")

    def smoke(self, state, folder, live):
        try:
            return self.observe_smoke(state, folder, live)
        except ValueError as error:
            if str(error) in ("SMOKE_HTTP_DENIED", "SMOKE_MCP_TOOL_DENIED", "SMOKE_MCP_REPLY"):
                atomic(folder / "smoke-denial.json", {"reason": str(error)})
            raise

    def observe_smoke(self, state, folder, live):
        start = state["done"]["start"]
        require(start["live"] == live, "SMOKE_START_BINDING_CHANGED")
        O.require_open(self.pointer)
        out = self.new_capture(folder, "smoke")
        native = read(start["native"])
        self.technical(state, live, out, native)
        renewal = None
        if live["generation"] == 3:
            config = self.config(state)
            first = O.tick(self.pointer, config, self.chain, live, self.window.deadline)
            tick = read(read(find(state, "site", forward=True)["site"])["g3Profile"])["tickSeconds"]
            require(self.window.remaining() > tick + 62, "SMOKE_WINDOW_TOO_SHORT")
            time.sleep(tick)
            self.window.remaining()
            second = O.tick(self.pointer, config, self.chain, live, self.window.deadline)
            require(all(first[k] == second[k] for k in ("head", "bootId", "owner", "selection"))
                    and first["observedMonotonic"] < second["observedMonotonic"]
                    and first["publication"][1] != second["publication"][1]
                    and first["publication"][2] < second["publication"][2], "RENEWAL_PUBLICATION_REQUIRED")
            self.technical(state, live, self.new_capture(out, "renewed"), native)
            atomic(out / "renewal.json", {"status": "RENEWAL_OBSERVED", "first": first, "second": second,
                                          "start": start["receipt"]})
            renewal = reference(out / "renewal.json")
        result = self.application(find(state, "preflight", forward=True)["known"]).observe(out)
        self.technical(state, live, self.new_capture(out, "after"), native)
        self.window.remaining()
        atomic(out / "application.json", {"status": "APPLICATION_PASS", **result, "bootId": live["bootId"],
                                          "start": start["receipt"], "renewal": renewal},
               before_commit=self.window.remaining)
        verdict = {"status": "APPLICATION_PASS", "live": live, "application": reference(out / "application.json")}
        if renewal:
            verdict["renewal"] = renewal
        return verdict

