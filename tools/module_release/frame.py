"""Translate Docker inspect into a create request and check the realized configuration."""

from copy import deepcopy
import re

from .contract import ENTRY, SHA, candidate_command, digest, matches, require


def merge_image(cfg, image):
    """Docker daemon merge for a Linux container (API 1.44), request wins."""
    require(isinstance(image, dict), "IMAGE_CONFIG_REQUIRED")
    for field in ("User", "WorkingDir", "StopSignal"):
        if not cfg.get(field) and image.get(field):
            cfg[field] = image[field]
    for field in ("Labels", "Volumes", "ExposedPorts"):
        if image.get(field):
            cfg[field] = {**image[field], **(cfg.get(field) or {})}
    if not cfg.get("Labels") and "Labels" in image:
        cfg["Labels"] = deepcopy(image["Labels"])
    if image.get("Env"):
        env = cfg.get("Env") or []
        keys = {entry.partition("=")[0] for entry in env}
        cfg["Env"] = env + [entry for entry in image["Env"] if entry.partition("=")[0] not in keys]
    if not cfg.get("Entrypoint"):
        if not cfg.get("Cmd") and image.get("Cmd"):
            cfg["Cmd"] = list(image["Cmd"])
        if cfg.get("Entrypoint") is None and image.get("Entrypoint"):
            cfg["Entrypoint"] = list(image["Entrypoint"])
    health = image.get("Healthcheck")
    if health is not None:
        if cfg.get("Healthcheck") is None:
            cfg["Healthcheck"] = deepcopy(health)
        else:
            for key in ("Test", "Interval", "Timeout", "Retries", "StartPeriod", "StartInterval"):
                if not cfg["Healthcheck"].get(key) and health.get(key):
                    cfg["Healthcheck"][key] = deepcopy(health[key])


CONTAINER_ID_ALIAS = re.compile(r"[0-9a-f]{12}")


def functional(names):
    # Docker carries every predecessor's short ID forward as an alias on each
    # release. Those identity aliases are not part of the reviewed binding.
    return sorted({a for a in names if not CONTAINER_ID_ALIAS.fullmatch(a)})


def aliases(ep, cid):
    return functional(set(ep.get("Aliases") or ()) - {cid[:12]})


def endpoint(ep):
    ipam = dict(ep.get("IPAMConfig") or {}, IPv4Address=ep["IPAddress"])
    if ep.get("GlobalIPv6Address"):
        ipam["IPv6Address"] = ep["GlobalIPv6Address"]
    result = {"IPAMConfig": ipam, "Aliases": list(ep.get("Aliases") or [])}
    for key in ("DriverOpts", "Links", "GwPriority"):
        if ep.get(key):
            result[key] = ep[key]
    return result


def configuration(doc):
    cfg = deepcopy(doc["Config"])
    cfg.pop("MacAddress", None)
    return cfg


def baseline(p, old, *, predecessor_image=None):
    host = old["HostConfig"]
    require(matches(SHA, old["Id"]) and old["Image"] == (predecessor_image or p["oldImage"])
            and old["Name"] == "/" + p["container"] and old["State"]["Running"], "PREDECESSOR_CHANGED")
    require(old["Config"]["Entrypoint"] == ENTRY and old["Config"]["Cmd"] == p["gate"]["command"]
            and [old["Path"], *old["Args"]] == ENTRY + p["gate"]["command"], "KNOWN_GATE_REQUIRED")
    require(not host["AutoRemove"] and host["RestartPolicy"]["Name"] == "no"
            and not host.get("VolumesFrom") and not host.get("PublishAllPorts"), "UNSUPPORTED_RETENTION_POLICY")
    # Anonymous volumes would be allocated afresh by CREATE.
    require(all(m["Type"] == "bind" for m in old["Mounts"]), "EXPLICIT_BIND_MOUNTS_REQUIRED")
    nets = old["NetworkSettings"]["Networks"]
    require(set(nets) == set(p["networks"]), "NETWORK_SET_CHANGED")
    for name, expected in p["networks"].items():
        ep = nets[name]
        require(matches(SHA, ep["NetworkID"]) and ep["IPAddress"] == expected["ipv4"]
                and aliases(ep, old["Id"]) == functional(expected["aliases"]), "NETWORK_BINDING_CHANGED")


def image_configuration(old, image, labels):
    cfg = configuration(old)
    cfg["Image"] = image
    if labels:
        cfg["Labels"] = {**(cfg.get("Labels") or {}), **labels}
    return cfg


def provenance_labels(profile):
    return {key: profile["ci"][field] for key, field in profile.get("provenanceLabels", {}).items()}


def configure_candidate(cfg, candidate):
    cfg["Cmd"] = candidate_command(cfg["Cmd"], candidate)
    if candidate.get("enableFlyway"):
        env = cfg.get("Env") or []
        key = "SPRING_FLYWAY_ENABLED"
        positions = [i for i, item in enumerate(env) if item.partition("=")[0] == key]
        require(len(positions) <= 1, "AMBIGUOUS_CANDIDATE_ENV")
        if positions:
            env[positions[0]] = key + "=true"
        else:
            env.append(key + "=true")
        cfg["Env"] = env


def request(old, image, labels=None, *, candidate=None, image_defaults=None):
    cfg = image_configuration(old, image, labels)
    if candidate:
        launch = {"Cmd": cfg["Cmd"], "Entrypoint": cfg["Entrypoint"], "Env": cfg.get("Env")}
        merge_image(launch, image_defaults)
        configure_candidate(launch, candidate)
        cfg["Cmd"] = launch["Cmd"]
        if candidate.get("enableFlyway"):
            cfg["Env"] = launch["Env"]
    cfg["HostConfig"] = deepcopy(old["HostConfig"])
    if cfg["HostConfig"].get("OomKillDisable") is None:
        cfg["HostConfig"]["OomKillDisable"] = False
    cfg["NetworkingConfig"] = {"EndpointsConfig": {
        name: endpoint(ep) for name, ep in old["NetworkSettings"]["Networks"].items()}}
    return cfg


def epoch(doc):
    return [doc["Id"], doc["State"]["StartedAt"], doc["State"]["Pid"], doc["RestartCount"]]


def check_body(old, doc, image, config_image, *, created=False, labels=None, image_defaults=None, candidate=None):
    cfg = image_configuration(old, config_image, labels)
    if image_defaults is not None:
        merge_image(cfg, image_defaults)
    if candidate:
        configure_candidate(cfg, candidate)
    host = dict(old["HostConfig"])
    if created and host.get("OomKillDisable") is None:
        host["OomKillDisable"] = False
    mounts = lambda d: sorted(d["Mounts"], key=lambda m: m["Destination"])
    require(digest(configuration(doc)) == digest(cfg) and doc["Image"] == image
            and digest(doc["HostConfig"]) == digest(host) and mounts(doc) == mounts(old)
            and [doc["Path"], *doc["Args"]] == cfg["Entrypoint"] + cfg["Cmd"], "CONFIGURATION_DELTA")


def check_created_networks(old, doc):
    before = old["NetworkSettings"]["Networks"]
    now = doc["NetworkSettings"]["Networks"]
    require(set(now) == set(before), "NETWORK_SET_CHANGED")
    for name, ep in before.items():
        cfg = endpoint(ep)
        actual = now[name]
        names = set(cfg["Aliases"])
        require(actual.get("NetworkID") in ("", ep["NetworkID"])
                and actual.get("IPAMConfig") == cfg["IPAMConfig"]
                and set(actual.get("Aliases") or ()) in (names, names | {doc["Id"][:12]})
                and all(actual.get(k) == cfg[k] for k in ("DriverOpts", "Links", "GwPriority") if k in cfg),
                "ENDPOINT_DELTA")


def check_live_networks(old, doc):
    # Sandbox and attachment identifiers belong to a generation. All other
    # top-level network settings (including published ports) must match.
    allocated = {"Networks", "SandboxID", "SandboxKey", "EndpointID", "MacAddress"}
    def settings(container):
        return {k: v for k, v in container["NetworkSettings"].items() if k not in allocated}
    require(digest(settings(old)) == digest(settings(doc)), "NETWORK_CONFIGURATION_DELTA")
    before, now = (v["NetworkSettings"]["Networks"] for v in (old, doc))
    require(set(before) == set(now), "NETWORK_SET_CHANGED")
    for name, ep in before.items():
        actual = dict(now[name])
        expected = dict(ep)
        for fields in (actual, expected):
            fields.pop("MacAddress", None)
            fields.pop("EndpointID", None)
        for key in ("Aliases", "DNSNames"):
            observed = set(actual.get(key) or ())
            prior = set(expected.get(key) or ())
            if key == "DNSNames" and old["Id"][:12] not in (ep.get("Aliases") or ()):
                # Docker replaces the generated DNS name on a new CID.
                if old["Id"] != doc["Id"] and old["Id"][:12] not in observed:
                    prior.discard(old["Id"][:12])
            require(observed in (prior, prior | {doc["Id"][:12]}), "ENDPOINT_DELTA")
            actual.pop(key, None)
            expected.pop(key, None)
        # A previously dynamic address is requested explicitly on reattachment.
        if actual["IPAMConfig"] != expected["IPAMConfig"]:
            expected["IPAMConfig"] = endpoint(ep)["IPAMConfig"]
        require(digest(actual) == digest(expected), "ENDPOINT_DELTA")


def snapshot(old, *, recorded=False):
    nets = deepcopy(old["NetworkSettings"])
    nets.pop("MacAddress", None)
    for ep in nets["Networks"].values():
        ep.pop("MacAddress", None)
    return bind_frame(old, recorded, [old["Name"], old["Image"], configuration(old), old["HostConfig"], old["Mounts"],
                   old["Path"], old["Args"], nets, epoch(old)])


from .public_output import binding, observed_binding as frame_binding


def bind_frame(doc, recorded, values):
    # A stored frame uses the algorithm selected by its authenticated source plan.
    return binding("frame", values) if recorded else frame_binding("frame", doc, values)


import os

from .contract import Held
from .public_output import scope, use_plan


REVIEWED_PLAN_LABEL = "ouf.release.plan"


def terminal_kind(name, receipt):
    if name == "return-receipt" and receipt.get("status") == "ROLLED_BACK":
        return "return"
    if name == "receipt":
        if receipt.get("status") == "READY":
            return "ready"
        if receipt.get("status") == "HELD" and receipt.get("rollback") == "ROLLED_BACK":
            return "compensation"
    return None


def release_reviews(state, module, read):
    """Index authorizations by source plan. A result is optional evidence of its phase."""
    reviews = {}
    for run in state.iterdir():
        if not re.fullmatch(r"[1-9][0-9]{0,19}", run.name) or not run.is_dir():
            continue
        owned = {}
        for phase in ("plan", "apply", "migrate", "rollback"):
            path = run / (phase + ".review")
            if not path.exists():
                continue
            review = read(path)
            req = review["request"]
            if req.get("operation") == "module-release" and req.get("module") == module:
                owned[phase] = review
        if not owned:
            continue
        ledger = run / "approvals"
        phases = read(ledger) if ledger.is_file() else []
        require(all(phase in owned for phase in phases if phase in ("apply", "migrate", "rollback")),
                "RELEASE_TRANSACTION_OPEN")
        for phase, review in owned.items():
            if phase == "plan":
                continue
            req = review["request"]
            require(phase in phases and req["phase"] == phase and req["run"] == run.name
                    and matches(SHA, review["review"]), "MODULE_APPROVAL_DRIFT")
            source = req["digest"]
            if phase != "rollback":
                proposal = read(run / "plan")
                stamp = proposal["planSha256"]
                require(stamp == digest(proposal["plan"]), "MODULE_APPROVAL_DRIFT")
                source = proposal["plan"].get("sourcePlan", stamp)
                if phase == "apply":
                    require(req["digest"] == stamp, "MODULE_APPROVAL_DRIFT")
                else:
                    staged = read(run / "apply.result")
                    parent = read(run / "apply.review")["request"]
                    require("apply" in phases and parent["digest"] == stamp and staged["status"] == "GATED"
                            and staged["planSha256"] == source and matches(SHA, staged["migrationSha256"])
                            and req == {**parent, "phase": phase, "digest": staged["migrationSha256"]},
                            "MODULE_APPROVAL_DRIFT")
            require(matches(SHA, source), "MODULE_APPROVAL_DRIFT")
            reviews.setdefault(source, []).append((run, phase, req))
    return reviews


def terminal_baseline(plan, saved, container, predecessor=None, *, profile=None):
    require(saved["Id"] == plan["oldCid"] and saved["Name"] == "/" + container, "MODULE_BASELINE_DRIFT")
    if predecessor is not None:
        require(predecessor["Id"] == saved["Id"], "MODULE_BASELINE_DRIFT")
        saved = {**predecessor, **saved}
    if "Config" in saved:
        require(saved["Image"] == plan["oldImage"], "MODULE_BASELINE_DRIFT")
        require(profile is not None or "fingerprintRun" not in plan, "FINGERPRINT_CONTEXT_REQUIRED")
        with scope(dict(profile) if profile is not None else {}):
            use_plan(plan)
            require(snapshot(saved, recorded=True) == plan["oldFrameSha256"], "MODULE_BASELINE_DRIFT")
    return saved


def compatible_phase(root, kind, receipt, phase, req, read):
    # release_reviews already bound each apply (including recovery) to this source plan.
    if phase == "apply":
        return True
    if phase == "rollback":
        return kind == "return" and req["digest"] == root.name
    migration = receipt.get("migrationSha256")
    if migration is None:
        # Return receipts and older recovery receipts carry the source plan only.
        stage = root / "stage.json"
        migration = read(stage).get("migrationSha256") if stage.is_file() else None
    return phase == "migrate" and req["digest"] == migration


def verify_terminal(root, name, receipt, module, container, read, *, reviews=None, producing=None,
                    predecessor=None, profile=None):
    """Check durable facts, with the caller's journal custody policy and optional dispatch evidence."""
    source = root.name
    plan = read(root / "plan.json")
    require(plan["module"] == module and plan["operation"] == "module-release" and digest(plan) == source
            and receipt.get("planSha256") == source, "MODULE_RECEIPT_DRIFT")
    # Older plans bound the profile by hash only. All supported profiles required HTTP 2xx.
    accept_status = plan["readiness"]["acceptStatus"] if "readiness" in plan else range(200, 300)
    old = plan["oldCid"]
    require(matches(SHA, old), "MODULE_BASELINE_DRIFT")
    terminal_baseline(plan, read(root / "baseline.private.json"), container, predecessor, profile=profile)
    created = root / "created.json"
    intent = root / "create-intent.json"
    require(not intent.exists() or created.is_file(), "CREATE_OWNERSHIP_UNCONFIRMED")
    cid = None
    if created.exists():
        creation = read(created)
        cid = creation["cid"]
        require(matches(SHA, cid) and cid != old and creation == {"cid": cid} and intent.is_file()
                and read(intent) == {"requestSha256": plan["requestSha256"]}, "MODULE_CREATE_DRIFT")
    kind = terminal_kind(name, receipt)
    require(kind, "RELEASE_TRANSACTION_OPEN")
    forward = root / "receipt.json"
    ready = receipt if kind == "ready" else None
    if kind == "return":
        if forward.exists():
            ready = read(forward)
        # The reviewed T2 path can restore an interrupted release before READY.
        if module == "onboarding" and plan.get("createPlanLabel") != REVIEWED_PLAN_LABEL:
            require(isinstance(ready, dict) and ready.get("status") == "READY", "RETURN_READY_REQUIRED")
    if ready is not None:
        require(terminal_kind("receipt", ready) == "ready" and ready.get("planSha256") == source
                and ready.get("operation") == "module-release" and ready.get("predecessorCid") == old
                and cid and ready.get("successorCid") == cid and ready.get("readiness") == "UP"
                and matches(SHA, ready.get("successorFrameSha256"))
                and type(ready.get("readyHttp")) is int and ready["readyHttp"] in accept_status
                and not (root / "rollback-intent.json").exists(), "MODULE_RECEIPT_DRIFT")
    if kind != "return":
        require(receipt.get("operation") == "module-release" and receipt.get("predecessorCid") == old
                and receipt.get("successorCid") == cid, "MODULE_RECEIPT_DRIFT")
        require(not any((root / filename).exists() for filename in ("return-intent.json", "return-receipt.json")),
                "MODULE_RETURN_DRIFT")
    if kind != "ready":
        reason = "MODULE_RETURN_DRIFT" if kind == "return" else "MODULE_COMPENSATION_DRIFT"
        require(receipt.get("restoredCid") == old and receipt.get("predecessorReadiness") == "UP"
                and type(receipt.get("predecessorReadyHttp")) is int
                and receipt["predecessorReadyHttp"] in accept_status, reason)
        if kind == "return":
            require(read(root / "return-intent.json") == {"cid": cid, "planSha256": source}, reason)
        else:
            require(read(root / "rollback-intent.json") == {"cid": old}, reason)

    if reviews is not None:
        phases = set()
        compensation_bound = False
        for run, phase, req in reviews:
            phases.add(phase)
            path = run / (phase + ".result")
            result = read(path) if path.is_file() else None
            if producing == (run, phase) and result is None:
                result = receipt
            if result is None:
                continue
            if result == receipt and phase in ("apply", "migrate"):
                require(compatible_phase(root, kind, receipt, phase, req, read), "MODULE_APPROVAL_DRIFT")
                compensation_bound = True
            if result.get("status") == "HELD":
                continue
            if phase == "apply" and result.get("status") == "GATED":
                require((root / "stage.json").is_file() and result == read(root / "stage.json"),
                        "MODULE_APPROVAL_DRIFT")
            elif phase == "rollback":
                require(kind == "return" and result == receipt, "MODULE_RETURN_DRIFT")
            elif result != receipt:
                require(kind == "return" and forward.is_file() and result == read(forward), "MODULE_RECEIPT_DRIFT")
        require("apply" in phases, "MODULE_RELEASE_HISTORY_UNPROVEN")
        require(kind != "return" or "rollback" in phases, "MODULE_RETURN_DRIFT")
        require(kind != "compensation" or compensation_bound, "MODULE_COMPENSATION_DRIFT")
    return kind


class OpenHistory(Held):
    def __init__(self, residue):
        super().__init__("RELEASE_TRANSACTION_OPEN")
        self.residue = residue


def terminal_history(state, journal, module, container, read, reviews, *, producing=None,
                     restoration=None, signing_required=False):
    """Resolve the journal under the dispatch lock, including a prospective terminal closure."""
    transactions = {}
    restored = set()
    before_ready = set()
    for directory in journal.iterdir():
        if not matches(SHA, directory.name):
            continue
        if not (directory / "plan.json").is_file():
            raise OpenHistory("unpublished-plan")
        plan = read(directory / "plan.json")
        if plan["module"] != module:
            continue
        returned = os.path.lexists(directory / "return-intent.json")
        if not returned and os.path.lexists(directory / "return-receipt.json"):
            raise Held("MODULE_RETURN_DRIFT")
        terminal = directory / ("return-receipt.json" if returned else "receipt.json")
        if not terminal.is_file():
            raise OpenHistory(terminal.name)
        receipt = read(terminal)
        kind = terminal_kind(terminal.stem, receipt)
        if not kind:
            raise OpenHistory(terminal.name)
        if kind != "ready":
            restored.add(directory.name)
            if kind == "compensation" or not (directory / "receipt.json").exists():
                before_ready.add(directory.name)
        name = container or read(directory / "baseline.private.json")["Name"].removeprefix("/")
        verify_terminal(directory, terminal.stem, receipt, module, name, read,
                        reviews=reviews.get(directory.name, []), producing=producing)
        transactions[directory.name] = (plan, terminal)
    require(transactions, "MODULE_RELEASE_HISTORY_UNPROVEN")

    # A GitHub run ID orders dispatch creation, not the executor's effects. Only the
    # READY pointer orders forward completions. A return before READY has no pointer:
    # attach it by its baseline CID to the terminal state of that pointer.
    pointer = state / ("module-" + module + ".ready")
    if os.path.lexists(pointer):
        head = read(pointer)
        if head.get("status") == "PENDING" or head.get("state") == "PENDING":
            raise OpenHistory(pointer.name)
        source = head["planSha256"]
        require(source in transactions, "MODULE_RELEASE_HEAD_DRIFT")
        plan, terminal = transactions[source]
        result = read(terminal)
        require(source not in before_ready, "MODULE_RELEASE_HEAD_DRIFT")
        active = result["restoredCid"] if source in restored else result["successorCid"]
        if any(s != source and s not in restored and candidate["oldCid"] == active
               for s, (candidate, _) in transactions.items()):
            raise OpenHistory("ready-pointer")
        interrupted = [s for s in before_ready if transactions[s][0]["oldCid"] == active]
        if source in restored:
            interrupted.append(source)
        if restoration is not None:
            require(restoration.parent.name in interrupted, "MODULE_RETURN_ORDER_UNPROVEN")
        if not interrupted:
            return plan, terminal
    else:
        if before_ready != transactions.keys():
            raise OpenHistory("ready-pointer")
        interrupted = list(before_ready)
    identities = {(plan["oldCid"], plan["oldImage"], plan["oldFrameSha256"])
                  for plan, _ in (transactions[s] for s in interrupted)}
    require(len(identities) == 1, "MODULE_RETURN_ORDER_UNPROVEN")
    # Only rank signatures when boot requires one. The current restoration will be
    # signed under the same lock before the producer commits it.
    def evidence_order(source):
        terminal = transactions[source][1]
        missing = (signing_required and terminal != restoration
                   and not os.path.lexists(terminal.with_suffix(".ed25519")))
        return missing, source

    return transactions[min(interrupted, key=evidence_order)]
