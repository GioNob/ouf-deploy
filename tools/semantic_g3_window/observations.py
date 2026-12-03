"""Read-only host evidence used to fence the window steps."""
import os
from pathlib import Path
import re
import time

from tools.semantic_authority_mandates import mandates
from tools.semantic_lease_kernel_migration import boot_dispatcher as B, g3_contract as G, g3_journal as J
from tools.semantic_lease_kernel_migration.boot_runner_v3 import _replay_current
from tools.semantic_lease_kernel_migration.g3_install_profile import read_nft_profile
from tools.semantic_lease_kernel_migration.site_composer import file_hash, generation_scope, live_cgroups
from tools.semantic_provider_c.probe import g3_journal, publication
from tools.semantic_provider_operation import authorization as A

from .driver import read, reference, require


ROLES = {"adapter", "southbound"}


def authenticated(config, chain, pending=None):
    with B.directory_lock(chain):
        head = A.head(mandates, config["anchorBinding"], config["mandateRoot"],
                      config["opensslBinding"], str(chain), config["installationRef"],
                      config["entityRef"], config["issuerRef"], time.time, pending_payload=pending)
    require(head["decision"] == "OPERATE" and set(head["authorization"]["roles"]) == ROLES,
            "OPERATE_HEAD_REQUIRED")
    return head


def selected(pointer):
    ptr, receipt = B.sealed_receipt(pointer)
    profile = read(receipt["bootProfile"])
    owner_binding = {"path": profile["coordinatedConfiguration"], "sha256": receipt["configurationHash"]}
    return ptr, receipt, read(owner_binding)


def journal(owner):
    return B.document(B.private(owner["journalFile"]))


def require_open(pointer):
    ptr, receipt, owner = selected(pointer)
    with B.lock(owner["commonLockFile"]):
        require((ptr, receipt) == B.sealed_receipt(pointer), "BOOT_POINTER_CHANGED")
        J.require_open(pointer, B)


def closed_g3(pointer, head, expected_boot, *, inhibited):
    ptr, receipt, owner = selected(pointer)
    with B.lock(owner["commonLockFile"]):
        require((ptr, receipt) == B.sealed_receipt(pointer), "BOOT_POINTER_CHANGED")
        require(receipt["generation"] == 3, "G3_SELECTION_REQUIRED")
        require(os.path.lexists(J.fence_path(pointer)) == inhibited, "G3_FENCE_CHANGED")
        state = J.BootState(receipt, B)
        require(state.boot_id == expected_boot and state.head == head
                and state.journal["state"] == "QUIESCED"
                and state.journal["leaseAuthorized"] is False and state.journal["startAuthorized"] is False,
                "G3_CURRENT_BOOT_QUIESCENCE_REQUIRED")
        J.cohort_empty(owner, B)
        _replay_current(state, receipt)
        require(B.private(owner["journalFile"]) == state.raw, "G3_JOURNAL_CHANGED")


def live(pointer, wrapper, config, chain, run, pending=None):
    head = authenticated(config, chain, pending)
    ptr, receipt, owner = selected(pointer)
    row = journal(owner)
    cids = {r: v["containerId"] for r, v in head["authorization"]["roles"].items()}
    docker = config["docker"]
    raw = run([B.executable(docker["path"], docker["sha256"]), "--host", config["dockerSocket"],
               "inspect", *cids.values()])
    containers = {v["Id"]: v for v in B.document(raw)}
    require(set(containers) == set(cids.values()), "COHORT_CIDS_CHANGED")
    roles = {}
    for role, cid in cids.items():
        record = containers[cid]
        frame = record["State"]
        require(record["HostConfig"]["RestartPolicy"]["Name"] == "no", "R3_RESTART_POLICY")
        roles[role] = {"cid": cid, "state": frame["Status"], "pid": frame["Pid"]}
    fence = J.fence_path(pointer)
    boot = J.current_boot_id()
    wrapper_sha = file_hash(wrapper, executable=True)
    pointer_sha = reference(pointer)["sha256"]
    inhibition = B.document(B.private(fence)) if os.path.lexists(fence) else None
    if inhibition is not None:
        inhibition.pop("plan", None)
    require((ptr, receipt) == B.sealed_receipt(pointer) and reference(pointer)["sha256"] == pointer_sha
            and J.current_boot_id() == boot, "LIVE_SELECTION_CHANGED")
    return {"head": head["sha256"], "sequence": head["sequence"], "signedGeneration":
            A.lease_generation(head["authorization"]["lease"]), "bootId": boot,
            "pointer": pointer_sha, "generation": receipt["generation"],
            "owner": receipt["configurationHash"], "selectionPlan": receipt.get("migrationPlanSha256"),
            "wrapper": wrapper_sha, "roles": roles,
            "stopped": all(v["state"] in ("created", "exited") and v["pid"] == 0 for v in roles.values()),
            "running": all(v["state"] == "running" and v["pid"] > 1 for v in roles.values()),
            "fence": inhibition,
            "leaseState": row["state"], "leaseAuthorized": row["leaseAuthorized"],
            "startAuthorized": row.get("startAuthorized")}


def cids(live_state):
    return {role: row["cid"] for role, row in live_state["roles"].items()}


def sample_nft(pointer, baseline, run):
    ptr, receipt, owner = selected(pointer)
    with B.lock(owner["commonLockFile"]):
        J.require_open(pointer, B)
        require((ptr, receipt) == B.sealed_receipt(pointer)
                and reference(pointer)["sha256"] == baseline["pointer"]
                and J.current_boot_id() == baseline["bootId"] and receipt["generation"] == 2,
                "NFT_REVIEW_SELECTION_CHANGED")
        row = journal(owner)
        require(row["state"] == "LEASE_READY" and row["leaseAuthorized"] is True, "NFT_REVIEW_LEASE")
        nft = baseline["nft"]
        profile = read_nft_profile(nft["path"], nft["sha256"])
        executable = B.executable(nft["path"], nft["sha256"])
        pair = {family: B.document(run([executable, "-j", "list", "table", family,
                                        owner["kernel"]["tableName"]])) for family in ("inet", "bridge")}
        _, handles, members = G._project(pair, profile, live=True, empty=False)
        for sets in members.values():
            require(any(elements for _, elements in sets.values()), "NFT_REVIEW_EMPTY")
            for kind, entries in sets.values():
                for item in entries:
                    require(set(item) == {"elem"}, "NFT_REVIEW_ELEMENT")
                    elem = item["elem"]
                    require({"val", "expires"} <= set(elem) <= {"val", "expires", "timeout"}
                            and type(elem["expires"]) is int and elem["expires"] >= 0
                            and ("timeout" not in elem or type(elem["timeout"]) is int and elem["timeout"] > 0),
                            "NFT_REVIEW_EXPIRY")
                    G._address(elem["val"], kind)
    return {"nftProfile": profile, "listings": pair, "handles": {f: len(v) for f, v in handles.items()}}


def boot_commands(site, pointer):
    scope = generation_scope(site["systemctl"], Path(site["generationParent"]), site["python"],
                             site["bootDispatcher"], Path(pointer))
    pattern = r"path=(\S+)\s*;\s*argv\[\]=(.*?)\s*;\s*ignore_errors=(\w+)\s*;"
    result = {}
    for key, prop in (("guard", "ExecStart"), ("docker", "ExecStartPre")):
        raw = scope[key][prop]
        rows = re.findall(pattern, raw)
        require(raw.count("{") == raw.count("}") == len(rows), "BOOT_COMMAND_PARSE")
        result[key] = [list(row) for row in rows]
    return result


def technical(rows, expected, before=None):
    by_step = {step: [row for row in rows if row["step"] == step]
               for step in ("authorization", "role", "supervisor", "lease")}
    auth, roles, sup, lease = (by_step[k] for k in ("authorization", "role", "supervisor", "lease"))
    require(len(auth) == len(sup) == len(lease) == 1 and len(roles) == 2
            and {v["role"] for v in roles} == ROLES and auth[0]["decision"] == "OPERATE"
            and (auth[0]["sequence"], auth[0]["sha256"]) == (expected["sequence"], expected["head"]),
            "R3_LIVE_AUTHORIZATION_OR_ROLES")
    running = expected["running"]
    epochs = {}
    for role in roles:
        name, frame, epoch = role["role"], role["docker"], role["epoch"]
        require(frame["RestartPolicy"]["Name"] == "no"
                and (frame["Status"], frame["Pid"]) ==
                (expected["roles"][name]["state"], expected["roles"][name]["pid"]), "R3_LIVE_DOCKER")
        require(epoch["live"] == running
                and (epoch["state"] == "STARTED" if running
                     else epoch["state"] in ("DELETED", "FAILED", "ABANDONED")), "R3_LIVE_EPOCH")
        epochs[name] = epoch["epoch"]
        if before is not None:
            current = before["lastObservation"]["candidates"][name]
            prior_epoch = current["epoch"]
            require(current["cid"] == expected["roles"][name]["cid"]
                    and epoch["epoch"] == prior_epoch["epoch"] and epoch["state"] == prior_epoch["state"]
                    and (not running or prior_epoch["bootId"] == expected["bootId"]), "R3_LIVE_EPOCH_CHANGED")
    require((running or expected["stopped"]) and sup[0]["state"] == ("ACTIVE" if running else "WAITING")
            and (not running or sup[0]["epochs"] == epochs)
            and lease[0]["state"] == ("LEASE_READY" if running else "QUIESCED")
            and lease[0]["leaseAuthorized"] == running, "R3_LIVE_SUPERVISOR_OR_LEASE")
    return epochs


def tick(pointer, config, chain, expected, deadline):
    head = authenticated(config, chain)
    ptr, receipt = B.sealed_receipt(pointer)
    state = J.BootState(receipt, B, current_runtime=True)
    owner = state.owner
    admit = owner["admissionFile"]
    stamp, raw = publication(admit), B.private(admit)
    owner_binding = {"path": state.owner_path, "sha256": state.owner_hash}
    coord = {"bootPointer": str(pointer), "ownerConfiguration": owner_binding,
             "journalPath": owner["journalFile"], "commonLockPath": owner["commonLockFile"]}
    files = {"coordinator": owner_binding,
             "coordinationJournal": {"path": owner["journalFile"], "sha256": B.sha(state.raw)}}
    kernel = g3_journal(coord, files, head, deadline=deadline)
    require(stamp == publication(admit) and raw == B.private(admit)
            and B.digest(ptr) == kernel["selectionSha256"] and head["sha256"] == expected["head"]
            and state.boot_id == expected["bootId"], "TICK_SAMPLE_DRIFT")
    return {"head": head["sha256"], "bootId": state.boot_id, "owner": state.owner_hash,
            "selection": kernel["selectionSha256"], "admitSha256": B.sha(raw),
            "publication": stamp, "observedMonotonic": time.monotonic()}


def baseline(site, pointer, expected):
    ptr, receipt, owner = selected(pointer)
    with B.lock(owner["commonLockFile"]):
        J.require_open(pointer, B)
        require((ptr, receipt) == B.sealed_receipt(pointer)
                and reference(pointer) == site["bootPointer"] and receipt["generation"] == 2
                and site["bootId"] == J.current_boot_id() == expected["bootId"]
                and expected["head"] == site["currentHead"]["sha256"]
                and receipt["configurationHash"] == site["bootOwner"]["sha256"], "BASELINE_SITE_DRIFT")
        leaves = live_cgroups(site["docker"], site["dockerSocket"], cids(expected))
        profile = read(site["g3Profile"])
        require({role: row[1] for role, row in leaves.items()} == profile["cohortCgroups"],
                "BASELINE_CGROUP_DRIFT")
        nft = {"path": owner["nftPath"], "sha256": owner["nftSha256"]}
        B.executable(nft["path"], nft["sha256"])
        base = read(site["baseInputs"])
        anchor = read(read(base["files"]["settings"])["anchorBinding"])
        read(anchor["authorityProfile"])
        return nft, ptr["observerFile"], anchor["authorityProfile"]
