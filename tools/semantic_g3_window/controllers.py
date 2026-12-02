"""Adapters for the pinned g3 CLI contracts."""
import os
from pathlib import Path
import re
import signal
import subprocess
from tempfile import TemporaryFile

from tools.semantic_lease_kernel_migration import boot_dispatcher as B, g3_journal as J, migration as M
from tools.semantic_provider_r3 import compose as C

from .driver import atomic, read, reference, require


SCRIPTS = {
    "operate": "operate-semantic-provider-r3.py",
    "migration": "migrate-semantic-lease-kernel.py",
    "issue": "issue-semantic-provider-operation-authorization.py",
    "upgrade": "upgrade-semantic-provider-r3.py",
    "site": "compose-semantic-lease-kernel-g3.py",
}


def options(**values):
    return [part for key, value in values.items() for part in ("--" + key.replace("_", "-"), str(value))]


def binding_args(**refs):
    return [part for key, ref in refs.items()
            for part in options(**{key: ref["path"], key + "_sha256": ref["sha256"]})]


class Commands:
    def __init__(self, window, lock_fd):
        self.window, self.lock_fd = window, lock_fd

    def run(self, argv, *, capture=None, allow_held=False, before_open=False):
        left = self.window.remaining(before_open=before_open)
        # timeout owns the deadline even if the driver dies before wait() returns.
        args = ["/usr/bin/timeout", "--signal=KILL", f"{left:.6f}", *map(str, argv)]
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "GIT_ALLOW_PROTOCOL": "",
               "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        with (TemporaryFile() if capture is None else capture.open("xb+")) as output:
            if capture is not None:
                B.sync(capture.parent)
            with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                  env=env, start_new_session=True, pass_fds=(self.lock_fd,)) as process:
                try:
                    code = process.wait(timeout=self.window.remaining(before_open=before_open))
                except BaseException:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    raise
            if capture is not None:
                os.fsync(output.fileno())
            output.seek(0)
            raw = output.read(8_388_609)
        require(len(raw) <= 8_388_608, "CONTROLLER_OUTPUT_BOUND")
        self.window.remaining(before_open=before_open)
        if allow_held and code == 1:
            value = B.document(raw)
            require(value["status"] == "HELD", "CONTROLLER_EXIT_UNPROVEN")
        else:
            require(code == 0, "CONTROLLER_EXIT_UNPROVEN")
        return raw


def responses(folder):
    for path in sorted(folder.glob("call-*.json")):
        raw = B.private(path)
        # Stdout is a single LF-terminated document from every effect CLI.
        # A partial write is retained and cannot attest a completed response.
        if raw.endswith(b"\n"):
            value = B.document(raw)
            require(isinstance(value, dict), "CONTROLLER_RESPONSE_FORMAT")
            yield path, value


def plan_body(kind, plan):
    body = dict(plan)
    require(body.pop("status") == "PLAN_READY", "CONTROLLER_PLAN_STATUS")
    digest = body.pop("planSha256")
    extras = {"migration": ("doNotRerunApply", "containerLifecycleOperations"),
              "operate": ("doNotRerunApply", "lastObservation"),
              "upgrade": ("doNotRerunApply", "switchOutcome"), "issue": ()}
    for key in extras[kind]:
        body.pop(key, None)
    if kind == "migration":
        M.validate_plan({**body, "planSha256": digest})
    else:
        require(digest == B.digest(body), "CONTROLLER_PLAN_DIGEST")
    return body if kind == "issue" else {**body, "planSha256": digest}


def verify_delivery(receipt, pin, parent):
    tree = B.safe(receipt["delivery"])
    binding = receipt["deliveryManifest"]
    manifest = read(binding)
    require(tree == parent / pin and Path(binding["path"]) == tree / "delivery-manifest.json"
            and manifest["schema"] == "ouf.r3-g3-delivery/v1" and manifest["commit"] == pin,
            "DELIVERY_BINDING")
    expected = {Path(binding["path"])}
    for row in manifest["files"]:
        name = Path(row["path"])
        require(not name.is_absolute() and ".." not in name.parts, "DELIVERY_PATH")
        expected.add(tree / name)
        B.private(tree / name, row["sha256"])
    directories = {p for leaf in expected for p in leaf.parents if tree in p.parents}
    require(len(expected) == len(manifest["files"]) + 1
            and set(tree.rglob("*")) == expected | directories, "DELIVERY_CLOSURE")
    for folder in {tree, *directories}:
        J.private_directory(B, folder)
    return tree


def pinned_tool(commands, checkout, pin):
    def blob(name):
        return commands.run(["git", "--no-replace-objects", "-C", checkout, "show", f"{pin}:{name}"],
                            before_open=True)
    seal = B.document(blob("tests/fixtures/r3-g3-delivery-tool-sha256.json"))
    for name in ("ops/vps/r3-g3-delivery.py", "ops/vps/r3-g3-delivery.sh", "ops/vps/r3-g3-delivery.sources"):
        path = checkout / name
        B.ancestors(path)
        require(not path.is_symlink() and B.sha(path.read_bytes()) == seal[name], "DELIVERY_TOOL_SEAL")
    return blob


def compose_transition(source, site, directory, body, issued_at):
    work = Path(body["bindings"]["claim"])
    plan = work / "plan.json"
    stage = work / "staged.json"
    stored = B.document(B.private(plan))
    M.validate_plan(stored)
    target = B.document(B.private(stage))
    require(stored == body and target["planSha256"] == body["planSha256"], "TRANSITION_STAGE_BINDING")
    old = read(site["baseInputs"])
    data, sources = old["files"], old["sources"]
    settings = read(data["settings"])
    for key in C.MIGRATION_INPUTS | {"coordinationJournal"}:
        data.pop(key, None)
    owner = {"path": target["ownerPath"], "sha256": target["ownerSha256"]}
    require(read(owner) == target["owner"], "TRANSITION_OWNER_CHANGED")
    settings["coordinatorBinding"] = owner
    atomic(directory / "settings.json", settings)
    data.update(settings=reference(directory / "settings.json"), coordinator=owner,
                leaseTransitionPlan=reference(plan), leaseTransitionStage=reference(stage))
    _, required = C.transition_inputs(C.DATA_INPUTS_V25)
    auth = "tools/semantic_provider_operation/authorization.py"
    sources = {key: sources[key] if key in sources and key != auth else reference(source / key)
               for key in sorted(required)}
    require(C.input_set(data, sources), "TRANSITION_INPUT_SET")
    for item in [*data.values(), *sources.values()]:
        B.private(item["path"], item["sha256"])
    path = directory / "transition-inputs.json"
    atomic(path, {"schema": old["schema"], "files": data, "sources": sources})
    return {"inputs": reference(path), "issuedAt": issued_at}

