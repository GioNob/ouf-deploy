"""Private routing projection. The preliminary batch grants no install authority."""
import hashlib
import re

from tools.module_release import contract
from . import Invalid
from .generate import canonical, digest


RESERVED = {"self-hosted", "linux", "windows", "macos", "x64", "x86", "arm", "arm64"}


def require(ok, field="$"):
    if not ok:
        raise Invalid("RUNNER_BINDING", field)


def binding(host):
    """Common to the C4 projection and the custodian's single-host seed."""
    for key in ("runnerLabel", "runnerName"):
        require(contract.matches(contract.NAME, host[key]), "$.hosts.*." + key)
    require(host["runnerLabel"].lower() not in RESERVED, "$.hosts.*.runnerLabel")
    require(contract.valid_repository(host["runnerRepository"]), "$.hosts.*.runnerRepository")
    require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", host["runnerAccount"])
            and host["runnerAccount"] not in ("root", "nobody"), "$.hosts.*.runnerAccount")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.service", host["runnerUnit"]),
            "$.hosts.*.runnerUnit")
    return {k: host[k] for k in ("runnerAccount", "runnerRepository", "runnerUnit",
                                 "runnerLabel", "runnerName")} | {"directory": host["paths"]["runner"]}


def routes(batch, preliminary_sha256):
    """Return canonical private bytes for intent only. Pin separately by SHA-256."""
    try:
        plan = batch["plan"]
        pins = plan["projectionsSha256"]
        commit = plan["inputs"]["deployCommit"]
        require(plan["contract"] == "ouf.site-plan.v1" and plan["status"] == "PLANNED"
                and plan["applicable"] is False and plan["checks"]["crossValidation"] == "VERIFIED"
                and digest(plan) == batch["preliminarySha256"] == preliminary_sha256
                and batch["hosts"].keys() == pins.keys() and pins)
        hosts = []
        labels, names, instances, repositories = set(), set(), set(), set()
        for key, local in sorted(batch["hosts"].items()):
            policy, modules = local["policy"], local["modules"]
            require(policy["hostId"] == key and policy["release"]["deployCommit"] == commit
                    and digest(policy) == pins[key]["policy"]
                    and {i: digest(m) for i, m in modules.items()} == pins[key]["modules"])
            host = policy["host"]
            require({"runner", "a2"} <= set(host["roles"]), "$.hosts.*.roles")
            cfg = binding(host)
            label, name = cfg["runnerLabel"], cfg["runnerName"]
            require(label.lower() not in labels and name.lower() not in names, "$.hosts")
            labels.add(label.lower())
            names.add(name.lower())
            repositories.add(cfg["runnerRepository"])
            local_ids = {}
            for instance, spec in sorted(modules.items()):
                module = spec["module"]
                require(contract.matches(contract.NAME, instance) and contract.matches(contract.NAME, module)
                        and instance not in instances and module not in local_ids.values(), "$.modules")
                instances.add(instance)
                local_ids[instance] = module
            if local_ids:
                hosts.append({"label": label, "runnerSha256": hashlib.sha256(name.encode()).hexdigest(),
                              "instances": local_ids})
        require(len(repositories) == 1 and instances == set(plan["order"]) and instances)
        return canonical({"contract": "ouf.install-routes.v1", "repository": repositories.pop(),
                          "deployCommit": commit, "hosts": hosts})
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        raise Invalid("RUNNER_BINDING") from None
