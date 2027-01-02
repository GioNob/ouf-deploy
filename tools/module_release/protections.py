"""One Engine policy for the API, CLI and reconciliation of a new installation."""
import json

from .contract import require

# pids, whole CPUs (0 leaves scheduling to the host), extra capabilities.
# initdb runs through gosu. Root hands the cluster to postgres, traverses
# its private directory and writes the two authentication files there.
POLICY = {
    "postgres": (512, 0, ("CHOWN", "DAC_OVERRIDE", "SETGID", "SETUID")),
    "semantic": (512, 2, ()),
    "onboarding": (512, 0, ()),
    "ingestion": (512, 0, ()),
    "udp": (512, 0, ()),
    "mcp": (512, 0, ()),
    "storage": (256, 2, ()),
    "gateway": (256, 0, ()),
    "public": (256, 0, ()),
    # The official binary carries this file capability: without it the kernel refuses the start.
    "caddy": (128, 1, ("NET_BIND_SERVICE",)),
    "iam": (512, 0, ()),
    "control": (512, 0, ()),
    "m8": (256, 0, ()),
    "etcd": (256, 0, ()),
    "ingestion-acquisition-reader": (128, 0, ()),
    "udp-acquisition-reader": (128, 0, ()),
}


def host(role, memory):
    require(role in POLICY and type(memory) is int and memory > 0, "CONTAINER_POLICY_REQUIRED")
    pids, cpus, capabilities = POLICY[role]
    result = dict(Memory=memory, MemorySwap=memory, PidsLimit=pids,
                  SecurityOpt=["no-new-privileges"], CapDrop=["ALL"],
                  LogConfig=dict(Type="json-file", Config={"max-size": "10m", "max-file": "5"}))
    if capabilities:
        result.update(CapAdd=list(capabilities))
    if cpus:
        result.update(NanoCpus=cpus * 10**9)
    if role == "postgres":
        result.update(ShmSize=256 << 20)
    return result


def cli(role, memory):
    spec = host(role, memory)
    args = ["--memory", str(memory), "--memory-swap", str(memory),
            "--pids-limit", str(spec["PidsLimit"]), "--security-opt", spec["SecurityOpt"][0],
            "--cap-drop", spec["CapDrop"][0], "--log-driver", spec["LogConfig"]["Type"]]
    for cap in spec.get("CapAdd", ()):
        args.extend(["--cap-add", cap])
    for key, value in spec["LogConfig"]["Config"].items():
        args.extend(["--log-opt", key+"="+value])
    if "NanoCpus" in spec:
        args.extend(["--cpus", str(spec["NanoCpus"] // 10**9)])
    if "ShmSize" in spec:
        args.extend(["--shm-size", str(spec["ShmSize"])])
    return args


def check_cli(role, args):
    require(args.count("--memory") == 1, "CONTAINER_POLICY_REQUIRED")
    start = args.index("--memory")
    memory = int(args[start+1])
    expected = cli(role, memory)
    protected = set(expected[::2]) | {"--cap-add", "--privileged", "--device", "--gpus",
                                     "--cpus", "--shm-size", "-m", "--memory-swappiness"}
    rest = args[:start] + args[start+len(expected):]
    require(args[start:start+len(expected)] == expected
            and not any(arg.partition("=")[0] in protected for arg in rest),
            "CONTAINER_PROTECTION_DRIFT")
    return memory


def normalized(actual):
    result = dict(actual)
    if result.get("SecurityOpt") == ["no-new-privileges:true"]:
        result["SecurityOpt"] = ["no-new-privileges"]
    # The Docker CLI adds the prefix, the Engine API keeps the name as it was sent.
    if result.get("CapAdd"):
        result["CapAdd"] = sorted(name.removeprefix("CAP_") for name in result["CapAdd"])
    return result


def verify(role, memory, actual):
    want = host(role, memory)
    got = normalized(actual)
    require(not got.get("Privileged") and not got.get("Devices") and not got.get("DeviceRequests")
            and (got.get("CapAdd") or []) == want.get("CapAdd", [])
            and all(got.get(k) == v for k, v in want.items()), "CONTAINER_PROTECTION_DRIFT")
    return got


def inspect(docker, role, memory, cid):
    # Never request Config.Env or the full inspect document.
    actual = json.loads(docker("inspect", "--type", "container", "-f", "{{json .HostConfig}}", cid))
    return verify(role, memory, actual)
