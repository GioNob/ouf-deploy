"""D-141. A2 confirms an already quiet frame. Only Semantic reconciles unfinished work."""
from enum import Enum, auto
import hashlib
from itertools import count
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import subprocess
import time
from urllib.parse import unquote

from gated_creation_plan import ENTRY, RELEASED_ENTRY, released_environment
from mandate import Held, digest, need
from module_release.contract import Held as EngineHeld
from module_release.docker import Docker
import semantic_database as database
from semantic_t2_install_books import (STEP_A, STEP_B, channel_source, check_configtree, check_drain_observation,
                                       check_credential_paths, check_java_keys, competing_property, credential_file, drain_profile, drained_file,
                                       check_image_side, evidence_digest, image_pair, row_bytes, row_mounts, sql_rows, unique)
from store import read, save


HELD = "SEMANTIC_DISCOVERY_DRAIN_HELD"
URGENT = "SEMANTIC_DISCOVERY_URGENT_RETURN_REQUIRED"
GENERATION = "SEMANTIC_DISCOVERY_GENERATION_DRIFT"


BEGIN_FILES = {"discovery-begin.claim", "discovery-begin.receipt"}


MATERIALS = "SEMANTIC_DISCOVERY_MATERIALS_DRIFT"
CALCULATOR = "SEMANTIC_DISCOVERY_CALCULATION_HELD"
HARNESS = "discovery-digest.jar"
INPUT_POLICY = "ouf.discovery.materials.v5"
RESERVED = ("java.", "jdk.", "sun.", "user.", "os.", "file.", "line.", "path.", "loader.", "spring.boot.loader.")
ENV_REFERENCE = re.compile(r"([A-Za-z_][A-Za-z0-9_.-]*)(?=[:}])")
JAVA_OPTIONS = ("JDK_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")
KERNEL_ROOTS = {("proc",), ("dev",), ("sys",)}
REMOTE_URL = re.compile(r"(?:jdbc:)?(?!file:)[a-z][a-z0-9+.-]*://[^\s/?#]+(?:[/?#]\S*)?", re.I)
LOCAL_FILE_URL = re.compile(r"file:(?://)?(/[A-Za-z0-9_./-]*)", re.I | re.ASCII)
JAVA_LOCATORS = {"java.security.properties", "java.security.policy", "java.security.auth.login.config",
                 "java.util.logging.config.file", "java.security.krb5.conf"}


def material_check(condition, _code):
    need(condition, MATERIALS)


def check_placeholders(value, names, properties, *, pending=None):
    """D-144, Vincolo del sito. Check even unused defaults before resolution."""
    need("#{" not in value, MATERIALS)
    for start in re.finditer(r"\$\{", value):
        key = ENV_REFERENCE.match(value, start.end())
        need(key and value.find("}", key.end()) >= 0, MATERIALS)
        name = key[1]
        if "." in name:
            need(not name.startswith(RESERVED) and name not in properties, MATERIALS)
            if name not in names:
                # Only Boot can select active documents inside the pinned image.
                need(pending is not None, MATERIALS)
                pending.add(name)
        else:
            need(name in names or name not in properties, MATERIALS)


def calculator_command(inputs_only):
    return ["-XX:MaxRAMPercentage=75", "-Dloader.path=/" + HARNESS,
            "-Dloader.main=it.comune.trieste.ouf.semantic.adapters.discovery.DiscoveryDigest"
            + ("$Inputs" if inputs_only else ""),
            "-cp", "/app/application.jar", "org.springframework.boot.loader.launch.PropertiesLauncher"]


def credential_paths(entries, mounts):
    """Map declarations without touching the files, including on the way back."""
    for key, value in entries.items():
        if not credential_file(key):
            continue
        path = PurePosixPath(value)
        need(re.fullmatch(r"/[A-Za-z0-9_./-]+", value) and normalized_absolute(value)
             and path.parts[1:2] not in KERNEL_ROOTS, MATERIALS)
        sources = [Path(m["Source"]).joinpath(*path.relative_to(m["Destination"]).parts)
                   for m in mounts if path.is_relative_to(m["Destination"]) and m["RW"] is False]
        need(len(sources) == 1, MATERIALS)
        yield sources[0]


def source_credentials(model, config, mounts):
    # A new reference can select a file on an existing bind, even via a
    # different destination. Never require a B-only bind to exist on return.
    if model.get("roles") != STEP_B:
        return set()
    extra = model["additions"]
    entries = dict(entry.split("=", 1) for entry in config["Env"])
    entries.update(extra["env"])
    _, projected = row_mounts(dict(HostConfig={}, Mounts=mounts), extra, need)
    return {path for path in credential_paths(entries, projected)
            if any(path.is_relative_to(m["Source"]) for m in mounts)}


def check_inputs(config, env, mounts, *, pending=None, references=None):
    entries = dict(entry.split("=", 1) for entry in env)
    # A dotted ENV key is never a configuration definition.
    names = {key for key in entries if "." not in key}
    tree = None
    if "SPRING_CONFIG_IMPORT" in entries:
        tree = channel_source(entries["SPRING_CONFIG_IMPORT"], True, mounts, material_check)
        check_configtree(tree, material_check, names=names)
    # Collect the entire -D namespace first, including definitions after a reference.
    entry = config.get("Entrypoint") or []
    cmd = config.get("Cmd") or []
    jvm = []
    properties = set()
    decoded = []

    def remember(key, value):
        properties.add(key)
        decoded.append(value)
        if references is not None:
            references.include(value, key)

    for key in JAVA_OPTIONS:
        value = entries.get(key, "")
        try:
            jvm.extend(shlex.split(value))
        except ValueError:
            raise Held(MATERIALS) from None
    if references is not None:
        references.launch(config, entries, cmd if entry == ENTRY else entry + cmd, jvm, mounts)
    protected = references.protected if references is not None else set()
    if entries.get("OUF_SEM_ROW_MODEL_ENABLED") == "true" or any(
            credential_file(k) and k.startswith(("OUF_SEM_ROW_MODEL_", "OUF_SEMANTIC_ROWMODEL_")) for k in entries):
        protected.update(credential_paths(entries, mounts))
    options = entry + cmd + jvm + calculator_command(False)
    argfiles = [channel_source(token, False, mounts, material_check) for token in options if token.startswith("@")]
    check_credential_paths(protected, argfiles, tree, material_check)
    for path in argfiles:
        if references is not None:
            # The subsequent byte commitment must cover this very parse.
            references.argfiles.setdefault(path, path.lstat())
        check_java_keys(path, material_check, inspect_property=remember)
    for token in options:
        if token.startswith("-D"):
            properties.add(token[2:].partition("=")[0])
    for value in [*env, *options, *names, *decoded]:
        check_placeholders(value, names, properties, pending=pending)
    return tree, names, properties


def normalized_absolute(value):
    # Check spelling before PurePosixPath can hide '.' or repeated slashes.
    path = PurePosixPath(value)
    return (path.root == "/" and ".." not in path.parts
            and value in (str(path), str(path) + "/"))


class MaterialReferences:
    """Collect container locators only. No opacity decision during parsing."""

    def __init__(self):
        self.paths = set()
        self.credentials = set()
        self.protected = set()
        self.argfiles = {}
        self.closed = False

    def include(self, value, key=""):
        value = value.strip()
        if "${" in value or "\\" in value:
            self.closed = False
        if REMOTE_URL.fullmatch(value):
            # The resource is remote, but a driver parameter can name a local file.
            for part in re.split("[?&;#]", value)[1:]:
                name, sep, setting = part.partition("=")
                self.include(unquote(setting if sep else name), name if sep else "")
            return
        if value.lower().startswith("file:"):
            # Java can discard a fragment or decode the path before opening it.
            # Accept only literal file:/ and file:/// paths, without authority.
            literal = LOCAL_FILE_URL.fullmatch(value)
            if not literal or not normalized_absolute(literal[1]):
                self.closed = False
                return
            value = literal[1]
        # A relative store can be an image symlink even without a slash.
        if value and not value.startswith("/") and (key in JAVA_LOCATORS or key.lower().endswith(
                ("truststore", "keystore", "_file", "_path", "_directory", ".file", ".path", ".directory"))):
            self.closed = False
        if "/" not in value:
            return
        if any(c in value for c in "%*?[]") or any(char.isspace() for char in value):
            self.closed = False
        # Include the literal too: separators are legal in a POSIX filename.
        for part in [value, *re.split(r"[:,;=]", value)]:
            if not normalized_absolute(part):
                self.closed = False
                return
            self.paths.add(PurePosixPath(part))

    def launch(self, config, entries, java, jvm, mounts):
        self.closed = bool(java and java[0] == "java" and java[-2:-1] == ["-jar"])
        cwd = PurePosixPath(config["WorkingDir"])
        destinations = [PurePosixPath(m["Destination"]) for m in mounts]
        if (not normalized_absolute(config["WorkingDir"]) or cwd.parts[1:2] in KERNEL_ROOTS or
                any(dest.is_relative_to(cwd) or cwd.is_relative_to(dest)
                    or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(dest)) for dest in destinations)):
            self.closed = False
        for key, value in entries.items():
            if key == "SPRING_CONFIG_IMPORT":
                self.include(value.removeprefix("configtree:"))
            elif key == "PATH":
                for directory in value.split(":"):
                    if not normalized_absolute(directory):
                        self.closed = False
                    self.include(directory)
            elif key in JAVA_OPTIONS:
                continue
            elif re.sub("[^A-Z0-9]", "", key.upper()).startswith(("SPRINGCONFIG", "SPRINGAPPLICATIONJSON")):
                self.closed = False
            elif credential_file(key):
                if (re.fullmatch(r"/[A-Za-z0-9_./-]+", value) and normalized_absolute(value)
                        and PurePosixPath(value).parts[1:2] not in KERNEL_ROOTS):
                    self.credentials.add(PurePosixPath(value))
                elif value:
                    self.closed = False
            else:
                self.include(value, key)
        # Only the image launcher operand is exempt from path resolution.
        # An identical string in a property is still a configuration locator.
        if self.closed:
            jar = PurePosixPath(java[-1])
            if jar.parent != cwd or jar.suffix != ".jar" or not normalized_absolute(java[-1]):
                self.include(java[-1])
        for option in [*java[1:-2], *jvm]:
            if option.startswith("@"):
                self.include(option[1:])
            elif option.startswith("-D"):
                name, _, value = option[2:].partition("=")
                if competing_property(name):
                    self.closed = False
                self.include(value, name)
            elif not option.startswith("-XX:MaxRAMPercentage="):
                self.closed = False


def classify(refs, bindings, files):
    """Pure: project all uses onto canonical host paths, including nested binds."""
    if not refs.closed:
        return frozenset()
    required = set()
    for path in refs.paths:
        # A disjoint absolute path belongs to the qualified, digest-pinned
        # image. Kernel aliases can still redirect into any mount.
        if path.parts[1:2] in KERNEL_ROOTS:
            return frozenset()
        for dest, source in bindings.items():
            if path.is_relative_to(dest):
                required.add(source.joinpath(*path.relative_to(dest).parts))
            elif dest.is_relative_to(path):
                required.add(source)

    opaque, bound = set(), set()
    for dest, source in bindings.items():
        mixed = any(p.is_relative_to(source) for p in required)
        for relative, info in files[dest].items():
            if not stat.S_ISREG(info.st_mode):
                continue
            path = source / relative
            if dest.parts[1:2] in KERNEL_ROOTS or any(path.is_relative_to(p) for p in required):
                bound.add(path)
                continue
            if (not mixed and path != source) or dest.joinpath(*relative.parts) in refs.credentials:
                opaque.add(path)
            else:
                bound.add(path)
    return frozenset(opaque - bound)


def stable_metadata(info):
    return info.st_mode, info.st_uid, info.st_gid


def unchanged(before, after):
    return (os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns
            and before.st_mtime_ns == after.st_mtime_ns and before.st_size == after.st_size)


class UnstableRead(Exception):
    """An incomplete observation cannot count towards a stable pair."""


def inventory(base):
    entries = {}

    def visit(path):
        info = path.lstat()
        entries[path.relative_to(base)] = info
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir()):
                visit(child)
        else:
            need(stat.S_ISREG(info.st_mode), MATERIALS)

    visit(base)
    return entries


def read_material(path, before, *, property_value=False):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        need(os.path.samestat(before, os.fstat(stream.fileno())), MATERIALS)
        if property_value:
            return stream.read()
        return hashlib.file_digest(stream, "sha256").hexdigest()


def collect_tree(tree, names, properties, pending, refs, bindings, files):
    """Read each property once and use exactly those bytes in the commitment."""
    hashes = {}
    if tree is None:
        return hashes
    for dest, source in bindings.items():
        for relative, info in files[dest].items():
            path = source / relative
            if tree in path.parents and stat.S_ISREG(info.st_mode) and path not in hashes:
                data = read_material(path, info, property_value=True)
                value = data.decode("utf-8", "surrogateescape")
                check_placeholders(value, names, properties, pending=pending)
                refs.include(value, ".".join(path.relative_to(tree).parts))
                hashes[path] = hashlib.sha256(data).hexdigest()
    return hashes


def content_identity(base, entries, source, opaque, hashes):
    """Use the host classification for the corresponding process view too."""
    result = {}
    for relative, info in entries.items():
        value = None
        if stat.S_ISREG(info.st_mode) and source / relative not in opaque:
            path = base / relative
            value = hashes[path] if path in hashes else read_material(path, info)
        result[relative.as_posix()] = [*stable_metadata(info), value]
    return digest(result)


def validate_view(base, entries, source, opaque):
    # Recheck all materials after both views have been read, even the first
    # child of a mixed directory on the last pass. Check parents last.
    for relative, before in reversed(entries.items()):
        after = (base / relative).lstat()
        if stable_metadata(before) != stable_metadata(after):
            raise UnstableRead
        if stat.S_ISDIR(before.st_mode) or source / relative not in opaque:
            if not unchanged(before, after):
                raise UnstableRead


def configuration_frame(config, mounts, image):
    return checked_configuration(config, mounts, image)[0]


def checked_configuration(config, mounts, image, *, pending=None, references=None):
    """The same complete Docker inputs for review, calculation and the incoming gate."""
    env = config["Env"]
    names = set()
    for entry in env:
        name, sep, _ = entry.partition("=")
        need(name and sep and name not in names and "\0" not in entry, MATERIALS)
        names.add(name)
    need(PurePosixPath(config["WorkingDir"]).is_absolute() and config["User"], MATERIALS)
    destinations = set()
    for mount in mounts:
        dest = PurePosixPath(mount["Destination"])
        source = Path(mount["Source"])
        need(dest.root == "/" and str(dest) == mount["Destination"] and ".." not in dest.parts
             and dest not in destinations and source.is_absolute() and ".." not in source.parts
             and source.resolve(strict=True) == source and type(mount["RW"]) is bool
             and mount["Type"] in ("bind", "volume"), MATERIALS)
        # A mount cannot replace either executable or hide another reviewed tree.
        for jar in (PurePosixPath("/app/application.jar"), PurePosixPath("/" + HARNESS)):
            need(dest != jar and dest not in jar.parents and jar not in dest.parents, MATERIALS)
        destinations.add(dest)
    need(all(destinations.isdisjoint(dest.parents) for dest in destinations), MATERIALS)
    effective = released_environment(env)
    frame = dict(Image=image, Env=effective, WorkingDir=config["WorkingDir"], User=config["User"],
                 Mounts=sorted(mounts, key=lambda mount: mount["Destination"]))
    return frame, check_inputs(config, effective, mounts, pending=pending, references=references)


def material_observation(config, mounts, image, harness_sha, root, pending, protected=()):
    refs = MaterialReferences()
    refs.protected.update(protected)
    frame, channels = checked_configuration(config, mounts, image, pending=pending, references=refs)
    bindings = {PurePosixPath(m["Destination"]): Path(m["Source"]) for m in frame["Mounts"]}
    host = {dest: inventory(source) for dest, source in bindings.items()}
    for path, before in refs.argfiles.items():
        need(unchanged(before, path.lstat()), MATERIALS)
    hashes = collect_tree(*channels, pending, refs, bindings, host)
    opaque = classify(refs, bindings, host)
    # v5 falls back to bytes on ambiguity. A credential declared by B
    # must instead be rejected before attempting to open it.
    need(refs.protected <= opaque, MATERIALS)

    contents = {}
    views = []
    for dest, source in bindings.items():
        entries = host[dest]
        if root is not None:
            live = root.joinpath(*dest.parts[1:])
            actual = inventory(live)
        contents[str(dest)] = content_identity(source, entries, source, opaque, hashes)
        views.append((source, entries, source))
        if root is not None:
            # Never reuse host hashes for the process: a bind may retain an old inode.
            if content_identity(live, actual, source, opaque, {}) != contents[str(dest)]:
                raise UnstableRead
            views.append((live, actual, source))
    for view in views:
        validate_view(*view, opaque)
    return {"policy": INPUT_POLICY, "activeReferences": sorted(pending or ()),
            "dockerEnv": list(config["Env"]), "frame": frame,
            "entrypoint": config.get("Entrypoint"), "cmd": config.get("Cmd"),
            "harnessSha256": harness_sha, "contents": contents}


MATERIAL_PASSES = 9
MATERIAL_PAUSE = 0.250
GATE_RETRY_PAUSE = 0.025


def material_frame(config, mounts, image, harness_sha, *, root=None, pending=None, expected=None, deadline=None,
                   protected=()):
    """Establish a pin from a stable pair, or confirm an existing pin in one complete observation."""
    previous = None
    gated = expected is not None and deadline is not None
    pause = GATE_RETRY_PAUSE if gated else MATERIAL_PAUSE
    for attempt in count() if gated else range(MATERIAL_PASSES):
        if attempt:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= pause:
                    break
            time.sleep(pause)
        need(deadline is None or time.monotonic() < deadline, MATERIALS)
        current = None if pending is None else set(pending)
        try:
            frame = material_observation(config, mounts, image, harness_sha, root, current, protected)
        except (FileNotFoundError, UnstableRead):
            previous = None
            continue
        matches = previous == frame if expected is None else digest(frame) == expected
        if matches:
            need(deadline is None or time.monotonic() < deadline, MATERIALS)
            if pending is not None:
                pending.update(current)
            return frame
        previous = frame
    raise Held(MATERIALS)


def materials(config, mounts, image, harness_sha, *, root=None, expected=None, deadline=None, protected=()):
    return digest(material_frame(config, mounts, image, harness_sha, root=root, pending=set(),
                                 expected=expected, deadline=deadline, protected=protected))


def readonly_mount(mount):
    # Recreate named volumes by name, never populate them from the calculator image.
    spec = dict(Type=mount["Type"], Source=mount["Source"], Target=mount["Destination"], ReadOnly=True)
    if mount["Type"] == "volume":
        spec.update(Source=mount["Name"], VolumeOptions={"NoCopy": True})
    elif mount.get("Propagation"):
        spec["BindOptions"] = {"Propagation": mount["Propagation"]}
    return spec


def calculator_request(runtime, harness, *, inputs_only=False, gated=False):
    frame = dict(runtime)
    jar = "/" + HARNESS
    bindings = [readonly_mount(m) for m in frame.pop("Mounts")]
    bindings.append(dict(Type="bind", Source=str(harness), Target=jar, ReadOnly=True))
    # Engine JSON preserves even multiline ENV and never exposes it in argv.
    # Use the image's own /bin/sh for gated launches (e.g. PWD and export
    # handling). No wait or signal in the isolated calculator.
    entry = [*RELEASED_ENTRY, "java"] if gated else ["java"]
    return dict(frame, Entrypoint=entry, Cmd=calculator_command(inputs_only),
        HostConfig=dict(NetworkMode="none", ReadonlyRootfs=True, CapDrop=["ALL"],
                        SecurityOpt=["no-new-privileges"], LogConfig={"Type": "none"}, Mounts=bindings))


def check_calculator(doc, request, runtime, harness):
    """Compare CREATE's actual result directly with the reviewed inputs before START."""
    cfg, host = doc["Config"], doc["HostConfig"]
    need(doc["State"]["Status"] == "created" and cfg["Image"] == doc["Image"]
         and cfg["Entrypoint"] == request["Entrypoint"] and cfg["Cmd"] == request["Cmd"]
         and host["NetworkMode"] == "none" and host["ReadonlyRootfs"] is True
         and host["CapDrop"] == ["ALL"] and not host.get("CapAdd") and not host["Privileged"]
         and host["SecurityOpt"] == ["no-new-privileges"] and host["LogConfig"]["Type"] == "none",
         CALCULATOR)
    # Docker reports access separately as RW. Mode can be empty for API Mounts.
    # Only the read-only harness may be added to the runtime mount set.
    jar = dict(Type="bind", Source=str(harness), Destination="/" + HARNESS, RW=False, Propagation="rprivate")
    expected = dict(runtime, Mounts=sorted([*runtime["Mounts"], jar], key=lambda m: m["Destination"]))
    actual = dict(Image=doc["Image"], Env=cfg["Env"], WorkingDir=cfg["WorkingDir"], User=cfg["User"],
                  Mounts=sorted(doc["Mounts"], key=lambda m: m["Destination"]))
    need(all(m["RW"] is False and m.get("Mode", "") in ("", "ro") for m in actual["Mounts"]), CALCULATOR)
    expected["Mounts"] = [dict(m, RW=False, Mode="ro") for m in expected["Mounts"]]
    actual["Mounts"] = [dict(m, Mode="ro") for m in actual["Mounts"]]
    need(actual == expected, CALCULATOR)


def calculate(socket, image, harness, config, mounts, *, inputs_only=False, required=()):
    """Only START the checked, local image ID. Attach without retaining Java logs."""
    need(re.fullmatch(r"sha256:[0-9a-f]{64}", image) and harness.is_absolute(), CALCULATOR)
    pending = set(required)
    runtime, (_, names, properties) = checked_configuration(config, mounts, image, pending=pending)
    request = calculator_request(runtime, harness, inputs_only=inputs_only, gated=config.get("Entrypoint") == ENTRY)
    engine = Docker({"dockerSocket": socket})
    try:
        created = engine.api("POST", "/containers/create", request)
        cid = created["Id"]
        need(re.fullmatch("[0-9a-f]{64}", cid), CALCULATOR)
        try:
            doc = engine.inspect(cid)
            need(doc["Id"] == cid and not created.get("Warnings"), CALCULATOR)
            check_calculator(doc, request, runtime, harness)
            result = subprocess.run(["/usr/bin/docker", "--host", "unix://" + socket, "start", "-a", cid],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90)
        finally:
            engine.api("DELETE", "/containers/" + cid + "?force=1&v=1")
    except (EngineHeld, OSError, subprocess.TimeoutExpired, KeyError, TypeError, ValueError):
        raise Held(CALCULATOR) from None
    output = result.stdout.splitlines()
    need(b"D144-DENIED" not in output, MATERIALS)
    need(result.returncode == 0 and output.count(b"D144-CLOSED") == 1, CALCULATOR)
    # Reject Docker additions, exports lost in the shell and runtime-only -D names.
    supplied = {hashlib.sha256(name.encode()).hexdigest().encode() for name in names}
    system = {hashlib.sha256(name.encode()).hexdigest().encode() for name in properties}
    configured = set()
    for line in output:
        if line.startswith(b"D144-REF="):
            need(line.removeprefix(b"D144-REF=") in supplied, MATERIALS)
        if line.startswith(b"D144-DEFAULT="):
            key = line.removeprefix(b"D144-DEFAULT=")
            need(re.fullmatch(rb"[0-9a-f]{64}", key) and key not in supplied and key not in system, MATERIALS)
        if line.startswith(b"D144-CONFIG="):
            key = line.removeprefix(b"D144-CONFIG=")
            need(re.fullmatch(rb"[0-9a-f]{64}", key) and key not in system, MATERIALS)
            configured.add(key)
    need(all(hashlib.sha256(name.encode()).hexdigest().encode() in configured for name in pending), MATERIALS)
    lines = [line for line in output if line.startswith(b"D144=")]
    if inputs_only:
        need(not lines, CALCULATOR)
        return
    need(len(lines) == 1 and re.fullmatch(rb"D144=[0-9a-f]{64}", lines[0]), CALCULATOR)
    return lines[0][5:].decode("ascii")


def target_mounts(plan):
    origin = plan["template"]
    additions = plan["rowModel"].get("additions")
    if additions is None:
        return origin["Mounts"]
    host, mounts = row_mounts(origin, additions, need)
    need(digest(host) == digest(plan["request"]["HostConfig"]), MATERIALS)
    return mounts


def check_added_materials(model, inputs):
    for item in model.get("additions", {}).get("mounts", []):
        need(inputs["contents"][item["target"]] == item["sha256"], MATERIALS)


def harness_pin(model, side):
    if "imageChange" in model:
        return model["imageChange"][side]["harnessSha256"]
    return model["discoveryDrain"]["harnessSha256"]


def verify_target_materials(plan):
    """Repeat the B pin on the reviewed request just before drain and CREATE."""
    model = plan["rowModel"]
    if model["roles"] != STEP_B:
        return
    profile = model["discoveryDrain"]
    try:
        inputs = material_frame(plan["request"], target_mounts(plan), model["targetImage"],
                                harness_pin(model, "target"), pending=set(), expected=profile["targetMaterialsSha256"])
        check_added_materials(model, inputs)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError):
        raise Held(MATERIALS) from None


def reviewed_calculations(cfg, frame):
    model = frame["rowModel"]
    profile = model["discoveryDrain"]
    pair = model.get("imageChange")
    if pair is not None:
        image_pair(pair, need)
        for side, field in (("source", "predecessorImage"), ("target", "successorImage")):
            check_image_side(frame[field], pair[side], need)
            need(pair[side]["ci"]["imageId"] == model[side + "Image"], CALCULATOR)
    else:
        ci = frame["successorImage"]["ci"]
        need(ci["pullRequest"] == 88 and ci["sourceCommit"] == "2f3c3a8187feb2ef8684a9899316082d991caef0"
             and ci["imageId"] == model["targetImage"], CALCULATOR)
    site = cfg["semanticT2Base"]["releases"][str(model["origin"])]["site"]
    result = {}
    try:
        for side, config, mounts in (("source", frame["template"]["Config"], frame["template"]["Mounts"]),
                                     ("target", frame["request"], target_mounts(frame))):
            runtime_image = model[side + "Image"]
            image = runtime_image if pair else model["targetImage"]
            pin = harness_pin(model, side)
            harness = Path(site["path"]).with_name(side + "-" + HARNESS if pair else HARNESS)
            need(config["Image"] == runtime_image, MATERIALS)
            protected = source_credentials(model, config, mounts) if side == "source" else ()
            inputs = material_frame(config, mounts, runtime_image, pin, pending=set(),
                                    expected=profile[side + "MaterialsSha256"], protected=protected)
            if side == "target":
                check_added_materials(model, inputs)
            required = inputs["activeReferences"]
            sha = digest(inputs)
            need(sha == profile[side + "MaterialsSha256"], MATERIALS)
            if side == "source" and model["roles"] == STEP_A:
                # Only the image changes in A. The #85 projection must equal
                # the entire #88 input commitment, even across two reads.
                projected = dict(inputs, frame=dict(inputs["frame"], Image=image))
                need(digest(projected) == profile["targetMaterialsSha256"], MATERIALS)
            need(hashlib.sha256(row_bytes(harness, need, private=False)).hexdigest() == pin, CALCULATOR)
            if runtime_image != image:
                # The #88 projection cannot attest to the embedded #85 profile files.
                calculate(cfg["socket"], runtime_image, harness, config, mounts, inputs_only=True, required=required)
            local = calculate(cfg["socket"], image, harness, config, mounts, required=required)
            need(local == profile[side + "Digest"], CALCULATOR)
            need(sha == materials(config, mounts, runtime_image, pin, expected=sha, protected=protected)
                 and hashlib.sha256(row_bytes(harness, need, private=False)).hexdigest() == pin, MATERIALS)
            result[side] = {"localConfigurationDigest": local, "materialsSha256": sha}
    except (OSError, KeyError, TypeError, ValueError, RuntimeError):
        raise Held(MATERIALS) from None
    return result


def verify_materials(plan, side, doc, cid, *, pid=None, deadline=None):
    model = plan["rowModel"]
    profile = model["discoveryDrain"]
    try:
        need(doc["Id"] == cid and doc["Image"] == doc["Config"]["Image"] == model[side + "Image"], MATERIALS)
        if pid is not None:
            need(type(pid) is int and pid > 0 and doc["State"]["Pid"] == pid, MATERIALS)
        root = Path("/proc") / str(pid) / "root" if pid is not None else None
        protected = source_credentials(model, doc["Config"], doc["Mounts"]) if side == "source" else ()
        sha = materials(doc["Config"], doc["Mounts"], doc["Image"], harness_pin(model, side),
                        root=root, expected=profile[side + "MaterialsSha256"], deadline=deadline, protected=protected)
        need(sha == profile[side + "MaterialsSha256"] == plan["discoveryCalculations"][side]["materialsSha256"],
             MATERIALS)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError):
        raise Held(MATERIALS) from None


class State(Enum):
    NOT_STARTED = auto()
    BEGUN = auto()
    DRAIN_FAILED = auto()
    DRAINED = auto()
    STOPPED = auto()


def observation_run(root, proof):
    run = proof["run"]
    need(type(run) is str and re.fullmatch("[1-9][0-9]{0,20}", run), HELD)
    return root / run


class History:
    """Immutable milestones under the entrypoint lock. Run numbers only locate evidence."""
    def __init__(self, root, plan, role, *, home=None):
        self.root, self.plan, self.role = root, plan, role
        self.home = home
        self.model, self.site = plan["rowModel"], plan["rowSiteSha256"]
        self.roles = self.model["roles"]
        need(evidence_digest(self.site) and role in self.roles.values(), HELD)
        prefix = f"discovery-{self.site}-{role}-"
        self.begin = root / (prefix + "begin")
        self.failure = root / (prefix + "failed")
        self.stop = root / (prefix + "stopped")

    def origin(self):
        initial = read(self.begin)
        check_drain_observation(initial, self.role, self.model, self.site, "ACTIVE", need)
        run = observation_run(self.root, initial)
        plan = read(run / "plan")
        direction = "forward" if "successorImage" in plan else "return"
        claim = {"initial": initial, "maxSeconds": self.model["discoveryDrain"]["maxSeconds"]}
        # Older BEGIN receipts recorded the intermediate state. Neither format
        # proves DRAINED: that always requires the independent SQL reads.
        receipt = run / "discovery-begin.receipt"
        committed = {"planSha256": digest(claim), "result": {"generation": initial["generation"], "action": "BEGIN"}}
        previous = {**committed, "result": {"generation": initial["generation"], "state": "DRAINING"}}
        expected = plan["rowDatabase"]
        if ("imageChange" in self.model and direction == "forward" and expected != self.plan["rowDatabase"]):
            # A gated resume or a return can inherit the same pre-migration fence.
            pair = self.model["imageChange"]
            need(expected["rows"] == sql_rows(pair["target"])[:len(expected["rows"])] and expected["applied"] == len(expected["rows"]) >= len(pair["source"]["migrations"]), HELD)
            rows = sql_rows(pair["target"])
            count = self.plan["rowDatabase"]["applied"]
            need(type(count) is int and expected["applied"] <= count <= len(rows)
                 and ("successorImage" in self.plan or count == len(rows)), HELD)
            expected = dict(expected, rows=rows[:count], applied=count)
        need(plan["rowModel"] == self.model and plan["rowSiteSha256"] == self.site
             and plan["old"] == self.plan["old"] and expected == self.plan["rowDatabase"]
             and self.roles[direction] == self.role and initial["decision"] == digest(plan)
             and receipt.is_file() and (run / "discovery-begin.claim").is_file()
             and read(run / "discovery-begin.claim") == claim
             and read(receipt) in (committed, previous)
             and not (run / "discovery-begin.failure").exists(), HELD)
        return initial

    def failed(self, initial):
        failed = read(self.failure)
        check_drain_observation(failed, self.role, self.model, self.site, "DRAIN_FAILED", need)
        run = observation_run(self.root, failed)
        need(failed["decision"] == initial["decision"] and failed["generation"] == initial["generation"]
             and failed["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"]
             and read(run / "discovery-failed") == failed, HELD)
        return failed

    def authorization(self, initial, receipt):
        failed = self.failed(initial)
        need(self.role == STEP_A["return"] and type(receipt) is dict
             and receipt.keys() == {"failedRun", "stopProofSha256"} and receipt["failedRun"] == failed["run"]
             and evidence_digest(receipt["stopProofSha256"]), HELD)
        return {**receipt, "event": digest({"failure": failed, "stopProofSha256": receipt["stopProofSha256"]})}

    def inherited(self):
        need(self.role == self.roles["return"] and not self.begin.exists(), HELD)
        owner = History(self.root, self.plan, self.roles["forward"])
        need(owner.stop.is_file(), HELD)
        stopped = read(owner.stop)
        # Offline stop accounting has only the journal. Live transitions also
        # require the original book proof, even after a return was interrupted.
        if self.home is not None:
            raw = row_bytes(self.home / drained_file(owner.role), need)
            need(json.loads(raw, object_pairs_hook=unique) == stopped, HELD)
        return owner.validate(stopped)

    def validate(self, proof):
        check_drain_observation(proof, self.role, self.model, self.site, "DRAINED", need)
        run = observation_run(self.root, proof)
        need(read(run / "discovery-outgoing") == proof, HELD)
        initial = self.origin() if self.begin.exists() else self.inherited()
        need(proof["generation"] == initial["generation"] and proof["decision"] == initial["decision"]
             and proof["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"]
             and proof["urgent"] == self.failure.exists(), HELD)
        if proof["urgent"]:
            urgent = read(run / "discovery-urgent")
            receipt = {k: urgent[k] for k in ("failedRun", "stopProofSha256")}
            need(urgent["event"] == proof["urgentEvent"] and urgent == self.authorization(initial, receipt), HELD)
        return initial


def stop_evidence(directory, plan):
    """Only account for a complete BEGIN pair in its own run, including on replan."""
    files = {name for name in BEGIN_FILES if os.path.lexists(directory / name)}
    if "rowModel" not in plan:
        return None if files else {}
    try:
        direction = "forward" if "successorImage" in plan else "return"
        history = History(directory.parent, plan, plan["rowModel"]["roles"][direction])
        proof = read(directory / "discovery-outgoing")
        initial = history.validate(proof)
        need(proof["run"] == directory.name and files == (BEGIN_FILES if initial["run"] == directory.name else set()), HELD)
        evidence = {"begin": initial, "outgoing": proof}
        if proof["urgent"]:
            evidence["urgent"] = read(directory / "discovery-urgent")
        return {"discovery": evidence}
    except (Held, OSError, KeyError, ValueError, TypeError):
        return None


def frame_condition(initial):
    source = initial["databaseConfigurationDigest"]
    need(source == "LEGACY" or evidence_digest(source), HELD)
    return f"configuration_digest='{source}'"


def events(g, ref, urgent=None):
    need(type(g) is int and 0 <= g < 2**63 - 1 and evidence_digest(ref)
         and (urgent is None or evidence_digest(urgent)), HELD)
    def exists(action, decision):
        return f"""EXISTS (SELECT FROM ouf_sem.discovery_frame_event
            WHERE generation={g} AND action='{action}' AND decision_ref='{decision}')"""
    return exists("BEGIN", ref) + (" AND " + exists("URGENT", urgent) if urgent else "")


def status(db, oid, deadline):
    """One snapshot. Only V33 decides effective state, even when the poller has stopped."""
    need(re.fullmatch("[0-9]+", oid), HELD)
    return db.psql(f"""SELECT json_build_object(
        'state',s.state,'generation',s.generation,'urgent',s.urgent,
        'deadlineUs',(extract(epoch FROM s.deadline)*1000000)::bigint,
        'databaseConfigurationDigest',f.configuration_digest,
        'beginDecision',b.decision_ref,'urgentEvent',u.decision_ref)
      FROM ouf_sem.discovery_drain_status s
      JOIN ouf_sem.discovery_frame f ON f.generation=s.generation
      LEFT JOIN ouf_sem.discovery_frame_event b ON b.generation=s.generation AND b.action='BEGIN'
      LEFT JOIN ouf_sem.discovery_frame_event u ON u.generation=s.generation AND u.action='URGENT'
     WHERE (SELECT oid::text FROM pg_database WHERE datname=current_database())='{oid}'
       AND session_user=current_user
       AND (s.state='ACTIVE' OR (b.deadline=s.deadline AND b.configuration_digest=f.configuration_digest));""",
                   observe=True, deadline=deadline)


def confirm_if_quiet(proof):
    """Run after BEGIN under its exclusive fence, in a fresh READ COMMITTED statement."""
    # DiscoveryFrame.progress's ordinary final step. Evaluate the clock *after*
    # the full V33 predicate. No slot, job, lease or urgent recovery writes.
    sql = f"""UPDATE ouf_sem.discovery_frame SET state='DRAINED'
 WHERE generation={proof["generation"]} AND state='DRAINING' AND NOT urgent
   AND CASE WHEN ouf_sem.discovery_quiescent() THEN deadline>clock_timestamp() ELSE false END;"""
    if proof["role"] == STEP_A["forward"]:
        # #85 cannot progress a frozen frame. Roll back BEGIN too if quiet
        # was lost between preflight and the fence, or the deadline elapsed.
        sql += """
 IF NOT FOUND THEN RAISE EXCEPTION 'legacy drain unconfirmed'; END IF;"""
    return sql


def command(db, oid, proof, argument, guard, *, activation=None, urgent_event=None):
    """Fixed invoker SQL. Only checked integers and digests enter the commands."""
    g, ref = proof["generation"], proof["decision"]
    need(type(g) is int and 0 <= g < 2**63 - 1 and evidence_digest(ref)
         and re.fullmatch("[0-9]+", oid), HELD)
    locked = ""
    if activation is not None:
        need(evidence_digest(activation) and (argument == "LEGACY" or evidence_digest(argument)), HELD)
        call = f"activate_discovery_frame({g},'{argument}','{activation}')"
        urgent = "true" if proof["urgent"] else "false"
        need(proof["urgent"] == (urgent_event is not None), HELD)
        limit = proof["deadlineUs"]
        need(type(limit) is int and limit > 0 and proof["urgentEvent"] == urgent_event, HELD)
        condition = f"urgent={urgent} AND {frame_condition(proof)}"
        # Separate statement after FOR UPDATE for a fresh READ COMMITTED view.
        locked = f"""IF NOT EXISTS (SELECT FROM ouf_sem.discovery_drain_status
    WHERE generation={g} AND state='DRAINED' AND urgent={urgent}
      AND (extract(epoch FROM deadline)*1000000)::bigint={limit}
      AND {events(g, ref, urgent_event)}) THEN RAISE EXCEPTION 'drain drift'; END IF;"""
    else:
        need(type(argument) is int and 0 < argument < 2**31, HELD)
        call = f"begin_discovery_drain({g},{argument},'{ref}')"
        condition = "NOT urgent AND " + frame_condition(proof)
    db.guarded_commit(f"""BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path=pg_catalog,ouf_sem;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='10s';
DO $drain$ BEGIN
 IF (SELECT oid::text FROM pg_database WHERE datname=current_database()) IS DISTINCT FROM '{oid}'
    OR session_user <> current_user THEN RAISE EXCEPTION 'database drift'; END IF;
 PERFORM FROM ouf_sem.discovery_frame WHERE generation={g} AND {condition} FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'frame drift'; END IF;
 {locked}
 IF ouf_sem.{call} IS DISTINCT FROM true THEN RAISE EXCEPTION 'transition denied'; END IF;
 {confirm_if_quiet(proof) if activation is None else ""}
END $drain$;
""", guard)
    if activation is None:
        return {"generation": g, "action": "BEGIN"}
    return {"generation": g + 1, "state": "ACTIVE"}


def same_drain(first, second):
    need(all(first[k] == second[k] for k in ("generation", "decision", "urgent", "urgentEvent",
                                             "deadlineUs", "databaseConfigurationDigest")), HELD)


class Drain:
    def __init__(self, executor, plan):
        self.log = executor.log
        self.model = model = plan["rowModel"]
        self.role = model["roles"][executor.req["direction"]]
        self.profile = profile = executor.cfg["semantic"]["discoveryDrain"]
        drain_profile(profile, need)
        need(profile == model["discoveryDrain"], HELD)
        binding = executor.cfg["semanticT2Base"]["releases"][str(model["origin"])]["site"]
        raw = row_bytes(Path(binding["path"]), need, limit=8388608)
        need(hashlib.sha256(raw).hexdigest() == binding["sha256"], HELD)
        site = json.loads(raw, object_pairs_hook=unique)
        need(site["rowModel"] == model and site["originalCid"] == plan["old"], HELD)
        self.home = Path(site["custody"])
        self.scope = {"role": self.role, "siteSha256": binding["sha256"]}
        self.source, self.target = ("source", "target") if executor.forward else ("target", "source")
        self.calculations = plan["discoveryCalculations"]
        self.decision = digest(plan)
        self.db = database.Database(executor.cfg)
        self.oid = plan["rowDatabase"]["databaseOid"]
        self.first = self.home / drained_file(self.role)
        self.forward = executor.forward
        need(plan["rowSiteSha256"] == binding["sha256"], HELD)
        self.history = History(self.log.path.parent, plan, self.role, home=self.home)

    def guard(self, deadline):
        if self.log.guard is not None:
            self.log.guard()
        need(deadline is None or time.monotonic() < deadline, "DISCOVERY_WINDOW_EXPIRED")

    def observe(self, side, deadline=None, expected=None):
        self.guard(deadline)
        row = status(self.db, self.oid, deadline)
        need(type(row) is dict and row.keys() == {"state", "generation", "urgent", "deadlineUs",
             "databaseConfigurationDigest", "beginDecision", "urgentEvent"}
             and row["state"] in ("ACTIVE", "DRAINING", "DRAINED", "DRAIN_FAILED")
             and type(row["generation"]) is int and 0 <= row["generation"] < 2**63 - 1
             and type(row["urgent"]) is bool, HELD)
        local = self.calculations[side]
        need(local == {"localConfigurationDigest": self.profile[side + "Digest"],
                       "materialsSha256": self.profile[side + "MaterialsSha256"]}, HELD)
        decision = row["beginDecision"]
        proof = {**self.scope, "run": self.log.path.name, "decision": decision, "observedAtNs": time.time_ns(),
                 **local, **{k: row[k] for k in row if k != "beginDecision"}}
        self.match_generation(proof, expected)
        if proof["state"] == "ACTIVE":
            need(decision is None and proof["deadlineUs"] is None and not proof["urgent"], HELD)
            proof["decision"] = self.decision
            check_drain_observation(proof, self.role, self.model, self.scope["siteSha256"], "ACTIVE", need)
        else:
            need(evidence_digest(decision) and type(proof["deadlineUs"]) is int and proof["deadlineUs"] > 0
                 and (evidence_digest(proof["urgentEvent"]) if proof["urgent"] else proof["urgentEvent"] is None), HELD)
        self.guard(deadline)
        return proof

    def match_generation(self, proof, expected):
        if expected is not None and proof["generation"] != expected:
            save(self.log.path / "discovery-generation-drift", {**proof, "expected": expected})
            raise Held(GENERATION)

    def state(self):
        history = self.history
        if history.stop.exists():
            need(read(history.stop) == self.frozen(), HELD)
            return State.STOPPED
        if self.first.exists():
            return State.DRAINED
        if history.failure.exists():
            need(history.begin.is_file(), HELD)
            return State.DRAIN_FAILED
        if history.begin.exists():
            return State.BEGUN
        return State.NOT_STARTED

    def verify_frame(self, initial, urgent=None):
        g = initial["generation"]
        need(re.fullmatch("[0-9]+", self.oid), HELD)
        condition = events(g, initial["decision"], urgent)
        self.guard(None)
        need(self.db.psql(f"""SELECT to_json(EXISTS(SELECT FROM ouf_sem.discovery_frame
            WHERE generation={g} AND urgent={'true' if urgent else 'false'} AND {frame_condition(initial)}
            AND (SELECT oid::text FROM pg_database WHERE datname=current_database())='{self.oid}'
            AND {condition}));""", observe=True) is True, HELD)
        self.guard(None)

    def start(self, initial):
        need(initial["state"] == "ACTIVE" and not initial["urgent"], HELD)
        if self.role == STEP_A["forward"]:
            # Keep #85 ACTIVE and the one-shot claim available until it has
            # finished. This advisory read never substitutes for the locked check.
            self.guard(None)
            need(self.db.psql("SELECT to_json(ouf_sem.discovery_quiescent());", observe=True) is True,
                 "SEMANTIC_DISCOVERY_LEGACY_NOT_QUIESCENT")
        seconds = self.profile["maxSeconds"]
        def begin():
            # Publish the locator before committing. An uncertain claim cannot be replayed.
            save(self.history.begin, initial)
            return command(self.db, self.oid, initial, seconds, lambda: self.guard(None))
        self.log.effect("discovery-begin", {"initial": initial, "maxSeconds": seconds}, begin)

    def outgoing(self, *, already_drained=False):
        state = self.state()
        need(state != State.STOPPED, HELD)
        row = self.observe(self.source)
        if already_drained:
            need(row["state"] == "DRAINED" and not row["urgent"], HELD)
        frozen = None
        if state == State.NOT_STARTED and row["state"] == "ACTIVE":
            self.start(row)
            state = State.BEGUN
            row = self.observe(self.source, expected=row["generation"])
        if state == State.NOT_STARTED:
            # Only a stopped, unactivated forward can supply a pre-existing fence.
            need(not self.forward and row["state"] == "DRAINED" and not row["urgent"], HELD)
            initial = self.history.inherited()
        elif state == State.DRAINED:
            frozen = self.read_first()
            initial = self.history.validate(frozen)
        else:
            initial = self.history.origin()
        self.match_generation(row, initial["generation"])
        if state == State.BEGUN and row["state"] == "DRAINING":
            self.verify_frame(initial)
            elapsed = max(0, time.time_ns() - initial["observedAtNs"]) / 1e9
            deadline = time.monotonic() + self.profile["maxSeconds"] - elapsed
            limit = row["deadlineUs"]
            while row["state"] == "DRAINING":
                need(not row["urgent"] and row["decision"] == initial["decision"]
                     and row["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"], HELD)
                remaining = deadline - time.monotonic()
                need(remaining > 0, "DISCOVERY_TIMEOUT_UNCONFIRMED")
                time.sleep(min(1, remaining))
                row = self.observe(self.source, expected=initial["generation"])
                need(row["deadlineUs"] == limit, HELD)
        need(row["decision"] == initial["decision"]
             and row["databaseConfigurationDigest"] == initial["databaseConfigurationDigest"], HELD)
        proof = row
        if row["state"] == "DRAIN_FAILED":
            need(state in (State.BEGUN, State.DRAIN_FAILED) and not row["urgent"], HELD)
            self.verify_frame(initial)
            if state == State.BEGUN:
                save(self.log.path / "discovery-failed", proof)
                save(self.history.failure, proof)
            raise Held(URGENT)
        need(row["state"] == "DRAINED" and row["urgent"] == self.history.failure.exists(), HELD)
        if frozen:
            same_drain(frozen, row)
        self.publish(proof, initial, frozen)

    def publish(self, proof, initial, frozen):
        urgent = None
        if proof["urgent"]:
            receipt = json.loads(row_bytes(self.home / "urgent-return.json", need), object_pairs_hook=unique)
            urgent = self.history.authorization(initial, receipt)
            if frozen:
                need(urgent == read(observation_run(self.log.path.parent, frozen) / "discovery-urgent"), HELD)
        need(proof["urgentEvent"] == (urgent and urgent["event"]), HELD)
        self.verify_frame(initial, urgent and urgent["event"])
        if urgent:
            save(self.log.path / "discovery-urgent", urgent)
        save(self.log.path / "discovery-outgoing", proof)
        if not frozen:
            save(self.first, proof)

    def read_first(self):
        return json.loads(row_bytes(self.first, need), object_pairs_hook=unique)

    def frozen(self):
        proof = self.read_first()
        self.history.validate(proof)
        return proof

    def stopped(self):
        # Called only after the pipeline verifies quiescence and the exited cohort.
        proof = self.frozen()
        if self.history.stop.exists():
            need(read(self.history.stop) == proof, HELD)
        else:
            save(self.history.stop, proof)
        return proof

    def activate(self, stamp, deadline):
        first = self.frozen()
        need(read(self.history.stop) == first and digest(first) == stamp, HELD)
        second = self.observe(self.target, deadline, first["generation"])
        same_drain(first, second)
        if second["state"] == "DRAIN_FAILED":
            save(self.log.path / "discovery-failed", second)
            raise Held(URGENT)
        need(second["state"] == "DRAINED" and second["urgent"] == first["urgent"], HELD)
        target = "LEGACY" if self.role == STEP_A["return"] else second["localConfigurationDigest"]
        claim = {"first": stamp, "second": second, "target": target}
        urgent = read(observation_run(self.log.path.parent, first) / "discovery-urgent") if first["urgent"] else None
        self.log.effect("discovery-activate", claim,
                        lambda: command(self.db, self.oid, first, target, lambda: self.guard(deadline), activation=self.decision,
                                        urgent_event=urgent and urgent["event"]))
