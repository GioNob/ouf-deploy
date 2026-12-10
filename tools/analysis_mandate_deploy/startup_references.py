"""Resolve the supported static startup references without executing them."""

import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shlex

from .authority_inventory import AUTHORITY, Denied, HOST_PATH, decode, mounted, read, require, sha


EXEC = {"ExecStart", "ExecStartPre", "ExecStartPost", "ExecCondition",
        "ExecReload", "ExecStop", "ExecStopPost"}
UNITS = {".service", ".socket", ".timer", ".path", ".target", ".mount", ".automount", ".conf"}
SHELL = {"sh", "bash", "dash", "ash", "ksh", "zsh"}
SCRIPTS = {".sh", ".py", ".pl", ".rb"}
PROFILE_VARS = {"OUF_ANALYSIS_CONFIG", "OUF_ANALYSIS_BATCH_PROFILE",
                "OUF_PLATFORM_PROFILE", "COMPOSE_FILE", "BASH_ENV", "ENV"}
INDIRECT_ENV = {"LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
                "PERL5OPT", "RUBYOPT"}
SYSTEM_PATHS = ("/usr/local/sbin", "/usr/local/bin", *HOST_PATH.split(":"))
INVALID_PATH = re.compile(r"[\0\n%$*?\[\]~]")


class Startup:
    def __init__(self, containers, units):
        self.containers = containers
        self.units = units
        self.files = {}
        self.visited = set()
        self.active = set()
        self.authority = False

    def marker(self, raw):
        self.authority |= bool(AUTHORITY.search(raw))

    def file(self, value, base, kind):
        require(isinstance(value, str) and value and not INVALID_PATH.search(value),
                "STARTUP_REFERENCE_UNRESOLVED")
        try:
            path = Path(value)
            require(path.is_absolute() or base is not None, "STARTUP_WORKDIR_UNRESOLVED")
            path = (path if path.is_absolute() else base / path).resolve(strict=True)
            raw = read(path)
        except OSError:
            raise Denied("STARTUP_REFERENCE_UNRESOLVED") from None
        self.files[str(path)] = sha(raw)
        key = (path, kind, base if kind in {"exec", "env"} else None)
        require(key not in self.active and len(self.active) < 32, "STARTUP_REFERENCE_CYCLE")
        if key in self.visited:
            return
        self.active.add(key)
        self.marker(os.fsencode(value) + b"\n" + raw)
        if kind == "exec":
            if raw.startswith(b"#!") or path.suffix in SCRIPTS:
                require(path.suffix not in SCRIPTS - {".sh"}, "STARTUP_SCRIPT_UNRESOLVED")
                self.script(raw, base)
            else:
                require(raw.startswith(b"\x7fELF") and path.parent in
                        {Path(directory).resolve() for directory in HOST_PATH.split(":")},
                        "STARTUP_EXEC_UNRESOLVED")
        elif kind == "env":
            self.environment(raw.decode("utf-8").splitlines(), base)
        elif kind == "profile":
            try:
                self.profile(decode(raw), path.parent)
            except Denied:
                raise
            except (ValueError, KeyError, TypeError, AttributeError):
                raise Denied("A2_PROFILE_UNRESOLVED") from None
        elif kind == "compose":
            self.compose(raw, path.parent)
        elif kind == "unit":
            if path != Path("/dev/null"):
                self.persistent(str(path), raw, unit=True)
        elif kind == "platform-bundle":
            from tools.platform_restart.install import archive
            require(raw == archive(), "A2_PLATFORM_BUNDLE_UNRESOLVED")
        self.active.remove(key)
        self.visited.add(key)

    def words(self, value):
        try:
            return shlex.split(value, comments=True)
        except ValueError:
            raise Denied("STARTUP_COMMAND_UNRESOLVED") from None

    def environment(self, assignments, base):
        for assignment in assignments:
            key, sep, value = assignment.strip().removeprefix("export ").partition("=")
            require(not (sep and (key in INDIRECT_ENV and value
                        or key == "PATH" and not set(value.split(":")) <= set(SYSTEM_PATHS))),
                    "STARTUP_ENV_UNRESOLVED")
            if not sep or key not in PROFILE_VARS:
                continue
            words = self.words(value)
            require(len(words) == 1, "STARTUP_REFERENCE_UNRESOLVED")
            for name in words[0].split(os.pathsep) if key == "COMPOSE_FILE" else words:
                kind = ("compose" if key == "COMPOSE_FILE" else "exec" if key in {"BASH_ENV", "ENV"}
                        else "profile" if key == "OUF_PLATFORM_PROFILE" else "data")
                self.file(name, base, kind)

    def argv(self, words, base):
        if not words:
            return
        self.marker(" ".join(words).encode())
        while words and ("=" in words[0] or words[0] in {"exec", "command", "env", "/usr/bin/env"}):
            require(not re.search(r"[\x60$<>|&;\n]", words[0]), "STARTUP_COMMAND_UNRESOLVED")
            self.environment(words[:1], base)
            words = words[1:]
        if not words:
            return
        executable, *args = words
        executable = executable.lstrip("-+!:@")
        name = Path(executable).name
        if name in SHELL and len(args) == 2 and args[0] == "-c":
            self.script(args[1].encode(), base)
            return
        require(not any(re.search(r"[\x60$%*?\[\]<>|&;\n]", word) for word in words),
                "STARTUP_COMMAND_UNRESOLVED")
        if re.fullmatch(r"python(?:[23](?:\.\d+)?)?", name):
            while args and args[0] in {"-I", "-B", "-E", "-s", "-u"}:
                args = args[1:]
            require(args and not args[0].startswith("-"), "STARTUP_COMMAND_UNRESOLVED")
            if Path(args[0]).name == "platform.pyz":
                self.platform(args, base)
            else:
                self.file(args[0], base, "exec")
        elif name in SHELL | {"source", ".", "perl", "ruby"}:
            require(args and not args[0].startswith("-"), "STARTUP_COMMAND_UNRESOLVED")
            self.file(args[0], base, "exec")
        elif name == "systemctl":
            require(len(args) >= 2 and args[0] in {"start", "restart", "try-restart", "enable"}
                    and all(unit in self.units for unit in args[1:]), "STARTUP_UNIT_UNRESOLVED")
        elif name in {"docker", "docker-compose"}:
            if name == "docker" and args[:1] == ["compose"]:
                args = args[1:]
                name = "docker-compose"
            if name == "docker-compose":
                configs = [args[i + 1] for i, word in enumerate(args[:-1]) if word in {"-f", "--file"}]
                require(configs and args[-1] == "up", "STARTUP_COMPOSE_UNRESOLVED")
                for value in configs:
                    self.file(value, base, "compose")
            else:
                require(len(args) >= 2 and args[0] in {"start", "restart"}
                        and all(container in self.containers for container in args[1:]),
                        "STARTUP_CONTAINER_UNRESOLVED")
        elif name not in {"true", "false", ":", "exit", "set", "echo", "printf"}:
            require(name not in {"sudo", "su", "runuser", "systemd-run", "nohup", "setsid", "busybox",
                                 "crun", "runc", "podman", "ctr", "nerdctl", "at", "batch", "xargs",
                                 "find", "sed", "awk", "gawk", "mawk", "make", "ssh", "node", "php"},
                    "STARTUP_EXEC_UNRESOLVED")
            for index, value in enumerate(args[:-1]):
                if value in {"--profile", "--policy", "--config"}:
                    self.file(args[index + 1], base, "profile")
            if "/" not in executable:
                matches = {(Path(directory) / executable).resolve() for directory in SYSTEM_PATHS
                           if (Path(directory) / executable).is_file()}
                require(len(matches) == 1, "STARTUP_EXEC_UNRESOLVED")
                executable = str(matches.pop())
            self.file(executable, base, "exec")

    def platform(self, args, base):
        require(args[1:3] == ["boot", "--profile"] and len(args) == 10
                and args[4:5] == ["--profile-sha256"] and args[6:7] == ["--receipts"]
                and args[8:9] == ["--incidents"], "A2_PLATFORM_ARGS_UNRESOLVED")
        self.file(args[0], base, "platform-bundle")
        self.file(args[3], base, "profile")
        require(self.files[str((base / args[3]).resolve())] == args[5], "A2_PLATFORM_PROFILE_DRIFT")

    def script(self, raw, base):
        self.marker(raw)
        lines = raw.decode("utf-8").replace("\\\n", "").splitlines()
        if lines and lines[0].startswith("#!") and not any(
                Path(word).name in SHELL for word in self.words(lines[0][2:])):
            raise Denied("STARTUP_SCRIPT_UNRESOLVED")
        for line in lines:
            words = self.words(line)
            if words[:1] == ["cd"]:
                require(len(words) == 2 and Path(words[1]).is_absolute(), "STARTUP_WORKDIR_UNRESOLVED")
                base = Path(words[1])
            else:
                self.argv(words, base)

    def unit(self, settings, base):
        forbidden = {"RootDirectory", "RootImage", "ExecSearchPath", "PassEnvironment",
                     "LoadCredential", "LoadCredentialEncrypted", "BindPaths", "BindReadOnlyPaths"}
        for key, value in settings:
            if key in forbidden:
                require(not value or key == "RootDirectory" and value == "/", "STARTUP_SYSTEMD_ROOT_UNRESOLVED")
            if key == "WorkingDirectory" and value:
                require(Path(value).is_absolute(), "STARTUP_WORKDIR_UNRESOLVED")
                base = Path(value)
        for key, value in settings:
            if key in EXEC:
                self.argv(self.words(value), base)
            elif key == "Environment":
                self.environment(self.words(value), base)
            elif key == "EnvironmentFile":
                for name in self.words(value):
                    self.file(name.removeprefix("-"), base, "env")
            elif key in {"Unit", "Service", "Triggers", "OnFailure", "OnSuccess"}:
                require(all(name in self.units for name in self.words(value)), "STARTUP_UNIT_UNRESOLVED")

    def loaded(self, settings):
        entries = [(key, value) for key, value in settings.items() if key not in EXEC]
        for key in EXEC:
            value = settings.get(key, "")
            args = re.findall(r"argv\[\]=(.*?)\s+;", value)
            require(not value or args, "STARTUP_SYSTEMD_EXEC_UNRESOLVED")
            entries.extend((key, arg) for arg in args)
        paths = settings.get("EnvironmentFiles", "")
        files = re.findall(r"(\S+) \(ignore_errors=(?:yes|no)\)", paths)
        require(not paths or files, "STARTUP_REFERENCE_UNRESOLVED")
        self.unit(entries + [("EnvironmentFile", name) for name in files], Path("/"))
        for key in ("FragmentPath", "DropInPaths"):
            for name in self.words(settings.get(key, "")):
                if Path(name).resolve(strict=True) != Path("/dev/null"):
                    self.file(name, Path("/"), "unit")

    def profile_binding(self, document, binds, key, target, base):
        require(isinstance(target, str) and target, "A2_BIND_UNRESOLVED")
        kind = {"COMPOSE_FILE": "compose", "OUF_PLATFORM_PROFILE": "profile",
                "BASH_ENV": "exec", "ENV": "exec"}.get(key, "data")
        if target in binds:
            self.file(binds[target], base, kind)
        else:
            name = document.get("container")
            require(kind == "data" and name in self.containers, "A2_BIND_UNRESOLVED")
            try:
                raw = mounted(self.containers[name], target, readonly=True, since_start=True)
            except (OSError, KeyError, ValueError):
                raise Denied("A2_BIND_UNRESOLVED") from None
            self.files[f"container/{name}{target}"] = sha(raw)
            self.marker(raw)

    def profile(self, document, base):
        require(isinstance(document, dict), "A2_PROFILE_UNRESOLVED")
        self.marker(str(document).encode())
        if document.get("schema") == "ouf.platform-restart-profile.v1":
            from tools.platform_restart.profile import Held, load_profile
            raw = json.dumps(document).encode("ascii")
            try:
                platform = load_profile(raw, sha(raw))
            except Held:
                raise Denied("A2_PROFILE_UNRESOLVED") from None
            for level in platform["levels"]:
                for entry in level["containers"]:
                    require(entry["containerName"] in self.containers, "A2_CONTAINER_UNRESOLVED")
            return
        if "modules" in document:
            modules = document["modules"]
            require(isinstance(modules, dict) and modules, "A2_PROFILE_UNRESOLVED")
            for name, module in modules.items():
                if isinstance(module, str):
                    self.file(module, base, "profile")
                else:
                    require(isinstance(module, dict) and (AUTHORITY.search(name.encode()) or
                            module.get("schema") == "ouf.module-release.v1"), "A2_PROFILE_UNRESOLVED")
                    if module.get("schema") == "ouf.module-release.v1":
                        self.profile(module, base)
            return
        require(document.get("schema") == "ouf.module-release.v1", "A2_PROFILE_UNRESOLVED")
        candidate = document.get("gate", {}).get("command", [])
        require(isinstance(candidate, list) and all(isinstance(word, str) for word in candidate),
                "A2_COMMAND_UNRESOLVED")
        for spec in (document, document.get("install") or {}):
            binds = {bind["target"]: bind["source"] for bind in spec.get("binds", [])}
            words = spec.get("command", candidate)
            require(isinstance(words, list) and all(isinstance(word, str) for word in words),
                    "A2_COMMAND_UNRESOLVED")
            self.marker(" ".join(words).encode())
            for word in words:
                if word in binds:
                    self.file(binds[word], base, "exec")
            env = spec.get("env", [])
            if isinstance(env, dict):
                env = [f"{key}={value}" for key, value in env.items()]
            for assignment in env:
                if isinstance(assignment, dict) and set(assignment) == {"name", "value"}:
                    assignment = f"{assignment['name']}={assignment['value']}"
                require(isinstance(assignment, str), "A2_ENV_UNRESOLVED")
                key, sep, target = assignment.partition("=")
                if key in PROFILE_VARS:
                    require(sep, "A2_BIND_UNRESOLVED")
                    self.profile_binding(document, binds, key, target, base)
        delta = document.get("configDelta", {})
        binds = {bind["target"]: bind["source"] for bind in delta.get("binds", [])}
        for change in delta.get("env", []):
            name = change["name"]
            if name in PROFILE_VARS:
                if change["before"] is not None:
                    self.profile_binding(document, {}, name, change["before"], base)
                if change["after"] is not None:
                    self.profile_binding(document, binds, name, change["after"], base)

    def compose_profile(self, value, service, base):
        unresolved = "STARTUP_REFERENCE_UNRESOLVED"
        require(isinstance(value, str) and value and not INVALID_PATH.search(value), unresolved)
        if not value.startswith("/"):
            workdir = service.get("working_dir")
            require(isinstance(workdir, str) and workdir.startswith("/") and not INVALID_PATH.search(workdir),
                    unresolved)
            value = posixpath.join(workdir, value)
        path = PurePosixPath(posixpath.normpath(value))

        mounts = {}
        for volume in service.get("volumes", []):
            if isinstance(volume, str):
                parts = volume.split(":")
                if len(parts) == 1:
                    target, source = parts[0], None
                else:
                    require(len(parts) <= 3, unresolved)
                    source, target = parts[:2]
                    if not source.startswith(("/", ".")):
                        source = None
            else:
                require(isinstance(volume, dict), unresolved)
                target = volume.get("target")
                source = volume.get("source") if volume.get("type") == "bind" else None
            require(isinstance(target, str) and target.startswith("/") and not INVALID_PATH.search(target),
                    unresolved)
            destination = PurePosixPath(posixpath.normpath(target))
            require(destination not in mounts, unresolved)
            mounts[destination] = source

        for destination in (path, *path.parents):
            if destination in mounts:
                source = mounts[destination]
                require(isinstance(source, str) and source and not INVALID_PATH.search(source), unresolved)
                host_path = Path(source).joinpath(*path.relative_to(destination).parts)
                self.file(str(host_path), base, "profile")
                return
        self.file(str(path), base, "profile")

    def compose(self, raw, base):
        from .authority_routes import yaml_document

        document = yaml_document(raw, reason="STARTUP_COMPOSE_UNRESOLVED")
        require(not re.search(rb"\$[{$A-Za-z_]", raw), "STARTUP_COMPOSE_UNRESOLVED")
        require("services" in document or "include" in document, "STARTUP_COMPOSE_UNRESOLVED")
        for include in document.get("include", []):
            self.file(include, base, "compose")
        for service in document.get("services", {}).values():
            require(isinstance(service, dict) and "build" not in service, "STARTUP_COMPOSE_UNRESOLVED")
            if "extends" in service:
                self.file(service["extends"]["file"], base, "compose")
            files = service.get("env_file", [])
            for item in [files] if isinstance(files, str) else files:
                self.file(item, base, "env")
            environment = service.get("environment")
            if isinstance(environment, dict) and "OUF_PLATFORM_PROFILE" in environment:
                self.compose_profile(environment["OUF_PLATFORM_PROFILE"], service, base)
            elif isinstance(environment, list):
                for assignment in environment:
                    key, _, value = assignment.partition("=")
                    if key == "OUF_PLATFORM_PROFILE":
                        self.compose_profile(value, service, base)
            for key in ("entrypoint", "command"):
                cmd = service.get(key) or []
                words = self.words(cmd) if isinstance(cmd, str) else cmd
                require(isinstance(words, list) and all(isinstance(word, str) for word in words),
                        "STARTUP_COMPOSE_UNRESOLVED")
                material = " ".join(words).encode()
                self.marker(material)
                require(not words or AUTHORITY.search(material) or words[-1] == "analysis-batch",
                        "STARTUP_COMPOSE_COMMAND_UNRESOLVED")
            image = service.get("image")
            if image and not AUTHORITY.search(image.encode()):
                require("@sha256:" in image and any(row["Config"]["Image"] == image
                        for row in self.containers.values()), "STARTUP_COMPOSE_IMAGE_UNRESOLVED")

    def persistent(self, name, raw, *, unit=False):
        path = Path(name)
        self.marker(os.fsencode(name) + b"\n" + raw)
        if raw.startswith(b"link\0"):
            return
        if unit or path.suffix in UNITS or path.name in {"system.conf", "user.conf"}:
            settings = [line.strip().split("=", 1) for line in
                        raw.decode("utf-8").replace("\\\n", "").splitlines()
                        if line.strip() and not line.lstrip().startswith(("#", ";")) and "=" in line]
            self.unit(settings, Path("/"))
        elif path.name.startswith(("cron", "anacron")) or "/cron" in name:
            for line in raw.decode("utf-8").splitlines():
                words = self.words(line)
                if words and "=" not in words[0]:
                    fields = 1 if words[0].startswith("@") else 5
                    if "/var/spool/" not in name:
                        fields += 1
                    require(len(words) > fields, "STARTUP_CRON_UNRESOLVED")
                    self.argv(words[fields:], None)
                else:
                    self.environment(words, None)
        elif raw.startswith(b"#!") or path.suffix in SCRIPTS or path.name == "rc.local":
            require(path.suffix not in SCRIPTS - {".sh"}, "STARTUP_SCRIPT_UNRESOLVED")
            self.script(raw, None)
        elif path.suffix in {".yaml", ".yml"}:
            self.file(name, path.parent, "compose")
        elif raw.strip():
            require(path.name == "daemon.json" or "/linger/" in name, "STARTUP_FILE_UNRESOLVED")
