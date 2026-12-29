"""Crash-consistent per-family capture. Only the etcd member stages plaintext."""
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
import hashlib
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import threading

from .contract import Held, custody, CHUNK, GIB, MIB, VERSION, canonical, digest_file, profile, read_json, require, sha
from .host import SNAPSHOT, SNAP_DIR
from .plan import file_state, make_plan
from .survey import ATTEMPTS, SourceChanged, approval_digest, check_decision, member_index


def sync_dir(directory):
    if os.name == "posix":
        fd = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def publish(path, value):
    tmp = path.with_suffix(".new")
    raw = canonical(value)
    used = sum(r["cipherBytes"] for r in value["archives"].values())
    require(used + len(raw) <= value["maxTotalBytes"], "CAPTURE_TOTAL_CAP")
    require(shutil.disk_usage(path.parent).free >= value["minFreeBytes"] + len(raw), "CAPTURE_FREE_SPACE")
    with tmp.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(path)
    sync_dir(path.parent)


@contextmanager
def source_file(path):
    # Walk with directory FDs: renaming a parent to a symlink cannot redirect a read.
    if os.name != "posix":
        with path.open("rb") as stream:
            yield stream
        return
    fd = os.open("/", os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(leaf, "rb") as stream:
            yield stream
    finally:
        os.close(fd)


class CheckedSource:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size):
        chunk = self.stream.read(size)
        self.digest.update(chunk)
        return chunk


def pack_files(plan, sink):
    with tarfile.open(fileobj=sink, mode="w|", format=tarfile.PAX_FORMAT) as archive:
        for filename, row in plan["files"].items():
            path = Path(filename)
            state = row["state"]
            try:
                pack_member(archive, path, row, state, plan.get("payloads", {}).get(filename))
            except (Held, OSError) as exc:
                if plan["version"] == "2" and (isinstance(exc, FileNotFoundError) or
                        str(exc) in ("SOURCE_CHANGED", "unexpected end of data")):
                    raise SourceChanged(path) from None
                raise


def pack_member(archive, path, row, state, payload=None):
    if payload is None:
        require(file_state(path.lstat()) == state, "SOURCE_CHANGED")
    mode, uid, gid, size, mtime, _ = state
    info = tarfile.TarInfo(path.as_posix().lstrip("/"))
    info.uid, info.gid, info.size = uid, gid, size
    info.mode, info.mtime = stat.S_IMODE(mode), mtime // 10**9
    if payload is not None:
        require(row["sqlite"] and sha(payload) == row["sha256"], "SOURCE_CHANGED")
        archive.addfile(info, io.BytesIO(payload))
    elif stat.S_ISREG(mode):
        with source_file(path) as stream:
            require(file_state(os.fstat(stream.fileno())) == state, "SOURCE_CHANGED")
            if "sha256" in row:
                checked = CheckedSource(stream)
                archive.addfile(info, checked)
                require(checked.digest.hexdigest() == row["sha256"], "SOURCE_CHANGED")
            else:
                archive.addfile(info, stream)
            require(file_state(os.fstat(stream.fileno())) == state, "SOURCE_CHANGED")
    else:
        info.type = tarfile.DIRTYPE if stat.S_ISDIR(mode) else tarfile.SYMTYPE
        if stat.S_ISLNK(mode):
            require(os.readlink(path) == row["link"], "SOURCE_CHANGED")
        info.linkname = row["link"]
        archive.addfile(info)


def container_id(plan, name):
    return next(c["cid"] for c in plan["inventory"]["containers"] if c["name"] == name)


def produce(host, cfg, plan, family, sink, remaining, digest):
    if "survey" in cfg and (family == "etcd" or family.startswith("images-")):
        sink = KeyGuard(sink)
    if family == "host-files":
        pack_files(plan, sink)
    elif family == "docker-inventory":
        inv = plan["inventory"]
        if inv.get("live", {}).get("keycloak", {}).get("mode") == "iam-data":
            from .sources import export_iam
            inv["iamExport"] = export_iam(host, inv["live"]["keycloak"])
        sink.write(canonical(inv))
    elif family == "postgres":
        pg = cfg["postgres"]
        command = ["exec", container_id(plan, pg["container"])]
        if "survey" in cfg:
            from .live import CopyIndex, DumpFilter
            index = CopyIndex(plan["files"])
            filtered_sql = DumpFilter(sink)
            host.stream([*command, "pg_dumpall", "-w", "--globals-only", "--no-role-passwords",
                         "-U", pg["user"], "-l", pg["database"]], filtered_sql)
            filtered_sql.finish()
            s = cfg["survey"]
            for name, connect, _ in plan["inventory"]["databases"]:
                if not connect:
                    continue
                iam = plan["inventory"]["live"]["keycloak"]
                expected = iam["tables"] if name == s["iamDatabase"] and iam.get("mode") == "postgres" else {}
                filtered_sql = DumpFilter(sink, expected, index, iam=name == s["iamDatabase"])
                filtered_sql.write(("-- ouf-database " + name + "\n").encode())
                excludes = []
                for key, cls in plan["inventory"]["live"].get("tables", {}).items():
                    if cls in ("ricreabile", "escluso per regola"):
                        db, schema, table = key.split("/")
                        if db == name:
                            excludes.append(f'--exclude-table-data="{schema}"."{table}"')
                create = ["--create"] if name not in ("postgres", "template1") else []
                if not create:
                    filtered_sql.write(("\\connect " + name + "\n").encode())
                host.stream([*command, "pg_dump", "--no-password", *create, "-U", pg["user"],
                             *excludes, "--dbname", name], filtered_sql)
                filtered_sql.finish()
            sink.write(b"\n-- PostgreSQL database cluster dump complete\n")
            plan["copyIndex"] = index.finish(plan["inventory"]["live"].get("tables", {}), links=False)
            plan["missingLinks"] = any(refs for cols in index.links.values() for refs in cols.values())
            return
        filtered = {}
        for rule in pg["omitTableData"]:
            filtered.setdefault(rule["database"], []).append(
                '--exclude-table-data="' + rule["schema"] + '"."' + rule["table"] + '"')
        exclude = ['--exclude-database="' + name + '"' for name in sorted(filtered)]
        host.stream([*command, "pg_dumpall", "-w", "-U", pg["user"], "-l", pg["database"], *exclude], sink)
        # Keep globals and every database, including schema/constraints of excluded payload tables.
        for name, options in sorted(filtered.items()):
            host.stream([*command, "pg_dump", "-w", "--create", "-U", pg["user"],
                         *sorted(options), "--dbname", name], sink)
        if filtered:
            sink.write(b"\n-- PostgreSQL database cluster dump complete\n")
    elif family == "etcd":
        host.stream(["exec", container_id(plan, cfg["etcd"]["container"]), "sh", "-c", SNAPSHOT,
                     "snapshot", SNAP_DIR + "-" + digest, str(max(1, remaining // 1024))], sink)
    else:
        image = plan["localImages"][int(family.split("-")[1]) - 1]
        host.stream(["image", "save", image], sink)


class KeyGuard:
    """Check opaque streams for recognizable private key material before encryption."""
    def __init__(self, sink):
        self.sink = sink
        self.tail = b""

    def write(self, data):
        from .live import PEM
        require(not PEM.search(self.tail + data), "D072_OPAQUE_PRIVATE_KEY")
        self.tail = data[-128:] if len(data) >= 128 else (self.tail + data)[-128:]
        return self.sink.write(data)


class MeasuredWriter:
    def __init__(self, pipe, limit):
        self.pipe = pipe
        self.limit = limit
        self.size = 0
        self.digest = hashlib.sha256()

    def write(self, chunk):
        require(self.size + len(chunk) <= self.limit, "CAPTURE_TOTAL_CAP")
        self.pipe.write(chunk)
        self.digest.update(chunk)
        self.size += len(chunk)
        return len(chunk)


def encrypt(host, cfg, file, produce_stream, plain_limit, cipher_limit):
    args = [arg for key in cfg["recipients"] for arg in ("-r", key)]
    floor = cfg["minFreeMiB"] * MIB
    errors = []
    with file.open("xb") as out, host.process("age", args, stdin=subprocess.PIPE,
                                              stdout=subprocess.PIPE) as process:
        plain = MeasuredWriter(process.stdin, plain_limit)
        cipher = MeasuredWriter(out, cipher_limit)

        def drain():
            try:
                while chunk := process.stdout.read(CHUNK):
                    require(shutil.disk_usage(file.parent).free >= floor + len(chunk), "CAPTURE_FREE_SPACE")
                    cipher.write(chunk)
            except BaseException as exc:
                errors.append(exc)
                process.kill()
            finally:
                process.stdout.close()

        reader = threading.Thread(target=drain)
        reader.start()
        try:
            try:
                produce_stream(plain)
            except BaseException:
                # Close while the reader is still alive. On Windows flushing
                # buffered stdin after kill can mask the original source error.
                with suppress(OSError):
                    process.stdin.close()
                raise
            process.stdin.close()
            reader.join()
            if errors:
                raise errors[0]
            require(process.wait() == 0 and plain.size and cipher.size, "ENCRYPTION_FAILED")
            out.flush()
            os.fsync(out.fileno())
        finally:
            if process.poll() is None:
                process.kill()
            reader.join()
            if errors:
                raise errors[0]
    return dict(plainBytes=plain.size, plainSha256=plain.digest.hexdigest(),
                cipherBytes=cipher.size, cipherSha256=cipher.digest.hexdigest())


def valid_cipher(path, row):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == row["cipherBytes"]
            and digest_file(path) == row["cipherSha256"], "CIPHER_MISMATCH")


def recover_snapshot(host, partial, journal):
    cid = journal.get("etcdPending")
    if cid:
        if host.clean_snapshot(cid, journal["planSha256"]):
            journal["cleanupEvents"].append("ETCD_PLAINTEXT_REMOVED")
        del journal["etcdPending"]
        publish(partial, journal)


class Discard:
    def write(self, data):
        return len(data)


def differences(before, after):
    return sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))


def changes(host, cfg, entries, profile_path, commit, doc, *, current=None):
    """Repeatable, read-only barrier. Never print data or identifiers from COPY rows."""
    def read():
        plan, digest = make_plan(host, cfg, entries, profile_path, commit, remember=False)
        check_decision(plan, digest, doc["planSha256"],
                       getattr(host, "reviewed_decisions", {}).get(doc["planSha256"]))
        return plan

    archives = doc["archives"]
    if current is None:
        current = read()
    produce(host, cfg, current, "postgres", Discard(), 0, doc["planSha256"])
    # Files last: a receipt may arrive during the PostgreSQL comparison itself.
    plan = read()
    result = {}
    for kind, before, now in (
            ("postgres", archives["postgres"]["tables"], current["copyIndex"]),
            ("files", archives["host-files"]["members"], member_index(plan["files"])),
            ("layers", archives["docker-inventory"]["layers"], layer_index(plan["inventory"])),
            ("etcd", archives["docker-inventory"]["extra"], extra_index(plan["inventory"]))):
        delta = differences(before, now)
        if delta:
            result[kind] = delta
    if not result:
        require(not current["missingLinks"], "RECEIPT_SQL_MISMATCH")
    return result


def layer_index(inv):
    return {sha(canonical([container, path])): sha(canonical(row))
            for container, layer in inv.get("layers", {}).items() for path, row in layer.items()}


def extra_index(inv):
    return {key: sha(canonical(pair)) for key, pair in inv.get("etcdExtra", {}).items()}


def apply(host, cfg, entries, profile_path, commit, expected, *, approval=None):
    output = Path(cfg["outputDir"])
    if "survey" in cfg and not output.exists():
        output.mkdir(mode=0o700)
    with host.lock(output):
        for attempt in range(ATTEMPTS):
            try:
                return capture(host, cfg, entries, profile_path, commit, expected, approval, output)
            except Held as exc:
                if not isinstance(exc, SourceChanged) and str(exc) != "IAM_DUMP_CHANGED_OR_INCOMPLETE":
                    raise
                # A streaming tar cannot retract a member. Discard its uncommitted
                # ciphertext and repeat the census and authorization under the lock.
                if attempt + 1 == ATTEMPTS:
                    raise


def capture(host, cfg, entries, profile_path, commit, expected, approval, output):
    require(cfg == profile(profile_path, entries),
            "Profilo modificato dopo la lettura" if "survey" in cfg else "PROFILE_CHANGED")
    final, partial = output / "manifest.json", output / "manifest.partial.json"
    if partial.exists():
        previous = read_json(partial)
        require(previous["planSha256"] == expected, "CHECKPOINT_CHANGED")
        # Recovery owns only this intent's old CID and digest-qualified tmpfs path.
        # Even a drifted plan must release its plaintext before denying another capture.
        recover_snapshot(host, partial, previous)
    plan, digest = make_plan(host, cfg, entries, profile_path, commit, remember=False)
    survey = "survey" in cfg
    if survey:
        if approval:
            custody(approval)
            try:
                approved = approval_digest(approval.read_text(encoding="utf-8"))
            except Held:
                raise Held("APPROVED_REPORT_CHANGED") from None
            require(approved == expected, "APPROVED_REPORT_CHANGED")
        check_decision(plan, digest, expected, getattr(host, "reviewed_decisions", {}).get(expected))
    else:
        require(not plan["reasons"], next(iter(plan["reasons"]), "CAPTURE_HELD"))
        require(digest == expected, "PLAN_CHANGED")
    work = output / ".capture-work"
    present = final.exists() or partial.exists()
    if present:
        journal = read_json(final if final.exists() else partial)
        saved = journal["families"]
        require(journal["planSha256"] == digest and journal["excluded"] == plan["excluded"]
                and saved.keys() == plan["families"].keys(), "CHECKPOINT_CHANGED")
        if survey:
            require(all(saved[k]["ids"] == f["ids"] for k, f in plan["families"].items()),
                    "CHECKPOINT_CHANGED")
        else:
            require(saved == plan["families"], "CHECKPOINT_CHANGED")
    else:
        require(all(p.name == "manifest.partial.new" for p in output.iterdir()), "OUTPUT_NOT_EMPTY")
        journal = dict(schema="ouf.capture-manifest.v1", version=VERSION, commit=commit,
            maxTotalBytes=cfg["maxTotalGiB"] * GIB, minFreeBytes=cfg["minFreeMiB"] * MIB,
            planSha256=digest, registerSha256=plan["registerSha256"], bootId=plan["bootId"],
            utc=datetime.now(timezone.utc).isoformat(), families=plan["families"],
            excluded=plan["excluded"], archives={}, cleanupEvents=[], complete=False)
        if "survey" in cfg:
            journal.update(schema="ouf.capture-manifest.v2", version="2", scope=cfg["survey"]["scope"],
                           run=cfg["survey"]["run"], origin=host.origin(cfg["survey"]["run"]),
                           custody="copia ancora solo sul server")
            if plan["inventory"].get("etcdMode"):
                journal["etcdMode"] = plan["inventory"]["etcdMode"]
    for name, row in journal["archives"].items():
        require(name in plan["families"], "CHECKPOINT_CHANGED")
        require(all(row[k] == journal["families"][name][k] for k in ("ids", "counts")),
                "CHECKPOINT_CHANGED")
        valid_cipher(output / (name + ".age"), row)
    if final.exists():
        require(journal.get("sealed" if survey else "complete") and journal["archives"].keys() == plan["families"].keys(),
                "INCOMPLETE_MANIFEST")
        return journal
    if survey:
        done = journal["archives"]
        require("host-files" not in done or "docker-inventory" in done, "CHECKPOINT_CHANGED")
        if "postgres" in done and done["postgres"]["counts"] != plan["families"]["postgres"]["counts"]:
            for key in ("postgres", "host-files", "docker-inventory"):
                done.pop(key, None)
        # If both members are committed, their old census is self-contained.
        # Otherwise only reuse an inventory identical to the new plaintext.
        if "docker-inventory" in done and "host-files" not in done:
            if done["docker-inventory"]["plainSha256"] != sha(canonical(plan["inventory"])):
                del done["docker-inventory"]
        for key, family in plan["families"].items():
            if key not in done:
                journal["families"][key] = family
        todo = sum(f["estimate"] for key, f in plan["families"].items() if key not in done)
        used = sum(row["cipherBytes"] for row in done.values())
        limit = cfg["maxTotalGiB"] * GIB
        require(max(used, sum(row["plainBytes"] for row in done.values())) + todo <= limit,
                "CAPTURE_TOTAL_CAP")
        require(shutil.disk_usage(output).free >= cfg["minFreeMiB"] * MIB + todo, "CAPTURE_FREE_SPACE")
        if cfg["survey"]["destination"]["mode"] == "ssh":
            from .transfer import preflight
            preflight(cfg, used + todo)
    if survey or not present:
        publish(partial, journal)
    work.mkdir(mode=0o700, exist_ok=True)
    require(not work.is_symlink() and work.is_dir(), "INVALID_WORK_DIR")
    etcd_cid = container_id(plan, cfg["etcd"]["container"])
    try:
        for p in work.iterdir():
            require(p.name == "cipher.part" and not p.is_symlink(), "UNKNOWN_WORK_FILE")
            p.unlink()
            journal["cleanupEvents"].append("PARTIAL_CIPHERTEXT_REMOVED")
            publish(partial, journal)
        limit = cfg["maxTotalGiB"] * GIB
        for name, family in plan["families"].items():
            if name in journal["archives"]:
                continue
            path = output / (name + ".age")
            # A crash between rename and journal commit leaves an uncommitted ciphertext.
            path.unlink(missing_ok=True)
            free = shutil.disk_usage(output).free
            require(free >= cfg["minFreeMiB"] * MIB + family["estimate"], "CAPTURE_FREE_SPACE")
            plain = limit - sum(r["plainBytes"] for r in journal["archives"].values())
            cipher = limit - partial.stat().st_size - sum(r["cipherBytes"] for r in journal["archives"].values())
            staged = work / "cipher.part"
            if name == "etcd":
                journal["etcdPending"] = etcd_cid
                publish(partial, journal)
            row = encrypt(host, cfg, staged,
                lambda stream: produce(host, cfg, plan, name, stream, plain, digest), plain, cipher)
            if survey and name == "postgres":
                row["tables"] = plan["copyIndex"]
            if survey and name == "docker-inventory":
                row["layers"] = layer_index(plan["inventory"])
                row["extra"] = extra_index(plan["inventory"])
            if survey and name == "host-files":
                row["members"] = member_index(plan["files"])
            staged.replace(path)
            sync_dir(output)
            journal["archives"][name] = {**row, "ids": family["ids"], "counts": family["counts"]}
            if name == "etcd":
                del journal["etcdPending"]
            publish(partial, journal)
        if survey:
            delta = changes(host, cfg, entries, profile_path, commit, journal, current=plan)
            if delta:
                redo = {"host-files", "docker-inventory"}
                if "postgres" in delta:
                    redo.add("postgres")
                if "etcd" in delta:
                    redo.add("etcd")
                for key in redo:
                    journal["archives"].pop(key, None)
                publish(partial, journal)
                raise SourceChanged("censimento finale")
            journal["sealed"] = True
        else:
            journal["complete"] = True
        publish(partial, journal)
        partial.replace(final)
        sync_dir(output)
        return journal
    finally:
        try:
            recover_snapshot(host, partial, journal)
        finally:
            (work / "cipher.part").unlink(missing_ok=True)
            work.rmdir()
