"""Plan and publish only the reviewed module ZIPs, in manifest order."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from . import transport
from .contract import Held, SHA, checksum, matches, require
from ..semantic_row_transport import row_transport_profile, unique


PROFILES = Path("config/module-release")
MANIFEST = PROFILES / "transport.json"
PAIR = Path("config/semantic-d080/pair.json")
MODULES = ("udp", "ingestion", "gateway-analysis-batch", "onboarding", "mcp", "semantic")
PINS = ("pullRequest", "runId", "runAttempt", "artifactId", "zipSha256")


def reviewed():
    raw = MANIFEST.read_bytes()
    rows = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(rows, list) and 1 <= len(rows) <= len(MODULES), "BATCH_SIZE")
    for row in rows:
        require(isinstance(row, dict) and row.keys() == {"module", *PINS}
                and row["module"] in MODULES and matches(SHA, row["zipSha256"])
                and all(type(row[k]) is int and row[k] > 0 for k in PINS[:-1]), "BATCH_ENTRY")
    for key in ("module", "runId", "artifactId", "zipSha256"):
        require(len({row[key] for row in rows}) == len(rows), "BATCH_DUPLICATE")
    return rows, hashlib.sha256(raw).hexdigest()


def plan(rows, stamp):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(f"## Trasporto di {len(rows)} archivi\n\nSHA-256 distinta `{stamp}`\n", file=summary)
        print("| Modulo | PR | Run | Tentativo | Artefatto | SHA-256 ZIP |", file=summary)
        print("|---|---:|---:|---:|---:|---|", file=summary)
        for row in rows:
            print("| {module} | {pullRequest} | {runId} | {runAttempt} | {artifactId} | `{zipSha256}` |".format(**row),
                  file=summary)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("sha256=" + stamp, file=output)


def profile_for(row):
    module = row["module"]
    expected = {}
    if module == "semantic":
        pair = json.loads(PAIR.read_bytes(), object_pairs_hook=unique)["imageChange"]
        profile = row_transport_profile(json.dumps({"imageChange": pair}))
        expected = {key: pair["target"][key] for key in ("testedCommit", "archiveSha256")}
    else:
        if module == "onboarding":
            path = PROFILES / "onboarding.example.json"
        else:
            path = Path(os.environ[module.upper().replace("-", "_") + "_RELEASE_TRANSPORT_PROFILE"])
            require(path.is_absolute(), "BATCH_PROFILE_PATH")
        profile = json.loads(path.read_bytes(), object_pairs_hook=unique)
        # MCP also accepts a transport-only profile containing just ci.
        require(profile.get("module") == module or (module == "mcp" and "module" not in profile),
                "MODULE_PROFILE_MISMATCH")
        require((module == "mcp") == (profile["ci"].get("publisherFormat") == "acquisition-mcp"),
                "MODULE_PROFILE_MISMATCH")
        if module == "mcp" and "transportSha256" in profile["ci"]:
            expected["transportSha256"] = profile["ci"]["transportSha256"]
    spec = transport.admitted_profile(profile)["ci"]
    for key in PINS:
        if module == "mcp" and key != "pullRequest" and key not in spec:
            continue
        require(type(spec[key]) is type(row[key]) and spec[key] == row[key], "TRANSPORT_PIN_CHANGED")
    return profile, expected


def identical(path, expected, *, reason="EXISTING_TRANSPORT_CHANGED", copy_to=None):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        require(stat.S_ISREG(os.lstat(path).st_mode), reason)
        stream = os.fdopen(os.open(path, flags), "rb")
    except OSError:
        raise Held(reason) from None
    with stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and checksum(stream, copy_to) == expected, reason)
        # The digest proves the open file. The name must still lead to it, unchanged.
        after = os.fstat(stream.fileno())
        try:
            named = os.lstat(path)
        except OSError:
            raise Held(reason) from None
        require(os.path.samestat(after, named) and (before.st_size, before.st_mtime_ns)
                == (after.st_size, after.st_mtime_ns) == (named.st_size, named.st_mtime_ns), reason)


def preflight(rows, inbox):
    profiles = [profile_for(row) for row in rows]
    selected = []
    for row, (profile, expected) in zip(rows, profiles):
        ci, pinned = transport.select_transport(profile, row["runId"], row["artifactId"])
        require(all(ci[key] == row[key] for key in PINS), "TRANSPORT_PIN_CHANGED")
        final = inbox / (row["zipSha256"] + ".zip")
        cached = os.path.lexists(final)
        if cached:
            identical(final, row["zipSha256"])
        selected.append((profile, expected, ci, pinned, final, cached))
    return selected


def recheck(ready):
    for path, final, receipt, _ in ready:
        if path != final:
            identical(path, receipt["zipSha256"], reason="ARTIFACT_DIGEST_CHANGED")
    for path, final, receipt, _ in ready:
        if path == final or os.path.lexists(final):
            identical(final, receipt["zipSha256"])


def link_verified(path, final, digest):
    # Hash the bytes being copied. Never link the mutable download itself.
    def copy(out):
        identical(path, digest, reason="ARTIFACT_DIGEST_CHANGED", copy_to=out)
        out.flush()
        os.fsync(out.fileno())

    if hasattr(os, "O_TMPFILE"):
        # On the Linux runner the copy has no pathname until linkat succeeds.
        with os.fdopen(os.open(path.parent, os.O_TMPFILE | os.O_WRONLY, 0o600), "wb") as out:
            copy(out)
            proc = os.open("/proc/self/fd", os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.link(str(out.fileno()), final, src_dir_fd=proc, follow_symlinks=True)
            finally:
                os.close(proc)
    else:
        # Keep the Windows delete-on-close handle open across the link.
        with tempfile.NamedTemporaryFile(dir=path.parent) as out:
            copy(out)
            os.link(out.name, final)


def write_receipt(destination, receipt):
    # Upload only complete JSON files, including on an interrupted publication.
    pending = destination.with_suffix(".tmp")
    with pending.open("x", encoding="utf-8") as out:
        print(json.dumps(receipt, sort_keys=True), file=out)
    pending.rename(destination)


def publish(path, final, receipt, destination):
    if path != final:
        try:
            link_verified(path, final, receipt["zipSha256"])
        except FileExistsError:
            pass  # A concurrent deposit is acceptable only if it matches below.
    identical(final, receipt["zipSha256"])
    write_receipt(destination, receipt)


def deliver(rows):
    inbox = Path(os.environ["MODULE_RELEASE_INBOX"])
    receipts = Path(os.environ["RECEIPTS"])
    require(inbox.is_absolute() and inbox.is_dir(), "TRANSPORT_INBOX_REQUIRED")
    require(receipts.is_absolute() and not any(receipts.iterdir()), "BATCH_RECEIPTS_REQUIRED")
    selected = preflight(rows, inbox)
    # No public link until even the last ZIP, image and tested tree have passed.
    with tempfile.TemporaryDirectory(dir=inbox) as tmp:
        ready = []
        for row, (profile, expected, ci, pinned, final, cached) in zip(rows, selected):
            path = final if cached else transport.download(ci, tmp)
            receipt = transport.verified_receipt(profile, ci, pinned, path.parent)
            require("imageId" not in ci or ci["imageId"] in receipt["verifiedImageIds"], "IMAGE_ID_CHANGED")
            require(all(receipt[key] == value for key, value in expected.items()), "TRANSPORT_PIN_CHANGED")
            receipt["pullRequest"] = ci["pullRequest"]
            if row["module"] == "semantic":
                receipt["ci"] = profile["ci"]
            ready.append((path, final, receipt, receipts / (row["module"] + ".json")))

        recheck(ready)
        modules = [row["module"] for row in rows]
        for index, item in enumerate(ready):
            try:
                publish(*item)
            except Held as error:
                write_receipt(receipts / "publication-stopped.json", {
                    "reason": str(error), "completed": modules[:index],
                    "stoppedAt": modules[index], "notAttempted": modules[index + 1:],
                })
                raise


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("plan", "transport"))
    args = parser.parse_args(argv)
    try:
        rows, stamp = reviewed()
        if args.phase == "plan":
            plan(rows, stamp)
        else:
            require(os.environ.get("REVIEWED_SHA256") == stamp, "BATCH_CHANGED")
            deliver(rows)
    except Exception as error:
        raise SystemExit(str(error) if isinstance(error, Held) else "BATCH_IO_OR_INPUT_ERROR") from None


if __name__ == "__main__":
    main()
