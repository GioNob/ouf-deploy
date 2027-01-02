"""Unprivileged transport of the reviewed module CI ZIP. Python standard library only: no gh CLI on the host."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import tempfile
import sys
from urllib.parse import urlsplit
import time
from .contract import SEMANTIC_SCHEMA, VERTICAL_MOCK_SCHEMA, Held, checksum, package, require, valid_repository, validate_ci
from .provenance import (LEGACY_MODULES, PINNED_MODULES, PUBLISHER_RECEIPT_MODULES, select_artifact,
                         validate_transport_publisher, verify_tested_tree)


API_LIMIT = 4 << 20
CHUNK = 1 << 20
LEGACY_MODULE_METAVAR = "{" + ",".join(LEGACY_MODULES) + "}"  # Preserve the released CLI help.


def _token():
    token = os.environ.get("GH_TOKEN", "")
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,4095}", token) is not None, "TRANSPORT_TOKEN_REQUIRED")
    return token


def github(path, output=None):
    """GET api.github.com/<path>: JSON, or stream an artifact ZIP to output through one HTTPS redirect.

    The bearer goes only to api.github.com; the short-lived download URL is fetched without it.
    """
    api_path, has_query, query = path.partition("?")
    require(re.fullmatch(r"repos/[\w.-]+/[\w.-]+/[\w./-]+", api_path) is not None and ".." not in api_path,
            "TRANSPORT_API_PATH")
    if has_query:
        require(output is None and re.fullmatch(r"repos/[\w.-]+/[\w.-]+/pulls", api_path)
                and re.fullmatch(r"state=all&head=[\w.-]+:(?:[A-Za-z0-9._~-]|%[0-9A-F]{2})+&per_page=100", query),
                "TRANSPORT_API_PATH")
    headers = {"Authorization": "Bearer " + _token(), "User-Agent": "ouf-module-release-transport",
               "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    conn = http.client.HTTPSConnection("api.github.com", timeout=60)
    try:
        conn.request("GET", "/" + path, headers=headers)
        response = conn.getresponse()
        if response.status in (408, 429, 500, 502, 503, 504):
            raise ConnectionError
        if output is None:
            require(response.status == 200, "TRANSPORT_GITHUB_API")
            raw = response.read(API_LIMIT + 1)
            require(len(raw) <= API_LIMIT, "TRANSPORT_GITHUB_API")
            if has_query or ("/commits/" in path and path.endswith("/pulls")):
                require('rel="next"' not in (response.getheader("Link") or ""), "TRANSPORT_GITHUB_API")
            return json.loads(raw)
        require(response.status == 302, "TRANSPORT_DOWNLOAD")
        location = urlsplit(response.getheader("Location") or "")
    finally:
        conn.close()
    require(location.scheme == "https" and bool(location.hostname) and location.username is None
            and location.password is None and location.port in (443, None), "TRANSPORT_DOWNLOAD")
    conn = http.client.HTTPSConnection(location.hostname, timeout=360)
    try:
        conn.request("GET", location.path + ("?" + location.query if location.query else ""),
                     headers={"User-Agent": "ouf-module-release-transport"})
        response = conn.getresponse()
        if response.status in (408, 429, 500, 502, 503, 504):
            raise ConnectionError
        require(response.status == 200, "TRANSPORT_DOWNLOAD")
        deadline = time.monotonic() + 360
        while chunk := response.read1(CHUNK):
            # A continuous trickle can keep the socket timeout from firing.
            require(time.monotonic() < deadline, "TRANSPORT_DOWNLOAD")
            output.write(chunk)
    finally:
        conn.close()


def select(ci, run_id, artifact_id, api, *, artifact_prefix=None):
    require(valid_repository(ci.get("repository")), "CI_PINS_REQUIRED")
    prefix = "repos/" + ci["repository"]
    if artifact_prefix is None:
        if "artifactPrefix" in ci or ci.get("publisherFormat") or ci.get("manifestSchema") == SEMANTIC_SCHEMA:
            artifact_prefix = ci["artifactPrefix"]
        else:
            artifact_prefix = "source-onboarding-governed-image"
    return select_artifact(ci, run_id, artifact_id, lambda path: api(prefix + path),
                           artifact_prefix=artifact_prefix)


def publish_zip(path, inbox, pin):
    require(re.fullmatch("[0-9a-f]{64}", pin) and not path.is_symlink() and path.is_file(),
            "TRANSPORT_PIN_CHANGED")
    with path.open("rb") as stream:
        require(checksum(stream) == pin, "TRANSPORT_PIN_CHANGED")
    final = inbox / (pin + ".zip")
    try:
        os.link(path, final)
    except FileExistsError:
        require(not final.is_symlink() and final.is_file(), "EXISTING_TRANSPORT_CHANGED")
        with final.open("rb") as existing:
            require(checksum(existing) == pin, "EXISTING_TRANSPORT_CHANGED")


def mcp_evidence(row, facts, staging, inbox):
    from tools.site_profile.d213 import evidence_sql
    ci = row["ci"]
    run = ci["runId"]
    prefix = "repos/" + ci["repository"]
    page = github(f"{prefix}/actions/runs/{run}/artifacts")
    candidates = [item["id"] for item in page["artifacts"] if item["name"] == f"mcp-release-evidence-{run}"]
    require(page["total_count"] == len(page["artifacts"]) and len(candidates) == 1, "MCP_EVIDENCE_AMBIGUOUS")
    artifact = candidates[0]
    selected = select(ci, run, artifact, github, artifact_prefix="mcp-release-evidence")
    pin = row["evidenceSha256"]
    require(selected["runAttempt"] == ci["runAttempt"] and selected["zipSha256"] == pin
            and re.fullmatch("[0-9a-f]{64}", pin), "MCP_EVIDENCE_CHANGED")
    path = staging / (pin + ".zip")
    with path.open("xb") as out:
        github(f"{prefix}/actions/artifacts/{artifact}/zip", out)
        out.flush()
        os.fsync(out.fileno())
    rows = evidence_sql(row, facts, staging, staging)
    publish_zip(path, inbox, pin)
    return dict(evidenceSha256=pin, evidenceArtifactId=artifact, sqlCount=len(rows))


def transport(profile, run_id, artifact_id, inbox):
    module = profile.get("module")
    spec = profile["ci"]
    if spec.get("manifestSchema") == VERTICAL_MOCK_SCHEMA:
        require(module == "vertical-mock", "MODULE_PROFILE_MISMATCH")
    if module in PUBLISHER_RECEIPT_MODULES:
        validate_transport_publisher(profile)
    ci = select(spec, run_id, artifact_id, github)
    pinned = (profile.get("strategy") == "D-213" or (module == "mcp" and "evidenceSha256" in profile)
              or module in PINNED_MODULES or (spec.get("manifestSchema") == SEMANTIC_SCHEMA and "sourceBranch" in spec))
    if pinned:
        validate_ci(profile["ci"])
        require(all(ci[k] == profile["ci"][k] for k in ("runId", "runAttempt", "artifactId", "zipSha256")),
                "TRANSPORT_PIN_CHANGED")
    prefix = "repos/" + ci["repository"]
    require(inbox.is_absolute() and inbox.is_dir(), "TRANSPORT_INBOX_REQUIRED")
    with tempfile.TemporaryDirectory(dir=inbox) as tmp:
        path = Path(tmp) / (ci["zipSha256"] + ".zip")
        with path.open("xb") as out:
            github(f"{prefix}/actions/artifacts/{artifact_id}/zip", out)
            out.flush()
            os.fsync(out.fileno())
        receipt = package({"ci": ci, "inbox": tmp}, transport=not pinned, migrations_field=profile.get("migrationsField"))
        verify_tested_tree(ci, receipt, lambda path: github(prefix + path))
        if module == "mcp" and "evidenceSha256" in profile:
            receipt.update(mcp_evidence(profile, receipt, Path(tmp), inbox))
        publish_zip(path, inbox, ci["zipSha256"])
    fields = ("repository", "sourceCommit", "sourceTree", "runId", "runAttempt", "artifactId", "zipSha256")
    if module in PUBLISHER_RECEIPT_MODULES or ci.get("publisherFormat") == "acquisition-mcp":
        fields += ("workflow", "pullRequest")
    if ci.get("publisherFormat") == "acquisition-mcp":
        fields += ("sourceBranch",)
    return {k: ci[k] for k in fields} | receipt


def site_transport(site, inbox):
    require(inbox.is_absolute() and inbox.is_dir() and inbox.resolve(strict=True) == inbox
            and inbox == Path(site["root"]) / "inbox", "TRANSPORT_INBOX_REQUIRED")
    if sys.platform == "linux":
        # Hold the directory across downloads. Never follow a replaced path on publication.
        fd = os.open(inbox, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            depot = Path("/proc/self/fd") / str(fd)
            require(depot.resolve(strict=True) == inbox, "TRANSPORT_INBOX_REQUIRED")
            return _site_transport(site, depot)
        finally:
            os.close(fd)
    return _site_transport(site, inbox)


def _site_transport(site, inbox):
    from tools.site_profile.d213 import MODULES
    require("semanticR3" not in site, "OBSOLETE_R3_BATCH_REGENERATE")
    require(set(site["modules"]) == set(MODULES), "TRANSPORT_MODULES")
    receipts = {}
    for module in MODULES:
        row = site["modules"][module]
        ci = row["ci"]
        validate_ci(ci)
        spec = dict(module=module, ci=ci, strategy="D-213")
        if module == "mcp":
            require(ci["publisherFormat"] == "acquisition-mcp", "TRANSPORT_MCP_PUBLISHER")
            spec["evidenceSha256"] = row["evidenceSha256"]
        if module == "semantic":
            spec["migrationsField"] = "flywayMigrations"
        result = transport(spec, ci["runId"], ci["artifactId"], inbox)
        receipts[module] = {k: result[k] for k in ("runId", "runAttempt", "artifactId", "zipSha256",
                             "evidenceSha256", "evidenceArtifactId", "sqlCount") if k in result}
    return receipts


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--site-only", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--profile-sha256", help=argparse.SUPPRESS)
    parser.add_argument("--module", choices=PINNED_MODULES, metavar=LEGACY_MODULE_METAVAR)
    parser.add_argument("profile", type=Path)
    parser.add_argument("run_id", type=int)
    parser.add_argument("artifact_id", type=int)
    parser.add_argument("inbox", type=Path)
    args = parser.parse_args(argv)
    try:
        raw = args.profile.read_text(encoding="utf-8")
        if args.profile_sha256 is not None:
            require(hashlib.sha256(raw.encode()).hexdigest() == args.profile_sha256, "TRANSPORT_PROFILE_CHANGED")
        profile = json.loads(raw)
        batch = "modules" in profile and "mcp" in profile["modules"]
        require(not args.site_only or batch, "TRANSPORT_SITE_INPUTS")
        if batch:
            require(args.run_id == args.artifact_id == 0 and args.module is None and args.profile_sha256,
                    "TRANSPORT_SITE_INPUTS")
        else:
            profile = admitted_profile(profile)
            require(args.module is None or profile.get("module") == args.module, "MODULE_PROFILE_MISMATCH")
        for delay in (5, 10, 0):
            try:
                result = (site_transport(profile, args.inbox) if batch
                          else transport(profile, args.run_id, args.artifact_id, args.inbox))
            except (TimeoutError, ConnectionError, http.client.IncompleteRead):
                if not delay:
                    if args.profile_sha256:
                        print("RETRY MCP", args.profile_sha256, "Re-run failed jobs", file=sys.stderr)
                    print("Trasferimento CI interrotto per mancata risposta. Verificare il pacchetto e riprendere la run.", file=sys.stderr)
                    raise SystemExit(75) from None
                time.sleep(delay)
            else:
                print(json.dumps(result, sort_keys=True))
                return
    except Exception as error:
        from .messages import describe
        code = str(error) if isinstance(error, Held) else "TRANSPORT_IO_OR_INPUT_ERROR"
        print(describe(code), file=sys.stderr)
        raise SystemExit(code) from None


from .contract import validate_profile_options

_transport = transport


def transport(profile, run_id, artifact_id, inbox):
    validate_profile_options(profile)
    return _transport(profile, run_id, artifact_id, inbox)


def admitted_profile(profile):
    validate_profile_options(profile)
    return profile


if __name__ == "__main__":
    main()
