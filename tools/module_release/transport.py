"""Unprivileged transport of the reviewed module CI ZIP. Python standard library only: no gh CLI on the host."""

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit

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
        require(response.status == 200, "TRANSPORT_DOWNLOAD")
        while True:
            chunk = response.read(CHUNK)
            if not chunk:
                break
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


def select_transport(profile, run_id, artifact_id):
    module = profile.get("module")
    spec = profile["ci"]
    if spec.get("manifestSchema") == VERTICAL_MOCK_SCHEMA:
        require(module == "vertical-mock", "MODULE_PROFILE_MISMATCH")
    if module in PUBLISHER_RECEIPT_MODULES:
        validate_transport_publisher(profile)
    ci = select(spec, run_id, artifact_id, github)
    pinned = module in PINNED_MODULES or (spec.get("manifestSchema") == SEMANTIC_SCHEMA and "sourceBranch" in spec)
    if pinned:
        validate_ci(profile["ci"])
        require(all(ci[k] == profile["ci"][k] for k in ("runId", "runAttempt", "artifactId", "zipSha256")),
                "TRANSPORT_PIN_CHANGED")
    return ci, pinned


def download(ci, directory):
    path = Path(directory) / (ci["zipSha256"] + ".zip")
    with path.open("xb") as out:
        github(f"repos/{ci['repository']}/actions/artifacts/{ci['artifactId']}/zip", out)
        out.flush()
        os.fsync(out.fileno())
    return path


def verified_receipt(profile, ci, pinned, directory):
    module = profile.get("module")
    prefix = "repos/" + ci["repository"]
    receipt = package({"ci": ci, "inbox": directory}, transport=not pinned, migrations_field=profile.get("migrationsField"))
    verify_tested_tree(ci, receipt, lambda path: github(prefix + path))
    fields = ("repository", "sourceCommit", "sourceTree", "runId", "runAttempt", "artifactId", "zipSha256")
    if module in PUBLISHER_RECEIPT_MODULES or ci.get("publisherFormat") == "acquisition-mcp":
        fields += ("workflow", "pullRequest")
    if ci.get("publisherFormat") == "acquisition-mcp":
        fields += ("sourceBranch",)
    return {k: ci[k] for k in fields} | receipt


def transport(profile, run_id, artifact_id, inbox):
    ci, pinned = select_transport(profile, run_id, artifact_id)
    require(inbox.is_absolute() and inbox.is_dir(), "TRANSPORT_INBOX_REQUIRED")
    with tempfile.TemporaryDirectory(dir=inbox) as tmp:
        path = download(ci, tmp)
        receipt = verified_receipt(profile, ci, pinned, tmp)
        final = inbox / path.name
        try:
            os.link(path, final)
        except FileExistsError:
            with final.open("rb") as existing:
                require(checksum(existing) == ci["zipSha256"], "EXISTING_TRANSPORT_CHANGED")
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", choices=PINNED_MODULES, metavar=LEGACY_MODULE_METAVAR)
    parser.add_argument("profile", type=Path)
    parser.add_argument("run_id", type=int)
    parser.add_argument("artifact_id", type=int)
    parser.add_argument("inbox", type=Path)
    args = parser.parse_args(argv)
    try:
        profile = admitted_profile(json.loads(args.profile.read_text(encoding="utf-8")))
        require(args.module is None or profile.get("module") == args.module, "MODULE_PROFILE_MISMATCH")
        print(json.dumps(transport(profile, args.run_id,
                                   args.artifact_id, args.inbox), sort_keys=True))
    except Exception as error:
        raise SystemExit(str(error) if isinstance(error, Held) else "TRANSPORT_IO_OR_INPUT_ERROR") from None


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
