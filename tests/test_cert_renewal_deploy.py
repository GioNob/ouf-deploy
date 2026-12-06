"""Offline authority and execution checks for the SeaweedFS installation book."""

import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools" / directory) for directory in
                ("", "privileged_executor", "semantic_application_cutover", "semantic_provider_r3")]
import mandate
import store


class CertificateDeploymentTest(unittest.TestCase):
    def test_book_verifies_delivered_bytecode_and_profile_before_preflight(self):
        book = (ROOT / "ops/vps/seaweedfs-cert-renewal-install.sh").read_text(encoding="utf-8")
        checks = ('TlsProbe.class; do', 'verify_probe(code)', 'site.configure(CONFIG)',
                  'site.inspect(site.CLIENTS[0])', '"$stage/code/main.py" --check')
        offsets = [book.index(check) for check in checks]
        self.assertEqual(offsets, sorted(offsets))
        for compiler_input in ("compile_probe", "javac", "TlsProbe.java"):
            self.assertNotIn(compiler_input, book)

    def test_only_the_approved_run_executes_the_book_for_its_commit(self):
        commit, env = "a" * 40, "ouf-vps-privileged"
        req = dict(operation="seaweedfs-cert-renewal", run="123", attempt="1", commit=commit, phase="apply")
        req["digest"] = mandate.intent(req)
        policy = dict(commit=commit, repositoryId=10, branch="default", runner="fixture",
                      environment=env, environmentId=20, reviewerIds=[30])
        run = "/actions/runs/123"
        api = {
            run: dict(id=123, run_attempt=1, event="workflow_dispatch", status="in_progress",
                      path=".github/workflows/seaweedfs-cert-renewal.yml", head_sha=commit, head_branch="default",
                      repository={"id": 10}, head_repository={"id": 10}),
            run + "/attempts/1/jobs?per_page=100": {"jobs": [
                dict(status="in_progress", runner_name="fixture", name="apply " + req["digest"])]},
            "/branches/default": {"protected": True, "commit": {"sha": commit}},
            "": {"default_branch": "default"},
            "/environments/" + env: dict(id=20, name=env, protection_rules=[
                dict(type="required_reviewers", reviewers=[dict(type="User", reviewer={"id": 30})])]),
            run + "/approvals": [],
        }
        dispatch = runpy.run_path(str(ROOT / "scripts/ouf-a2-executor"))["dispatch"]
        with TemporaryDirectory() as work, patch.object(store, "sync_dir"), \
                patch.object(store, "read", lambda path: json.loads(path.read_bytes())), \
                patch.dict(dispatch.__globals__, ROOT=Path(work), trusted=lambda path, **_: path), \
                patch.object(subprocess, "run") as execute:
            state = Path(work)
            with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
                dispatch(req, policy, state, api.__getitem__)
            with self.assertRaisesRegex(mandate.Held, "CERT_RENEWAL_REQUEST_SCOPE"):
                dispatch(dict(req, digest="b" * 64), policy, state, api.__getitem__)
            with self.assertRaisesRegex(mandate.Held, "MANDATE_SCOPE"):
                changed = dict(req, commit="b" * 40)
                changed["digest"] = mandate.intent(changed)
                dispatch(changed, policy, state, api.__getitem__)
            execute.assert_not_called()

            api[run + "/approvals"].append(dict(state="approved", user={"id": 30, "type": "User"},
                                                environments=[{"id": 20, "name": env}]))
            status = "SEAWEEDFS_CERT_RENEWAL_INSTALLED"
            execute.return_value = subprocess.CompletedProcess([], 0, f"{status} {commit}\n".encode())
            receipt = dispatch(req, policy, state, api.__getitem__)
            book = state / "books/seaweedfs-cert-renewal" / commit / "seaweedfs-cert-renewal-install.sh"
            execute.assert_called_once_with(["/usr/bin/bash", str(book), commit], stdin=subprocess.DEVNULL,
                                            capture_output=True, timeout=480)
            self.assertEqual((receipt["status"], receipt["commit"], receipt["digest"]),
                             (status, commit, req["digest"]))
            with self.assertRaisesRegex(mandate.Held, "PHASE_ALREADY_AUTHORIZED"):
                dispatch(req, policy, state, api.__getitem__)
            self.assertEqual(execute.call_count, 1)
