"""Exercise the T2 operator blocks offline with disposable journal fixtures."""

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


RUNBOOK = (Path(__file__).resolve().parents[1] / "docs" /
           "OUF_SEMANTIC_T2_ACTIVATION_20261207.md")
BASH = shutil.which("bash")


@unittest.skipUnless(BASH, "Bash is required for the operator blocks")
class SemanticT2ActivationRunbook(unittest.TestCase):
    def block(self, marker):
        runbook = RUNBOOK.read_text(encoding="utf-8")
        blocks = re.findall(r"^```bash\n(.*?)^```$", runbook, re.M | re.S)
        block, = (body for body in blocks if marker in body)
        return block

    def bash(self, script, cwd):
        result = subprocess.run([BASH, "--noprofile", "--norc", "-s"], input=script,
                                cwd=cwd, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_book_fetch_disables_ssh_prompts_and_requires_known_host_key(self):
        script = self.block("deploy_clone=").split('\ntest "$(git rev-parse FETCH_HEAD)"')[0]
        script = re.sub(r"^deploy_clone=.*$", "deploy_clone=.", script, flags=re.M)
        # Ask OpenSSH for the effective options without opening a connection.
        git = """unset GIT_SSH_COMMAND
git() {
  eval "${GIT_SSH_COMMAND:-ssh} -G -F none example.invalid" 2>/dev/null |
    grep -E '^(batchmode|stricthostkeychecking) '
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            options = self.bash(git + script + "\n", tmp).splitlines()
        self.assertIn("batchmode yes", options)
        self.assertTrue({"stricthostkeychecking yes", "stricthostkeychecking true"}
                        .intersection(options), options)

    def test_receipt_checks_after_failed_start_recovery(self):
        script = self.block("/signal.claim").split("\nfmt=")[0]
        script = script.replace("/opt/ouf-a2/", "")
        runs = {"journal_run": "10", "effects_run": "20", "result_run": "20"}
        for key, value in runs.items():
            script = re.sub(rf"^{key}=.*$", f"{key}={value}", script, flags=re.M)
        # Model successful JSON checks for the fixture files at their actual journal paths.
        jq = """jq() {
  local file=${!#}
  if [[ ! -f $file ]]; then
    printf 'Missing journal fixture: %s\\n' "$file" >&2
    return 2
  fi
  case "$2" in
    .semanticT2Base.books.site.path) printf '%s\\n' site.json ;;
    .docker.socket) printf '%s\\n' unix:///fixture.sock ;;
    .docker.path) printf '%s\\n' docker ;;
    .pid) printf '%s\\n' 42 ;;
    .startedAt) printf '%s\\n' fixture-generation ;;
  esac
}
"""
        files = ("profile.json", "site.json", "state/10/issue.receipt", "state/10/upgrade.receipt",
                 "state/20/start.receipt", "state/20/signal.claim", "state/20/signal.receipt",
                 "state/20/probe.receipt", "state/20/result")
        with tempfile.TemporaryDirectory() as tmp:
            for name in files:
                path = Path(tmp, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            self.bash(jq + script + '\ntest "$pid $since" = "42 fixture-generation"\n', tmp)
