"""Run native from a full checkout. Only --engine opts in to the prepared Linux fixture."""
import argparse
import os
from pathlib import Path
import subprocess
import sys


SUITES = ("test_interruption_matrix.py", "test_privileged_executor*.py", "test_module_release*.py",
          "test_gateway_release*.py", "test_vps_workflows_manual_only.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", action="store_true", help="include the labelled disposable CI Engine tests")
    args = parser.parse_args()
    # Keep module caches and sys.path changes isolated, just like the CI job.
    env = os.environ.copy()
    flags = ("OUF_A2_NATIVE", "OUF_A2_NATIVE_ENGINE", "OUF_MODULE_RELEASE_NATIVE",
             "OUF_R3_NETNS_NATIVE", "OUF_GATEWAY_RELEASE_NATIVE")
    for flag in flags:
        env.pop(flag, None)
    suites = SUITES
    if args.engine:
        if (sys.platform != "linux" or os.geteuid() != 0 or not env.get("OUF_A2_FIXTURE_IMAGE")
                or env.get("OUF_A2_FIXTURE_SOCKET") != "/var/run/docker.sock"):
            parser.error("--engine requires Linux root, OUF_A2_FIXTURE_IMAGE and the local OUF_A2_FIXTURE_SOCKET")
        env.update(dict.fromkeys(flags, "1"))
        suites += ("test_module_install_native.py",)
    failed = []
    for pattern in suites:
        command = [sys.executable, "-I", "-B", "-m", "unittest", "discover", "-s", "tests", "-p", pattern, "-v"]
        if subprocess.run(command, cwd=Path(__file__).resolve().parents[1], env=env).returncode:
            failed.append(pattern)
    if failed:
        print("Suite non superate", *failed, file=sys.stderr)
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
