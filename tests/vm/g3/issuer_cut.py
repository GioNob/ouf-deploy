"""Inject SIGKILL into the delivered driver at native issue boundaries."""
import os
from pathlib import Path
import runpy
import signal
import sys
from unittest.mock import patch


ISSUER = "issue-semantic-provider-operation-authorization.py"


def issuer(root, pid, script, args):
    from tools.semantic_lease_kernel_migration import transition_g3 as transition

    publish = transition.durable_file

    def after_claim(path, *args, **kwargs):
        result = publish(path, *args, **kwargs)
        if path.name == "issue-claim.json":
            from tools.semantic_g3_window.driver import atomic, reference
            from tools.semantic_lease_kernel_migration import boot_dispatcher as boot

            assert not (path.parent / "prepared-signature.json").exists(), "VM_ISSUER_CUT_AFTER_SIGNING"
            chain = Path(sys.argv[sys.argv.index("--install-root") + 1]) / "authorization"
            atomic(root / "issuer-claim-cut.json", {"claim": reference(path),
                   "chain": {p.name: boot.sha(boot.private(p)) for p in sorted(chain.iterdir())}})
            os.kill(int(pid), signal.SIGKILL)
        return result

    sys.argv = [script, *args]
    with patch.object(transition, "durable_file", side_effect=after_claim):
        runpy.run_path(script, run_name="__main__")


def driver_at_claim(root, script):
    from tools.semantic_g3_window.controllers import Commands

    run_bound = Commands.run_bound

    def trace_launch(commands, ref, argv, **kwargs):
        if len(argv) > 3 and argv[:2] == ["-I", "-B"] and Path(argv[2]).name == ISSUER and "--apply" in argv[3:]:
            argv = [*argv[:2], __file__, "issuer", root, str(os.getpid()), *argv[2:]]
        return run_bound(commands, ref, argv, **kwargs)

    with patch.object(Commands, "run_bound", trace_launch):
        runpy.run_path(script, run_name="__main__")


def driver_at_index(script):
    from tools.semantic_g3_window.driver import Driver

    save = Driver.save

    def before_index(driver, **kwargs):
        if "issue" in driver.state["done"]:
            os.kill(os.getpid(), signal.SIGKILL)
        return save(driver, **kwargs)

    with patch.object(Driver, "save", before_index):
        runpy.run_path(script, run_name="__main__")


if __name__ == "__main__":
    os.umask(0o077)
    boundary, root, *args = sys.argv[1:]
    if boundary == "issuer":
        pid, script, *args = args
        sys.path.insert(0, str(Path(script).parents[1]))
        issuer(Path(root), pid, script, args)
    else:
        script, window, digest = args
        sys.path.insert(0, str(Path(script).parents[1]))
        sys.argv = [script, "--window", window, "apply", "issue", "--plan-sha256", digest]
        if boundary == "claim":
            driver_at_claim(root, script)
        elif boundary == "index":
            driver_at_index(script)
        else:
            raise ValueError(boundary)

