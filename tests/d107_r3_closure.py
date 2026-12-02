"""Install the real R3 observation closure for the disposable test profile."""

from pathlib import Path
import shutil
import sys

from tools.semantic_provider_routes import custody as C, publication as P, routes as R
from tools.semantic_provider_r3 import install_common as I


REPO = Path(__file__).resolve().parents[1]


def write(path, raw, metadata=C.PRIVATE):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    C.write_once(path, raw, metadata)
    return P.binding(path, R.sha(raw))


class Closure:
    def __init__(self, root, install, chain, guard):
        self.install = install
        self.guard = guard
        self.wrapper = root / "wrapper"
        self.journal = root / "lease.json"
        self.settings_root = root / "settings"
        immutable = root / "source"
        self.python = Path(sys.executable).resolve(strict=True)
        self.runc = Path(shutil.which("runc")).resolve(strict=True)
        self.openssl = chain.ssl
        self.runtime = (REPO / P.RUNTIME).read_bytes()
        self.operation = {
            **chain.scope,
            "authorizationRoot": str(chain.directory),
            "anchorBinding": chain.anchor,
            "mandateRoot": str(chain.ledger),
            "mandatesModule": write(immutable / "mandates.py", (REPO /
                "tools/semantic_authority_mandates/mandates.py").read_bytes()),
        }
        settings = write(self.settings_root / "ops/vps/r3-settings.json",
                         R.canonical({"opensslBinding": self.openssl, **self.operation}))
        self.settings_sha = settings["sha256"]
        self.authorization = write(immutable / "authorization.py",
            (REPO / "tools/semantic_provider_operation/authorization.py").read_bytes())
        self.epochs = write(immutable / "epochs.py",
            (REPO / "tools/semantic_provider_operation/epochs.py").read_bytes())
        self.driver = write(immutable / "driver.py", (REPO /
            "scripts/semantic-provider-preexec-hook-v2.py").read_bytes())
        self.admission = write(immutable / "admission.py", (REPO /
            "scripts/semantic-provider-deployment-broker-v2.py").read_bytes())
        self.entrypoint = write(immutable / "quiesce.sh", (REPO / "ops/vps/r3-operate.sh").read_bytes())
        binding = {key: R.sha(R.canonical({"field": key, **chain.scope})) for key in (
            "transactionId", "configurationHash", "leaseStructureHash",
        )}
        owner = write(root / "owner.json", R.canonical({
            "journalFile": str(self.journal), "commonLockFile": str(guard), "binding": binding,
        }))
        self.supervisor = write(root / "supervisor.json", R.canonical({"coordinator": {
            "journalPath": str(self.journal), "commonLockPath": str(guard), "ownerConfiguration": owner,
        }}))
        write(self.journal, R.canonical(binding | {
            "state": "QUIESCED", "leaseAuthorized": False, "startAuthorized": False,
        }))

    def prepare(self, code, cids, policy_sha, peer):
        runtime = write(code / "source" / P.RUNTIME, self.runtime)
        admissions = {
            cid: write(code / "documents" / role / "admission.json",
                       R.canonical({"cid": cid, "framePolicySha256": policy_sha[role], "semanticPeerCid": peer}))
            for role, cid in cids.items()
        }
        configuration = {
            "schema": "ouf.semantic-docker-runtime-adapter.v5.2",
            "sourceHash": runtime["sha256"],
            "runtimePath": str(self.runc), "runtimeSha256": R.sha(self.runc.read_bytes()),
            "pythonPath": str(self.python), "pythonSha256": R.sha(self.python.read_bytes()),
            "registryRoot": str(self.install / "registry"),
            "runtimeStateRoot": str(self.install / "runtime"),
            "opensslBinding": self.openssl,
            "candidates": {cid: {"role": role, "bundleParents": [str(self.install)]} for role, cid in cids.items()},
            "admissionPath": self.admission["path"], "admissionSha256": self.admission["sha256"],
            "driverPath": self.driver["path"], "driverSha256": self.driver["sha256"],
            "admissionConfigurations": admissions,
            "operation": self.operation,
            "leaseQuiesce": {"entrypoint": self.entrypoint, "configuration": self.supervisor},
            "limits": {"maxEpochsPerHour": 6},
            "authorizationModule": self.authorization,
            "epochsModule": self.epochs,
        }
        bound = write(code / "runtime-configuration.json", R.canonical(configuration))
        wrapper = I.wrapper_bytes(self.python, code, runtime=P.RUNTIME)
        return runtime, bound, wrapper, admissions

    def select(self, runtime, configuration, wrapper, verify):
        def verify_locked(*_):
            verify()
            C.read(configuration["path"], configuration["sha256"])
            C.read(runtime["path"], runtime["sha256"])

        if self.wrapper.exists():
            claim = Path(configuration["path"]).parent / "wrapper-switch"
            claim.mkdir(mode=0o700)
            with I.module_scope():
                switch = I.native_switch()
                _, lock_identity = switch.custody(self.guard, 0o600)
                receipt = switch.switch_existing_wrapper(
                    self.wrapper, self.observed["r3-wrapper-sha256"], wrapper, claim,
                    self.guard, lock_identity, verify_locked,
                )
                if receipt["status"] != "WRAPPER_SWITCHED":
                    raise AssertionError("the R3 wrapper switch was not observed")
        else:
            verify_locked()
            C.write_once(self.wrapper, wrapper, (0, 0, 0o755))
        self.observed = {
            "r3-runtime-sha256": runtime["sha256"],
            "r3-configuration-sha256": configuration["sha256"],
            "r3-wrapper-sha256": R.sha(C.read(self.wrapper, R.sha(wrapper), metadata=(0, 0, 0o755))),
        }
