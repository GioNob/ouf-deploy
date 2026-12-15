"""D-140 transport using the exact reviewed task-80 CI coordinates."""
import json
import os
from pathlib import Path
import sys

from tools.module_release.contract import CI_COORDINATES, Held, validate_ci
from tools.module_release.transport import transport
from tools.privileged_executor.semantic_t2_install_books import ROW_BRANCH, image_pair, row_ci, unique


def row_transport_profile(raw):
    def check(ok, reason):
        if not ok:
            raise ValueError(reason)

    ci = json.loads(raw, object_pairs_hook=unique)
    branch = ROW_BRANCH
    if type(ci) is dict and ci.keys() == {"imageChange"}:
        image_pair(ci["imageChange"], check)
        target = ci["imageChange"]["target"]
        ci, branch = target["ci"], target["sourceBranch"]
    else:
        check(type(ci) is dict and ci.keys() == set(CI_COORDINATES), "SEMANTIC_CI_PROFILE_REQUIRED")
        row_ci(ci, None, check)
    validate_ci(ci)
    return {"ci": dict(ci, sourceBranch=branch, artifactPrefix="semantic-registry-governed-image"),
            "migrationsField": "flywayMigrations"}


def main():
    try:
        profile = row_transport_profile(os.environ["ROW_MODEL_CI"])
        receipt = transport(profile, int(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3]))
        print(json.dumps({**receipt, "ci": profile["ci"]}, sort_keys=True))
    except Exception as error:
        raise SystemExit(str(error) if isinstance(error, Held) else "SEMANTIC_ROW_TRANSPORT_DENIED") from None


if __name__ == "__main__":
    main()
