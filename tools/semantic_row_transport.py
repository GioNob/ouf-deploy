"""D-139 transport using the exact reviewed A2 CI coordinates for Semantic #87."""
import json
import os
from pathlib import Path
import sys

from tools.module_release.contract import CI_COORDINATES, Held, validate_ci
from tools.module_release.transport import transport
from tools.privileged_executor.semantic_t2_install_books import ROW_BRANCH, row_ci, unique


def row_transport_profile(raw):
    def check(ok, reason):
        if not ok:
            raise ValueError(reason)

    ci = json.loads(raw, object_pairs_hook=unique)
    check(type(ci) is dict and ci.keys() == set(CI_COORDINATES), "SEMANTIC_CI_PROFILE_REQUIRED")
    row_ci(ci, 87, check)
    validate_ci(ci)
    return {"ci": dict(ci, sourceBranch=ROW_BRANCH, artifactPrefix="semantic-registry-governed-image"),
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
