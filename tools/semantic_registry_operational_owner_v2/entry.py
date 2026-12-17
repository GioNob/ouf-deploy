"""Worker-only entry; cannot install, issue authority, initialize or reset state."""
import argparse
import re
from .core import require, encoded, public_status, TEMPORARY_WAIT, CONFIGURATION_INVALID
from .service import run

RETRY_BY_MANAGER=75  # EX_TEMPFAIL: the unit has Restart=always and no start limit
# Local conditions that pass by themselves; every other refusal awaits a correction.
PASSING=frozenset(('CONCURRENT_OPERATIONAL_OWNER','ANOTHER_LOGICAL_TOKEN_OWNER_IS_RUNNING','DETACHED_VERIFICATION_UNPROVEN',
    'AUTHENTICATION_EXECUTABLE_DRIFT','DETACHED_OPENSSL_VERSION_UNPROVEN',
    'MANDATE_TEMPORARY_ENTRY_PRESENT','MANDATE_LEDGER_CHANGED_DURING_VERIFICATION',
    'LOCAL_FAILURE_PRIVATE_DETAILS_REDACTED'))


def main(argv=None):
    parser=argparse.ArgumentParser(description='Installed Registry credential owner')
    parser.add_argument('--configuration',required=True)
    parser.add_argument('--configuration-sha256',required=True)
    args=parser.parse_args(argv)
    require(len(args.configuration_sha256)==64
            and set(args.configuration_sha256)<=set('0123456789abcdef'),
            'PINNED_OPERATIONAL_CONFIGURATION_REQUIRED')
    run(args.configuration,args.configuration_sha256)


def execute(argv=None):
    try:
        main(argv)
        return 0
    except (Exception,KeyboardInterrupt) as error:
        # Never print an arbitrary error/traceback: it may contain endpoint
        # names or confidential values. Only the fixed codes of this closure.
        reason=str(error)
        if re.fullmatch('[A-Z][A-Z0-9_]{0,127}',reason) is None:reason='LOCAL_FAILURE_PRIVATE_DETAILS_REDACTED'
        value=public_status(None,0,live=False)
        # The ledger was not proven readable, so nothing is said about the token.
        value.update(state=TEMPORARY_WAIT if reason in PASSING else CONFIGURATION_INVALID,reason=reason,
                     tokenUsable=None,tokenRemainingSeconds=None,automaticRestart=True)
        print(encoded(value).decode(),flush=True)
        return RETRY_BY_MANAGER


if __name__=='__main__':raise SystemExit(execute())
