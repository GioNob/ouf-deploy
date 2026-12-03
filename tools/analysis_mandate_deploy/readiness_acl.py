"""Write the private Gateway-to-Authorization ACL for listener readiness."""

import argparse
import os
from pathlib import Path
import sys

from .profile import acl, load, resolve, write_private


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    previous_umask = os.umask(0o077)
    try:
        values, links = resolve(load(args.profile), os.environ)
        write_private(args.output, acl("authorization", links["authorization"], values["installationId"], fenced=False))
    except (OSError, ValueError, RecursionError) as error:
        print(str(error) if not isinstance(error, (OSError, UnicodeError, RecursionError))
              else "profile file operation failed", file=sys.stderr)
        return 2
    finally:
        os.umask(previous_umask)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
