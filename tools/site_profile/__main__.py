"""Local generation only. Never echo paths, arguments or exception details."""

import argparse
import sys

from . import Invalid
from .generate import canonical, generate


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Invalid("INVALID_ARGUMENTS")


def main(argv=None):
    parser = _Parser(prog="python -m tools.site_profile", allow_abbrev=False)
    parser.add_argument("command", choices=["generate"])
    parser.add_argument("--profile", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--facts", nargs=2, action="append", metavar=("FILE", "SHA256"), required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--phase", default="preliminary",
                        choices=["preliminary", "install", "release", "restart"])
    parser.add_argument("--t2", nargs=5, metavar=("REF", "PROFILE", "SHA256", "BINDINGS", "SHA256"))
    try:
        args = parser.parse_args(argv)
        generate(args.profile, args.manifest, args.facts, args.output, phase=args.phase, t2=args.t2)
        return 0
    except Invalid as error:
        diagnostic = {"code": error.code, "field": error.field}
        if error.hint:
            diagnostic["hint"] = error.hint
    print(canonical(diagnostic).decode(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
