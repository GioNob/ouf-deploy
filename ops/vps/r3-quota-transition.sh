#!/usr/bin/env bash
# Run from the reviewed, hash-verified, root-owned D-107 delivery.
# Pass the controller flags, including --inputs and --inputs-sha256 for the
# quota index, and --window and --window-sha256 for the staged window.
set -euo pipefail
umask 077

[[ $EUID == 0 ]] || { echo 'quota: root richiesto' >&2; exit 2; }
case "${1:-}" in
  issue) controller=issue-semantic-provider-operation-authorization ;;
  upgrade) controller=upgrade-semantic-provider-r3 ;;
  *) exit 2 ;;
esac
shift

delivery=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
python=/usr/bin/python3.13
printf '%s  %s\n' 889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9 "$python" \
  | sha256sum --check --status
exec "$python" -I -B - "$delivery" "$controller" "$@" <<'PY'
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys

delivery, controller, *argv = sys.argv[1:]
sys.path.insert(0, delivery)
from tools.semantic_provider_routes import custody, publication, quota_migration, quota_release, routes

path = Path(delivery) / 'scripts' / (controller + '.py')
spec = spec_from_file_location('_quota_transition', path)
entry = module_from_spec(spec)
spec.loader.exec_module(entry)
try:
    if controller == 'issue-semantic-provider-operation-authorization':
        if '--supersede' not in argv:
            argv = ['--supersede', *argv]
        args = entry.arguments(argv)
    else:
        from tools.semantic_provider_r3.upgrade import arguments
        args = arguments(argv)
    index = routes.decode(custody.read(args.inputs, args.inputs_sha256))
    migration = index['files']['quotaMigration']
    routes.require(migration['path'] == str(quota_release.ROOT / 'migration.json'), 'QUOTA_MIGRATION_UNPROVEN')
    raw = custody.read(migration['path'], migration['sha256'])
    quota_migration.check_staged_window(args, raw)
except (Exception, KeyboardInterrupt) as error:
    print(routes.canonical({'status': 'HELD', 'reason': publication.public_error(error)}).decode(), flush=True)
    raise SystemExit(1)
raise SystemExit(entry.main(argv))
PY
