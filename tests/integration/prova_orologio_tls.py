"""Installed only as clock.py in the disposable rehearsal, outside the product."""
import json
from pathlib import Path
import runpy
import sys

lab = Path(__file__).parent
sys.argv.pop(0)
program = Path(sys.argv[0])
if program.name == "manager.py":
    sys.path.insert(0, str(program.parents[2]))
    from tools.cert_autorenew import common, settings

    # With the admin page enabled the manager ignores the site's local file.
    # Accelerate the pristine lab schedule only after a real authenticated GET.
    schedule = lab/"new/certificate-settings.json"
    if schedule.exists():
        download = settings.download

        def accelerated(*args, **kwargs):
            current = download(*args, **kwargs)
            if current != dict(schema="ouf.certificate-settings.v1", author="OUF",
                               date="1970-01-01T00:00:00Z", defaults={}, rows={}):
                raise RuntimeError("Impostazioni del laboratorio inattese")
            return json.loads(schedule.read_bytes())

        settings.download = accelerated
else:
    sys.path.insert(0, str(program.parent if program.name == "r3.py" else program.parent.parent/"cert_autorenew"))
    import common

if (lab/"overlap-observed.json").exists():
    common.overlap_time = lambda now: now + 92*86400
runpy.run_path(str(program), run_name="__main__")
